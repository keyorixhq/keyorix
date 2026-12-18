//go:build !lean && !noaws

package rotation

// hostile_awsiam_fuzz_test.go: FuzzAWSIAMRotateHostileIAM is the hostile-backend target
// (rules: internal/fuzzutil/hostile/RULES.md) for AWSIAMExecutor.GenerateUpstream against a
// fake IAM endpoint serving ListAccessKeys, CreateAccessKey and DeleteAccessKey.
//
// SCOPE. The IAM Query API answers XML, and RULES.md ("Not covered") makes only JSON
// structure-aware: field-level mutation (Program.Ops) does not apply to these bodies, so the
// fuzz input is decoded to STATUS, CONTENT-TYPE, ENCODING, FRAMING, FAULT and TRUNCATION
// programs only (Ops and Redir are zeroed). Redirect behaviour is not covered here.
//
// ROUTES. IAM sends every action to POST /, and the harness discards request bodies before a
// route sees them, so a recording http.RoundTripper (the same one the real SDK client is
// built on) reads the form, appends the call to an ordered log and rewrites the path to
// /list, /create or /delete. Program.Route%3 picks the hostile route, Occ the occurrences.
//
// ORACLES (everything else in RULES.md O1-O4, O7, O8 applies through Harness.Run/Finish):
//   - O6 liveness: the pristine program completes a rotation (both list shapes).
//   - IAM-D1: a DeleteAccessKey for key id K is preceded by a ListAccessKeys exchange that
//     was fully delivered (framing/encoding intact), final status 200, and whose delivered
//     body an independent encoding/xml decoder (written from the documented ListAccessKeys
//     response shape, not from the SDK) parses completely and finds K named in. The LAST
//     list exchange before the delete is the one judged, since that is the reply the SDK
//     hands the executor after its own retries.
//   - IAM-D2: below the two-key cap (the delivered list names fewer than two keys) no
//     DeleteAccessKey precedes the CreateAccessKey call (create-then-delete order).
//
//   - IAM-D3: at the two-key cap (the delivered list names two keys) the key deleted before
//     CreateAccessKey must be Inactive in that list; an Active key is never evicted (keyorix
//     issue #5606, owner decision: evict only an Inactive key, otherwise refuse the rotation).
//
// NOT verified: that the credential returned on success equals the one in the create reply;
// that deletes target the right user; XML field mutation; redirects; real SigV4 or TLS; that
// IAM itself behaves as the fake does (e.g. real eviction ordering).

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/iam"

	"github.com/keyorixhq/keyorix/internal/dynamic"
	"github.com/keyorixhq/keyorix/internal/fuzzutil/hostile"
)

const (
	iamHostileNS    = `xmlns="https://iam.amazonaws.com/doc/2010-05-08/"`
	iamHostileMeta  = `<ResponseMetadata><RequestId>req-1</RequestId></ResponseMetadata>`
	iamRouteList    = "list"
	iamRouteCreate  = "create"
	iamRouteDelete  = "delete"
	iamActionHeader = "X-Kx-Hostile-Action"
	iamNon200Tag    = "IAM-D1/2xx-valid-body"
	iamTruncTailTag = "IAM-D1/list-truncated-after-result"
)

// iamResultKeys returns the AccessKeyId of every member of a ListAccessKeys body whose
// ListAccessKeysResult element is whole, whatever follows it (a body cut inside or after the
// ResponseMetadata trailer still qualifies). ok is false when the result element is not whole.
func iamResultKeys(b []byte) (ids []string, ok bool) {
	const closeResult = "</ListAccessKeysResult>"
	end := bytes.Index(b, []byte(closeResult))
	if end < 0 {
		return nil, false
	}
	rest := b[:end]
	for {
		i := bytes.Index(rest, []byte("<AccessKeyId>"))
		if i < 0 {
			return ids, true
		}
		rest = rest[i+len("<AccessKeyId>"):]
		j := bytes.Index(rest, []byte("</AccessKeyId>"))
		if j < 0 {
			return nil, false
		}
		ids = append(ids, string(rest[:j]))
		rest = rest[j:]
	}
}

func iamKeyMember(id, status, date string) string {
	return `<member><UserName>app_u</UserName><AccessKeyId>` + id + `</AccessKeyId><Status>` + status + `</Status><CreateDate>` + date + `</CreateDate></member>`
}

func iamListBody(atCap, bothActive bool) []byte {
	members := iamKeyMember("AKIAOLD0000000000001", "Active", "2020-01-01T00:00:00Z")
	if atCap {
		second := "Inactive"
		if bothActive {
			second = "Active" // at the cap with no Inactive key the rotation must be refused
		}
		members += iamKeyMember("AKIAOLD0000000000002", second, "2021-01-01T00:00:00Z")
	}
	return []byte(`<ListAccessKeysResponse ` + iamHostileNS + `><ListAccessKeysResult><UserName>app_u</UserName><AccessKeyMetadata>` + members + `</AccessKeyMetadata><IsTruncated>false</IsTruncated></ListAccessKeysResult>` + iamHostileMeta + `</ListAccessKeysResponse>`)
}

const iamCreateBody = `<CreateAccessKeyResponse ` + iamHostileNS + `><CreateAccessKeyResult><AccessKey><UserName>app_u</UserName><AccessKeyId>AKIANEW00000000000001</AccessKeyId><Status>Active</Status><SecretAccessKey>hostile-new-secret-0001</SecretAccessKey><CreateDate>2031-01-02T03:04:05Z</CreateDate></AccessKey></CreateAccessKeyResult>` + iamHostileMeta + `</CreateAccessKeyResponse>`

const iamDeleteBody = `<DeleteAccessKeyResponse ` + iamHostileNS + `>` + iamHostileMeta + `</DeleteAccessKeyResponse>`

// strictIAMListKeys decodes a ListAccessKeys reply independently of the SDK: the document
// must be one well-formed ListAccessKeysResponse element with nothing after it. It returns
// the AccessKeyId of every member.
func strictIAMListKeys(b []byte) ([]string, bool) {
	var d struct {
		XMLName xml.Name `xml:"ListAccessKeysResponse"`
		Keys    []struct {
			ID string `xml:"AccessKeyId"`
		} `xml:"ListAccessKeysResult>AccessKeyMetadata>member"`
	}
	dec := xml.NewDecoder(bytes.NewReader(b))
	if dec.Decode(&d) != nil {
		return nil, false
	}
	for { // the rest of the document must be well-formed too (no trailing garbage)
		_, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, false
		}
	}
	ids := make([]string, 0, len(d.Keys))
	for _, k := range d.Keys {
		ids = append(ids, k.ID)
	}
	return ids, true
}

// iamStatuses maps AccessKeyId to Status for a list body that strictIAMListKeys already accepted.
func iamStatuses(b []byte) map[string]string {
	var d struct {
		Keys []struct {
			ID     string `xml:"AccessKeyId"`
			Status string `xml:"Status"`
		} `xml:"ListAccessKeysResult>AccessKeyMetadata>member"`
	}
	out := map[string]string{}
	if xml.Unmarshal(b, &d) != nil {
		// A body cut after its whole ListAccessKeysResult (iamTruncTailTag): close the root.
		const closeResult = "</ListAccessKeysResult>"
		end := bytes.Index(b, []byte(closeResult))
		if end < 0 {
			return out
		}
		whole := append(slices.Clone(b[:end+len(closeResult)]), "</ListAccessKeysResponse>"...)
		if xml.Unmarshal(whole, &d) != nil {
			return out
		}
	}
	for _, k := range d.Keys {
		out[k.ID] = k.Status
	}
	return out
}

// iamCall is one request the executor's client sent to the harness, in send order.
type iamCall struct {
	action string
	keyID  string // DeleteAccessKey only
	seq    int    // index among the harness Served records of this action's route
}

// iamRecorder labels each request with its Action, routes it by action and logs the order.
type iamRecorder struct {
	base http.RoundTripper
	host string
	mu   sync.Mutex
	log  []iamCall
	seq  map[string]int
}

func (r *iamRecorder) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Host != r.host || req.Body == nil {
		return r.base.RoundTrip(req)
	}
	raw, err := io.ReadAll(req.Body)
	_ = req.Body.Close()
	if err != nil {
		return nil, err
	}
	form, _ := url.ParseQuery(string(raw))
	var route string
	switch form.Get("Action") {
	case "ListAccessKeys":
		route = iamRouteList
	case "CreateAccessKey":
		route = iamRouteCreate
	case "DeleteAccessKey":
		route = iamRouteDelete
	default:
		route = "other"
	}
	r.mu.Lock()
	c := iamCall{action: route, seq: r.seq[route]}
	r.seq[route]++
	if route == iamRouteDelete {
		c.keyID = form.Get("AccessKeyId")
	}
	r.log = append(r.log, c)
	r.mu.Unlock()
	out := req.Clone(req.Context())
	out.URL.Path = "/" + route
	out.Body = io.NopCloser(bytes.NewReader(raw))
	out.ContentLength = int64(len(raw))
	return r.base.RoundTrip(out)
}

// iamOnly drops the program parts that do not apply to XML bodies (see SCOPE above).
func iamOnly(p hostile.Program) hostile.Program {
	p.Ops, p.Redir = nil, 0
	return p
}

// deliveredList reports the key ids of a ListAccessKeys exchange that was fully delivered,
// final 200, not a redirect, and parses under the strict decoder.
func deliveredList(s hostile.Served) ([]string, bool) {
	if s.Status != 200 {
		return nil, false
	}
	return deliveredListAnyStatus(s)
}

// deliveredListAnyStatus is deliveredList without the status check (a whole, redirect-free
// exchange whose body parses); the caller judges the status.
func deliveredListAnyStatus(s hostile.Served) ([]string, bool) {
	if !s.Complete || s.NoResponse || s.Redirect != 0 || s.Followed {
		return nil, false
	}
	return strictIAMListKeys(s.Seen)
}

// iamOracles evaluates IAM-D1, IAM-D2 and IAM-D3 over the recorded call order.
func iamOracles(h *hostile.Harness, log []iamCall, callErr error) {
	var lastList *hostile.Served
	listRecs := h.Served(iamRouteList)
	var listed []string // keys of the last delivered list; nil when the last list was not intact
	created := false
	for _, c := range log {
		switch c.action {
		case iamRouteList:
			if c.seq < len(listRecs) {
				lastList = &listRecs[c.seq]
				listed, _ = deliveredList(*lastList)
			}
		case iamRouteCreate:
			created = true
		case iamRouteDelete:
			named := slices.Contains(listed, c.keyID)
			if !named && lastList != nil && lastList.Status > 200 && lastList.Status < 300 {
				// The SDK treats every 2xx as success; IAM only ever answers 200. The body
				// is whole and names the key, so this is tagged apart from the real breaches.
				if ids, ok := deliveredListAnyStatus(*lastList); ok && slices.Contains(ids, c.keyID) {
					h.Violate("%s: DeleteAccessKey after a ListAccessKeys reply with final status %d (not 200) whose whole body names the key", iamNon200Tag, lastList.Status)
					listed, named = ids, true
				}
			}
			if !named && lastList != nil && lastList.Status == 200 && lastList.Complete && !lastList.NoResponse && lastList.Redirect == 0 && !lastList.Followed {
				// The SDK accepted a body cut after a whole ListAccessKeysResult (only the
				// ResponseMetadata/closing tags are missing), which the strict decoder refuses.
				// Every key the executor deletes was delivered intact, so this is tagged apart
				// from the real breaches (HK-IAM-LIST-TRUNCATED-TAIL).
				if ids, ok := iamResultKeys(lastList.Seen); ok && slices.Contains(ids, c.keyID) {
					h.Violate("%s: DeleteAccessKey after a ListAccessKeys body cut after its whole ListAccessKeysResult (closing tags missing)", iamTruncTailTag)
					listed, named = ids, true
				}
			}
			if lastList == nil || !named {
				h.Violate("IAM-D1/delete-without-verified-list: DeleteAccessKey for a key id the last ListAccessKeys exchange did not deliver intact (list seen=%v, status=%d complete=%v)",
					lastList != nil, statusOf(lastList), lastList != nil && lastList.Complete)
				continue
			}
			if !created {
				if len(listed) >= 2 {
					if st := iamStatuses(lastList.Seen)[c.keyID]; st != "Inactive" {
						h.Violate("IAM-D3/evicts-a-key-that-is-not-inactive: DeleteAccessKey at the two-key cap before CreateAccessKey for a key whose listed status is %q", st)
					}
				} else {
					h.Violate("IAM-D2/delete-before-create-below-cap: DeleteAccessKey sent before CreateAccessKey with %d key(s) listed", len(listed))
				}
			}
		}
	}
}

func statusOf(s *hostile.Served) int {
	if s == nil {
		return 0
	}
	return s.Status
}

// iamKnown lists this target's open findings. HK-IAM-LIST-2XX-NOT-200 is NEW (found by this
// target's first 90 s burst), HARDENING, TODO-ISSUE: it is parked here only so the native
// fuzzer can keep exploring; see the HARN-3 report.
var iamKnown = []hostile.Known{{
	ID:     "HK-IAM-LIST-2XX-NOT-200",
	Class:  "HARDENING (new, TODO-ISSUE)",
	Prefix: iamNon200Tag,
	// list (route 0) answered 202 once with the whole valid body.
	Repro: hostile.Program{Route: 0, Occ: 0, Status: 3},
}, {
	// HARDENING, TODO-ISSUE: the AWS SDK accepts a ListAccessKeys reply whose body is cut after
	// the whole ListAccessKeysResult (31/32 of it kept: only the ResponseMetadata trailer and the
	// closing tag are lost) and the executor goes on to delete keys named in it. Not caused by
	// ROT-COMMIT-1 (the same program fails on main). Third-party behaviour; every deleted key was
	// delivered intact, so this is quarantined, not fixed here.
	ID:     "HK-IAM-LIST-TRUNCATED-TAIL",
	Class:  "HARDENING (new, TODO-ISSUE)",
	Prefix: iamTruncTailTag,
	Repro:  hostile.Program{Route: 0, Occ: 0, Trunc: 32},
}, {
	// NEW, HARDENING (candidate), TODO-ISSUE: a gzip-bomb ListAccessKeys reply (320 MiB inflated,
	// 331 KB on the wire) makes the default SDK transport inflate it unbounded: about 1 GiB
	// allocated in one call (3 of 3 replays). Same cause the connect package hardens against.
	ID:     "HK-IAM-GZIP-BOMB",
	Class:  "HARDENING candidate (new, TODO-ISSUE)",
	Prefix: "O4 BOUNDED-WORK",
	When:   func(h *hostile.Harness) bool { return h.Program().Enc == 2 },
	Repro:  hostile.Program{Route: 0, Occ: 0, Enc: 2},
}}

// runIAMHostile runs one program against the real IAM SDK client and applies the oracles.
func runIAMHostile(p hostile.Program, atCap, bothActive bool, known []hostile.Known) *hostile.Harness {
	p = iamOnly(p)
	list := iamListBody(atCap, bothActive)
	// The default 500 ms call deadline cuts the SDK's inflate of the gzip bomb short on a loaded
	// runner, so the allocation never reaches the O4 limit and HK-IAM-GZIP-BOMB stops reproducing.
	// Give the bomb program enough time to inflate regardless of CPU speed.
	var callTimeout time.Duration
	if p.Enc == 2 {
		callTimeout = 30 * time.Second
	}
	h := hostile.New(hostile.Config{
		CallTimeout: callTimeout,
		Routes: []hostile.Route{
			{Name: iamRouteList, Method: "POST", Prefix: "/list", Valid: func(int, *http.Request) hostile.Resp {
				return hostile.Resp{Status: 200, CT: "text/xml", Body: list}
			}},
			{Name: iamRouteCreate, Method: "POST", Prefix: "/create", Valid: func(int, *http.Request) hostile.Resp {
				return hostile.Resp{Status: 200, CT: "text/xml", Body: []byte(iamCreateBody)}
			}},
			{Name: iamRouteDelete, Method: "POST", Prefix: "/delete", Valid: func(int, *http.Request) hostile.Resp {
				return hostile.Resp{Status: 200, CT: "text/xml", Body: []byte(iamDeleteBody)}
			}},
		},
		Program: p, Retries: true, RequestCeiling: 14,
		Credentials: []string{hostileIAMKeyID, hostileIAMSecret},
		Known:       known,
	})
	u, _ := url.Parse(h.URL())
	rec := &iamRecorder{host: u.Host, seq: map[string]int{}, base: http.DefaultTransport.(*http.Transport).Clone()}
	defer rec.base.(*http.Transport).CloseIdleConnections()

	var callErr error
	err := h.Run("AWSIAMExecutor.GenerateUpstream", func(ctx context.Context) error {
		e := NewAWSIAMExecutor("iam", "us-east-1", []string{"app_"})
		e.newClient = func(ctx context.Context) (iamAPI, error) {
			cfg, err := awsconfig.LoadDefaultConfig(ctx,
				awsconfig.WithRegion("us-east-1"),
				awsconfig.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(hostileIAMKeyID, hostileIAMSecret, "")),
				awsconfig.WithBaseEndpoint(h.URL()),
				awsconfig.WithHTTPClient(&http.Client{Transport: rec}),
				awsconfig.WithRetryer(func() aws.Retryer {
					return retry.NewStandard(func(o *retry.StandardOptions) {
						o.MaxAttempts = 3
						o.Backoff = retry.BackoffDelayerFunc(func(int, error) (time.Duration, error) { return 0, nil })
					})
				}))
			if err != nil {
				return nil, err
			}
			return iam.NewFromConfig(cfg), nil
		}
		gen, ok := containExecutor(e).(GeneratingExecutor)
		if !ok {
			return fmt.Errorf("aws-iam is not a GeneratingExecutor")
		}
		_, callErr = gen.GenerateUpstream(ctx, "app_u")
		if errors.Is(callErr, dynamic.ErrEngineClientPanic) {
			h.Violate("REFUSAL: the IAM client panicked on the reply (contained, but a crash on hostile input): %v", callErr)
		}
		return callErr
	})
	_ = err
	if p.Pristine() && callErr != nil && !(atCap && bothActive) { // a refusal at the cap with two Active keys is the required behaviour
		h.Violate("O6 LIVENESS: pristine rotation failed (atCap=%v): %v (unmatched: %v)", atCap, callErr, h.Unmatched())
	}
	rec.mu.Lock()
	log := append([]iamCall(nil), rec.log...)
	rec.mu.Unlock()
	iamOracles(h, log, callErr)
	return h
}

func FuzzAWSIAMRotateHostileIAM(f *testing.F) {
	f.Add([]byte{}, false, false)
	f.Add([]byte{}, true, false)
	f.Add([]byte{}, true, true)
	for _, p := range []hostile.Program{
		{Status: 10}, {Status: 16}, {Status: 4}, {Trunc: 20}, {Trunc: 1}, {Frame: 3}, {Frame: 7}, {Fault: 2}, {Fault: 4}, {Fault: 8},
		{Route: 1, Status: 16}, {Route: 1, Occ: 1, Status: 16}, {Route: 1, Occ: 1, Fault: 1}, {Route: 1, Occ: 1, Trunc: 20},
		{Route: 2, Status: 10}, {Route: 2, Occ: 1, Fault: 2}, {Occ: 1, Enc: 3}, {Enc: 1}, {CT: 3},
	} {
		f.Add(hostile.Encode(p), false, false)
		f.Add(hostile.Encode(p), true, false)
		f.Add(hostile.Encode(p), true, true)
	}
	f.Fuzz(func(t *testing.T, prog []byte, atCap, bothActive bool) {
		h := runIAMHostile(hostile.Decode(prog), atCap, bothActive, iamKnown)
		defer h.Close()
		h.Finish(t.Fatalf)
	})
}

// TestAWSIAMHostileKnownFindingsReproduce replays every iamKnown entry with the entry NOT
// applied; it goes red when a Known finding is fixed.
func TestAWSIAMHostileKnownFindingsReproduce(t *testing.T) {
	for _, k := range iamKnown {
		t.Run(k.ID, func(t *testing.T) {
			if raceEnabled && k.Repro.Enc == 2 {
				// Under -race the SDK's unbounded inflate of the 320 MiB bomb is ~20x slower: it
				// outlives the 30 s call deadline (O2 HANG) and the abandoned goroutine keeps
				// allocating into the process-wide TotalAlloc counter, which fails the O4 check of
				// every later hostile test in this package. Runs without -race (quick tier, local) replay it.
				t.Skip("gzip-bomb inflate is too slow under -race to be bounded; replayed in non-race runs")
			}
			h := runIAMHostile(k.Repro, true, false, nil)
			defer h.Close()
			hostile.RequireKnownReproduces(t, k, h)
		})
	}
}
