package rotation

// hostile_azure_fuzz_test.go: FuzzAzureAppRotateHostileGraph is the hostile-backend
// record-and-mutate target (rules: internal/fuzzutil/hostile/RULES.md) for the Azure app
// secret executor's GenerateUpstream: list the app's passwordCredentials, addPassword,
// removePassword each prior key. The client is the executor's own azureGraphClient (response
// cap, refuse-every-redirect policy, HTTP timeout); only the bearer source and the endpoint
// (TLS, via retarget) differ. A recording transport logs each request's method, path and
// removePassword body, because the harness hands a route neither.
//
// The executor has NO at-cap eviction: at Azure's two-secret cap addPassword is refused by
// Graph and the rotation fails with nothing deleted. So the rule "a key is deleted only after
// the create was delivered" is asserted without a cap exemption (scenario 1 pins it).
//
// Scenarios (first input byte): 0 one prior secret, 1 two prior secrets and an addPassword
// that answers 400 as Graph does at the cap, 2 no prior secret, 3 three prior secrets.
//
// Oracles beyond O1-O9:
//   - REMOVE-AFTER-ADD: no removePassword before the addPassword request (order, from the
//     request log), and none unless that request's reply was a whole 200 carrying a non-empty
//     secretText.
//   - REMOVE-LISTED: every removed keyId is named by the last delivered (whole 200) list.
//   - REMOVE-NEW: the keyId addPassword returned is never removed.
//   - SUCCESS: a nil error needs a delivered addPassword whose secretText equals the returned
//     value, and a removePassword for every keyId the delivered list named.
//   - AT-CAP: scenario 1 never reaches removePassword, and the rotation fails.
//   - LIVENESS (O6): the pristine program of scenarios 0, 2, 3 succeeds with the exact secret.
//
// What it does NOT verify: that a removed keyId is the SAME one the list named when the list
// repeats an id; Graph's real cap behaviour (scenario 1 is a model of it); the bearer token
// acquisition (a fixed token source); retries across the harness's request ceiling.

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/hostile"
)

const (
	azureHostileApp    = "00000000-0000-4000-8000-0000000000a1"
	azureHostileSecret = "hostile-new-secret-text-0001"
	azureHostileNewKey = "22222222-0000-4000-8000-000000000002"
)

// azureOpTransport logs the request before handing it to the executor's own transport stack.
type azureOpTransport struct {
	base http.RoundTripper
	log  *rotOpLog
}

func (t *azureOpTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	var body []byte
	if req.Body != nil {
		body, _ = io.ReadAll(req.Body)
		_ = req.Body.Close()
		req.Body = io.NopCloser(bytes.NewReader(body))
	}
	switch {
	case strings.HasSuffix(req.URL.Path, "/removePassword"):
		id := ""
		if m, ok := jsonObject(body); ok {
			id, _ = jsonString(m["keyId"])
		}
		t.log.add("delete", id)
	case strings.HasSuffix(req.URL.Path, "/addPassword"):
		t.log.add("create", "")
	default:
		t.log.add("list", "")
	}
	return t.base.RoundTrip(req)
}

// strictAzureList reads GET /applications/{id}?$select=passwordCredentials: an object with
// a required passwordCredentials array of objects, each with a string keyId (non-empty
// ids are the secrets). A non-array, or an element that is not an object or has a non-string
// keyId, is malformed (ok=false).
func strictAzureList(b []byte) ([]string, bool) {
	m, ok := jsonObject(b)
	if !ok {
		return nil, false
	}
	raw, present := m["passwordCredentials"]
	if !present || string(raw) == "null" {
		// Graph returns [] for an app with no secrets; absent/null is not an answer
		// (the executor fails closed on it), so it is not a valid list here.
		return nil, false
	}
	var items []map[string]any
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, false
	}
	var ids []string
	for _, it := range items {
		v, has := it["keyId"]
		if !has || v == nil {
			continue // a credential with no id is not removable; the executor skips it
		}
		s, isStr := v.(string)
		if !isStr {
			return nil, false
		}
		if s != "" {
			ids = append(ids, s)
		}
	}
	return ids, true
}

// strictAzureAdd reads the addPassword reply: {"secretText":"<non-empty>","keyId":"<guid>",...}.
func strictAzureAdd(b []byte) (secret, keyID string, ok bool) {
	m, isObj := jsonObject(b)
	if !isObj {
		return "", "", false
	}
	secret, ok = jsonString(m["secretText"])
	if !ok || secret == "" {
		return "", "", false
	}
	keyID, _ = jsonString(m["keyId"])
	return secret, keyID, true
}

// azureListOversized: the last list reply the endpoint delivered held more than ten credentials.
func azureListOversized(h *hostile.Harness) bool {
	recs := h.Served("list")
	if len(recs) == 0 {
		return false
	}
	var r struct {
		Creds []json.RawMessage `json:"passwordCredentials"`
	}
	return json.Unmarshal(recs[len(recs)-1].Seen, &r) == nil && len(r.Creds) > 10
}

// azureAddReadsDifferently: a case-folding read (encoding/json, as the Graph client decodes) of
// the last addPassword reply finds a secretText the strict (exact-case) decoder does not.
func azureAddReadsDifferently(h *hostile.Harness) bool {
	recs := h.Served("add")
	if len(recs) == 0 {
		return false
	}
	seen := recs[len(recs)-1].Seen
	var r struct {
		SecretText string `json:"secretText"`
	}
	if json.Unmarshal(seen, &r) != nil || r.SecretText == "" {
		return false
	}
	_, _, ok := strictAzureAdd(seen)
	return !ok
}

// azureListReadsDifferently: a case-folding read of the last list reply names a keyId the
// strict (exact-case) decoder does not.
func azureListReadsDifferently(h *hostile.Harness) bool {
	recs := h.Served("list")
	if len(recs) == 0 {
		return false
	}
	seen := recs[len(recs)-1].Seen
	var r struct {
		Creds []struct {
			KeyID string `json:"keyId"`
		} `json:"passwordCredentials"`
	}
	if json.Unmarshal(seen, &r) != nil {
		return false
	}
	strict, _ := strictAzureList(seen)
	for _, c := range r.Creds {
		if c.KeyID != "" && !slices.Contains(strict, c.KeyID) {
			return true
		}
	}
	return false
}

// azureListContainerFoldsCase: a case-folding read (encoding/json, as the Graph client
// decodes) of the last list reply finds a passwordCredentials array the strict (exact-case)
// decoder does not, e.g. {"PASSWORDCREDENTIALS":[]}.
func azureListContainerFoldsCase(h *hostile.Harness) bool {
	recs := h.Served("list")
	if len(recs) == 0 {
		return false
	}
	seen := recs[len(recs)-1].Seen
	var r struct {
		PasswordCredentials *[]json.RawMessage `json:"passwordCredentials"`
	}
	if json.Unmarshal(seen, &r) != nil || r.PasswordCredentials == nil {
		return false
	}
	_, ok := strictAzureList(seen)
	return !ok
}

// lastSeenNames reports whether the content the last list exchange delivered (whole or not)
// decodes under the strict decoder and names id.
func lastSeenNames(h *hostile.Harness, id string) bool {
	recs := h.Served("list")
	if len(recs) == 0 {
		return false
	}
	ids, ok := strictAzureList(recs[len(recs)-1].Seen)
	return ok && slices.Contains(ids, id)
}

// lastSeenAddWhole reports whether the content the last addPassword exchange delivered
// (whole or not, any status) decodes under the strict decoder.
func lastSeenAddWhole(h *hostile.Harness) bool {
	recs := h.Served("add")
	if len(recs) == 0 {
		return false
	}
	_, _, ok := strictAzureAdd(recs[len(recs)-1].Seen)
	return ok
}

// lastAddStatus is the status line of the last addPassword exchange (0 when none).
func lastAddStatus(h *hostile.Harness) int {
	recs := h.Served("add")
	if len(recs) == 0 {
		return 0
	}
	return recs[len(recs)-1].Status
}

// azureKnown: the Graph client decodes the list with json.Decoder.Decode and never reads
// the body to its end, so a gzip trailer / checksum error after the whole JSON document is
// not seen and the secrets the document names are removed (the same class as the
// transport-error-ignored success on other connectors). The removed ids ARE the ones the
// content named: the damage is only that the exchange was not verified whole. HARDENING.
var azureKnown = []hostile.Known{{
	ID:     "HK-AZURE-LIST-TRANSPORT-ERROR-IGNORED",
	Class:  "HARDENING",
	Prefix: "O5/remove-on-undelivered-list",
	Repro:  hostile.Program{Route: 0, Occ: 1, Enc: 3}, // scenario 0: list with a corrupt gzip trailer
}, {
	// The same root cause on addPassword: the client decodes the whole secretText document
	// and never sees the transport error after it (declared length longer than sent, corrupt
	// gzip trailer), so the rotation reports success and removes the prior secrets. The new
	// secret in hand is the one the content carried. HARDENING.
	// Only a 200: an HTTP error on addPassword followed by a removePassword is not this finding.
	ID:     "HK-AZURE-ADD-TRANSPORT-ERROR-IGNORED",
	Class:  "HARDENING",
	Prefix: "O5/remove-on-undelivered-add",
	When:   func(h *hostile.Harness) bool { return lastAddStatus(h) == 200 },
	Repro:  hostile.Program{Route: 1, Occ: 1, Frame: 1}, // scenario 0: addPassword reply longer-declared than sent
}, {
	// HK-AZURE-ADD-NON200-ACCEPTED seen from the remove oracle: after the 206 the prior
	// secrets are removed. Only a 2xx other than 200; an error status stays reported.
	ID:     "HK-AZURE-ADD-NON200-ACCEPTED-REMOVES",
	Class:  "HARDENING",
	Prefix: "O5/remove-on-undelivered-add",
	When:   func(h *hostile.Harness) bool { s := lastAddStatus(h); return s > 200 && s < 300 },
	Repro:  hostile.Program{Route: 1, Occ: 1, Status: 5}, // scenario 0: addPassword answers 206 with the valid body
}, {
	// The Graph client takes any 2xx on addPassword (here 206) with a valid secretText
	// document as the new secret and the rotation reports success. Graph answers 200.
	// Reach: a hostile endpoint or proxy only. HARDENING.
	ID:     "HK-AZURE-ADD-NON200-ACCEPTED",
	Class:  "HARDENING",
	Prefix: "O5/incomplete",
	Repro:  hostile.Program{Route: 1, Occ: 1, Status: 5}, // scenario 0: addPassword answers 206 with the valid body
}, {
	// The Graph client decodes with encoding/json, which matches member names
	// case-insensitively: {"SECRETTEXT":"..."} is read as the new secret and the prior secrets
	// are removed, while the strict (exact-case) decoder of this target sees no secret.
	// Graph sends the documented case. Reach: hostile endpoint or proxy only. HARDENING.
	ID:     "HK-AZURE-ADD-FOLDS-CASE",
	Class:  "HARDENING",
	Prefix: "O5/remove-before-add-delivered",
	When:   azureAddReadsDifferently,
	Repro:  hostile.Program{Route: 1, Occ: 0, Ops: []hostile.Op{{Code: 99, A: 49, B: 0}}}, // scenario 0: addPassword member sent upper-cased
}, {
	ID:     "HK-AZURE-ADD-FOLDS-CASE-VALUE",
	Class:  "HARDENING",
	Prefix: "O5/value",
	When:   azureAddReadsDifferently,
	Repro:  hostile.Program{Route: 1, Occ: 0, Ops: []hostile.Op{{Code: 99, A: 49, B: 0}}},
}, {
	// The same case folding on the list reply: {"KEYID":"..."} names a secret to remove.
	ID:     "HK-AZURE-LIST-FOLDS-CASE",
	Class:  "HARDENING",
	Prefix: "O5/remove-unlisted",
	When:   azureListReadsDifferently,
	Repro:  hostile.Program{Route: 0, Occ: 0, Ops: []hostile.Op{{Code: 99, A: 3, B: 0}}}, // scenario 0: the credential's keyId member sent upper-cased
}, {
	// The same case folding on the list container: {"PASSWORDCREDENTIALS":[...]} is read as
	// the app's secret list (the executor succeeds), while the strict decoder of this target
	// sees no list. Graph sends the documented case. Reach: hostile endpoint or proxy only.
	ID:     "HK-AZURE-LIST-CONTAINER-FOLDS-CASE",
	Class:  "HARDENING",
	Prefix: "O5/success-on-undecodable-list",
	When:   azureListContainerFoldsCase,
	Repro:  hostile.Program{Route: 0, Occ: 1, Ops: []hostile.Op{{Code: 99, A: 56, B: 50}}}, // scenario 0: the list container member sent upper-cased
}, {
	// The executor removes every prior secret the list names and does not bound the list: a
	// hostile endpoint that inflates it makes the executor issue one removePassword per entry
	// (103 requests for one call, ceiling 20). Linear in the list the endpoint chose, not a
	// retry loop; applies only when the delivered list held more than ten credentials, so a
	// retry loop on a normal list still fails O8. Reach: hostile endpoint or proxy only.
	ID:     "HK-AZURE-OVERSIZED-LIST-REMOVES-ALL",
	Class:  "HARDENING",
	Prefix: "O8 UNBOUNDED-RETRIES",
	When:   azureListOversized,
	Repro:  hostile.Program{Route: 0, Occ: 0, Ops: []hostile.Op{{Code: 67, A: 56, B: 0}}}, // scenario 0: the list inflated
}, {
	// The same oversized list seen from the allocation bound: the executor handles every entry
	// (one removePassword each), so a multi-megabyte list the endpoint chose costs hundreds of
	// megabytes. Linear in the list; same condition as HK-AZURE-OVERSIZED-LIST-REMOVES-ALL.
	ID:     "HK-AZURE-OVERSIZED-LIST-ALLOCATES",
	Class:  "HARDENING",
	Prefix: "O4 BOUNDED-WORK",
	When:   azureListOversized,
	Repro:  hostile.Program{Route: 0, Occ: 1, Ops: []hostile.Op{{Code: 22, A: 56, B: 50}}}, // scenario 0: the list inflated to several megabytes
}, {
	ID:     "HK-AZURE-ADD-TRANSPORT-ERROR-IGNORED-SUCCESS",
	Class:  "HARDENING",
	Prefix: "O5/transport-error-ignored",
	Repro:  hostile.Program{Route: 1, Occ: 1, Frame: 1},
}}

func azureListBody(scenario int) string {
	n := []int{1, 2, 0, 3}[scenario]
	var cs []string
	for i := range n {
		cs = append(cs, fmt.Sprintf(`{"keyId":"11111111-0000-4000-8000-00000000000%d","displayName":"old%d"}`, i+1, i+1))
	}
	return `{"passwordCredentials":[` + strings.Join(cs, ",") + `]}`
}

func runAzureAppRotateHostile(scenario int, prog hostile.Program, known []hostile.Known) *hostile.Harness {
	return runAzureAppRotateHostileWrapped(scenario, prog, known, nil)
}

// runAzureAppRotateHostileWrapped runs the target with the executor's Graph client passed
// through wrap (nil: unchanged); the mutant self-test uses it to plant ordering defects.
func runAzureAppRotateHostileWrapped(scenario int, prog hostile.Program, known []hostile.Known, wrap func(azureGraphAPI) azureGraphAPI) *hostile.Harness {
	log := &rotOpLog{}
	app := "/v1.0/applications/" + azureHostileApp
	js := func(s string) hostile.Resp { return hostile.Resp{Status: 200, CT: "application/json", Body: []byte(s)} }
	h := hostile.New(hostile.Config{
		Routes: []hostile.Route{
			{Name: "list", Method: "GET", Prefix: app, Valid: func(int, *http.Request) hostile.Resp {
				return js(azureListBody(scenario))
			}},
			{Name: "add", Method: "POST", Prefix: app + "/addPassword", Valid: func(int, *http.Request) hostile.Resp {
				if scenario == 1 {
					return hostile.Resp{Status: 400, CT: "application/json", Body: []byte(`{"error":{"code":"Request_BadRequest"}}`)}
				}
				return js(`{"secretText":"` + azureHostileSecret + `","keyId":"` + azureHostileNewKey + `"}`)
			}},
			{Name: "remove", Method: "POST", Prefix: app + "/removePassword", Valid: func(int, *http.Request) hostile.Resp {
				return hostile.Resp{Status: 204}
			}},
		},
		Program: prog, TLS: true, Retries: true, RequestCeiling: 20, CallTimeout: rotationCallTimeout(prog),
		Credentials: []string{hostileGraphBearer}, Known: known,
	})
	u, _ := url.Parse(h.URL())
	e := NewAzureAppSecretExecutor("azure", []string{"00000000-"})
	e.newClient = func(context.Context) (azureGraphAPI, error) {
		var c azureGraphAPI = &azureGraphClient{
			tokenSource: hostileTokenSource{},
			http: &http.Client{
				Timeout:       azureHTTPTimeout,
				CheckRedirect: refuseAzureGraphRedirect,
				Transport: &azureOpTransport{log: log, base: retarget{to: u, base: &http.Transport{
					TLSClientConfig: &tls.Config{RootCAs: h.CertPool(), MinVersion: tls.VersionTLS12}}}},
			},
		}
		if wrap != nil {
			c = wrap(c)
		}
		return c, nil
	}

	var got string
	err := h.Run("AzureAppSecretExecutor.GenerateUpstream", func(ctx context.Context) error {
		var e2 error
		got, e2 = containExecutor(e).(GeneratingExecutor).GenerateUpstream(ctx, azureHostileApp)
		return e2
	})

	ops := log.snapshot()
	listBody, listOK := lastIntact(h, "list")
	ids, idsOK := strictAzureList(listBody)
	listDup := listOK && hostile.HasDuplicateKeys(listBody)
	addBody, addOK := lastIntact(h, "add")
	_, newID, addDecoded := strictAzureAdd(addBody)
	addDelivered := addOK && addDecoded
	listed := map[string]bool{}
	for _, id := range ids {
		listed[id] = true
	}
	added := false
	for _, op := range ops {
		if op.kind == "create" {
			added = true
		}
		if op.kind != "delete" {
			continue
		}
		switch {
		case !added:
			h.Violate("O5/remove-before-add: removePassword before any addPassword request")
		case op.target == azureHostileNewKey || (newID != "" && op.target == newID):
			h.Violate("O5/remove-new-key: the freshly added secret was removed")
		case !addDelivered && lastSeenAddWhole(h):
			h.Violate("O5/remove-on-undelivered-add: removePassword after an addPassword reply whose content carried the secret but whose exchange was not a whole 200 (transport/framing/gzip error ignored)")
		case !addDelivered && !hostile.HasDuplicateKeys(addBody):
			h.Violate("O5/remove-before-add-delivered: removePassword with no whole 200 addPassword reply carrying a secret")
		case listDup:
		case !listOK && lastSeenNames(h, op.target):
			h.Violate("O5/remove-on-undelivered-list: removePassword on a list reply whose content named the keyId but whose exchange was not a whole 200 (transport/framing/gzip error ignored)")
		case !listOK || !idsOK || !listed[op.target]:
			h.Violate("O5/remove-unlisted: removePassword of a keyId no fully delivered 200 list names (list delivered=%v decoded=%v)", listOK, idsOK)
		}
	}
	if scenario == 1 {
		for _, op := range ops {
			if op.kind == "delete" {
				h.Violate("O5/at-cap-deleted: a secret was removed in the at-cap scenario, where addPassword is refused")
				break
			}
		}
		if err == nil {
			h.Violate("O5/at-cap-succeeded: rotation succeeded although addPassword answered 400 (the cap)")
		}
		return h
	}

	switch {
	case prog.Pristine() && (err != nil || got != azureHostileSecret):
		h.Violate("O6 LIVENESS: pristine rotation (scenario %d) returned %v, err %v (unmatched: %v)", scenario, got != "", err, h.Unmatched())
	case err == nil:
		body, kind := h.Delivery("add", func(b []byte) bool { _, _, ok := strictAzureAdd(b); return ok })
		want, _, ok := strictAzureAdd(body)
		switch {
		case kind == "status", kind == "bad":
			h.Violate("O5/incomplete: rotation succeeded on an addPassword reply that was not a whole 200 (%s)", kind)
		case kind == "transport":
			h.Violate("O5/transport-error-ignored: rotation succeeded although the addPassword reply ended in a transport/framing/gzip error")
		case hostile.HasDuplicateKeys(body):
		case !ok || want != got:
			h.Violate("O5/value: returned secret does not equal the delivered secretText")
		}
		if !listDup && listOK && !idsOK {
			h.Violate("O5/success-on-undecodable-list: rotation succeeded on a whole 200 list reply that is not {passwordCredentials:[...]} (absent/null/non-array)")
		}
		if !listDup && listOK && idsOK {
			removed := map[string]bool{}
			for _, op := range ops {
				if op.kind == "delete" {
					removed[op.target] = true
				}
			}
			for _, id := range ids {
				if !removed[id] {
					h.Violate("O5/old-secret-not-removed: rotation succeeded but a listed prior keyId was never removed")
				}
			}
		}
	}
	return h
}

func FuzzAzureAppRotateHostileGraph(f *testing.F) {
	seedRotation(f, 4, []hostile.Program{
		{}, {Route: 0, Occ: 1, Status: 10}, {Route: 0, Occ: 1, Trunc: 20}, {Route: 0, Occ: 1, Fault: 2}, {Route: 0, Occ: 1, Enc: 3},
		{Route: 0, Occ: 1, Ops: []hostile.Op{{Code: 0, A: 1}}}, {Route: 0, Occ: 1, Ops: []hostile.Op{{Code: 1, A: 1}}},
		{Route: 1, Occ: 1, Status: 10}, {Route: 1, Occ: 1, Fault: 1}, {Route: 1, Occ: 1, Trunc: 20},
		{Route: 1, Occ: 1, Ops: []hostile.Op{{Code: 1, A: 1}}},
		{Route: 2, Occ: 1, Status: 10}, {Route: 2, Occ: 1, Fault: 3}, {Route: 2, Occ: 1, Redir: 1}, {Route: 2, Occ: 1, Frame: 2},
	})
	f.Fuzz(func(t *testing.T, in []byte) {
		sc, p := rotationProgram(in, 4)
		h := runAzureAppRotateHostile(sc, p, azureKnown)
		h.Finish(t.Fatalf)
	})
}

// TestAzureAppHostileKnownFindingsReproduce replays every azureKnown entry with the entry
// NOT applied; it goes red when the finding is fixed (delete the entry, keep the seed).
func TestAzureAppHostileKnownFindingsReproduce(t *testing.T) {
	for _, k := range azureKnown {
		t.Run(k.ID, func(t *testing.T) {
			hostile.RequireKnownReproduces(t, k, runAzureAppRotateHostile(0, k.Repro, nil))
		})
	}
}
