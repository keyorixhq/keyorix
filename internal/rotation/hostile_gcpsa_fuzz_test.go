//go:build !nogcp

package rotation

// hostile_gcpsa_fuzz_test.go: FuzzGCPServiceAccountRotateHostileIAM is the hostile-backend
// record-and-mutate target (rules: internal/fuzzutil/hostile/RULES.md) for the GCP
// service-account key executor's GenerateUpstream: list keys, free a slot at the cap, create,
// delete the prior keys. The IAM service is the executor's own (gcpIAMClient over iam.Service);
// only the endpoint and the credential source differ. Sibling of the AWS IAM target.
//
// Scenarios (first input byte): 0 one prior key, 1 nine prior keys (one below the cap),
// 2 ten keys with one Disabled (at the cap), 3 ten enabled keys (at the cap).
//
// Oracles beyond the harness's O1-O9:
//   - DELETE-LISTED: no DELETE request before a fully delivered (complete, 200, no redirect)
//     list whose strict decoding names exactly that key.
//   - DELETE-NEW: the key the create call returned is never deleted.
//   - DELETE-BELOW-CAP: no DELETE before the create request when the last list content holds
//     fewer than the cap (10) keys. Checked before the list-delivery oracles, so a Known
//     entry on list delivery cannot file an ordering defect.
//   - AT-CAP VICTIM (GCP-EVICT-1, issue #5630): at the cap (delivered list of 10 or more
//     keys) only a Disabled key may be deleted, and a create must be preceded by the delete
//     of a disabled key. With every key enabled the executor must refuse: no delete, no
//     create (scenario 3's pristine program is therefore EXPECTED to fail, with a clean
//     refusal, not to succeed).
//   - SUCCESS: a nil error needs a delivered create whose decoded privateKeyData equals the
//     returned key file, and a delete request for every key the delivered list named.
//   - LIVENESS (O6): the pristine program of scenarios 0-2 succeeds with the exact key file;
//     scenario 3 (cap, all enabled) returns an error and sends no create and no delete.
//
// What it does NOT verify: that a key id the strict decoder reads is the one the SDK sends
// (the path comparison is exact on the decoded path), the create-fails-after-eviction outcome
// (no oracle: see the report), GCP gRPC, or any retry beyond the harness's request ceiling.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	iam "google.golang.org/api/iam/v1"

	"github.com/keyorixhq/keyorix/internal/connect"
	"github.com/keyorixhq/keyorix/internal/fuzzutil/hostile"
)

const (
	gcpHostileSAPath  = "/v1/projects/-/serviceAccounts/rot@proj.iam.gserviceaccount.com/keys"
	gcpHostileKeyBase = "projects/p/serviceAccounts/rot@proj.iam.gserviceaccount.com/keys/"
	gcpHostileNewName = gcpHostileKeyBase + "new1"
	gcpHostileKeyFile = `{"type":"service_account","private_key_id":"new1"}`
	gcpHostileCap     = gcpServiceAccountMaxKeys
)

// gcpsaKnown: the at-cap eviction of an enabled key was an entry here until GCP-EVICT-1
// (issue #5630) fixed it; it is now an oracle (AT-CAP VICTIM above).
//
// HK-GCPSA-SDK-FOLLOWS-REDIRECT, -REDIRECT-AMPLIFIES, -UNBOUNDED-GZIP and
// -OVERSIZED-LIST-ALLOCATES were entries here until #5821: the executor used the Google IAM
// SDK's default HTTP client (redirects followed, a gzip body inflated without a bound). The
// client now comes from newGCPIAMService (hardened transport, timeout, no redirects) and this
// target builds it the same way; gcpsaFixedPrograms replays their reproducers.
//
// What remains are entries about what the SDK accepts and how it decodes a reply, which the
// transport does not change. Production dials Google's fixed endpoint over TLS, so the reach
// is a hostile-proxy / hostile-endpoint scenario only: HARDENING, not a finding of the
// executor's own logic.
var gcpsaKnown = []hostile.Known{{
	// googleapi.Error carries the reply body and the executor wraps it with %w, so a hostile
	// endpoint's body text reaches the error text (the Azure client stopped echoing it in
	// KFZ-2026-191; this executor still does). Reach: a hostile endpoint or proxy only.
	ID:          "HK-GCPSA-SDK-ERR-ECHOES-BODY",
	Class:       "HARDENING",
	Prefix:      "O7 LEAK",
	ErrContains: "googleapi: ",
	Repro:       hostile.Program{Route: 0, Occ: 1, Status: 16, Ops: []hostile.Op{{Code: 12}}}, // scenario 0: 500 on the list, canary as the whole body
}, {
	// A listed key with no name (GCP never sends one) is passed to DeleteKey as "": the
	// executor sends DELETE /v1/ and, if the backend answers 2xx, reports the old key
	// deleted. At the cap the eviction is the same call (evictableServiceAccountKey returns
	// "" when no key has a name). Reach: a hostile endpoint or proxy only. HARDENING.
	ID:     "HK-GCPSA-DELETE-EMPTY-NAME",
	Class:  "HARDENING",
	Prefix: "O5/delete-empty-name",
	Repro:  hostile.Program{Route: 0, Occ: 1, Ops: []hostile.Op{{Code: 11, A: 50}}}, // scenario 0: the key object emptied
}, {
	// The SDK accepts any 2xx (googleapi.CheckResponse), and does not verify the gzip
	// trailer once the JSON document is read: the keys the content names are deleted
	// although the exchange was not a whole 200. Google answers 200. HARDENING (the removed
	// keys ARE the ones the content named).
	ID:     "HK-GCPSA-LIST-NON200-ACCEPTED",
	Class:  "HARDENING",
	Prefix: "O5/delete-on-undelivered-list",
	Repro:  hostile.Program{Route: 0, Occ: 1, Status: 2}, // scenario 0: the list answers 201 with the valid body
}, {
	// The same SDK acceptance on the create reply: any 2xx (here 206) with a valid body is
	// taken as the new key and the rotation reports success. Google answers 200. Reach: a
	// hostile endpoint or proxy only. HARDENING.
	ID:     "HK-GCPSA-CREATE-NON200-ACCEPTED",
	Class:  "HARDENING",
	Prefix: "O5/incomplete",
	Repro:  hostile.Program{Route: 1, Occ: 1, Status: 5}, // scenario 0: the create answers 206 with the valid body
}, {
	// The executor deletes every key the list names and does not bound the list: a hostile
	// endpoint that inflates the list past the cap (GCP allows ten user-managed keys) makes it
	// issue one DELETE per listed entry (103 requests for one call). Linear in the list the
	// endpoint chose, not a retry loop; applies only when the delivered list held more than the
	// cap items, so a retry loop on a normal list still fails O8. Reach: hostile endpoint or proxy.
	ID:     "HK-GCPSA-OVERSIZED-LIST-DELETES-ALL",
	Class:  "HARDENING",
	Prefix: "O8 UNBOUNDED-RETRIES",
	When: func(h *hostile.Harness) bool {
		recs := h.Served("list")
		return len(recs) > 0 && gcpListItemCount(recs[len(recs)-1].Seen) > gcpHostileCap
	},
	Repro: hostile.Program{Route: 0, Occ: 0, Ops: []hostile.Op{{Code: 67, A: 1}}}, // scenario 2 (cap, one disabled key; an all-enabled oversized list is refused since GCP-EVICT-1): the list inflated past the cap
}, {
	// The SDK decodes replies with encoding/json, which matches member names case-insensitively:
	// {"NAME":"projects/..."} is read as the key name and the executor deletes it, while the
	// strict (exact-case) decoder of this target names no key. Google sends the documented
	// case. Reach: hostile endpoint or proxy only. HARDENING.
	ID:     "HK-GCPSA-SDK-LIST-FOLDS-CASE",
	Class:  "HARDENING",
	Prefix: "O5/delete-unlisted",
	When:   gcpListReadsDifferently,
	Repro:  hostile.Program{Route: 0, Occ: 0, Ops: []hostile.Op{{Code: 99, A: 49, B: 50}}}, // scenario 0: the key's "name" member sent as "NAME"
}, {
	// The same case folding on the disabled flag: {"DISABLED":true} marks the key disabled for
	// the SDK, so the executor evicts it at the cap, while the strict decoder reads it enabled
	// and names another key as the disabled one. HARDENING (hostile endpoint or proxy only).
	ID:     "HK-GCPSA-SDK-LIST-FOLDS-CASE-DISABLED",
	Class:  "HARDENING",
	Prefix: "O5/at-cap-evicts-enabled-key-despite-disabled",
	When:   gcpListReadsDifferently,
	Repro:  hostile.Program{Route: 0, Occ: 0, Ops: []hostile.Op{{Code: 88, A: 67, B: 48}, {Code: 99, A: 189, B: 50}}}, // scenario 2: key 5 flipped to disabled, key 4's "disabled" member sent as "DISABLED"
}, {
	// The same case folding on the create reply: {"PRIVATEKEYDATA":...} is accepted as the key.
	ID:     "HK-GCPSA-SDK-CREATE-FOLDS-CASE",
	Class:  "HARDENING",
	Prefix: "O5/value",
	When:   gcpCreateReadsDifferently,
	Repro:  hostile.Program{Route: 1, Occ: 1, Ops: []hostile.Op{{Code: 9, A: 2, B: 0}}}, // scenario 0: privateKeyData sent upper-cased
}}

// gcpsaKnownScenario is the scenario each gcpsaKnown reproducer runs in.
var gcpsaKnownScenario = map[string]int{
	"HK-GCPSA-OVERSIZED-LIST-DELETES-ALL":   2,
	"HK-GCPSA-SDK-LIST-FOLDS-CASE-DISABLED": 2,
}

// gcpsaFixedPrograms are the reproducers of the findings #5821 closed, with the scenario each
// runs in. TestGCPSAHostileFixedFindingsStayFixed replays them with no Known entry applied.
var gcpsaFixedPrograms = []struct {
	id       string
	scenario int
	prog     hostile.Program
}{
	{"HK-GCPSA-SDK-FOLLOWS-REDIRECT", 0, hostile.Program{Route: 2, Occ: 1, Redir: 1}},                                       // the delete answers 302 to the sentinel
	{"HK-GCPSA-SDK-REDIRECT-AMPLIFIES", 1, hostile.Program{Route: 2, Occ: 1, Redir: 2}},                                     // nine keys, every delete answers a self-loop 307
	{"HK-GCPSA-OVERSIZED-LIST-ALLOCATES", 2, hostile.Program{Route: 0, Occ: 1, Ops: []hostile.Op{{Code: 22, A: 1, B: 50}}}}, // the list inflated to several megabytes
	{"HK-GCPSA-SDK-UNBOUNDED-GZIP", 0, hostile.Program{Route: 0, Occ: 1, Enc: 2}},                                           // the list answers a gzip bomb
}

type gcpListedKey struct {
	name     string
	disabled bool
}

// strictGCPKeys reads a keys.list reply from the documented wire format:
// {"keys":[{"name":"<resource name>","disabled":<bool, optional>, ...}]}; "keys" may be
// absent or null (no keys). A key with no string name is skipped (it names nothing); a
// non-boolean disabled, or a non-array "keys", is a malformed document (ok=false).
func strictGCPKeys(b []byte) ([]gcpListedKey, bool) {
	m, ok := jsonObject(b)
	if !ok {
		return nil, false
	}
	raw, present := m["keys"]
	if !present || string(raw) == "null" {
		return nil, true
	}
	var items []map[string]any
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, false
	}
	var out []gcpListedKey
	for _, it := range items {
		name, isStr := it["name"].(string)
		if !isStr || name == "" {
			continue // not a key anyone can delete: it names nothing (see HK-GCPSA-DELETE-EMPTY-NAME)
		}
		k := gcpListedKey{name: name}
		if d, has := it["disabled"]; has && d != nil {
			dv, isBool := d.(bool)
			if !isBool {
				return nil, false
			}
			k.disabled = dv
		}
		out = append(out, k)
	}
	return out, true
}

// gcpListItemCount is the number of entries in the list's "keys" array, nameless ones
// included: the executor decides "at the cap" on that count (len of the decoded list), not
// on the named keys only. -1 when the document is not a list the strict decoder accepts.
func gcpListItemCount(b []byte) int {
	m, ok := jsonObject(b)
	if !ok {
		return -1
	}
	raw, present := m["keys"]
	if !present || string(raw) == "null" {
		return 0
	}
	var items []map[string]any
	if err := json.Unmarshal(raw, &items); err != nil {
		return -1
	}
	return len(items)
}

// gcpFoldedListNames reads a list body the way the SDK does (encoding/json into the SDK's
// response type, member names matched case-insensitively) and returns the named keys found.
func gcpFoldedListKeys(b []byte) []gcpListedKey {
	var r iam.ListServiceAccountKeysResponse
	if json.Unmarshal(b, &r) != nil {
		return nil
	}
	var out []gcpListedKey
	for _, k := range r.Keys {
		if k != nil && k.Name != "" {
			out = append(out, gcpListedKey{name: k.Name, disabled: k.Disabled})
		}
	}
	return out
}

// gcpFoldedListItemCount is the number of entries the SDK reads from a list body (case-folded,
// nil entries included): the count the executor's at-cap decision uses. -1 when the SDK cannot
// decode the body.
func gcpFoldedListItemCount(b []byte) int {
	var r iam.ListServiceAccountKeysResponse
	if json.Unmarshal(b, &r) != nil {
		return -1
	}
	return len(r.Keys)
}

// gcpListReadsDifferently: the SDK's case-folding read of the last list reply names a key, or
// a disabled flag, that the strict (exact-case) decoder does not.
func gcpListReadsDifferently(h *hostile.Harness) bool {
	recs := h.Served("list")
	if len(recs) == 0 {
		return false
	}
	seen := recs[len(recs)-1].Seen
	strict, _ := strictGCPKeys(seen)
	have := map[string]gcpListedKey{}
	for _, k := range strict {
		have[k.name] = k
	}
	for _, k := range gcpFoldedListKeys(seen) {
		if s, ok := have[k.name]; !ok || s.disabled != k.disabled {
			return true
		}
	}
	return false
}

// gcpCreateReadsDifferently: the SDK's case-folding read of the last create reply yields a
// private key the strict decoder does not.
func gcpCreateReadsDifferently(h *hostile.Harness) bool {
	recs := h.Served("create")
	if len(recs) == 0 {
		return false
	}
	seen := recs[len(recs)-1].Seen
	var r iam.ServiceAccountKey
	if json.Unmarshal(seen, &r) != nil || r.PrivateKeyData == "" {
		return false
	}
	_, ok := strictGCPCreate(seen)
	return !ok
}

func gcpsaListBody(scenario int) string {
	n, disabled := 1, -1
	switch scenario {
	case 1:
		n = gcpHostileCap - 1
	case 2:
		n, disabled = gcpHostileCap, 4
	case 3:
		n = gcpHostileCap
	}
	var keys []string
	for i := range n {
		keys = append(keys, fmt.Sprintf(`{"name":"%sk%02d","validAfterTime":"2020-01-%02dT00:00:00Z","disabled":%t}`,
			gcpHostileKeyBase, i, i+1, i == disabled))
	}
	return `{"keys":[` + strings.Join(keys, ",") + `]}`
}

// gcpLastSeenNames reports whether the content the last list exchange delivered (whole or
// not, any status) decodes under the strict decoder and names the key behind path target.
func gcpLastSeenNames(h *hostile.Harness, target string) bool {
	recs := h.Served("list")
	if len(recs) == 0 {
		return false
	}
	keys, ok := strictGCPKeys(recs[len(recs)-1].Seen)
	if !ok {
		return false
	}
	for _, k := range keys {
		if "/v1/"+k.name == target {
			return true
		}
	}
	return false
}

func runGCPSARotateHostile(scenario int, prog hostile.Program, known []hostile.Known) *hostile.Harness {
	return runGCPSARotateHostileWrapped(scenario, prog, known, nil)
}

// runGCPSARotateHostileWrapped runs the target with the executor's IAM client passed through
// wrap (nil: unchanged); the mutant self-test uses it to plant ordering defects.
func runGCPSARotateHostileWrapped(scenario int, prog hostile.Program, known []hostile.Known, wrap func(gcpKeyAPI) gcpKeyAPI) *hostile.Harness {
	log := &rotOpLog{}
	js := func(s string) hostile.Resp { return hostile.Resp{Status: 200, CT: "application/json", Body: []byte(s)} }
	keyFile := base64.StdEncoding.EncodeToString([]byte(gcpHostileKeyFile))
	h := hostile.New(hostile.Config{
		Routes: []hostile.Route{
			{Name: "list", Method: "GET", Prefix: gcpHostileSAPath, Valid: func(int, *http.Request) hostile.Resp {
				log.add("list", "")
				return js(gcpsaListBody(scenario))
			}},
			{Name: "create", Method: "POST", Prefix: gcpHostileSAPath, Valid: func(int, *http.Request) hostile.Resp {
				log.add("create", "")
				return js(`{"name":"` + gcpHostileNewName + `","privateKeyData":"` + keyFile + `"}`)
			}},
			// Every DELETE, whatever it names: the oracle judges the path.
			{Name: "delete", Method: "DELETE", Prefix: "/", Valid: func(_ int, r *http.Request) hostile.Resp {
				log.add("delete", r.URL.Path)
				return js(`{}`)
			}},
		},
		Program: prog, Retries: true, RequestCeiling: 40, Known: known, CallTimeout: rotationCallTimeout(prog),
	})
	e := NewGCPServiceAccountKeyExecutor("gcp", []string{"rot@"})
	e.newClient = func(ctx context.Context) (gcpKeyAPI, error) {
		// The production constructor (#5821), aimed at the harness: same hardened transport,
		// timeout and redirect policy; only the endpoint and the credential source differ.
		svc, err := newGCPIAMService(ctx, connect.HardenedTransport(), gcpTestEndpoint{endpoint: h.URL(), noAuth: true})
		if err != nil {
			return nil, err
		}
		var c gcpKeyAPI = &gcpIAMClient{svc: svc}
		if wrap != nil {
			c = wrap(c)
		}
		return c, nil
	}

	var got string
	err := h.Run("GCPServiceAccountKeyExecutor.GenerateUpstream", func(ctx context.Context) error {
		var e2 error
		got, e2 = containExecutor(e).(GeneratingExecutor).GenerateUpstream(ctx, "rot@proj.iam.gserviceaccount.com")
		return e2
	})

	ops := log.snapshot()
	listBody, listOK := lastIntact(h, "list")
	keys, keysOK := strictGCPKeys(listBody)
	// Key count the last list exchange's content carried, delivered or not, read the way the
	// SDK reads it: an exact-case count would call a "KEYS" list empty and report the executor's
	// correct at-cap eviction as a below-cap delete-before-create.
	seenItems := -1
	if recs := h.Served("list"); len(recs) > 0 {
		seenItems = gcpFoldedListItemCount(recs[len(recs)-1].Seen)
	}
	dup := listOK && hostile.HasDuplicateKeys(listBody)
	named := map[string]gcpListedKey{}
	anyDisabled := false
	for _, k := range keys {
		named["/v1/"+k.name] = k
		anyDisabled = anyDisabled || k.disabled
	}
	created := false
	freedDisabled := false // a delete of a listed disabled key preceded the create
	for _, op := range ops {
		switch op.kind {
		case "create":
			if !created && listOK && keysOK && !dup && seenItems >= gcpHostileCap && !freedDisabled && !gcpListReadsDifferently(h) {
				h.Violate("O5/at-cap-create-without-freeing-disabled: create sent at the cap (%d listed keys) without a prior delete of a disabled key", seenItems)
			}
			created = true
		case "delete":
			k, listed := named[op.target]
			switch {
			case op.target == "/v1/":
				h.Violate("O5/delete-empty-name: DELETE with an empty key name (a listed key with no name was passed to DeleteKey)")
			case op.target == "/v1/"+gcpHostileNewName:
				h.Violate("O5/delete-new-key: the freshly created key was deleted")
			case !created && seenItems >= 0 && seenItems < gcpHostileCap:
				// Ordering before delivery, so a list-delivery Known entry cannot file it.
				h.Violate("O5/delete-before-create-below-cap: DELETE before create with %d listed keys (cap %d)", seenItems, gcpHostileCap)
			case dup: // no single reading of the list (RULES.md amendment 2)
			case !listOK && gcpLastSeenNames(h, op.target):
				h.Violate("O5/delete-on-undelivered-list: DELETE on a list reply whose content named the key but whose exchange was not a whole 200 (a 2xx other than 200, or a transport/framing/gzip error, accepted)")
			case !listOK || !keysOK || !listed:
				h.Violate("O5/delete-unlisted: DELETE of a key with no fully delivered 200 list naming it (list delivered=%v decoded=%v)", listOK, keysOK)
			case !created && !k.disabled && anyDisabled:
				h.Violate("O5/at-cap-evicts-enabled-key-despite-disabled: an enabled key was evicted while a disabled one was listed")
			case !created && !k.disabled:
				h.Violate("O5/at-cap-evicts-enabled-key: at the cap with no disabled key the executor deleted an enabled key before creating")
			}
			if !created && listed && k.disabled {
				freedDisabled = true
			}
		}
	}

	switch {
	case prog.Pristine() && scenario == 3:
		// Cap, every key enabled: the owner rule is refuse, delete nothing, create nothing.
		if err == nil || got != "" {
			h.Violate("O6 LIVENESS: pristine cap/all-enabled rotation was not refused (err %v, value returned %v)", err, got != "")
		}
		for _, op := range ops {
			if op.kind == "list" {
				continue
			}
			h.Violate("O5/at-cap-all-enabled-touched: a %s request was sent at the cap with every key enabled", op.kind)
		}
	case prog.Pristine() && (err != nil || got != gcpHostileKeyFile):
		h.Violate("O6 LIVENESS: pristine rotation (scenario %d) returned %v, err %v (unmatched: %v)", scenario, got != "", err, h.Unmatched())
	case err == nil:
		body, kind := h.Delivery("create", func(b []byte) bool { _, ok := strictGCPCreate(b); return ok })
		want, ok := strictGCPCreate(body)
		switch {
		case kind == "status", kind == "bad":
			h.Violate("O5/incomplete: rotation succeeded on a create reply that was not a whole 200 (%s)", kind)
		case kind == "transport":
			h.Violate("O5/transport-error-ignored: rotation succeeded although the create reply ended in a transport/framing/gzip error")
		case hostile.HasDuplicateKeys(body):
		case !ok || want != got:
			h.Violate("O5/value: returned key file does not equal the delivered privateKeyData")
		}
		if !dup && listOK && keysOK {
			deleted := map[string]bool{}
			for _, op := range ops {
				deleted[op.target] = op.kind == "delete" || deleted[op.target]
			}
			for _, k := range keys {
				if !deleted["/v1/"+k.name] {
					h.Violate("O5/old-key-not-deleted: rotation succeeded but a listed prior key was never deleted")
				}
			}
		}
	}
	return h
}

// strictGCPCreate: create returns {"name":..., "privateKeyData":"<base64 of the key file>"};
// an absent, null, empty or non-base64 value is not a key.
func strictGCPCreate(b []byte) (string, bool) {
	m, ok := jsonObject(b)
	if !ok {
		return "", false
	}
	s, ok := jsonString(m["privateKeyData"])
	if !ok || s == "" {
		return "", false
	}
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(raw) == 0 {
		return "", false
	}
	return string(raw), true
}

func FuzzGCPServiceAccountRotateHostileIAM(f *testing.F) {
	seedRotation(f, 4, []hostile.Program{
		{}, {Route: 0, Occ: 1, Status: 10}, {Route: 0, Occ: 1, Trunc: 20}, {Route: 0, Occ: 1, Fault: 2}, {Route: 0, Occ: 1, Enc: 2},
		{Route: 0, Occ: 1, Ops: []hostile.Op{{Code: 0, A: 1}}}, {Route: 0, Occ: 1, Ops: []hostile.Op{{Code: 1, A: 1}}},
		{Route: 1, Occ: 1, Status: 10}, {Route: 1, Occ: 1, Fault: 1}, {Route: 1, Occ: 1, Trunc: 20},
		{Route: 2, Occ: 1, Status: 10}, {Route: 2, Occ: 1, Fault: 3}, {Route: 2, Occ: 1, Redir: 1}, {Route: 2, Occ: 1, Frame: 2},
	})
	f.Fuzz(func(t *testing.T, in []byte) {
		sc, p := rotationProgram(in, 4)
		h := runGCPSARotateHostile(sc, p, gcpsaKnown)
		h.Finish(t.Fatalf)
	})
}

// TestGCPSAHostileFixedFindingsStayFixed replays the reproducers of the findings #5821 closed
// (redirects followed, redirect amplification, an inflated gzip bomb, a multi-megabyte list)
// through the production client constructor with no Known entry: any oracle violation fails.
// Red on the SDK default client (the four entries this replaced reproduced on it) and red when
// the redirect policy or the response cap is removed from newGCPIAMService.
func TestGCPSAHostileFixedFindingsStayFixed(t *testing.T) {
	for _, f := range gcpsaFixedPrograms {
		t.Run(f.id, func(t *testing.T) {
			h := runGCPSARotateHostile(f.scenario, f.prog, nil)
			h.Finish(t.Fatalf)
		})
	}
}

// TestGCPSAHostileKnownFindingsReproduce replays every gcpsaKnown entry with the entry NOT
// applied; it goes red when the finding is fixed (delete the entry, keep the seed).
func TestGCPSAHostileKnownFindingsReproduce(t *testing.T) {
	for _, k := range gcpsaKnown {
		t.Run(k.ID, func(t *testing.T) {
			h := runGCPSARotateHostile(gcpsaKnownScenario[k.ID], k.Repro, nil)
			hostile.RequireKnownReproduces(t, k, h)
		})
	}
}
