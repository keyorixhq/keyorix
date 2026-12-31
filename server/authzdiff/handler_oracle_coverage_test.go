package authzdiff

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"

	"github.com/keyorixhq/keyorix/internal/guardrules"
	"github.com/keyorixhq/keyorix/internal/testutil/srcpath"
)

// HANDLER-ORACLE-1: which oracle families reach each op of matrix.json, and which
// ops have none. Generated to docs/fuzzing/handler-oracle-coverage.md.
// Regenerate: HANDLER_ORACLE_REGEN=1 go test ./server/authzdiff -run TestHandlerOracleCoverageIsCurrent
//
// Families (an op is "covered" if at least one applies):
//
//	authzdiff        a harness op in this package reaches the route/RPC (coveredKeys)
//	openapi-stateful the REST op is in openapi.yaml, so FuzzOpenAPIStateful drives it
//	grpc-protoreflect every gRPC RPC, via FuzzGRPCProtoreflectInvariants
//	generic-batch1   the generic oracles of server/http generic_oracles_uncovered_test.go
//	generic-batch2   the next ten ops of the same table (plus the G6 read-back oracles)
//	identity-reads   an identity-surface read op (SCIM/WebAuthn/SAML/SSO) with its own
//	                 end-to-end handler test in server/http/handlers (identityReadsBackingTest)
//	scim-state-change the SCIM Users write surface (server/http/handlers scim_state_change_fuzz_test.go,
//	                 S1-S8 oracles checked from stored rows, not the response)
//	faultops         StatusFuzzed in server/faultops' operationOverrides: a real fault-injection
//	                 run (oracle (a): the faulted world's final state against an independently
//	                 built reference world) actually exercises the op, not a stub
//
// The canary route sweep reaches every route but checks only the canary oracle, so
// it does not count as a family here.

// genericBatch1 is the top-10 batch, in rank order, with the reason it ranks there.
// server/http TestGenericOraclesBatchMatchesDoc keeps the table in the http test
// equal to this list.
var genericBatch1 = []struct{ key, why string }{
	{"REST GET /status", "unauthenticated, reachable by anyone"},
	{"REST GET /status-es", "unauthenticated, reachable by anyone"},
	{"REST GET /readyz", "unauthenticated, reachable by anyone"},
	{"REST POST /api/v1/secret-templates/{id}/apply", "write gated by the global secrets.read permission (a principal with no grants is refused)"},
	{"REST GET /api/v1/secrets/policy", "read reachable by any authenticated user"},
	{"REST PUT /api/v1/secret-templates/{id}", "write, template content that later seeds secrets"},
	{"REST PATCH /api/v1/dynamic-secrets/configs/{id}/enabled", "write, switches credential issuance on or off"},
	{"REST POST /api/v1/connect/ref-grants", "write, grants a role access to connector refs"},
	{"REST DELETE /api/v1/connect/ref-grants/{id}", "write, revokes a ref grant"},
	{"REST POST /api/v1/compliance/snapshots", "write, persists a posture snapshot and an audit event"},
}

// genericBatch2 is the next ten, in rank order: state-changing ops that take a
// body first, then state-changing ops without a body, then reads by path id (the
// order the task set; SCIM, WebAuthn and SAML are not routable in the sweep world,
// which has none of them configured, so they stay in the next-batch list).
// server/http TestGenericOraclesBatchMatchesDoc keeps the table in the http test
// equal to this list.
var genericBatch2 = []struct{ key, why string }{
	{"REST PUT /api/v1/alert-escalation-policies/{id}", "write with a body, rewrites who is paged and when"},
	{"REST PUT /api/v1/notification-channels/{id}/retry-policy", "write with a body, tunes alert delivery retries"},
	{"REST POST /api/v1/admin/jobs/record-hygiene-snapshot", "write, persists a hygiene trend row (system.write)"},
	{"REST POST /api/v1/admin/jobs/rotation-reminders", "write, emits notifications (alerts.write)"},
	{"REST POST /api/v1/admin/jobs/expiry-reminders", "write, emits notifications (alerts.write)"},
	{"REST POST /api/v1/admin/jobs/check-read-quotas", "write, emits notifications (alerts.write)"},
	{"REST POST /api/v1/admin/jobs/compliance-digest", "write, broadcasts the digest to channels (system.write)"},
	{"REST POST /api/v1/admin/jobs/anomaly-alerts", "write, broadcasts anomaly findings to channels (system.write)"},
	{"REST GET /api/v1/alert-escalation-policies/{id}", "read by path id, read-back of the escalation write"},
	{"REST GET /api/v1/notification-channels/{id}/retry-policy", "read by path id, read-back of the retry-policy write"},
}

// identityReadsBackingTest names, for each identity-surface read op, the
// server/http/handlers test that already drives it end-to-end: four SCIM read ops
// (GetUser, ListUsers in both its filtered and unfiltered forms, GetGroup, ListGroups)
// via TestSCIM_OwnershipMatrix, which asserts each op's result against every account
// kind (native/SSO-claimed/SCIM-created) and that a refused kind's row is untouched;
// ServiceProviderConfig via TestSCIM_ServiceProviderConfig (a static capability
// document, no account input/output, exempted from the ownership matrix on that
// ground); SAML metadata via TestSAMLMetadata_HappyPath_S13 (server-generated SP
// metadata from operator config, no request input, no private-key field to leak by
// construction); SSO providers list via TestListSSOProviders_WithProvider_S21 (a
// direct passthrough of coreService.SSOProviderNames()); and WebAuthn credentials via
// TestListWebAuthnCredentials_Isolation, added alongside this family to close the one
// real gap found here (core.ListWebAuthnCredentials is a thin passthrough to a
// correctly-parameterized `WHERE user_id = ?` storage query, but nothing before drove
// the handler end-to-end against two real users to prove the isolation — see that
// test's own doc comment, and the sibling TestListWebAuthnCredentials_NoWrite and
// TestListWebAuthnCredentials_Unauthenticated_NoLeak added with it).
//
// TestHandlerOracleCoverageIdentityReadsSection cross-checks this map: every backing
// test named here must still exist in server/http/handlers as a real Go test
// function, so a rename or deletion there is caught rather than leaving a stale
// credit in the generated doc.
var identityReadsBackingTest = map[string]string{
	"REST GET /scim/v2/Users":                    "TestSCIM_OwnershipMatrix",
	"REST GET /scim/v2/Users/{id}":               "TestSCIM_OwnershipMatrix",
	"REST GET /scim/v2/Groups":                   "TestSCIM_OwnershipMatrix",
	"REST GET /scim/v2/Groups/{id}":              "TestSCIM_OwnershipMatrix",
	"REST GET /scim/v2/ServiceProviderConfig":    "TestSCIM_ServiceProviderConfig",
	"REST GET /api/v1/auth/webauthn/credentials": "TestListWebAuthnCredentials_Isolation",
	"REST GET /auth/saml/{provider}/metadata":    "TestSAMLMetadata_HappyPath_S13",
	"REST GET /auth/sso/providers":               "TestListSSOProviders_WithProvider_S21",
}

// goTestFuncPattern returns the regexp matching `func <name>(<x> *testing.T)` at
// the start of a line, the same shape internal/docsdrift's FINDING-doc checker uses.
func goTestFuncPattern(funcName string) *regexp.Regexp {
	return regexp.MustCompile(`(?m)^func ` + regexp.QuoteMeta(funcName) + `\(\s*\w+\s+\*testing\.T\s*\)`)
}

// identityReadsTestExists reports whether funcName is declared, at the start of a
// line, as a `func funcName(t *testing.T)` in some *.go file of server/http/handlers.
func identityReadsTestExists(tb testing.TB, funcName string) bool {
	tb.Helper()
	dir := filepath.Join(srcpath.RepoRoot(), "server", "http", "handlers")
	goFiles, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		tb.Fatal(err)
	}
	pattern := goTestFuncPattern(funcName)
	for _, gf := range goFiles {
		b, err := os.ReadFile(gf) // #nosec G304 -- *.go under a repo-local package directory
		if err != nil {
			tb.Fatal(err)
		}
		if pattern.Match(b) {
			return true
		}
	}
	return false
}

// TestHandlerOracleCoverageIdentityReadsSection is identityReadsBackingTest's own
// proof: every test it names must still exist in server/http/handlers, else the
// family is crediting ops to a test that was renamed or removed.
func TestHandlerOracleCoverageIdentityReadsSection(t *testing.T) {
	seen := map[string]bool{}
	var funcs []string
	for _, fn := range identityReadsBackingTest {
		if !seen[fn] {
			seen[fn] = true
			funcs = append(funcs, fn)
		}
	}
	sort.Strings(funcs)
	for _, fn := range funcs {
		if !identityReadsTestExists(t, fn) {
			t.Errorf("identity-reads names %s as a backing test but no `func %s(t *testing.T)` "+
				"was found in server/http/handlers; fix or remove it from identityReadsBackingTest "+
				"in server/authzdiff/handler_oracle_coverage_test.go and regenerate", fn, fn)
		}
	}
}

// allOps is every op of matrix.json, in scope of the review families or not.
func allOps(tb testing.TB) []matrixOp {
	b, err := os.ReadFile("matrix.json")
	if err != nil {
		tb.Fatalf("matrix.json: %v", err)
	}
	var m struct {
		Ops []matrixOp `json:"ops"`
	}
	if err := json.Unmarshal(b, &m); err != nil {
		tb.Fatalf("matrix.json: %v", err)
	}
	return m.Ops
}

// genericCoreEntries are core entries every authorized op passes through; sharing
// one does not make two ops twins.
var genericCoreEntries = map[string]bool{"AuthorizePrincipal": true, "ProjectRequiresMFA": true}

// specificCore returns an op's core_entries without the generic ones.
func specificCore(op matrixOp) map[string]bool {
	out := map[string]bool{}
	for _, c := range op.CoreEntries {
		if !genericCoreEntries[c] {
			out[c] = true
		}
	}
	return out
}

// grpcTwins returns, per REST op key, the gRPC op keys whose core_entries cover every
// non-generic core_entries item of the REST op (the same core operation behind both
// transports). Covering all of them, not sharing one, keeps a REST write that merely
// reads through a helper a gRPC read also uses (GetDynamicSecretConfig) from being
// paired with that read.
func grpcTwins(ops []matrixOp) map[string][]string {
	out := map[string][]string{}
	for _, rest := range ops {
		want := specificCore(rest)
		if rest.Layer != "rest" || len(want) == 0 {
			continue
		}
		for _, g := range ops {
			if g.Layer == "rest" {
				continue
			}
			have := specificCore(g)
			covers := true
			for c := range want {
				covers = covers && have[c]
			}
			if covers {
				out[rest.Key] = append(out[rest.Key], g.Key)
			}
		}
		sort.Strings(out[rest.Key])
	}
	return out
}

// scimStateChange is the SCIM Users write surface already proven by
// server/http/handlers scim_state_change_fuzz_test.go (S1-S8): POST/PUT/PATCH/DELETE
// only, never the three GETs or any Groups op, which that file does not touch.
var scimStateChange = map[string]bool{
	"REST POST /scim/v2/Users":        true,
	"REST PUT /scim/v2/Users/{id}":    true,
	"REST PATCH /scim/v2/Users/{id}":  true,
	"REST DELETE /scim/v2/Users/{id}": true,
}

// faultopsStatusFuzzed is the subset of server/faultops' operationOverrides table
// that is StatusFuzzed, restricted to the ops still otherwise uncovered here. It is
// a hand-kept copy, not an import: operationOverrides lives in a _test.go file in
// another package, which Go cannot import, and faultops populates it two ways —
// the literal map in inventory_overrides_test.go, and the additive registerOverrides
// calls each ops_<area>_test.go makes from its own init() (see faultops/registry_test.go);
// both land in the same map by the time any faultops test runs. The list is checked
// from the faultops side by TestHandlerOracleCoverageFaultopsSection (server/faultops,
// handler_oracle_coverage_faultops_doc_test.go): a key listed here that is not
// StatusFuzzed there fails (over-credit), and a StatusFuzzed REST key the doc still
// shows as uncovered fails too (under-credit). Sources:
//   - SCIM Groups PATCH/PUT/DELETE: "SESSION-AT AT5" (zz_scim_ops_catalog_test.go-adjacent)
//   - SCIM Groups POST: "SCIM-TAILS-1" (zz_scim_ops_catalog_test.go, TestSCIMOpsFaultSweep).
//     The same sweep also fuzzes Users POST/PUT/PATCH/DELETE, which are left out here
//     because the scim-state-change family above already credits them
//   - SAML ACS, WebAuthn register/finish and login/finish: "Session FI2" (zz_saml_acs_op_test.go,
//     webauthn_finish_ops_test.go, with real crypto: a signed SAML Response via
//     internal/saml/samltest, real W3C WebAuthn test vectors through go-webauthn)
//   - SSO OIDC callback: "#2910" (zz_sso_oidc_callback_op_test.go, a real token endpoint,
//     RS256 id_token and JWKS verification)
//   - SSO login-begin, SAML login-begin: ops_sso_saml_begin_test.go (registerOverrides
//     area "sso_saml_begin"), swept by TestSSOSAMLBeginOpsFaultSweep — real begin path,
//     checked against a leaked or missing login-state row
//   - WebAuthn register/begin, login/begin, reauth/begin, reauth/finish,
//     passwordless/begin: ops_webauthn_begin_and_delete_test.go (registerOverrides area
//     "webauthn_begin_and_delete"). Its sixth op, passwordless/finish, is deliberately
//     StatusExcluded there (FIX-3277: a real, already-documented bug in the login
//     handler/core ceremony owned by another workstream) — not a coverage gap, so it
//     is intentionally left out of this map rather than listed as uncovered or fuzzed.
var faultopsStatusFuzzed = map[string]bool{
	"REST PATCH /scim/v2/Groups/{id}":                 true,
	"REST PUT /scim/v2/Groups/{id}":                   true,
	"REST DELETE /scim/v2/Groups/{id}":                true,
	"REST POST /scim/v2/Groups":                       true,
	"REST POST /auth/saml/{provider}/acs":             true,
	"REST GET /auth/saml/{provider}/login":            true,
	"REST POST /api/v1/auth/webauthn/register/begin":  true,
	"REST POST /api/v1/auth/webauthn/register/finish": true,
	"REST POST /api/v1/auth/webauthn/reauth/begin":    true,
	"REST POST /api/v1/auth/webauthn/reauth/finish":   true,
	"REST POST /auth/webauthn/login/begin":            true,
	"REST POST /auth/webauthn/login/finish":           true,
	"REST POST /auth/webauthn/passwordless/begin":     true,
	"REST GET /auth/sso/{provider}/callback":          true,
	"REST GET /auth/sso/{provider}/login":             true,
}

// handlerOracleMarkdown returns the doc, the REST ops that had no family before batch 1,
// the ones left without after batch 1, the ones left without after batch 2, the ones
// left without after identity-reads, the ones left without after scim-state-change, the
// ones left without after faultops, and the batch 1 ops that have since gained another
// family (their spec was described after batch 1 landed); they stay in the batch.
func handlerOracleMarkdown(tb testing.TB) (string, int, int, int, int, int, int, []string) {
	doc, err := openapi3.NewLoader().LoadFromFile(filepath.Join(srcpath.RepoRoot(), "server", "http", "handlers", "openapi.yaml"))
	if err != nil {
		tb.Fatal(err)
	}
	spec := map[string]bool{}
	for p, it := range doc.Paths.Map() {
		for m := range it.Operations() {
			spec["REST "+m+" "+p] = true
		}
	}
	batch := map[string]bool{}
	for _, b := range genericBatch1 {
		batch[b.key] = true
	}
	batch2 := map[string]bool{}
	for _, b := range genericBatch2 {
		batch2[b.key] = true
	}
	cov := coveredKeys(tb)
	ops := allOps(tb)
	sort.Slice(ops, func(i, j int) bool { return ops[i].Key < ops[j].Key })

	type row struct {
		op      matrixOp
		fams    []string
		famsPre int // families excluding generic-batch1
	}
	var rows []row
	var before, after, after2, after3, after4, after5 int
	var overlap []string
	for _, op := range ops {
		var f []string
		if len(cov[op.Key]) > 0 {
			f = append(f, "authzdiff")
		}
		if spec[op.Key] {
			f = append(f, "openapi-stateful")
		}
		if op.Layer != "rest" {
			f = append(f, "grpc-protoreflect")
		}
		pre := len(f)
		if batch[op.Key] {
			f = append(f, "generic-batch1")
		}
		afterB1 := len(f)
		if batch2[op.Key] {
			f = append(f, "generic-batch2")
		}
		afterB2 := len(f)
		if _, ok := identityReadsBackingTest[op.Key]; ok {
			f = append(f, "identity-reads")
		}
		afterID := len(f)
		if scimStateChange[op.Key] {
			f = append(f, "scim-state-change")
		}
		afterSCIM := len(f)
		if faultopsStatusFuzzed[op.Key] {
			f = append(f, "faultops")
		}
		if op.Layer == "rest" {
			if pre == 0 {
				before++
			} else if batch[op.Key] {
				overlap = append(overlap, op.Key)
			}
			if afterB1 == 0 {
				after++
			}
			if afterB2 == 0 {
				after2++
			}
			if afterID == 0 {
				after3++
			}
			if afterSCIM == 0 {
				after4++
			}
			if len(f) == 0 {
				after5++
			}
		}
		rows = append(rows, row{op, f, pre})
	}

	var b strings.Builder
	b.WriteString("<!-- Code generated by TestHandlerOracleCoverageIsCurrent (HANDLER_ORACLE_REGEN=1); DO NOT EDIT. -->\n")
	b.WriteString("# Handler oracle coverage: every op in server/authzdiff/matrix.json\n\n")
	b.WriteString("Families: `authzdiff` (a harness op reaches the route), `openapi-stateful` (REST op in openapi.yaml, driven by FuzzOpenAPIStateful), ")
	b.WriteString("`grpc-protoreflect` (every gRPC RPC, FuzzGRPCProtoreflectInvariants), `generic-batch1` and `generic-batch2` (generic oracles of server/http generic_oracles_uncovered_test.go), ")
	b.WriteString("`identity-reads` (an identity-surface read op with its own end-to-end handler test, identityReadsBackingTest), ")
	b.WriteString("`scim-state-change` (the SCIM Users write surface, server/http/handlers scim_state_change_fuzz_test.go), ")
	b.WriteString("`faultops` (StatusFuzzed in server/faultops' operationOverrides: a real fault-injection run against the op, not a stub). ")
	b.WriteString("The canary route sweep reaches every route but checks only the canary oracle, so it is not counted as a family.\n\n")
	b.WriteString("Generic oracles of batch 1: G1 never 5xx; G2 a 2xx body has the declared content type and matches the op's schema, a non-2xx on an API route is the error envelope; ")
	b.WriteString("G3 no canary secret in body, headers, log or storage (the sweep scan); G4 REST/gRPC decision parity (not checked by batch 1; the twin of each op, derived from matrix.json core_entries, is listed per op below); ")
	b.WriteString("G5 a gated op refuses anonymous and garbage credentials (and a principal without grants where a global permission gate applies).\n\n")
	b.WriteString("Generic oracles added by batch 2: G6 read-back, for the ops that have a read twin (a PUT's reply equals the GET that follows it and what was sent; a repeated GET returns the same body); G7 a repeated hygiene snapshot job leaves exactly one row (the write happened, the rerun neither failed nor duplicated).\n\n")
	b.WriteString("scim-state-change oracles (S1-S8, checked from stored rows, not the response): S1 auth, S2 ownership (native/SSO accounts untouched), S3 target (only the path id's row, digits only), S4 strict body parse, S5 create preconditions, S6 a GET changes nothing, S7 never 5xx, S8 no data leak to an unauthenticated caller. Covers POST/PUT/PATCH/DELETE only; the three SCIM GETs and every Groups op are not reached by this file.\n\n")
	b.WriteString("## Count\n\n")
	fmt.Fprintf(&b, "REST ops with no oracle family: **%d before batch 1, %d after batch 1, %d after batch 2, %d after identity-reads, %d after scim-state-change, %d after faultops**. ", before, after, after2, after3, after4, after5)
	b.WriteString("gRPC ops with no oracle family: 0 before and after (every RPC is reached by grpc-protoreflect).\n\n")
	if len(overlap) > 0 {
		fmt.Fprintf(&b, "Batch 1 ops that have since gained another family (counted in neither number, still checked by batch 1): `%s`.\n\n", strings.Join(overlap, "`, `"))
	}
	b.WriteString("## Batch 1 (top 10 by risk: unauthenticated or low-privilege reachable first, then writes, then secret-returning)\n\n")
	twins := grpcTwins(ops)
	for i, g := range genericBatch1 {
		fmt.Fprintf(&b, "%d. `%s` — %s\n", i+1, g.key, g.why)
		if tw := twins[g.key]; len(tw) > 0 {
			fmt.Fprintf(&b, "   - G4: twin `%s`; parity not checked by batch 1\n", strings.Join(tw, "`, `"))
		} else {
			b.WriteString("   - G4: no gRPC twin in matrix.json\n")
		}
	}
	b.WriteString("\n## Batch 2 (next ten: writes with a body, then writes without one, then reads by path id)\n\n")
	for i, g := range genericBatch2 {
		fmt.Fprintf(&b, "%d. `%s` — %s\n", i+1, g.key, g.why)
		if tw := twins[g.key]; len(tw) > 0 {
			fmt.Fprintf(&b, "   - G4: twin `%s`; parity not checked by batch 2\n", strings.Join(tw, "`, `"))
		} else {
			b.WriteString("   - G4: no gRPC twin in matrix.json\n")
		}
	}
	b.WriteString("\n## identity-reads (end-to-end handler test in server/http/handlers)\n\n")
	var idKeys []string
	for k := range identityReadsBackingTest {
		idKeys = append(idKeys, k)
	}
	sort.Strings(idKeys)
	for _, k := range idKeys {
		fmt.Fprintf(&b, "- `%s` — %s\n", k, identityReadsBackingTest[k])
	}
	b.WriteString("\n## scim-state-change (SCIM Users write surface)\n\n")
	scimKeys := make([]string, 0, len(scimStateChange))
	for k := range scimStateChange {
		scimKeys = append(scimKeys, k)
	}
	sort.Strings(scimKeys)
	for _, k := range scimKeys {
		fmt.Fprintf(&b, "- `%s`\n", k)
	}
	b.WriteString("\n## faultops (StatusFuzzed in server/faultops operationOverrides)\n\n")
	faultopsKeys := make([]string, 0, len(faultopsStatusFuzzed))
	for k := range faultopsStatusFuzzed {
		faultopsKeys = append(faultopsKeys, k)
	}
	sort.Strings(faultopsKeys)
	for _, k := range faultopsKeys {
		fmt.Fprintf(&b, "- `%s`\n", k)
	}
	b.WriteString("\n## Next batch (REST ops still without any oracle family)\n\n")
	for _, r := range rows {
		if r.op.Layer == "rest" && len(r.fams) == 0 {
			fmt.Fprintf(&b, "- `%s`%s\n", r.op.Key, flags(r.op))
		}
	}
	b.WriteString("\n## All ops\n\n| op | mutating | secret-reading | families |\n|---|---|---|---|\n")
	for _, r := range rows {
		fs := strings.Join(r.fams, ", ")
		if fs == "" {
			fs = "**none**"
		}
		fmt.Fprintf(&b, "| `%s` | %v | %v | %s |\n", r.op.Key, r.op.Mutating, r.op.SecretReading, fs)
	}
	return b.String(), before, after, after2, after3, after4, after5, overlap
}

func flags(op matrixOp) string {
	var f []string
	if op.Mutating {
		f = append(f, "writes")
	}
	if op.SecretReading {
		f = append(f, "secret-reading")
	}
	if len(f) == 0 {
		return ""
	}
	return " (" + strings.Join(f, ", ") + ")"
}

func TestHandlerOracleCoverageIsCurrent(t *testing.T) {
	g := guardrules.Rollout(t)
	got, before, after, after2, after3, after4, after5, overlap := handlerOracleMarkdown(g)
	path := filepath.Join(srcpath.RepoRoot(), "docs", "fuzzing", "handler-oracle-coverage.md")
	if os.Getenv("HANDLER_ORACLE_REGEN") != "" {
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	} else if want, err := os.ReadFile(path); err != nil || string(want) != got {
		g.Fatalf("docs/fuzzing/handler-oracle-coverage.md is stale; regenerate with HANDLER_ORACLE_REGEN=1 go test ./server/authzdiff -run TestHandlerOracleCoverageIsCurrent")
	}
	if before-after+len(overlap) != len(genericBatch1) {
		g.Errorf("batch 1 lists %d ops but only %d were uncovered or have since gained a family (an op in the batch is not a REST op of matrix.json)", len(genericBatch1), before-after+len(overlap))
	}
	if after-after2 != len(genericBatch2) {
		g.Errorf("batch 2 lists %d ops but only %d were previously uncovered (an op is in the batch that already had a family, is in batch 1 too, or is not in matrix.json)", len(genericBatch2), after-after2)
	}
	if after2-after3 != len(identityReadsBackingTest) {
		g.Errorf("identity-reads lists %d ops but only %d were previously uncovered (an op is in the map that already had a family, or is not a REST op of matrix.json)", len(identityReadsBackingTest), after2-after3)
	}
	if after3-after4 != len(scimStateChange) {
		g.Errorf("scim-state-change lists %d ops but only %d were previously uncovered (an op is not a REST op of matrix.json, or already had a family)", len(scimStateChange), after3-after4)
	}
	if after4-after5 != len(faultopsStatusFuzzed) {
		g.Errorf("faultops lists %d ops but only %d were previously uncovered (an op already had another family, or is not a REST op of matrix.json)", len(faultopsStatusFuzzed), after4-after5)
	}
}
