// zz_saml_acs_success_branch_test.go — SAML-TAILS-1 items 3 and 4, the harness
// half of #2934 (a) and the four SUCCESS-branch diffs of #2839 item 2, on the
// SAML ACS op (zz_saml_acs_op_test.go).
//
// Both no longer reproduce on main. #2934 (a) was a random fixture subject (and
// the session's ip:port, #2919): every success-branch fault differed from the
// reference world in User/Session/AuditEvent whatever the fault did. #2910 made
// the subject and RelayState deterministic; these tests keep that true:
//
//   - TestSAMLACSOp_IssueSuccessBranchFaultsPassTheOracles drives the tuples
//     #2839 reported that are still best-effort (EnforceSessionLimit#1,
//     LogAuditEvent#3 (#2839 named it #2), UpdateLastLogin#1, all KindError; LogAuditEvent#1 is a
//     fail-closed row since #4718) and requires each to fire, report success and
//     pass every oracle. It logs the tables that still
//     differ from the reference and the tolerance that covers each.
//   - TestSAMLACSOp_OracleASeesAPerWorldSubject is the calibration: with a
//     per-world subject swapped in, the same four tuples are oracle (a)
//     findings again (the #2934 false positive), with the deterministic one they
//     are not. That is the before/after count, and the proof that the oracle can
//     still see a User difference here, so the first test is not green because
//     the oracle went blind.
package faultops

import (
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
)

const samlACSOpKey = "REST POST /auth/saml/{provider}/acs"

// samlACSIssueSuccessFaults are the SUCCESS-branch diffs #2839 item 2 reported on
// this op that are still best-effort steps after the session commit. #2839 also
// reported LogAuditEvent#1; since AUDIT-FAILCLOSED-LOGIN-1 (#4718) that append is
// one of the login's fail-closed rows (it commits with the account or the session),
// so it refuses the login instead: TestSAMLACSOp_FirstAuditRowRefusedRefusesTheLogin.
// #2839's LogAuditEvent#2 (auth.sso_groups_synced) is #3 since
// FIX-AUDIT-OUTAGE-SSO-GRANTS-1: the group add's group.member_added is now a
// fail-closed append before it, so #2 refuses the login.
var samlACSIssueSuccessFaults = []struct {
	method string
	nth    int
}{
	{"EnforceSessionLimit", 1},
	{"LogAuditEvent", 3},
	{"UpdateLastLogin", 1},
}

// driveSAMLACSFindings runs one (method, nth, KindError) case on the SAML ACS op
// with a fresh world pair and returns what the oracles concluded: the input they
// saw and every violation they would have failed on. A case that did not reach
// the oracle fails the test: a tuple that cannot be exercised cannot be shown
// to pass.
func driveSAMLACSFindings(t *testing.T, method string, nth int) (oracleInput, []string) {
	t.Helper()
	opIdx := slices.IndexFunc(opCatalog, func(o operation) bool { return o.Key == samlACSOpKey })
	methodIdx := slices.Index(storageInterfaceMethodNames(), method)
	if opIdx < 0 || methodIdx < 0 {
		t.Fatalf("op %q index %d, method %q index %d", samlACSOpKey, opIdx, method, methodIdx)
	}
	data := []byte{byte(opIdx), byte(methodIdx >> 8), byte(methodIdx), byte(nth - 1), fuzzKindSelector(faultstorage.KindError)}
	var seen oracleInput
	got := false
	sink := &driveSink{t: t}
	func() {
		defer func() { rethrowUnlessDriveAbort(recover()) }()
		runOneFuzzIterationReporting(t, sink, data, nil, nil, func(in oracleInput) { seen, got = in, true })
	}()
	if sink.notEvaluated != "" {
		t.Fatalf("%s#%d: not evaluated: %s", method, nth, sink.notEvaluated)
	}
	if !got {
		t.Fatalf("%s#%d never fired during %s: the tuple no longer exercises this op", method, nth, samlACSOpKey)
	}
	return seen, sink.findings
}

func oracleAFindings(findings []string) int {
	n := 0
	for _, f := range findings {
		if strings.Contains(f, "ORACLE (a)") {
			n++
		}
	}
	return n
}

// Item 4: each of the four is classified by what it leaves, logged per tuple:
// AuditEvent only (bestEffortTables["LogAuditEvent"]), or no difference at all.
// A tuple that starts differing in User or Session again fails here.
func TestSAMLACSOp_IssueSuccessBranchFaultsPassTheOracles(t *testing.T) {
	for _, c := range samlACSIssueSuccessFaults {
		t.Run(fmt.Sprintf("%s#%d", c.method, c.nth), func(t *testing.T) {
			in, findings := driveSAMLACSFindings(t, c.method, c.nth)
			if !in.result.Success {
				t.Fatalf("a best-effort fault after the session commit must leave the login successful: %s", in.result.Detail)
			}
			if len(findings) != 0 {
				t.Fatalf("oracle findings on a success-branch best-effort fault:\n%s", strings.Join(findings, "\n"))
			}
			differ := diffTables(in.refAfter, in.after)
			slices.Sort(differ)
			for _, tbl := range differ {
				if tbl == "User" || tbl == "Session" {
					t.Errorf("%s differs from the fault-free reference: the #2934 (a) fixture artefact is back, or this fault now changes the account/session", tbl)
				}
			}
			t.Logf("%s#%d: success, 0 oracle findings, tables differing from the reference: %v", c.method, c.nth, differ)
		})
	}
}

// Item 3, before/after: the oracle (a) count on these four tuples with a
// per-world subject (the #2934 fixture) and with the deterministic one.
func TestSAMLACSOp_OracleASeesAPerWorldSubject(t *testing.T) {
	// Each case in its own subtest, so its worlds close when it ends.
	count := func(mode string) int {
		n := 0
		for _, c := range samlACSIssueSuccessFaults {
			t.Run(fmt.Sprintf("%s/%s#%d", mode, c.method, c.nth), func(t *testing.T) {
				_, findings := driveSAMLACSFindings(t, c.method, c.nth)
				if oracleAFindings(findings) > 0 {
					n++
				}
			})
		}
		return n
	}

	orig := fuzzSAMLSubject
	var worlds atomic.Int64
	fuzzSAMLSubject = func() string { return fmt.Sprintf("fuzz-saml-world-%d", worlds.Add(1)) }
	before := func() int {
		defer func() { fuzzSAMLSubject = orig }()
		return count("per-world-subject")
	}()
	after := count("deterministic-subject")

	t.Logf("SAML ACS oracle (a) findings on the %d #2839 success-branch tuples: per-world subject %d, deterministic subject %d",
		len(samlACSIssueSuccessFaults), before, after)
	if before != len(samlACSIssueSuccessFaults) {
		t.Errorf("calibration: a per-world subject must make every success-branch tuple an oracle (a) finding (got %d of %d): the oracle no longer compares the account",
			before, len(samlACSIssueSuccessFaults))
	}
	if after != 0 {
		t.Errorf("deterministic subject: %d of %d tuples are still oracle (a) findings", after, len(samlACSIssueSuccessFaults))
	}
}

// TestSAMLACSOp_FirstAuditRowRefusedRefusesTheLogin: since AUDIT-FAILCLOSED-LOGIN-1
// (#4718) the ACS's first audit append commits with what it records (the JIT account
// or the session), so a refused append refuses the login: the redirect carries the
// audit-unavailable sentence, no session or account is left, and every oracle passes
// (only the single-use RelayState stays consumed, class B).
func TestSAMLACSOp_FirstAuditRowRefusedRefusesTheLogin(t *testing.T) {
	in, findings := driveSAMLACSFindings(t, "LogAuditEvent", 1)
	if in.result.Success {
		t.Fatalf("a refused fail-closed row must refuse the login: %s", in.result.Detail)
	}
	if !strings.Contains(in.result.Detail, "could+not+record+the+change+in+the+audit+log") {
		t.Errorf("the refusal redirect must carry the audit-unavailable sentence: %s", in.result.Detail)
	}
	if len(findings) != 0 {
		t.Fatalf("oracle findings on a fail-closed refusal:\n%s", strings.Join(findings, "\n"))
	}
	for _, tbl := range diffTables(in.before, in.after) {
		if tbl == "User" || tbl == "Session" {
			t.Errorf("%s differs from the pre-fault state: a refused login left an account or a session", tbl)
		}
	}
}
