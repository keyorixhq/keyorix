// mfa_reset_state_fuzz_cases_test.go — the fuzz target, the control, the red proofs and the
// known-finding reproducers of the MFA reset state-machine fuzz (rules: see
// mfa_reset_state_fuzz_test.go).
package handlers

import (
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func encodeFZ(ops []fzOp) []byte {
	out := []byte{byte(len(ops) - 1)}
	for _, o := range ops {
		out = append(out, byte(o.kind), byte(o.actor), byte(o.arg), byte(o.code), byte(o.id), byte(o.body), byte(o.reason), byte(o.verBy))
	}
	return out
}

func fzIDIndex(s string) int {
	for i, v := range fzIDs {
		if v == s {
			return i
		}
	}
	panic("fzIDs has no " + s)
}

var (
	fzLastID  = len(fzIDs) + 1
	fzFirstID = len(fzIDs)
)

func fzOpRequest(actor int) fzOp { return fzOp{kind: fzRequest, actor: actor} }
func fzOpApprove(actor int) fzOp { return fzOp{kind: fzApprove, actor: actor, id: fzLastID} }
func fzOpCancel(actor int) fzOp  { return fzOp{kind: fzCancel, actor: actor, id: fzLastID} }
func fzOpList(actor int) fzOp    { return fzOp{kind: fzList, actor: actor} }
func fzOpClock(delta time.Duration) fzOp {
	for i, d := range fzClockDeltas {
		if d == delta {
			return fzOp{kind: fzClock, arg: i}
		}
	}
	panic("no such delta")
}
func fzWithBody(o fzOp, body int) fzOp { o.body = body; return o }
func fzWithCode(o fzOp, code int) fzOp { o.code = code; return o }
func fzWithID(o fzOp, id int) fzOp     { o.id = id; return o }

func FuzzMFAResetStateMachine(f *testing.F) {
	w := newMFAFuzzWorld(f, "")
	for _, p := range [][]fzOp{
		{fzOpRequest(fzA), fzOpApprove(fzB)},
		{fzOpRequest(fzA), fzOpApprove(fzA)},
		{fzOpRequest(fzA), fzOpCancel(fzB), fzOpApprove(fzB)},
		{fzOpRequest(fzA), fzOpApprove(fzB), fzOpApprove(fzC)},
		{fzOpRequest(fzA), fzOpClock(24 * time.Hour), fzOpApprove(fzB)},
		{fzOpRequest(fzA), fzOpClock(12 * time.Hour), fzOpClock(12 * time.Hour), fzOpApprove(fzB)},
		{fzOpRequest(fzA), fzOpClock(24*time.Hour - time.Nanosecond), fzOpApprove(fzB)},
		{fzOpRequest(fzA), fzOpRequest(fzB), fzOpList(fzC)},
		{fzOpRequest(fzA), {kind: fzAdmin, arg: fzA}, fzOpApprove(fzB)},
		{fzOpRequest(fzA), {kind: fzSuspend, arg: fzT}, fzOpApprove(fzB)},
		{fzOpRequest(fzMachine), fzOpRequest(fzT), fzOpApprove(fzAnon), fzOpList(fzT)},
		{fzOpRequest(fzA), fzWithID(fzOpApprove(fzB), fzIDIndex("01"))},
		{fzOpRequest(fzA), fzWithBody(fzOpApprove(fzB), 2), fzWithBody(fzOpApprove(fzB), 12)},
		{fzWithBody(fzOpRequest(fzA), 4), fzWithBody(fzOpRequest(fzA), 1)},
	} {
		f.Add(encodeFZ(p))
	}
	f.Add(append(encodeFZ([]fzOp{fzOpRequest(fzA), fzWithBody(fzOpApprove(fzB), 10)}), []byte(`{"code":"123456"}{"x":1}`)...))
	f.Fuzz(func(t *testing.T, data []byte) {
		w.reset(t)
		ops := decodeFZProgram(data)
		viol, known, trace := w.run(t, ops)
		if known != "" {
			t.Logf("HOSTILE-KNOWN[%s]", known)
		}
		if viol != "" {
			t.Fatalf("%s\n%s", viol, strings.Join(trace, "\n"))
		}
	})
}

// The pristine flow reaches the store through this router and these oracles, and the
// reset really is applied: a green fuzz run is not a router that refuses everything.
func TestMFAResetStateMachine_Control(t *testing.T) {
	w := newMFAFuzzWorld(t, "")
	w.reset(t)
	viol, known, trace := w.run(t, []fzOp{fzOpRequest(fzA), fzOpList(fzB), fzOpApprove(fzB), fzOpApprove(fzC), fzOpCancel(fzB), fzOpList(fzC)})
	require.Equal(t, "", viol, strings.Join(trace, "\n"))
	require.Equal(t, "", known)
	require.Contains(t, trace[0], "-> 201", trace)
	require.Contains(t, trace[2], "-> 200", trace)
	require.Contains(t, trace[3], "-> 409", "replay: %v", trace)
	require.Contains(t, trace[4], "-> 409", "decided request cannot be cancelled: %v", trace)
	s := w.snap(t)
	require.False(t, s.users[w.target.ID].MFA)
	require.True(t, s.users[w.target.ID].EnrolReq)
	require.Equal(t, 0, s.users[w.target.ID].PATs)
	require.Equal(t, models.MFAResetStatusApproved, s.reqs[1].Status)
	require.True(t, s.users[w.a.ID].MFA && s.users[w.b.ID].MFA, "admins untouched")

	// reset really restores: the same program gives the same outcome again
	w.reset(t)
	s = w.snap(t)
	require.True(t, s.users[w.target.ID].MFA)
	require.Empty(t, s.reqs)
	viol, _, trace2 := w.run(t, []fzOp{fzOpRequest(fzA), fzOpApprove(fzB)})
	require.Equal(t, "", viol)
	require.Contains(t, trace2[1], "-> 200")

	// dual control, expiry and cancel as refusals (the store must not change)
	for name, ops := range map[string][]fzOp{
		"self-approval":  {fzOpRequest(fzA), fzOpApprove(fzA)},
		"expired":        {fzOpRequest(fzA), fzOpClock(24 * time.Hour), fzOpApprove(fzB)},
		"expired-12+12":  {fzOpRequest(fzA), fzOpClock(12 * time.Hour), fzOpClock(12 * time.Hour), fzOpApprove(fzB)},
		"cancelled":      {fzOpRequest(fzA), fzOpCancel(fzC), fzOpApprove(fzB)},
		"machine":        {fzOpRequest(fzMachine)},
		"non-admin":      {fzOpRequest(fzT)},
		"password-only":  {fzOpRequest(fzA), fzWithCode(fzOpApprove(fzB), 7)},
		"requester-gone": {fzOpRequest(fzA), {kind: fzAdmin, arg: fzA}, fzOpApprove(fzB)},
	} {
		w.reset(t)
		viol, _, tr := w.run(t, ops)
		require.Equal(t, "", viol, "%s: %v", name, tr)
		s := w.snap(t)
		require.True(t, s.users[w.target.ID].MFA, "%s: target must keep its factor: %v", name, tr)
	}
	// the one-below-boundary request is still approvable
	w.reset(t)
	viol, _, tr := w.run(t, []fzOp{fzOpRequest(fzA), fzOpClock(24*time.Hour - time.Nanosecond), fzOpApprove(fzB)})
	require.Equal(t, "", viol, tr)
	require.Contains(t, tr[2], "-> 200", "1ns before expiry: %v", tr)
}

// Each mutant is a DEFECT injected around the real handlers (test file only); the oracle must
// name it on a directed program and stay silent on the real wiring for the same program.
func TestMFAResetStateMachine_RedProof(t *testing.T) {
	cases := []struct {
		mutant string
		ops    []fzOp
		want   string
	}{
		{"cancel-resets", []fzOp{fzOpRequest(fzA), fzOpCancel(fzB)}, "R1/reset-without-approval"},
		{"replay-ok", []fzOp{fzOpRequest(fzA), fzOpApprove(fzB), fzOpApprove(fzC)}, "R2/single-use"},
		{"expiry-ignored", []fzOp{fzOpRequest(fzA), fzOpClock(25 * time.Hour), fzOpApprove(fzB)}, "R2/expired"},
		{"self-approve", []fzOp{fzOpRequest(fzA), fzOpClock(31 * time.Second), fzOpApprove(fzA)}, "R2/self-approval"},
		{"id-prefix", []fzOp{fzOpRequest(fzA), fzWithID(fzOpApprove(fzB), fzIDIndex("1%20"))}, "R6/bad-id"},
		{"nonadmin-actor", []fzOp{fzOpRequest(fzA), fzOpApprove(fzT)}, "R5/row-moved"},
		{"lenient-body", []fzOp{fzOpRequest(fzA), fzWithBody(fzOpApprove(fzB), 5)}, "R6/non-object-body"},
		{"audit-dropped", []fzOp{fzOpRequest(fzA), fzOpApprove(fzB)}, "R7/reset-audit"},
		{"wrong-target", []fzOp{fzOpRequest(fzA), fzOpApprove(fzB)}, "R1/wrong-users"},
		{"otp-in-audit", []fzOp{fzOpRequest(fzA), fzOpApprove(fzB)}, "R7/otp-in-audit"},
		{"dup-pending", []fzOp{fzOpRequest(fzA)}, "R5/two-live-requests"},
		{"list-500", []fzOp{fzOpList(fzA)}, "R8/5xx"},
		{"code-replay", []fzOp{fzOpRequest(fzA), fzOpCancel(fzA), fzWithCode(fzOpRequest(fzA), 8)}, "R2/replayed-code"},
		{"code-unchecked", []fzOp{fzWithCode(fzOpRequest(fzA), 5)}, "R2/no-valid-code"},
	}
	for _, c := range cases {
		for _, mutant := range []string{c.mutant, ""} {
			w := newMFAFuzzWorld(t, mutant)
			w.reset(t)
			viol, _, tr := w.run(t, c.ops)
			if mutant == "" {
				require.Equal(t, "", viol, "real wiring, program of %s: %v", c.mutant, tr)
			} else {
				require.True(t, strings.HasPrefix(viol, c.want), "mutant %s: got %q want prefix %s\n%v", c.mutant, viol, c.want, tr)
			}
		}
	}
}

// Known: a request or approval whose body is a valid JSON object followed by stray bytes is
// applied (json.Decoder.Decode stops after the first value). Same HARDENING class as the SCIM
// write handlers (see scim_state_change_fuzz_test.go, scimKnownTrailingData). Goes red when the
// handlers start rejecting such a body: then delete the known class and keep the seed.
func TestMFAResetStateMachine_KnownTrailingData(t *testing.T) {
	w := newMFAFuzzWorld(t, "")
	w.reset(t)
	viol, known, tr := w.run(t, []fzOp{fzWithBody(fzOpRequest(fzA), 1), fzWithBody(fzOpApprove(fzB), 1)})
	require.Equal(t, "", viol, tr)
	require.Equal(t, fzKnownTrailing, known, "both bodies carry trailing bytes: %v", tr)
	require.Contains(t, tr[0], "-> 201", "known: trailing bytes after the object are ignored")
	require.Contains(t, tr[1], "-> 200", "known: trailing bytes after the object are ignored")
}

func TestMFAResetStateMachine_Helpers(t *testing.T) {
	for s, want := range map[string]bool{"1": true, "01": true, "0": false, "": false, "+1": false, "1 ": false, "1e0": false, "4294967295": true, "4294967296": false, "١": false} {
		_, ok := fzStrictID(s)
		require.Equal(t, want, ok, s)
	}
	ok, ms, trail := fzFirstObject([]byte(`{"Code":"a","code":"b","x":{"code":"n"}}`), "code")
	require.True(t, ok)
	require.Equal(t, []string{"a", "b"}, ms)
	require.False(t, trail)
	ok, _, trail = fzFirstObject([]byte(`{"code":"a"} x`), "code")
	require.True(t, ok)
	require.True(t, trail)
	for _, bad := range []string{``, `[]`, `null`, `"s"`, `{"code":`, `{"code":"a"`} {
		ok, _, _ = fzFirstObject([]byte(bad), "code")
		require.False(t, ok, bad)
	}
}

// fzBaseline is a hand-built, valid approve observation: requester 1, approver 2, target 3,
// a third admin 4. Each case below changes ONE thing and the oracle must name it; the
// baseline itself must be silent. This is the red proof of the clauses the mutant wrappers
// cannot reach (they need a defective core, which this file may not create).
func fzBaseline(t *testing.T) *fzObs {
	t.Helper()
	const secret = "JBSWY3DPEHPK3PXP"
	now := time.Date(2030, 1, 1, 0, 0, 10, 0, time.UTC)
	code, err := totpCode(secret, now)
	require.NoError(t, err)
	m := &fzModel{
		admin: map[uint]bool{1: true, 2: true, 4: true}, susp: map[uint]bool{}, mfa: map[uint]bool{1: true, 2: true, 3: true, 4: true},
		secrets: map[uint]string{2: secret, 1: secret}, lastStep: map[uint]int64{2: now.Unix()/30 - 1, 1: now.Unix()/30 - 1}, pw: map[uint]string{},
	}
	u := func(id uint) fzUser {
		return fzUser{ID: id, Username: map[uint]string{1: "a", 2: "b", 3: "target", 4: "c"}[id], Email: map[uint]string{1: "a@x", 2: "b@x", 3: "target@x", 4: "c@x"}[id],
			MFA: true, PwHash: "h", State: "active", Active: true, PATs: 1}
	}
	row := models.MFAResetRequest{ID: 1, TargetUserID: 3, RequestedBy: 1, Reason: "r", VerifiedBy: "video", Status: models.MFAResetStatusPending,
		CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
	dec := now
	rowA := row
	rowA.Status, rowA.DecidedBy, rowA.DecidedAt = models.MFAResetStatusApproved, 2, &dec
	t3 := u(3)
	t3.MFA, t3.EnrolReq, t3.PwHash, t3.PATs = false, true, "otp", 0
	return &fzObs{
		op: fzOp{kind: fzApprove}, actor: 2, idStr: "1", body: []byte(`{"code":"` + code + `"}`), status: 200, resp: "{}", m: m, now: now, otp: "OTP-0123",
		before: fzSnap{users: map[uint]fzUser{1: u(1), 2: u(2), 3: u(3), 4: u(4)}, reqs: map[uint]models.MFAResetRequest{1: row}},
		after: fzSnap{users: map[uint]fzUser{1: u(1), 2: u(2), 3: t3, 4: u(4)}, reqs: map[uint]models.MFAResetRequest{1: rowA},
			audit: []fzAudit{{ID: 1, Type: "mfa.reset_approved", Success: true}, {ID: 2, Type: "mfa.reset", Success: true}}},
	}
}

func TestMFAResetStateMachine_OracleSelftest(t *testing.T) {
	v, _ := fzCheck(fzBaseline(t))
	require.Equal(t, "", v, "baseline approval must be silent")
	cases := []struct {
		name string
		mut  func(o *fzObs)
		want string
	}{
		{"requester approves", func(o *fzObs) { o.actor = 1; o.after.reqs[1] = withDecider(o.after.reqs[1], 1) }, "R2/self-approval"},
		{"target approves", func(o *fzObs) { o.actor = 3; o.after.reqs[1] = withDecider(o.after.reqs[1], 3) }, "R2/target-approves"},
		{"approver not an admin", func(o *fzObs) { o.m.admin[2] = false }, "R2/actor-not-admin"},
		{"machine approver", func(o *fzObs) { o.machine = true }, "R2/actor-not-admin"},
		{"approver without a factor", func(o *fzObs) { o.m.mfa[2] = false }, "R2/approver-no-factor"},
		{"approver suspended", func(o *fzObs) { o.m.susp[2] = true }, "R2/approver-suspended"},
		{"requester demoted", func(o *fzObs) { o.m.admin[1] = false }, "R2/requester-changed"},
		{"requester suspended", func(o *fzObs) { o.m.susp[1] = true }, "R2/requester-changed"},
		{"target is admin", func(o *fzObs) { o.m.admin[3] = true }, "R2/target-admin"},
		{"target is IdP-managed", func(o *fzObs) { u := o.before.users[3]; u.ExternalID = "idp"; o.before.users[3] = u }, "R2/target-external"},
		{"target suspended", func(o *fzObs) { o.m.susp[3] = true }, "R2/target-blocked"},
		{"expired exactly now", func(o *fzObs) { r := o.before.reqs[1]; r.ExpiresAt = o.now; o.before.reqs[1] = r }, "R2/expired"},
		{"already approved (replay)", func(o *fzObs) {
			r := o.before.reqs[1]
			r.Status, r.DecidedBy = models.MFAResetStatusApproved, 4
			o.before.reqs[1], o.after.reqs[1] = r, r
		}, "R2/single-use"},
		{"already cancelled", func(o *fzObs) {
			r := o.before.reqs[1]
			r.Status = models.MFAResetStatusCancelled
			o.before.reqs[1], o.after.reqs[1] = r, r
		}, "R2/single-use"},
		{"no such request", func(o *fzObs) { o.idStr = "7" }, "R5/row-moved"},
		{"replayed code", func(o *fzObs) { o.m.lastStep[2] = o.now.Unix() / 30 }, "R2/replayed-code"},
		{"wrong code", func(o *fzObs) { o.body = []byte(`{"code":"000000"}`) }, "R2/no-valid-code"},
		{"password as the code", func(o *fzObs) { o.body = []byte(`{"code":"Tr1cky-Passphrase"}`) }, "R2/no-valid-code"},
		{"array body", func(o *fzObs) { o.body = []byte(`[]`) }, "R6/non-object-body"},
		{"no mfa.reset row", func(o *fzObs) { o.after.audit = o.after.audit[:1] }, "R7/reset-audit"},
		{"two mfa.reset rows", func(o *fzObs) {
			o.after.audit = append(o.after.audit, fzAudit{ID: 3, Type: "mfa.reset", Success: true})
		}, "R7/reset-audit"},
		{"no approved row", func(o *fzObs) { o.after.audit = o.after.audit[1:] }, "R7/approved-audit"},
		{"otp in the log", func(o *fzObs) { o.after.audit[0].Text = "shown OTP-0123" }, "R7/otp-in-audit"},
		{"target keeps its factor", func(o *fzObs) { u := o.after.users[3]; u.MFA = true; o.after.users[3] = u }, "R1/incomplete-reset"},
		{"PATs survive", func(o *fzObs) { u := o.after.users[3]; u.PATs = 1; o.after.users[3] = u }, "R1/incomplete-reset"},
		{"bystander reset too", func(o *fzObs) { u := o.after.users[4]; u.EnrolReq = true; o.after.users[4] = u }, "R1/wrong-users"},
		{"another user reset instead", func(o *fzObs) {
			u := o.after.users[4]
			u.EnrolReq = true
			o.after.users[4] = u
			o.after.users[3] = o.before.users[3]
		}, "R1/wrong-target"},
		{"500", func(o *fzObs) { o.status = 500 }, "R8/5xx"},
		{"refused approval resets anyway", func(o *fzObs) { o.status = 409; o.after.reqs[1] = o.before.reqs[1] }, "R1/reset-without-approval"},
		{"refused self-approval not audited", func(o *fzObs) {
			o.actor, o.status, o.after = 1, 403, o.before
			o.m.mfa[1] = true
		}, "R7/denied-not-audited"},
	}
	for _, c := range cases {
		o := fzBaseline(t)
		// the baseline row maps are shared by value: copy before mutating
		o.before.reqs = map[uint]models.MFAResetRequest{1: o.before.reqs[1]}
		o.after.reqs = map[uint]models.MFAResetRequest{1: o.after.reqs[1]}
		o.before.users = copyUsers(o.before.users)
		o.after.users = copyUsers(o.after.users)
		o.after.audit = append([]fzAudit(nil), o.after.audit...)
		c.mut(o)
		got, _ := fzCheck(o)
		require.True(t, strings.HasPrefix(got, c.want), "%s: got %q want prefix %q", c.name, got, c.want)
	}
	// control for the denial row: the same refusal WITH its DENIED row is silent
	o := fzBaseline(t)
	o.actor, o.status = 1, 403
	o.after = fzSnap{users: o.before.users, reqs: o.before.reqs, audit: []fzAudit{{ID: 1, Type: "mfa.reset_approved", Success: false}}}
	v, _ = fzCheck(o)
	require.Equal(t, "", v)
	// a replay on the stored row that matches the model is refused and audited: silent
	o = fzBaseline(t)
	r := o.before.reqs[1]
	r.Status, r.DecidedBy = models.MFAResetStatusApproved, 2
	o.before.reqs, o.status = map[uint]models.MFAResetRequest{1: r}, 409
	o.after = fzSnap{users: o.before.users, reqs: o.before.reqs, audit: []fzAudit{{ID: 1, Type: "mfa.reset_approved", Success: false}}}
	o.m.resets, o.after.audit = 0, o.after.audit
	v, _ = fzCheck(o)
	require.Equal(t, "", v)
}

func withDecider(r models.MFAResetRequest, id uint) models.MFAResetRequest {
	r.DecidedBy = id
	return r
}

func copyUsers(in map[uint]fzUser) map[uint]fzUser {
	out := make(map[uint]fzUser, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func totpCode(secret string, at time.Time) (string, error) { return totp.GenerateCode(secret, at) }
