// mfa_reset_state_fuzz_cases_test.go — the fuzz target, the control, the red proofs and the
// known-finding reproducers of the MFA reset state-machine fuzz (rules: see
// mfa_reset_state_fuzz_test.go).
package handlers

import (
	"strings"
	"testing"
	"time"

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
