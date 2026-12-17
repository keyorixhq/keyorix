package core

// Red/green proofs for FuzzFinishWebAuthnRegistration's oracle (EWR1). Each mutant
// breaks ONE property of the code under test through a storage wrapper (or, for
// wrMutRPNoChallenge, the stub relying party) and a directed program that reaches
// it; the oracle must report a violation. The control (no mutant) must be silent
// and must actually have stored credentials, so a silent oracle is not a dead one.
// What this does NOT prove: that the fuzzer reaches these states by itself (see the
// burst counts in the report), or anything about a defect shape not listed here.

import (
	"testing"

	"github.com/stretchr/testify/require"
)

type wrProof struct {
	name  string
	mut   wrMutant
	setup byte
	ops   []wrOp
	want  string // substring of a violation
}

func wrProofs() []wrProof {
	o := func(kind, a, b, c, d, e byte) wrOp { return wrOp{kind, a, b, c, d, e} }
	beginA := o(0, 0, 0, 0, 0, 0)
	finA := o(1, 0, 0, 0, 0, 6)
	return []wrProof{
		{"replay", wrMutReplay, 0, []wrOp{beginA, finA, finA}, "ceremony row"},
		{"no-expiry", wrMutNoExpiry, 0, []wrOp{beginA, o(3, 4, 0, 0, 0, 0), finA}, "succeeded"},
		{"any-session", wrMutAnySession, 1, []wrOp{o(0, 1, 0, 0, 0, 0), o(1, 0, 1, 0, 0, 6)}, "relying party was reached"},
		{"wrong-owner", wrMutWrongOwner, 0, []wrOp{beginA, finA}, "returned a row for user 2"},
		{"swallow-dup", wrMutSwallowDup, 1, []wrOp{beginA, o(1, 0, 0, 0, 0, 0)}, "succeeded"},
		{"clobber-others", wrMutClobberOthers, 1, []wrOp{beginA, finA}, "user 2 stores"},
		{"enable-all", wrMutEnableAll, 0, []wrOp{beginA, finA}, "WebAuthnEnabled"},
		{"no-step-up", wrMutNoStepUp, 4, []wrOp{beginA, finA}, "succeeded"},
		{"list-all", wrMutListAll, 1, []wrOp{beginA}, "excludeCredentials"},
		{"rp-no-challenge", wrMutRPNoChallenge, 0, []wrOp{beginA, o(1, 0, 0, 0, 2, 6)}, "succeeded"},
	}
}

func TestFinishWebAuthnRegistration_OracleRedProofs(t *testing.T) {
	for _, p := range wrProofs() {
		t.Run(p.name, func(t *testing.T) {
			ctl := wrRunW(t, p.setup, p.ops, wrNoMutant)
			require.Empty(t, ctl.viol, "control (no mutant) must be silent")
			got := wrRun(t, p.setup, p.ops, p.mut)
			require.NotEmpty(t, got, "mutant %s must trip the oracle", p.name)
			require.Contains(t, got[0], p.want)
		})
	}
}

// The control stores something: begin + finish with the right password yields one
// credential for A and the flag, so "no violation" is not "nothing happened".
func TestFinishWebAuthnRegistration_ControlStoresACredential(t *testing.T) {
	w := wrRunW(t, 0, []wrOp{{0, 0, 0, 0, 0, 0}, {1, 0, 0, 0, 0, 6}}, wrNoMutant)
	require.Empty(t, w.viol)
	require.Len(t, w.creds[1], 1)
	require.True(t, w.enrolled[1])
	require.False(t, w.enrolled[2])
}

// Known EWR1-NO-CREDENTIAL-CAP (HARDENING): core and the handler enforce no
// per-user passkey cap, so one account can store an unbounded number, each added
// to every later Begin's excludeCredentials list. Goes red when a cap is added.
func TestKnown_EWR1_NoCredentialCap(t *testing.T) {
	const n = 150
	ops := make([]wrOp, 0, 2*n)
	for i := 0; i < n; i++ {
		ops = append(ops, wrOp{0, 0, 0, 0, 0, 0})
		// own latest token, right password, accepted, fresh id; a grant for the
		// re-auth the enrolled account needs before each further passkey
		ops = append(ops, wrOp{1, 0, 0, 0, 0, 6})
	}
	// the harness oracle itself needs a grant per finish after the first: insert them
	prog := []wrOp{}
	for i := 0; i < n; i++ {
		if i > 0 {
			prog = append(prog, wrOp{2, 0, 0, 0, 0, 0})
		}
		prog = append(prog, ops[2*i], ops[2*i+1])
	}
	w := wrRunW(t, 0, prog, wrNoMutant)
	require.Empty(t, w.viol)
	require.Len(t, w.creds[1], n, "EWR1-NO-CREDENTIAL-CAP no longer reproduces: a cap exists now; delete the Known entry")
}
