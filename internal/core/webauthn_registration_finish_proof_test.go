package core

// Red/green proofs for FuzzFinishWebAuthnRegistration's oracle (EWR1). Each mutant
// breaks ONE property of the code under test through a storage wrapper (or, for
// wrMutRPNoChallenge, the stub relying party) and a directed program that reaches
// it; the oracle must report a violation. The control (no mutant) must be silent
// and must actually have stored credentials, so a silent oracle is not a dead one.
// What this does NOT prove: that the fuzzer reaches these states by itself (see the
// burst counts in the report), or anything about a defect shape not listed here.

import (
	"context"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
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

// EWR1-NO-CREDENTIAL-CAP (#5670), formerly a Known entry, now a plain regression:
// a user stores at most the cap (20) passkeys. Driven to the cap through the real
// begin/finish path from an account that already holds 19; the 21st is refused
// BEFORE re-auth and before the ceremony row is spent (so the same ceremony works
// again once a slot is freed), Begin refuses at the cap, and deleting one frees a
// slot. The oracle (wrModelCap, an independent literal) checks every step.
func TestFinishWebAuthnRegistration_CredentialCapAndFreedSlot(t *testing.T) {
	begin := wrOp{0, 0, 0, 0, 0, 0}
	grant := wrOp{2, 0, 0, 0, 0, 0} // b even: a re-auth-purpose grant
	finLatest := wrOp{1, 0, 0, 0, 0, 6}
	finOldest := wrOp{1, 0, 2, 0, 0, 6}
	w := wrRunW(t, 8, []wrOp{begin, begin, grant, finLatest}, wrNoMutant) // 19 -> 20 stored
	require.Empty(t, w.viol)
	require.Len(t, w.creds[1], 20)

	// At the cap: the finish with the still-valid older ceremony is refused...
	w.grant(grant)
	w.finish(finOldest)
	require.Empty(t, w.viol)
	require.Len(t, w.creds[1], 20, "a 21st passkey was stored")
	// ...and Begin is refused (model asserts the error and no leak).
	w.begin(begin)
	require.Empty(t, w.viol)

	// The refusal is a typed, non-5xx error that names no other user's data.
	_, err := w.c.FinishWebAuthnRegistration(context.Background(), 1, w.order[0], "x", w.pw[1], &wrAttest{accept: true, credID: []byte("kx-ewr1-over"), challenge: w.tokens[w.order[0]].challenge})
	require.ErrorIs(t, err, ErrWebAuthnCredentialLimit)
	_, _, err = w.c.BeginWebAuthnRegistration(context.Background(), 1)
	require.ErrorIs(t, err, ErrWebAuthnCredentialLimit)
	require.Equal(t, 20, MaxWebAuthnCredentialsPerUser)

	// The user's other account is unaffected by user 1 being full.
	w.begin(wrOp{0, 1, 0, 0, 0, 0})
	require.Empty(t, w.viol)

	// Deleting one frees a slot: the spent-nothing ceremony now registers.
	var one models.WebAuthnCredential
	require.NoError(t, w.db.Where("user_id = ?", 1).First(&one).Error)
	w.grant(grant)
	require.NoError(t, w.c.DeleteWebAuthnCredential(context.Background(), 1, one.ID, w.pw[1]))
	delete(w.creds[1], hex.EncodeToString(one.CredentialID))
	w.grants[1] = 0
	w.grant(grant)
	w.finish(finOldest)
	require.Empty(t, w.viol)
	require.Len(t, w.creds[1], 20)
}

// The name rule (#5670): at most 64 runes after trimming, counted in runes (a 64
// rune name of 2-byte letters is accepted), refused above that with a typed error
// and never truncated; the stored name is the trimmed one. A refusal spends neither
// the ceremony nor the re-auth proof (the oracle's early-refusal clause).
func TestFinishWebAuthnRegistration_NameRule(t *testing.T) {
	fin := func(sel byte) wrOp { return wrOp{1, sel << 1, 0, 0, 0, 6} }
	for _, sel := range []byte{1, 3, 5, 6, 7} { // accepted shapes
		w := wrRunW(t, 0, []wrOp{{0, 0, 0, 0, 0, 0}, fin(sel)}, wrNoMutant)
		require.Empty(t, w.viol, "selector %d", sel)
		require.Len(t, w.creds[1], 1, "selector %d must be accepted", sel)
	}
	for _, sel := range []byte{2, 4} { // 65 runes
		w := wrRunW(t, 0, []wrOp{{0, 0, 0, 0, 0, 0}, fin(sel), {1, 0, 0, 0, 0, 6}}, wrNoMutant)
		require.Empty(t, w.viol, "selector %d", sel)
		require.Len(t, w.creds[1], 1, "selector %d: refused once, then the SAME ceremony registers", sel)
	}
	w := newWRWorld(t, 0, wrNoMutant)
	w.begin(wrOp{})
	_, err := w.c.FinishWebAuthnRegistration(context.Background(), 1, w.order[0], strings.Repeat("x", 65), w.pw[1], &wrAttest{accept: true, credID: []byte("n"), challenge: w.tokens[w.order[0]].challenge})
	require.ErrorIs(t, err, ErrWebAuthnCredentialNameTooLong)
	require.Equal(t, 64, MaxWebAuthnCredentialNameRunes)
}

// The early cap check (outside the transaction) can pass on a stale read when two
// registrations race; the check inside the insert transaction, under the user's row
// lock, is the one that holds. Here the early read is forced stale (it reports 0
// once) on an account that already holds the cap: the finish must still be refused
// and store nothing. Without the in-transaction check this test is red.
// Does NOT prove the row lock itself: that is Postgres SELECT ... FOR UPDATE inside
// LockUserForUpdate, which SQLite (this harness) does not implement.
func TestFinishWebAuthnRegistration_CapHoldsInsideTheTransactionOnAStaleEarlyRead(t *testing.T) {
	w := newWRWorld(t, 16, wrNoMutant) // user 1 holds exactly 20

	// A ceremony row stored directly (Begin refuses at the cap), as Begin would have.
	tok, err := w.c.storeWebAuthnSession(context.Background(), 1, "register", &wrStubSess{Challenge: "kx-ewr1-stale", UserID: wrHandle(1)})
	require.NoError(t, err)
	w.grant(wrOp{2, 0, 0, 0, 0, 0})
	calls := 0
	w.c.storage = hooked(w.c.storage, &storeHooks{
		CountWebAuthnCredentials: func(next storage.Storage, ctx context.Context, id uint) (int64, error) {
			calls++
			if calls == 1 {
				return 0, nil // the stale early read
			}
			return next.CountWebAuthnCredentials(ctx, id)
		},
	})
	_, err = w.c.FinishWebAuthnRegistration(context.Background(), 1, tok, "n", w.pw[1],
		&wrAttest{accept: true, credID: []byte("kx-ewr1-stale-id"), challenge: "kx-ewr1-stale"})
	require.ErrorIs(t, err, ErrWebAuthnCredentialLimit)
	require.Equal(t, 1, calls, "only the early read goes through the hook (the transaction handle is unwrapped), so the refusal came from the in-transaction check")
	var n int64
	require.NoError(t, w.db.Model(&models.WebAuthnCredential{}).Where("user_id = ?", 1).Count(&n).Error)
	require.EqualValues(t, 20, n)
}
