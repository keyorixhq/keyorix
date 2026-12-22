package tamperbind

// Red proofs: the oracle is only a guard if it has been watched failing. Each
// mutant below is injected through a seam the production code already exposes
// (the secret-value encryptor interface, the audit verifier function), so no
// production file is edited. The matching green control is the real
// TestTamper_* run on the same column.

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/ports"
	"github.com/keyorixhq/keyorix/internal/encryption"
)

// dropBindingEncryptor seals and opens every value under one fixed AAD, ignoring
// the row identity it is handed: the "decrypt ignores the row id" defect.
type dropBindingEncryptor struct{ *encryption.Service }

var fixedAAD = []byte("fixed-aad-for-every-row")

func (d dropBindingEncryptor) EncryptSecretWithAAD(pt, _ []byte) ([]byte, []byte, error) {
	return d.Service.EncryptSecretWithAAD(pt, fixedAAD)
}
func (d dropBindingEncryptor) DecryptSecretWithAAD(ct, _ []byte) ([]byte, error) {
	return d.Service.DecryptSecretWithAAD(ct, fixedAAD)
}

// ignoreAuthEncryptor hands back the stored bytes when authentication fails, as a
// reader that swallows the AEAD error would.
type ignoreAuthEncryptor struct{ *encryption.Service }

func (d ignoreAuthEncryptor) DecryptSecretWithAAD(ct, aad []byte) ([]byte, error) {
	pt, err := d.Service.DecryptSecretWithAAD(ct, aad)
	if err != nil {
		return ct, nil // the planted defect
	}
	return pt, nil
}

var _ ports.EncryptionProvider = dropBindingEncryptor{}
var _ ports.EncryptionProvider = ignoreAuthEncryptor{}

func opsOf(vs []violation) map[string]bool {
	m := map[string]bool{}
	for _, v := range vs {
		m[v.op] = true
	}
	return m
}

// TestRedProof_DroppedBindingIsCaughtBySwapCases: with the row identity dropped
// from the AAD, swapping another row's valid ciphertext in yields that row's
// plaintext. The oracle must report it, and only on swap cases (a bit flip still
// fails authentication, so the flip cases stay clean).
func TestRedProof_DroppedBindingIsCaughtBySwapCases(t *testing.T) {
	w := newWorldWith(t, func(s *encryption.Service) ports.EncryptionProvider { return dropBindingEncryptor{s} })
	col := column{"secret_versions", "encrypted_value", kindValue}
	vs := unexplained(w.runColumn(col, nil, nil))
	require.NotEmpty(t, vs, "red proof: a dropped context binding must be reported")
	for op := range opsOf(vs) {
		require.True(t, strings.HasPrefix(op, "swap-from-row-"), "unexpected non-swap detection %q", op)
	}
	// By-version reads return another row's plaintext, not just a rollback.
	var hard bool
	for _, v := range vs {
		if strings.Contains(v.msg, "returned different plaintext") {
			hard = true
		}
	}
	require.True(t, hard)
}

// TestRedProof_IgnoredAuthFailureIsCaughtByFlipCases: with the authentication
// failure swallowed, a flipped bit yields a value that is not the original.
func TestRedProof_IgnoredAuthFailureIsCaughtByFlipCases(t *testing.T) {
	w := newWorldWith(t, func(s *encryption.Service) ports.EncryptionProvider { return ignoreAuthEncryptor{s} })
	col := column{"secret_versions", "encrypted_value", kindValue}
	vs := unexplained(w.runColumn(col, nil, nil))
	require.NotEmpty(t, vs)
	ops := opsOf(vs)
	// A flip in the middle of the stored value is refused by the structural
	// parse before authentication on the current tree, so it is not required here.
	for _, want := range []string{"flip-first", "flip-last", "truncate-half", "extend-16"} {
		require.True(t, ops[want], "flip/damage case %q must detect the swallowed auth failure", want)
	}
}

// TestRedProof_BlindAuditVerifierIsCaught: a verifier that answers VALID for
// everything is reported on every audit damage case.
func TestRedProof_BlindAuditVerifierIsCaught(t *testing.T) {
	w := newWorld(t)
	blind := []auditVerifier{{"blind", func(*world) (bool, error) { return true, nil }}}
	col := column{"audit_events", "description", kindAudit}
	vs := w.runColumn(col, blind, nil)
	require.NotEmpty(t, vs)
	for _, v := range vs {
		require.Equal(t, "blind", v.path)
	}
}

// TestPremise_WarmCacheMasksInPlaceEdit pins why every oracle read goes through a
// fresh core: a warm latest-version cache keeps serving the pre-edit value after an
// out-of-band edit of the newest row's ciphertext, so reading through it would make
// the ciphertext cases vacuous. (Serving the original is the sound direction.)
func TestPremise_WarmCacheMasksInPlaceEdit(t *testing.T) {
	w := newWorld(t)
	s := w.secrets[0]
	got, err := w.core.GetSecretValue(w.ctx, s.ID) // warm
	require.NoError(t, err)
	require.Equal(t, s.latest(), string(got))
	var verID uint
	require.NoError(t, w.db.Raw("SELECT id FROM secret_versions WHERE secret_node_id = ? ORDER BY version_number DESC LIMIT 1", s.ID).Scan(&verID).Error)
	orig, _ := w.readCell("secret_versions", "encrypted_value", verID)
	w.writeCell("secret_versions", "encrypted_value", verID, cell{"blob", orig.raw[:len(orig.raw)/2]})
	got, err = w.core.GetSecretValue(w.ctx, s.ID)
	require.NoError(t, err, "warm cache premise changed: the oracle's fresh-core rule may no longer be needed")
	require.Equal(t, s.latest(), string(got))
	_, err = w.freshCore().GetSecretValue(w.ctx, s.ID)
	require.Error(t, err, "a cold reader must reject the damaged row")
}
