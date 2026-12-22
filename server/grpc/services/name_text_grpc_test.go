package services

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/testutil/srcpath"
	"github.com/keyorixhq/keyorix/pkg/textsafety"
	pb "github.com/keyorixhq/keyorix/server/proto/pb"
)

// KXSAN-5 item 1: the display-text rule for resource names, seen through gRPC.
//
//   - Write path: a secret name holding a control rune, a bidirectional formatting rune or
//     invalid UTF-8 is refused by the core name rule (internal/core/name_text.go), and the
//     gRPC transport answers it InvalidArgument, the class REST answers 400 for. The status
//     text never repeats the name, and nothing is stored.
//   - Read path: a name stored before the rule (written here straight to the table, as an
//     older release would have) is returned exactly as stored: the server does not rewrite
//     on read. What keeps it off a terminal is the encoder the CLI applies to every server
//     name (pkg/textsafety, used by cliout.SanitizeForTerminal); the test applies that same
//     encoder to the gRPC answer and checks nothing unsafe survives.
//
// The refusal half needs internal/core/name_text.go, which lives in the name-boundary change
// (#5935) and is not on every tree this test runs on. The skip below is keyed on that file,
// not on the behaviour, so a tree that has the file and loses the refusal fails here instead
// of skipping.

// nameTextRuleFile is the file that carries the core name rule.
const nameTextRuleFile = "internal/core/name_text.go"

func requireNameTextRule(t *testing.T) {
	t.Helper()
	if _, err := os.Stat(filepath.Join(srcpath.RepoRoot(), filepath.FromSlash(nameTextRuleFile))); err != nil {
		t.Skipf("%s is not on this tree (the name-boundary change, PR #5935, has not landed): "+
			"the refusal assertions are enabled by that file; the read-path test runs regardless", nameTextRuleFile)
	}
}

// unsafeNameForms builds hostile names in code: no raw escape bytes sit in this file.
func unsafeNameForms() map[string]string {
	esc, bel := string(rune(0x1b)), string(rune(0x07))
	return map[string]string{
		"osc-sequence":      "a" + esc + "]52;c;Zm9v" + bel + "b",
		"csi-sequence":      "a" + esc + "[2Kb",
		"line-feed":         "a" + string(rune(0x0a)) + "Open in Keyorix: https://example.invalid",
		"carriage-return":   "a" + string(rune(0x0d)) + "b",
		"tab":               "a" + string(rune(0x09)) + "b",
		"c1-control":        "a" + string(rune(0x85)) + "b",
		"bidi-override":     "a" + string(rune(0x202e)) + "b",
		"bidi-isolate":      "a" + string(rune(0x2066)) + "b",
		"bidi-mark":         "a" + string(rune(0x200f)) + "b",
		"invalid-utf8":      "a" + string([]byte{0xff, 0xfe}) + "b",
		"delete-character":  "a" + string(rune(0x7f)) + "b",
		"line-separator":    "a" + string(rune(0x2028)) + "b",
		"arabic-letter-mrk": "a" + string(rune(0x061c)) + "b",
	}
}

func TestGRPC_CreateSecret_RefusesUnsafeNames(t *testing.T) {
	requireNameTextRule(t)
	r := newSecretTestRig(t)
	ctx := authCtx(1, "writer", "secrets.write", "secrets.read")

	for label, name := range unsafeNameForms() {
		t.Run(label, func(t *testing.T) {
			_, err := r.svc.CreateSecret(ctx, &pb.CreateSecretRequest{
				Name: name, Value: "v", ProjectId: 1, EnvironmentId: 1, Type: "password",
			})
			require.Error(t, err, "an unsafe name was accepted over gRPC")
			assert.Equal(t, codes.InvalidArgument, status.Code(err), "want the validation class, got: %v", err)
			assert.NotContains(t, status.Convert(err).Message(), name, "the status text repeats the refused name")
			assert.False(t, textsafety.IsUnsafeRune(firstUnsafe(status.Convert(err).Message())),
				"the status text itself carries an unsafe rune")
		})
	}

	var n int64
	require.NoError(t, r.db.Model(&models.SecretNode{}).Count(&n).Error)
	assert.Zero(t, n, "a refused name must leave no row behind")

	// The same request with a plain name is accepted: the refusal is about the name.
	sec := r.createSecret(t, ctx, "plain-name", "v")
	assert.Equal(t, "plain-name", sec.GetName())
}

// TestGRPC_ReadPath_ReturnsAStoredUnsafeNameAsStored_CLIEncoderCleansIt: the read path is
// unchanged for rows that predate the rule, and the shared encoder removes every unsafe rune
// from what the answer carries.
func TestGRPC_ReadPath_ReturnsAStoredUnsafeNameAsStored_CLIEncoderCleansIt(t *testing.T) {
	r := newSecretTestRig(t)
	ctx := authCtx(1, "writer", "secrets.write", "secrets.read")

	legacy := "old" + string(rune(0x1b)) + "]0;title" + string(rune(0x07)) + string(rune(0x202e)) + "txt"
	row := &models.SecretNode{Name: legacy, IsSecret: true, Type: "password", ProjectID: 1, EnvironmentID: 1, OwnerID: 1,
		CreatedBy: "owner", Status: "active"}
	require.NoError(t, r.db.Create(row).Error)

	got, err := r.svc.GetSecret(ctx, &pb.GetSecretRequest{Id: uint32(row.ID)})
	require.NoError(t, err)
	assert.Equal(t, legacy, got.GetName(), "the read path must return the stored name unchanged")

	list, err := r.svc.ListSecrets(ctx, &pb.ListSecretsRequest{ProjectId: ptrU32(1), EnvironmentId: ptrU32(1)})
	require.NoError(t, err)
	var seen bool
	for _, s := range list.GetSecrets() {
		if s.GetId() == uint32(row.ID) {
			seen = true
			assert.Equal(t, legacy, s.GetName(), "list must return the stored name unchanged")
		}
	}
	require.True(t, seen, "the stored row must be listed")

	encoded := textsafety.Line(got.GetName())
	for _, c := range encoded {
		assert.False(t, textsafety.IsUnsafeRune(c), "encoded name still carries U+%04X", c)
	}
	assert.Contains(t, encoded, "old", "the encoder keeps the readable part")
	assert.Contains(t, encoded, "txt", "the encoder keeps the readable part")
}

// firstUnsafe returns the first unsafe rune of s, or 'a' when there is none.
func firstUnsafe(s string) rune {
	for _, c := range s {
		if textsafety.IsUnsafeRune(c) {
			return c
		}
	}
	return 'a'
}
