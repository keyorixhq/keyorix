package startup

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/securefiles"
)

// The owner half of describeMountedInputMismatch (ADR-112): a mounted input
// whose owner is not the server's uid is reported with the documented message.
// Staging that for real needs root (chown), so the owner the file reports and the
// server's uid are injected; the mode is the expected 0600 throughout, so only
// the owner can be the reported problem.
func TestDescribeMountedInputMismatch_Owner(t *testing.T) {
	p := filepath.Join(t.TempDir(), "tls.key")
	require.NoError(t, os.WriteFile(p, []byte("x"), 0o600))
	m := mountedInput{"HTTP TLS key", securefiles.FilePermSpec{Path: p, Mode: 0o600}}

	const serverUID = 1001
	oldProc, oldOwner := processUID, fileOwnerUID
	t.Cleanup(func() { processUID, fileOwnerUID = oldProc, oldOwner })
	processUID = func() int { return serverUID }

	t.Run("foreign uid is refused with the documented message", func(t *testing.T) {
		fileOwnerUID = func(os.FileInfo) (int, bool) { return 4242, true }
		msg := describeMountedInputMismatch(m)
		assert.Contains(t, msg, "is owned by uid 4242, expected the server's uid 1001")
		assert.NotContains(t, msg, "has mode")
	})

	t.Run("own uid passes the owner rule", func(t *testing.T) {
		fileOwnerUID = func(os.FileInfo) (int, bool) { return serverUID, true }
		msg := describeMountedInputMismatch(m)
		assert.NotContains(t, msg, "is owned by uid")
		assert.Contains(t, msg, "failed the permission audit", "no mode or owner problem is left to report")
	})

	t.Run("owner that cannot be read is not reported", func(t *testing.T) {
		fileOwnerUID = func(os.FileInfo) (int, bool) { return 0, false }
		assert.NotContains(t, describeMountedInputMismatch(m), "is owned by uid")
	})
}

// The unmodified seam reads the real owner: the test's own file is owned by the
// test's own uid, so the real lookup agrees with os.Getuid and reports no owner problem.
func TestDescribeMountedInputMismatch_RealOwnerLookup(t *testing.T) {
	p := filepath.Join(t.TempDir(), "tls.key")
	require.NoError(t, os.WriteFile(p, []byte("x"), 0o600))
	info, err := os.Lstat(p)
	require.NoError(t, err)
	uid, ok := fileOwnerUID(info)
	require.True(t, ok)
	assert.Equal(t, os.Getuid(), uid)
	assert.Equal(t, os.Getuid(), processUID())
}
