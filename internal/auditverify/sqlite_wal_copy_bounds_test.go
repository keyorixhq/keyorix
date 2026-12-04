package auditverify

// MUTANT-FLOORS-DEC-1: the arithmetic and error paths of the private-copy helpers.

import (
	"math"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSaturatingAdd(t *testing.T) {
	assert.Equal(t, int64(5), saturatingAdd(2, 3))
	assert.Equal(t, int64(0), saturatingAdd(0, 0))
	assert.Equal(t, int64(math.MaxInt64), saturatingAdd(math.MaxInt64-3, 3))
	assert.Equal(t, int64(math.MaxInt64), saturatingAdd(math.MaxInt64-3, 4), "an overflow saturates")
	assert.Equal(t, int64(math.MaxInt64), saturatingAdd(math.MaxInt64, math.MaxInt64))
}

func TestAvailableBytes(t *testing.T) {
	avail, ok := availableBytes(t.TempDir())
	require.True(t, ok, "the free space of an existing directory can be read")
	assert.Positive(t, avail)
	assert.Less(t, avail, int64(math.MaxInt64), "a real filesystem is not reported as unbounded")

	avail, ok = availableBytes(filepath.Join(t.TempDir(), "no", "such", "dir"))
	assert.False(t, ok, "a directory that does not exist has no readable free space")
	assert.Zero(t, avail)
}

// A source that cannot be read to the end (here a directory) fails the copy, and the
// error names the failure instead of reporting a short copy as a success.
func TestCopyFileExclusive_ReadErrorIsReported(t *testing.T) {
	src := t.TempDir()
	dst := filepath.Join(t.TempDir(), "copy")
	require.Error(t, copyFileExclusive(src, dst))

	file := filepath.Join(t.TempDir(), "src")
	require.NoError(t, os.WriteFile(file, []byte("data"), 0o600))
	dst = filepath.Join(t.TempDir(), "copy")
	require.NoError(t, copyFileExclusive(file, dst))
	got, err := os.ReadFile(dst) // #nosec G304 -- the test's own temp file
	require.NoError(t, err)
	assert.Equal(t, "data", string(got))
	assert.Error(t, copyFileExclusive(file, dst), "an existing destination is never overwritten")
}
