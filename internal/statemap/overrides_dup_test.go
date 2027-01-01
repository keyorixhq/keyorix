package statemap

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func writeOverrides(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "class-overrides.tsv")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

// A (kind,id) listed twice must not silently let the later row win: the error
// names the key and both line numbers.
func TestLoadOverrides_DuplicateKeyRejectedNamingBothLines(t *testing.T) {
	t.Parallel()
	path := writeOverrides(t, "# header\n"+
		"rest\tGET /a\tA\tfirst\n"+
		"\n"+
		"rest\tGET /b\tB\tother\n"+
		"rest\tGET /a\tC\tsecond\n")
	got, err := LoadOverrides(path)
	require.Error(t, err)
	assert.Nil(t, got)
	assert.Contains(t, err.Error(), `rest "GET /a"`)
	assert.Contains(t, err.Error(), "lines 2 and 5")
}

// The same id under a different kind is a different key, and a valid file loads.
func TestLoadOverrides_SameIDDifferentKindIsNotADuplicate(t *testing.T) {
	t.Parallel()
	path := writeOverrides(t, "rest\tX\tA\tone\ngrpc\tX\tB\ttwo\n")
	got, err := LoadOverrides(path)
	require.NoError(t, err)
	assert.Len(t, got, 2)
	assert.Equal(t, "A", got["rest\tX"].Class)
	assert.Equal(t, "B", got["grpc\tX"].Class)
}
