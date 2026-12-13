package bundleverify

import (
	"archive/tar"
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestVerify_NonRegularEntryErrorIs pins the sentinel behind T4's message check.
func TestVerify_NonRegularEntryErrorIs(t *testing.T) {
	raw, reg := bundleWithExtraEntry(t, &tar.Header{Name: "l", Linkname: "a", Typeflag: tar.TypeSymlink})
	_, err := Verify(bytes.NewReader(raw), reg)
	require.ErrorIs(t, err, ErrNonRegularEntry)
	assert.Contains(t, err.Error(), `"l" is a symlink entry`)
}
