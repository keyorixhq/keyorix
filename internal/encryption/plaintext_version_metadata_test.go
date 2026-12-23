package encryption

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func TestIsPlaintextVersionMetadata(t *testing.T) {
	for meta, want := range map[string]bool{
		"":                            true,
		"{}":                          true,
		"{ }":                         true,
		"null":                        true,
		`{"algorithm":""}`:            false,
		`{"algorithm":"AES-256-GCM"}`: false,
		`{"other":1}`:                 false,
		"[]":                          false,
		"{not json":                   false,
		`"string"`:                    false,
	} {
		require.Equal(t, want, IsPlaintextVersionMetadata(models.JSON(meta)), "meta %q", meta)
	}
	require.True(t, IsPlaintextVersionMetadata(nil))
}
