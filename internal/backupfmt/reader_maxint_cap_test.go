package backupfmt

import (
	"bytes"
	"compress/gzip"
	"math"
	"testing"

	"github.com/stretchr/testify/require"
)

// Issue #5844: `admin restore --max-total-bytes 9223372036854775807` made
// limit+1 wrap to a negative bound in DrainGzip (the gzip CRC and trailing-data
// check read nothing), and the same wrap in readCapped (the manifest read
// nothing) and stageEntry. These drive ExtractArchive end to end at the
// boundary caps.
func TestExtractArchive_MaxInt64CapsStillVerifyTheArchive(t *testing.T) {
	tarBytes, padOffset := gzipTamperTar(t)

	for _, tc := range []struct {
		name               string
		maxEntry, maxTotal int64
	}{
		{"max-total-bytes MaxInt64", 0, math.MaxInt64},
		{"max-entry-bytes MaxInt64", math.MaxInt64, 0},
		{"both MaxInt64", math.MaxInt64, math.MaxInt64},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Run("untouched archive extracts", func(t *testing.T) {
				m, err := ExtractArchive(bytes.NewReader(gzipBytes(t, tarBytes)), t.TempDir(), tc.maxEntry, tc.maxTotal)
				require.NoError(t, err)
				require.Len(t, m.Tables, 1)
			})

			t.Run("damaged gzip trailer is refused", func(t *testing.T) {
				gz := gzipBytes(t, tarBytes)
				gz[len(gz)-8] ^= 0x01 // CRC-32 field
				_, err := ExtractArchive(bytes.NewReader(gz), t.TempDir(), tc.maxEntry, tc.maxTotal)
				require.ErrorIs(t, err, gzip.ErrChecksum)
			})

			t.Run("flipped byte in tar padding is refused", func(t *testing.T) {
				flipped := bytes.Clone(tarBytes)
				flipped[padOffset] ^= 0x01
				_, err := ExtractArchive(bytes.NewReader(gzipWithCRCOf(t, flipped, tarBytes)), t.TempDir(), tc.maxEntry, tc.maxTotal)
				require.ErrorIs(t, err, gzip.ErrChecksum)
			})
		})
	}
}

// DrainGzip itself, at the cap where limit+1 does not fit in int64.
func TestDrainGzip_MaxInt64LimitChecksTheTrailer(t *testing.T) {
	gz := gzipBytes(t, bytes.Repeat([]byte("x"), 100))
	gz[len(gz)-8] ^= 0x01
	r, err := gzip.NewReader(bytes.NewReader(gz))
	require.NoError(t, err)
	require.ErrorIs(t, DrainGzip(r, math.MaxInt64), gzip.ErrChecksum)
}
