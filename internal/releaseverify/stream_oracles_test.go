package releaseverify

import (
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/streamcheck"
)

func checksumsParser(r io.Reader) (string, error) {
	entries, err := ParseChecksums(r)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	for _, e := range entries {
		fmt.Fprintf(&b, "%x  %s\n", e.Digest, e.Name)
	}
	return b.String(), nil
}

// checkChecksumsStream is the stream oracles on one checksums.txt input. The
// parser reads to EOF (the size bound reads one byte past the limit), so a read
// error anywhere must be an error.
func checkChecksumsStream(t testing.TB, data []byte) {
	t.Helper()
	o := streamcheck.Options{Strict: true}
	streamcheck.CheckChunkInvariance(t, "releaseverify.ParseChecksums", data, checksumsParser, o)
	streamcheck.CheckMidStreamError(t, "releaseverify.ParseChecksums", data, checksumsParser, o)
}

func TestParseChecksums_StreamOracles(t *testing.T) {
	d := strings.Repeat("a", 64)
	for name, in := range map[string]string{
		"two lines":            d + "  a\n" + d + "  b\n",
		"no final newline":     d + "  a\n" + d + "  b",
		"rejected separator":   d + " *bin\n",
		"rejected duplicate":   d + "  a\n" + d + "  A\n",
		"rejected crlf":        d + "  a\r\n",
		"empty":                "",
		"rejected path escape": d + "  ../x\n",
	} {
		t.Run(name, func(t *testing.T) { checkChecksumsStream(t, []byte(in)) })
	}
}
