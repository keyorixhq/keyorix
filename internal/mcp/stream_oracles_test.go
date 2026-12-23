package mcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"testing"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/streamcheck"
)

const streamSession = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}` + "\n" +
	`{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n" +
	`{"jsonrpc":"2.0","id":2,"method":"tools/list"}` + "\n"

// serveParser runs one session and fingerprints what the server wrote.
func serveParser(r io.Reader) (string, error) {
	var out bytes.Buffer
	err := NewServer(fuzzSecretReader{}, "fuzz").Serve(context.Background(), r, &out)
	h := sha256.Sum256(out.Bytes())
	return hex.EncodeToString(h[:]), err
}

// checkServeStream: the same session must produce the same replies however the
// transport chunks it.
func checkServeStream(t testing.TB, data []byte) {
	t.Helper()
	streamcheck.CheckChunkInvariance(t, "mcp.Server.Serve", data, serveParser, streamcheck.Options{})
}

func TestServe_ReadStreamOracles(t *testing.T) {
	for name, in := range map[string]string{
		"session":   streamSession,
		"one frame": `{"jsonrpc":"2.0","id":2,"method":"tools/list"}` + "\n",
		"truncated": `{"jsonrpc":"2.0","id":`,
		"garbage":   "not json at all\n",
	} {
		t.Run(name, func(t *testing.T) { checkServeStream(t, []byte(in)) })
	}
}

// A transport that fails or stops accepting replies must end the session with an error.
func TestServe_WriteStreamOracles(t *testing.T) {
	streamcheck.CheckShortWrite(t, "mcp.Server.Serve", func(w io.Writer) error {
		return NewServer(fuzzSecretReader{}, "fuzz").Serve(context.Background(), bytes.NewReader([]byte(streamSession)), w)
	}, streamcheck.Options{})
}
