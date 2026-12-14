package crypto

import (
	"bytes"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// stderrCapture replaces os.Stderr with a pipe for the test and collects what is written.
type stderrCapture struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (c *stderrCapture) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buf.String()
}

func captureStderr(t *testing.T) *stderrCapture {
	t.Helper()
	r, w, err := os.Pipe()
	require.NoError(t, err)
	orig := os.Stderr
	os.Stderr = w
	c := &stderrCapture{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		b := make([]byte, 512)
		for {
			n, rerr := r.Read(b)
			c.mu.Lock()
			c.buf.Write(b[:n])
			c.mu.Unlock()
			if rerr != nil {
				return
			}
		}
	}()
	t.Cleanup(func() {
		os.Stderr = orig
		_ = w.Close()
		<-done
		_ = r.Close()
	})
	return c
}

func pipeStdin(t *testing.T) *os.File {
	t.Helper()
	r, w, err := os.Pipe()
	require.NoError(t, err)
	orig := os.Stdin
	os.Stdin = r
	t.Cleanup(func() { os.Stdin = orig; _ = r.Close(); _ = w.Close() })
	return w
}

// A non-terminal stdin that stays open without data (docker exec -i, ssh without a
// redirect) blocked rotate-kek without a word until EOF (ROTATE-KEK-HANG-INVESTIGATE-1).
// The read must say on stderr, naming the flag, that it waits for the passphrase and EOF,
// and still return the passphrase once it arrives.
func TestResolvePassphrase_StdinOpenWithoutData_SaysItWaits(t *testing.T) {
	stderr := captureStderr(t)
	w := pipeStdin(t)

	type result struct {
		b   []byte
		err error
	}
	got := make(chan result, 1)
	go func() {
		b, err := ResolvePassphrase(PassphraseSource{Stdin: true, FlagPrefix: "new-"}.AsNew(), "UNUSED")
		got <- result{b, err}
	}()

	deadline := time.Now().Add(15 * time.Second) // the notice comes after 2s
	for !strings.Contains(stderr.String(), "--new-passphrase-stdin") && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	out := stderr.String()
	require.Contains(t, out, "Waiting for the passphrase on stdin (--new-passphrase-stdin)",
		"a stdin read with no data and no EOF must say what it waits for")
	assert.Contains(t, out, "close stdin")

	_, err := w.WriteString("late passphrase\n")
	require.NoError(t, err)
	require.NoError(t, w.Close())
	select {
	case r := <-got:
		require.NoError(t, r.err)
		assert.Equal(t, "late passphrase", string(r.b))
		assert.NotContains(t, stderr.String(), "late passphrase", "the notice must never echo the passphrase")
	case <-time.After(10 * time.Second):
		t.Fatal("ResolvePassphrase did not return after stdin was closed")
	}
}

// A passphrase piped in at once prints nothing on stderr, also after the notice delay has
// passed: scripts that read the command's stderr see no change.
func TestResolvePassphrase_StdinPipedAtOnce_NoNotice(t *testing.T) {
	stderr := captureStderr(t)
	w := pipeStdin(t)
	_, err := w.WriteString("piped passphrase\n")
	require.NoError(t, err)
	require.NoError(t, w.Close())

	b, err := ResolvePassphrase(PassphraseSource{Stdin: true}, "UNUSED")
	require.NoError(t, err)
	assert.Equal(t, "piped passphrase", string(b))

	time.Sleep(2500 * time.Millisecond) // past the 2s notice delay
	assert.Empty(t, stderr.String())
}
