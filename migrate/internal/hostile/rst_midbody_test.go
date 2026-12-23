package hostile

// rst_midbody_test.go: the rst-mid-body fault must reach a plain net/http client as a reset in the
// middle of the body every time, however large the body is (#5646).

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

func bigRoutes(size int) []Route {
	body := []byte(`{"value":"` + strings.Repeat("A", size) + `","next":""}`)
	return []Route{{Name: "secret", Method: "GET", Prefix: "/secret", Valid: func(int, *http.Request) Resp {
		return Resp{Status: 200, CT: "application/json", Body: body}
	}}}
}

// TestRSTMidBodyIsAlwaysObservedAsAReset reads a large answer repeatedly with a plain client and
// requires every read to end in ECONNRESET: not a clean EOF, not an unexpected EOF (a FIN), and
// not a client timeout (a reset that was never delivered).
func TestRSTMidBodyIsAlwaysObservedAsAReset(t *testing.T) {
	reads := 100
	if testing.Short() {
		reads = 20
	}
	for _, size := range []int{1 << 20, 3 << 20} {
		h := New(Config{Routes: bigRoutes(size), Program: Program{Occ: 1, Fault: 1 + slices.Index(faults, "rst-mid-body")}, CallTimeout: 5 * time.Second})
		cl := &http.Client{Timeout: 2 * time.Second, CheckRedirect: refuse}
		var timeouts, reset, other int
		var lastOther error
		for range reads {
			_, _, err := fetch(context.Background(), cl, h.URL()+"/secret", 0)
			var ne net.Error
			switch {
			case err == nil, errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
				other++
				lastOther = err
			case errors.As(err, &ne) && ne.Timeout():
				timeouts++
			case errors.Is(err, syscall.ECONNRESET):
				reset++
			default:
				other++
				lastOther = err
			}
		}
		for _, s := range h.Served("secret") {
			if s.Complete || s.Seen != nil {
				t.Errorf("size %d: rst-mid-body record must be incomplete with no seen body, got complete=%v seen=%d bytes", size, s.Complete, len(s.Seen))
				break
			}
		}
		h.Close()
		if reset != reads {
			t.Errorf("size %d: %d of %d reads ended in a reset; %d timed out (reset never observed), %d other (last: %v)", size, reset, reads, timeouts, other, lastOther)
		}
	}
}
