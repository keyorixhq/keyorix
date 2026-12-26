package cmd

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"unicode"
)

// FuzzApiError is CLI-FUZZ target 2 (ADR-108): apiError turns an arbitrary server
// response (status code + body) into the error text main.go prints straight to the
// user's terminal via fmt.Fprintln(os.Stderr, "Error:", err) -- there is no
// cliout.SanitizeForTerminal call anywhere between apiError and that print. The server
// is not a trusted input source here (a compromised, misconfigured, or malicious/MITM
// server can return any bytes in the JSON "message" field), so this is the same
// terminal-injection surface cliout.SanitizeForTerminal exists to close for other free
// text -- apiError just never routes through it.
//
// Invariants: apiError must never panic on any (statusCode, body) pair, and the
// resulting error's message must never carry a raw control rune (ESC, any C0/C1 byte)
// through to the terminal.
func FuzzApiError(f *testing.F) {
	f.Add(404, []byte(`{"error":"not_found","message":"secret not found"}`))
	f.Add(500, []byte(`{"error":"internal","message":"boom"}`))
	f.Add(400, []byte(`not json at all`))
	f.Add(403, []byte(``))
	f.Add(200, []byte(`{"message":""}`))
	f.Add(401, []byte(`{"message":"session expired"}`))
	f.Add(403, []byte(`{"message":"not allowed"}`))
	f.Add(404, []byte(`{"error":"x","message":"gone"}`))
	f.Add(409, []byte(`{"message":"tab\there"}`))
	f.Add(401, []byte(``))
	f.Add(-7, []byte(`{"message":"odd status"}`))
	// A message of bidi formatting runes (Cf, which unicode.IsControl misses): the
	// sanitiser drops them, so the shown text is shorter than the server's.
	f.Add(498, []byte(`{"message":"\u061c"}`))
	f.Add(400, []byte(`{"message":"a\u202eb\u2066c\u200fd"}`))

	// The actual terminal-injection payload: an escape sequence in the server's
	// message field, built via json.Marshal so the seed body is properly
	// JSON-escaped (json.Marshal escapes control runes as \u00XX). A raw,
	// unescaped control byte embedded directly in a quoted JSON string is invalid
	// JSON and json.Unmarshal rejects it before eb.Message is ever populated --
	// the escaped form is what a real server's JSON encoder would actually emit.
	mustJSON := func(v map[string]string) []byte {
		b, err := json.Marshal(v)
		if err != nil {
			f.Fatalf("seed setup: %v", err)
		}
		return b
	}
	esc := string(rune(0x1b))
	f.Add(400, mustJSON(map[string]string{"message": esc + "[31minjected" + esc + "[0m"}))
	f.Add(400, mustJSON(map[string]string{"message": esc + "]0;evil-title\a"}))

	f.Fuzz(func(t *testing.T, statusCode int, body []byte) {
		var err error
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("apiError panicked on statusCode=%d body=%q: %v", statusCode, body, r)
				}
			}()
			err = apiError("do thing", statusCode, body)
		}()

		if err == nil {
			t.Fatalf("apiError(%d, %q) returned nil", statusCode, body)
		}

		msg := err.Error()

		// Independent expectations written as literals, not through statusExitCode or
		// SanitizeForTerminal: the status always appears, the exit code follows the
		// documented 401/403/404 mapping, and a message the server did send is shown
		// (tab as a space, every control rune dropped).
		if !strings.Contains(msg, fmt.Sprintf("HTTP %d", statusCode)) {
			t.Fatalf("apiError(%d, %q) = %q does not name the HTTP status", statusCode, body, msg)
		}
		if !strings.HasPrefix(msg, "do thing failed") {
			t.Fatalf("apiError(%d, %q) = %q does not start with the action", statusCode, body, msg)
		}
		wantCode := 1
		switch statusCode {
		case 401:
			wantCode = 3
		case 403:
			wantCode = 4
		case 404:
			wantCode = 5
		}
		if code, _ := classifyError(err, true); code != wantCode {
			t.Fatalf("apiError(%d, %q) exit code %d, want %d", statusCode, body, code, wantCode)
		}
		var eb struct {
			Message string `json:"message"`
		}
		if json.Unmarshal(body, &eb) == nil && eb.Message != "" {
			var want strings.Builder
			for _, r := range eb.Message {
				switch {
				case r == '\t':
					want.WriteRune(' ')
				case unicode.Is(unicode.Cc, r), isBidiFormatting(r):
				default:
					want.WriteRune(r)
				}
			}
			if !strings.Contains(msg, want.String()) {
				t.Fatalf("apiError(%d, %q) = %q does not carry the server message %q", statusCode, body, msg, want.String())
			}
		}

		for _, r := range msg {
			if unicode.IsControl(r) || isBidiFormatting(r) {
				t.Fatalf("apiError(%d, %q).Error() = %q contains raw control or bidi formatting rune %U -- unsanitized server text reaches the terminal", statusCode, body, msg, r)
			}
		}
	})
}

// isBidiFormatting is the oracle's own list of the bidirectional formatting runes the
// sanitiser drops (category Cf, so unicode.IsControl and the Cc check miss them): LRE,
// RLE, PDF, LRO, RLO, LRI, RLI, FSI, PDI, LRM, RLM and ALM. Written as literals, not
// taken from pkg/textsafety, so the oracle stays independent of the code it checks.
func isBidiFormatting(r rune) bool {
	switch r {
	case 0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069, 0x200E, 0x200F, 0x061C:
		return true
	}
	return false
}
