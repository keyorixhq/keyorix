package cmd

import (
	"fmt"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/cli/internal/credstore"
)

const redactTestToken = "kx_pat_0123456789abcdef"

func TestRedactToken(t *testing.T) {
	cases := []struct {
		name  string
		in    string
		token string
		want  string
	}{
		{"token alone", redactTestToken, redactTestToken, "[redacted]"},
		{"bearer literal", "bad credential Bearer " + redactTestToken, redactTestToken, "bad credential [redacted]"},
		{"token inside JSON", `{"auth":"` + redactTestToken + `","n":1}`, redactTestToken, `{"auth":"[redacted]","n":1}`},
		{"repeated", redactTestToken + " " + redactTestToken + " Bearer " + redactTestToken, redactTestToken, "[redacted] [redacted] [redacted]"},
		{"adjacent to text", "x" + redactTestToken + "y", redactTestToken, "x[redacted]y"},
		{"adjacent occurrences", redactTestToken + redactTestToken, redactTestToken, "[redacted][redacted]"},
		{"substring of message but not the token", "kx_pat_0123 is not it", redactTestToken, "kx_pat_0123 is not it"},
		{"token longer than the message text", "kx_pat_01234", redactTestToken, "kx_pat_01234"},
		{"empty token", "invalid token", "", "invalid token"},
		{"short token", "token x was refused", "x", "token x was refused"},
		{"seven byte token", "abcdefg abcdefg", "abcdefg", "abcdefg abcdefg"},
		{"eight byte token", "abcdefgh abcdefgh", "abcdefgh", "[redacted] [redacted]"},
		{"no token in message", "permission denied", redactTestToken, "permission denied"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := redactToken(tc.in, tc.token); got != tc.want {
				t.Fatalf("redactToken(%q, %q) = %q, want %q", tc.in, tc.token, got, tc.want)
			}
		})
	}
}

// TestErrorTextNeverHoldsConfiguredToken drives the two error builders with a body that
// repeats the token the CLI is configured with, for each place the token can come from.
func TestErrorTextNeverHoldsConfiguredToken(t *testing.T) {
	body := []byte(`{"error":"Unauthorized","message":"bad credential Bearer ` + redactTestToken + ` / ` + redactTestToken + `"}`)
	// A server may split the token with control bytes that the sanitiser removes.
	split := []byte(`{"error":"Unauthorized","message":"bad credential kx_pat_\u001b0123456789abcdef"}`)

	sources := []struct {
		name  string
		setup func(t *testing.T)
	}{
		{"KEYORIX_TOKEN", func(t *testing.T) {
			t.Setenv("KEYORIX_SERVER", "http://127.0.0.1:1")
			t.Setenv("KEYORIX_TOKEN", redactTestToken)
		}},
		{"KEYORIX_TOKEN_FILE", func(t *testing.T) {
			t.Setenv("KEYORIX_SERVER", "http://127.0.0.1:1")
			t.Setenv("KEYORIX_TOKEN_FILE", writeTokenFile(t, 0o600, redactTestToken+"\n"))
		}},
		{"credentials file", func(t *testing.T) {
			t.Setenv("KEYORIX_SERVER", "")
			store, err := resolveCredStore()
			if err != nil {
				t.Fatal(err)
			}
			if err := store.Save(credstore.Credentials{ServerURL: "http://127.0.0.1:1", Token: redactTestToken}); err != nil {
				t.Fatal(err)
			}
		}},
	}
	builders := map[string]func(body []byte) error{
		"apiError":        func(b []byte) error { return apiError("list tokens", 401, b) },
		"httpStatusError": func(b []byte) error { return httpStatusError("list tokens failed", 401, b) },
	}
	for _, src := range sources {
		for bname, build := range builders {
			for bi, b := range [][]byte{body, split} {
				t.Run(fmt.Sprintf("%s/%s/body%d", src.name, bname, bi), func(t *testing.T) {
					t.Setenv("XDG_CONFIG_HOME", t.TempDir())
					t.Setenv("HOME", t.TempDir())
					t.Setenv("KEYORIX_TOKEN", "")
					t.Setenv("KEYORIX_TOKEN_FILE", "")
					src.setup(t)
					err := build(b)
					if err == nil {
						t.Fatal("no error")
					}
					text := err.Error()
					if strings.Contains(text, redactTestToken) || strings.Contains(text, "0123456789abcdef") {
						t.Fatalf("error text holds the token: %q", text)
					}
					if !strings.Contains(text, "[redacted]") || !strings.Contains(text, "(HTTP 401)") {
						t.Fatalf("error text lost its shape: %q", text)
					}
				})
			}
		}
	}
}

// TestErrorTextWithoutToken: with no token configured the server's text is shown as sent.
func TestErrorTextWithoutToken(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	t.Setenv("KEYORIX_SERVER", "http://127.0.0.1:1")
	t.Setenv("KEYORIX_TOKEN", "")
	t.Setenv("KEYORIX_TOKEN_FILE", "")
	err := apiError("list tokens", 401, []byte(`{"message":"invalid token"}`))
	if got, want := err.Error(), "list tokens failed: invalid token (HTTP 401)"; !strings.HasPrefix(got, want) {
		t.Fatalf("error = %q, want prefix %q", got, want)
	}
}

// TestServerTextForInvisibleFormatCharacters: a token split with zero-width or soft-hyphen
// characters is redacted, and text that holds such characters but no token is left as sent.
func TestServerTextForInvisibleFormatCharacters(t *testing.T) {
	for _, sep := range []string{"\u200b", "\u200d", "\u00ad"} {
		split := redactTestToken[:10] + sep + redactTestToken[10:]
		got := serverTextFor("denied for "+split, redactTestToken)
		if got != "denied for [redacted]" {
			t.Errorf("separator %U: got %q, want %q", []rune(sep)[0], got, "denied for [redacted]")
		}
	}
	const emoji = "family \U0001F468\u200d\U0001F469\u200d\U0001F467 denied"
	if got := serverTextFor(emoji, redactTestToken); got != emoji {
		t.Errorf("token-free text changed: got %q, want %q", got, emoji)
	}
}
