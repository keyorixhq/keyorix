package webauthnrp

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

// TestCheckOrigin_ExactMatchOnly: a received origin matches only when it is
// byte for byte a configured origin, with the ASCII letters of scheme and host
// compared without case. Every other form is refused.
func TestCheckOrigin_ExactMatchOnly(t *testing.T) {
	allowed := []string{"https://keyorix.example", "https://localhost", "http://localhost:8080", "https://[::1]:8443"}
	for _, tc := range []struct {
		origin string
		ok     bool
	}{
		{"https://keyorix.example", true},
		{"https://localhost", true},
		{"https://localhosT", true},
		{"HTTPS://LOCALHOST", true},
		{"https://Keyorix.Example", true},
		{"http://localhost:8080", true},
		{"https://[::1]:8443", true},

		{"https://localhost/", false},
		{"https://localhost/path", false},
		{"https://user@localhost", false},
		{"https://user:pw@localhost", false},
		{"https://localhost?q", false},
		{"https://localhost#f", false},
		{"https://localhost.", false},
		{"https://localhost:443", false}, // a client never sends the default port
		{"https://localhost:", false},
		{"https://localhost:8443", false},
		{"http://localhost", false},
		{"http://localhost:80", false},
		{"wss://localhost", false},
		{"https://localhoſt", false},       // U+017F folds to 's' under Unicode case folding
		{"https://Keyorix.example", false}, // U+212A KELVIN SIGN folds to 'k'
		{"https://localhostİ", false},
		{"https://xn--localhst-9db", false},
		{" https://localhost", false},
		{"https://localhost ", false},
		{"https://localhost\x00", false},
		{"", false},
		{"null", false},
	} {
		err := checkOrigin(tc.origin, allowed)
		if (err == nil) != tc.ok {
			t.Errorf("checkOrigin(%q) = %v, want ok=%v", tc.origin, err, tc.ok)
		}
		if err != nil && !errors.Is(err, errOriginNotAllowed) {
			t.Errorf("checkOrigin(%q) error %v is not errOriginNotAllowed", tc.origin, err)
		}
	}
}

// TestCheckOrigin_ErrorDoesNotRepeatTheOriginRaw: the refusal is logged by the
// handlers, so it carries the length and a quoted, ASCII-only, cut form.
func TestCheckOrigin_ErrorDoesNotRepeatTheOriginRaw(t *testing.T) {
	long := "https://localhoſt/" + strings.Repeat("a", 200) + "\nforged log line"
	err := checkOrigin(long, []string{"https://localhost"})
	if err == nil {
		t.Fatal("refused origin returned nil")
	}
	msg := err.Error()
	for _, raw := range []string{"ſ", "\n", "forged log line", strings.Repeat("a", 100)} {
		if strings.Contains(msg, raw) {
			t.Errorf("error %q repeats %q from the received origin", msg, raw)
		}
	}
	if !strings.Contains(msg, fmt.Sprintf("(%d bytes: ", len(long))) || !strings.Contains(msg, "\\u017f") || !strings.HasSuffix(msg, `"...)`) {
		t.Errorf("error %q lacks the length or the quoted, cut form", msg)
	}
}

// TestNormalizeConfiguredOrigin: a configured origin is brought into the form
// a client sends; a value that cannot be an origin is refused with a reason.
func TestNormalizeConfiguredOrigin(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"https://keyorix.example.com", "https://keyorix.example.com"},
		{"https://keyorix.example.com/", "https://keyorix.example.com"},
		{"https://Keyorix.Example.COM", "https://keyorix.example.com"},
		{"HTTPS://keyorix.example.com", "https://keyorix.example.com"},
		{"https://keyorix.example.com:443", "https://keyorix.example.com"},
		{"https://keyorix.example.com:443/", "https://keyorix.example.com"},
		{"https://keyorix.example.com:8443", "https://keyorix.example.com:8443"},
		{"https://keyorix.example.com:08443", "https://keyorix.example.com:8443"},
		{"http://localhost:80", "http://localhost"},
		{"http://localhost:443", "http://localhost:443"},
		{"https://localhost:80", "https://localhost:80"},
		{"http://127.0.0.1:8080", "http://127.0.0.1:8080"},
		{"http://[::1]:8080", "http://[::1]:8080"},
		{"http://[0:0:0:0:0:0:0:1]", "http://[::1]"},
		{"https://[2001:DB8::1]:443", "https://[2001:db8::1]"},
		{"https://my_host.internal", "https://my_host.internal"},
	} {
		got, err := normalizeConfiguredOrigin(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("normalizeConfiguredOrigin(%q) = %q, %v; want %q", tc.in, got, err, tc.want)
		}
	}
	for _, in := range []string{
		"",
		"keyorix.example.com",
		"https://",
		"https:///",
		"https://keyorix.example.com/app",
		"https://keyorix.example.com//",
		"https://keyorix.example.com?x=1",
		"https://keyorix.example.com#x",
		"https://user@keyorix.example.com",
		"https://keyorix.example.com.",
		"https://keyorix..example.com",
		"https://keyorix.example.com:",
		"https://keyorix.example.com:0",
		"https://keyorix.example.com:65536",
		"https://keyorix.example.com:+443",
		"https://keyorix.example.com:44a",
		"https://keyorix.example.com:1:2",
		"https://keyoriſ.example.com",
		"https://Keyorix.example.com",
		"https://keyorix example.com",
		" https://keyorix.example.com",
		"ftp://keyorix.example.com",
		"android:apk-key-hash:abc",
		"https://[::1",
		"https://[fe80::1%25en0]",
		"https://[127.0.0.1]",
		"https://[::1]x",
		"https://[::1]:",
		`https://keyorix.example.com\x`,
	} {
		if got, err := normalizeConfiguredOrigin(in); err == nil {
			t.Errorf("normalizeConfiguredOrigin(%q) = %q, want an error", in, got)
		}
	}
}

// TestNew_NormalizesOrRefusesConfiguredOrigins: New applies the normalization
// to the configuration (an upgrade with a trailing slash or upper-case host
// keeps working) and refuses, with the value quoted, what cannot be an origin.
func TestNew_NormalizesOrRefusesConfiguredOrigins(t *testing.T) {
	rp, err := New(Config{RPID: "keyorix.example.com", RPDisplayName: "Keyorix",
		RPOrigins: []string{"https://Keyorix.Example.com/", "https://app.keyorix.example.com:443"}})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	got := rp.(*relyingParty).origins
	want := []string{"https://keyorix.example.com", "https://app.keyorix.example.com"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("origins = %q, want %q", got, want)
	}
	if lib := rp.(*relyingParty).rp.Config.RPOrigins; strings.Join(lib, ",") != strings.Join(want, ",") {
		t.Fatalf("library origins = %q, want %q", lib, want)
	}

	_, err = New(Config{RPID: "keyorix.example.com", RPDisplayName: "Keyorix", RPOrigins: []string{"https://keyorix.example.com/app"}})
	if err == nil || !strings.Contains(err.Error(), `rp_origin "https://keyorix.example.com/app" is not an origin`) || !strings.Contains(err.Error(), `"/app"`) {
		t.Fatalf("New with a path in rp_origins = %v, want a refusal naming the value and the path", err)
	}
}
