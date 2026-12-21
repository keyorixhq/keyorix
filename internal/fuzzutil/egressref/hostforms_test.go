package egressref_test

import (
	"errors"
	"net"
	"net/url"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/egressref"
)

// goodValidator is the shape every real site uses: parse, then judge the parsed Hostname.
func goodValidator(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return errors.New("invalid")
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		h := u.Hostname()
		if h == "localhost" {
			return nil
		}
		if ip := net.ParseIP(h); ip != nil && ip.IsLoopback() {
			return nil
		}
	}
	return errors.New("refused")
}

// TestCheckHTTPSOrLoopbackHTTP_RedProof: the corpus oracle is green on the correct validator
// and red on each planted defect, each for its own reason. A guard nobody has watched fail
// is not a guard.
func TestCheckHTTPSOrLoopbackHTTP_RedProof(t *testing.T) {
	if r := (&recorder{}); func() bool { egressref.CheckHTTPSOrLoopbackHTTP(r, "good", goodValidator); return r.red() }() {
		t.Fatalf("correct validator turned the oracle red: %v", r.failures)
	}
	plants := map[string]func(string) error{
		"accept everything": func(string) error { return nil },
		"refuse everything": func(string) error { return errors.New("no") },
		"prefix check on the raw text": func(raw string) error {
			if strings.HasPrefix(raw, "https://") || strings.HasPrefix(raw, "http://localhost") || strings.HasPrefix(raw, "http://127.") {
				return nil
			}
			return errors.New("refused")
		},
		"substring check on the raw text": func(raw string) error {
			if strings.HasPrefix(raw, "https://") || strings.Contains(raw, "127.0.0.1") || strings.Contains(raw, "localhost") {
				return nil
			}
			return errors.New("refused")
		},
		"case-sensitive scheme (lets HTTP:// ... through as 'not http')": func(raw string) error {
			if strings.HasPrefix(raw, "http://") && !strings.Contains(raw, "localhost") {
				return errors.New("refused")
			}
			return nil
		},
		"user-visible host: text before the first slash": func(raw string) error {
			rest := raw[strings.Index(raw, "//")+2:]
			host, _, _ := strings.Cut(rest, "/")
			if strings.HasPrefix(raw, "https://") || strings.HasPrefix(host, "localhost") || strings.HasPrefix(host, "127.0.0.1") {
				return nil
			}
			return errors.New("refused")
		},
	}
	for name, v := range plants {
		t.Run(name, func(t *testing.T) {
			r := &recorder{}
			func() {
				defer func() { _ = recover() }() // a planted validator may panic on an odd input; that is red enough
				egressref.CheckHTTPSOrLoopbackHTTP(r, name, v)
			}()
			if !r.red() {
				t.Fatalf("planted defect %q left the oracle green", name)
			}
		})
	}
}
