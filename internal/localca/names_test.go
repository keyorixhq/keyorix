package localca

import (
	"crypto/x509"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestParseNames_Valid(t *testing.T) {
	cases := []struct {
		name string
		in   []string
		want []string // All(): DNS first, then IPs
		lo   bool
	}{
		{"fqdn and ip", []string{"keyorix.lab.example", "10.20.0.5"}, []string{"keyorix.lab.example", "10.20.0.5"}, false},
		{"upper case and spaces are normalised", []string{"  Keyorix.LAB.example "}, []string{"keyorix.lab.example"}, false},
		{"duplicates collapse", []string{"a.example", "A.example", "a.example"}, []string{"a.example"}, false},
		{"single label host", []string{"keyorix"}, []string{"keyorix"}, false},
		{"punycode label", []string{"xn--bcher-kva.example"}, []string{"xn--bcher-kva.example"}, false},
		{"ipv6", []string{"2001:db8::5"}, []string{"2001:db8::5"}, false},
		{"v4-mapped v6 becomes v4", []string{"::ffff:10.0.0.1"}, []string{"10.0.0.1"}, false},
		{"localhost only", []string{"localhost"}, []string{"localhost"}, true},
		{"loopback only, all three", []string{"localhost", "127.0.0.1", "::1"}, []string{"localhost", "127.0.0.1", "::1"}, true},
		{"digit-leading label", []string{"3com.example"}, []string{"3com.example"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			n, err := ParseNames(tc.in)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got := n.All(); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("All() = %v, want %v", got, tc.want)
			}
			if n.LoopbackOnly() != tc.lo {
				t.Fatalf("LoopbackOnly() = %v, want %v", n.LoopbackOnly(), tc.lo)
			}
		})
	}
}

func TestParseNames_Rejected(t *testing.T) {
	long := strings.Repeat("a", 64) + ".example"
	many := make([]string, MaxNames+1)
	for i := range many {
		many[i] = "h" + strings.Repeat("x", i) + ".example"
	}
	cases := []struct {
		name string
		in   []string
		want Problem
	}{
		{"nil list", nil, ProblemNamesEmpty},
		{"empty list", []string{}, ProblemNamesEmpty},
		{"blank entry", []string{"  "}, ProblemNameInvalid},
		{"too many", many, ProblemNamesTooMany},

		{"bare star", []string{"*"}, ProblemNameWildcard},
		{"star label", []string{"*.example.com"}, ProblemNameWildcard},
		{"star inside label", []string{"a*.example.com"}, ProblemNameWildcard},
		{"star among good names", []string{"ok.example", "*.example"}, ProblemNameWildcard},
		{"leading dot suffix", []string{".example.com"}, ProblemNameWildcard},
		{"bare dot", []string{"."}, ProblemNameWildcard},

		{"loopback name next to real name", []string{"keyorix.lab.example", "localhost"}, ProblemNameLoopbackMixed},
		{"loopback v4 next to real ip", []string{"10.0.0.1", "127.0.0.1"}, ProblemNameLoopbackMixed},
		{"loopback v6 next to real name", []string{"::1", "keyorix.lab.example"}, ProblemNameLoopbackMixed},
		{"other loopback address next to real name", []string{"127.0.0.2", "keyorix.lab.example"}, ProblemNameLoopbackMixed},

		{"trailing dot", []string{"example.com."}, ProblemNameInvalid},
		{"empty label", []string{"a..example"}, ProblemNameInvalid},
		{"label too long", []string{long}, ProblemNameInvalid},
		{"hyphen at label start", []string{"-a.example"}, ProblemNameInvalid},
		{"hyphen at label end", []string{"a-.example"}, ProblemNameInvalid},
		{"underscore", []string{"a_b.example"}, ProblemNameInvalid},
		{"non-ASCII (IDNA is rejected)", []string{"bücher.example"}, ProblemNameInvalid},
		{"space inside", []string{"a b.example"}, ProblemNameInvalid},
		{"url", []string{"https://keyorix.lab.example"}, ProblemNameInvalid},
		{"host and port", []string{"keyorix.lab.example:8080"}, ProblemNameInvalid},
		{"numeric last label", []string{"10.20.0"}, ProblemNameInvalid},
		{"numeric last label with letters first", []string{"a.1"}, ProblemNameInvalid},
		{"cidr", []string{"10.20.0.0/24"}, ProblemNameInvalid},
		{"ipv6 zone", []string{"fe80::1%eth0"}, ProblemNameInvalid},
		{"leading zeros", []string{"010.020.000.005"}, ProblemNameInvalid},
		{"unspecified v4", []string{"0.0.0.0"}, ProblemNameInvalid},
		{"unspecified v6", []string{"::"}, ProblemNameInvalid},
		{"multicast", []string{"224.0.0.1"}, ProblemNameInvalid},
		{"broadcast", []string{"255.255.255.255"}, ProblemNameInvalid},
		{"bracketed v6", []string{"[2001:db8::1]"}, ProblemNameInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseNames(tc.in)
			if !IsProblem(err, tc.want) {
				t.Fatalf("ParseNames(%q) error = %v, want problem %q", tc.in, err, tc.want)
			}
			if p, _ := ProblemOf(err); p == "" || err.Error() == "" {
				t.Fatal("an error must carry a problem code and plain words")
			}
		})
	}
}

func TestParseNames_ErrorNamesTheOffender(t *testing.T) {
	_, err := ParseNames([]string{"ok.example", "*.example.com"})
	var e *Error
	if !errors.As(err, &e) || len(e.Names) != 1 || e.Names[0] != "*.example.com" {
		t.Fatalf("error should name the offending entry, got %#v", err)
	}
}

func TestTemplates_RefuseBadNameLists(t *testing.T) {
	for _, mk := range []struct {
		name string
		fn   func([]string, time.Time, time.Duration) (*x509.Certificate, error)
	}{{"root", RootTemplate}, {"issuer", IssuerTemplate}, {"leaf", LeafTemplate}} {
		for _, bad := range []struct {
			list []string
			want Problem
		}{
			{nil, ProblemNamesEmpty},
			{[]string{"*.lab.example"}, ProblemNameWildcard},
			{[]string{"localhost", "keyorix.lab.example"}, ProblemNameLoopbackMixed},
		} {
			_, err := mk.fn(bad.list, testNow, 0)
			if !IsProblem(err, bad.want) {
				t.Errorf("%s template with %q: error = %v, want %q", mk.name, bad.list, err, bad.want)
			}
		}
	}
}
