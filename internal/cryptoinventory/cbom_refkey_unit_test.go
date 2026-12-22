package cryptoinventory

import "testing"

func TestRefKeyMatchesJSONRoundTrip(t *testing.T) {
	for _, s := range []string{"", "plain", "a\xff", "\xff\xfe", "a\xc3", "\xe2\x82", "ok€", "\xf0\x9f\x98"} {
		if got, want := refKey(s), coerce(s); got != want {
			t.Errorf("refKey(%q) = %q, JSON round trip gives %q", s, got, want)
		}
	}
}
