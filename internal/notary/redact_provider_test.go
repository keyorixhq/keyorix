package notary

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// #5310: a provider stored before #3762 can hold the TSA URL's userinfo, path
// and query; RedactProvider keeps only scheme://host and leaves labels alone.
func TestRedactProvider(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ in, want string }{
		{"rfc3161:https://tsauser:tsapass@tsa.example/x?k=tsatoken", "rfc3161:https://tsa.example"},
		{"rfc3161:https://tsa.example/tsr?key=tsatoken#frag", "rfc3161:https://tsa.example"},
		{"rfc3161:https://tsa.example", "rfc3161:https://tsa.example"}, // what Provider stores today
		{"https://tsauser:tsapass@tsa.example/x?k=tsatoken", "https://tsa.example"},
		{"rfc3161:tsauser:tsapass@tsa.example", "rfc3161:[redacted-url]"},
		{"rfc3161:https://tsauser:tsa/pass@tsa.example", "rfc3161:[redacted-url]"}, // does not parse
		{"fake", "fake"},
		{"", ""},
	} {
		require.Equal(t, c.want, RedactProvider(c.in), "in %q", c.in)
		require.Equal(t, c.want, RedactProvider(RedactProvider(c.in)), "not idempotent for %q", c.in)
	}
}
