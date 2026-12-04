package rules

import "testing"

// NormalizeIPv4MappedCIDR: a mapped entry with a prefix of 32 or less becomes the IPv4
// network, 33 to 95 is refused, 96 and above (and every non-mapped entry) is kept as
// written; an unparsable entry is an error (MUTANT-FLOORS-DEC-1).
func TestNormalizeIPv4MappedCIDR(t *testing.T) {
	for _, tc := range []struct {
		in, want string
		wantErr  bool
	}{
		{in: "::ffff:1.2.3.4/32", want: "1.2.3.4/32"},
		{in: "::ffff:10.9.9.9/8", want: "10.0.0.0/8"},
		{in: "::ffff:1.2.3.4/0", want: "0.0.0.0/0"},
		{in: "::ffff:1.2.3.4/33", wantErr: true},
		{in: "::ffff:1.2.3.4/95", wantErr: true},
		{in: "::ffff:1.2.3.4/96", want: "::ffff:1.2.3.4/96"},
		{in: "::ffff:1.2.3.4/97", want: "::ffff:1.2.3.4/97"},
		{in: "  ::ffff:1.2.3.4/128  ", want: "::ffff:1.2.3.4/128"},
		{in: "10.0.0.1/32", want: "10.0.0.1/32"},
		{in: "2001:db8::/32", want: "2001:db8::/32"},
		{in: "not-a-cidr", wantErr: true},
		{in: "", wantErr: true},
		{in: "1.2.3.4", wantErr: true},
	} {
		got, err := NormalizeIPv4MappedCIDR(tc.in)
		if (err != nil) != tc.wantErr {
			t.Errorf("%q: err = %v, wantErr %v", tc.in, err, tc.wantErr)
			continue
		}
		if err == nil && got != tc.want {
			t.Errorf("%q: got %q, want %q", tc.in, got, tc.want)
		}
	}
}
