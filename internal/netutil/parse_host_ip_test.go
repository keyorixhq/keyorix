package netutil

import "testing"

func TestParseHostIP(t *testing.T) {
	for host, want := range map[string]string{
		"10.0.0.5":          "10.0.0.5",
		"fe80::1":           "fe80::1",
		"fe80::1%eth0":      "fe80::1",
		"::ffff:10.0.0.5%1": "10.0.0.5",
		"example.com":       "",
		"fe80::1%":          "",
		"10.0.0.5%eth0":     "",
		"%eth0":             "",
		"":                  "",
	} {
		ip := ParseHostIP(host)
		got := ""
		if ip != nil {
			got = ip.String()
		}
		if got != want {
			t.Errorf("ParseHostIP(%q) = %q, want %q", host, got, want)
		}
	}
}
