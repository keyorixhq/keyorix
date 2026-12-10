package dsn

import "testing"

// TestRevokeTarget_MongoSRVServiceName: srvServiceName chooses which SRV record is
// resolved, so two mongodb+srv DSNs for one host that differ only in it reach
// different server sets and must not share a revoke target.
func TestRevokeTarget_MongoSRVServiceName(t *testing.T) {
	target := func(t *testing.T, dsn string) string {
		t.Helper()
		got, ok := RevokeTarget("mongodb", dsn)
		if !ok {
			t.Fatalf("RevokeTarget(%q) not readable", dsn)
		}
		return got
	}
	const base = "mongodb+srv://u:p@cluster.example/admin"

	def := target(t, base)
	other := target(t, base+"?srvServiceName=other")
	third := target(t, base+"?srvServiceName=third")

	if def == other {
		t.Errorf("no option and srvServiceName=other share a target: %q", def)
	}
	if other == third {
		t.Errorf("srvServiceName=other and srvServiceName=third share a target: %q", other)
	}

	same := map[string][2]string{
		"explicit default equals absent":        {base + "?srvServiceName=mongodb", base},
		"key is case-insensitive":               {base + "?SRVSERVICENAME=other", base + "?srvServiceName=other"},
		"escaped key is unescaped (mid)":        {base + "?srvService%4Eame=other", base + "?srvServiceName=other"},
		"escaped key is unescaped (first)":      {base + "?%73rvServiceName=other", base + "?srvServiceName=other"},
		"other options are not part of it":      {base + "?authSource=admin&srvServiceName=other", base + "?srvServiceName=other"},
		"semicolon separates options":           {base + "?authSource=admin;srvServiceName=other", base + "?srvServiceName=other"},
		"escaped value is unescaped":            {base + "?srvServiceName=%6Fther", base + "?srvServiceName=other"},
		"service is a DNS label, case ignored":  {base + "?srvServiceName=OTHER", base + "?srvServiceName=other"},
		"unrelated option leaves default alone": {base + "?retryWrites=true", base},
	}
	for name, pair := range same {
		if a, b := target(t, pair[0]), target(t, pair[1]); a != b {
			t.Errorf("%s: targets differ:\n  %q\n  %q", name, a, b)
		}
	}

	// The driver unescapes option keys, so an escaped srvServiceName key must not
	// fall back to the default service.
	for _, dsn := range []string{base + "?srvService%4Eame=other", base + "?%73rvServiceName=other"} {
		if target(t, dsn) == def {
			t.Errorf("%q shares the default-service target", dsn)
		}
	}

	// The driver lower-cases the key with strings.ToLower, it does not Unicode
	// case-fold it: a key spelled with U+017F (long s) is an unknown option there
	// and the default service is resolved, so it must share the default target.
	for _, dsn := range []string{base + "?\u017frvServiceName=other", base + "?%C5%BFrvServiceName=other"} {
		got := target(t, dsn)
		if got != def {
			t.Errorf("%q: target %q, want the default-service target %q", dsn, got, def)
		}
		if got == other {
			t.Errorf("%q shares the srvServiceName=other target", dsn)
		}
	}

	// A repeated option keeps every value, so it never collapses onto a single one.
	if target(t, base+"?srvServiceName=a&srvServiceName=b") == target(t, base+"?srvServiceName=b") {
		t.Error("a repeated srvServiceName collapsed onto its last value")
	}

	// Fail closed: an option that cannot be read makes the target unreadable.
	for _, dsn := range []string{
		base + "?srvServiceName=%zz",
		base + "?srvServiceName=",
		base + "?srvService%zzName=x",
	} {
		if got, ok := RevokeTarget("mongodb", dsn); ok {
			t.Errorf("RevokeTarget(%q) = %q, want unreadable", dsn, got)
		}
	}

	// Plain mongodb:// targets are unchanged by this option's handling.
	if got, ok := RevokeTarget("mongodb", "mongodb://u:p@h.example:27017/admin"); !ok || got == "" {
		t.Errorf("plain mongodb DSN not readable: %q %v", got, ok)
	}
}
