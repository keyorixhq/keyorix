package healthscan

import (
	"reflect"
	"testing"
)

func TestParsePolicyHCL_Comments(t *testing.T) {
	raw := "# path \"a\" { capabilities = [\"read\"] }\n" +
		"// path \"b\" { capabilities = [\"read\"] }\n" +
		"/* path \"c\" {\n capabilities = [\"read\"] } */\n" +
		"path \"d\" { capabilities = [\"read\"] } # trailing \"quoted\" } text\n" +
		"path \"e#f\" { capabilities = [\"list\"] }\n"
	got := ParsePolicyHCL(raw)
	want := []PolicyPathBlock{{Path: "d", Capabilities: []string{"read"}}, {Path: "e#f", Capabilities: []string{"list"}}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestParsePolicyHCL_NestedBracesAndConstraints(t *testing.T) {
	cases := []struct {
		name, raw   string
		wantCaps    []string
		constrained bool
	}{
		{"caps-after-nested-map", `path "p" { allowed_parameters = { "x" = [] } capabilities = ["create"] }`, []string{"create"}, true},
		{"caps-before-nested-map", `path "p" { capabilities = ["create"] allowed_parameters = { "x" = ["}"] } }`, []string{"create"}, true},
		{"required-parameters-list", `path "p" { capabilities = ["update"] required_parameters = ["a"] }`, []string{"update"}, true},
		{"wrapping-ttl", `path "p" { capabilities = ["read"] max_wrapping_ttl = "5m" }`, []string{"read"}, true},
		{"unconstrained", `path "p" { capabilities = ["read"] }`, []string{"read"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ParsePolicyHCL(tc.raw)
			if len(got) != 1 || !reflect.DeepEqual(got[0].Capabilities, tc.wantCaps) || got[0].Constrained != tc.constrained {
				t.Fatalf("got %+v, want caps %v constrained %v", got, tc.wantCaps, tc.constrained)
			}
		})
	}
}

func TestParsePolicyHCL_LegacyPolicyShorthand(t *testing.T) {
	for shorthand, want := range map[string][]string{"deny": {"deny"}, "sudo": {"sudo"}, "read": nil, "write": nil} {
		got := ParsePolicyHCL(`path "p" { policy = "` + shorthand + `" }`)
		if len(got) != 1 || !reflect.DeepEqual(got[0].Capabilities, want) {
			t.Fatalf("policy = %q: got %+v, want capabilities %v", shorthand, got, want)
		}
	}
}

// Vault applies the legacy shorthand after the capability list ("deny" replaces it, "sudo" adds
// to it) and ignores every other capability of a stanza that lists deny. Keys inside a nested
// map are parameter names, never the stanza's own capabilities or policy.
func TestParsePolicyHCL_DenyAndShorthandNextToCapabilities(t *testing.T) {
	cases := []struct {
		name, raw string
		want      []string
	}{
		{"policy-deny-after-capabilities", "path \"p\" {\n capabilities = [\"read\"]\n policy = \"deny\"\n}", []string{"deny"}},
		{"policy-deny-before-capabilities", "path \"p\" {\n policy = \"deny\"\n capabilities = [\"read\", \"list\"]\n}", []string{"deny"}},
		{"policy-sudo-adds-sudo", "path \"p\" {\n capabilities = [\"read\"]\n policy = \"sudo\"\n}", []string{"read", "sudo"}},
		{"deny-and-sudo", `path "p" { capabilities = ["sudo", "deny"] }`, []string{"deny"}},
		{"read-and-deny", `path "p" { capabilities = ["read", "deny"] }`, []string{"deny"}},
		{"nested-capabilities-key-before-the-real-one", "path \"p\" {\n allowed_parameters = { capabilities = [\"read\"] }\n capabilities = [\"deny\"]\n}", []string{"deny"}},
		{"nested-policy-key-is-not-the-shorthand", "path \"p\" {\n capabilities = [\"read\"]\n allowed_parameters = { policy = \"deny\" }\n}", []string{"read"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ParsePolicyHCL(tc.raw)
			if len(got) != 1 || !reflect.DeepEqual(got[0].Capabilities, tc.want) {
				t.Fatalf("got %+v, want capabilities %v", got, tc.want)
			}
		})
	}
}

func TestParsePolicyHCL_UnterminatedStanzaEndsTheScan(t *testing.T) {
	got := ParsePolicyHCL(`path "a" { capabilities = ["read"] } path "b" { capabilities = ["read"]`)
	if len(got) != 1 || got[0].Path != "a" {
		t.Fatalf("got %+v, want only the terminated stanza", got)
	}
}
