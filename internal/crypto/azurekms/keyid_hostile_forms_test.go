package azurekms

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// S16 (docs/security/egress-inventory.md): kms_key_id -> parseKeyID -> validateKeyVaultHost.
// The host the bearer token is sent to is the host of the vault origin parseKeyID builds, so
// the oracle is stated on that origin: whatever the validator accepts must, when the origin
// is parsed again the way the SDK client parses it, have an Azure Key Vault suffix host, no
// userinfo, and nothing a second parser could read differently.
//
// Does NOT verify: DNS (see the dial table below and FuzzAzureKMSResolverRebinding), or that
// a real *.vault.azure.net name is owned by the operator.
type keyIDCase struct {
	name, keyID string
	want        string // "accept", "refuse" or "" (either, but an accepted one must pass the safety oracle)
}

var keyIDCases = []keyIDCase{

	{"public", "https://myvault.vault.azure.net/keys/k", "accept"},
	{"versioned", "https://myvault.vault.azure.net/keys/k/0123456789abcdef", "accept"},
	{"mixed-case scheme", "HtTpS://myvault.vault.azure.net/keys/k", "accept"},
	{"mixed-case host", "https://MyVault.Vault.Azure.NET/keys/k", "accept"},
	{"explicit port", "https://myvault.vault.azure.net:443/keys/k", "accept"},

	{"userinfo is the suffix host", "https://myvault.vault.azure.net@evil.test/keys/k", "refuse"},
	{"userinfo user:pass is the suffix host", "https://myvault.vault.azure.net:pw@evil.test/keys/k", "refuse"},
	{"userinfo hides evil host before real", "https://evil.test@myvault.vault.azure.net/keys/k", "accept"},
	{"fragment fakes the suffix", "https://evil.test#.vault.azure.net/keys/k", "refuse"},
	{"query fakes the suffix", "https://evil.test?.vault.azure.net/keys/k", "refuse"},
	{"backslash fakes the suffix", "https://evil.test\\.vault.azure.net/keys/k", "refuse"},
	{"backslash userinfo", "https://myvault.vault.azure.net\\@evil.test/keys/k", "refuse"},
	{"percent-encoded slash in host", "https://evil.test%2f.vault.azure.net/keys/k", "refuse"},
	{"suffix as a label of a hostile domain", "https://myvault.vault.azure.net.evil.test/keys/k", "refuse"},
	{"suffix without a vault label", "https://vault.azure.net/keys/k", "refuse"},
	{"plain http", "http://myvault.vault.azure.net/keys/k", "refuse"},
	{"plain http, mixed-case scheme", "HTTP://myvault.vault.azure.net/keys/k", "refuse"},
	{"decimal loopback", "https://2130706433/keys/k", "refuse"},
	{"hex loopback", "https://0x7f000001/keys/k", "refuse"},
	{"octal loopback", "https://0177.0.0.1/keys/k", "refuse"},
	{"short loopback", "https://127.1/keys/k", "refuse"},
	{"loopback literal", "https://127.0.0.1/keys/k", "refuse"},
	{"IMDS literal", "https://169.254.169.254/keys/k", "refuse"},
	{"IPv4-mapped loopback", "https://[::ffff:7f00:1]/keys/k", "refuse"},
	{"IPv6 loopback", "https://[::1]/keys/k", "refuse"},
	{"localhost", "https://localhost/keys/k", "refuse"},
	{"scheme-relative", "//myvault.vault.azure.net/keys/k", "refuse"},
	{"trailing dot (a rooted FQDN; fail-closed or safe, either is fine)", "https://myvault.vault.azure.net./keys/k", ""},
	{"trailing dot on a hostile name", "https://evil.test./keys/k", "refuse"},
	{"empty host label dots", "https://.vault.azure.net/keys/k", ""},
}

// realValidate is the production path: parseKeyID, then validateKeyVaultHost on its origin.
func realValidate(keyID string) (string, error) {
	vaultURL, _, _, err := parseKeyID(keyID)
	if err == nil {
		err = validateKeyVaultHost(vaultURL)
	}
	return vaultURL, err
}

// judgeKeyID returns "" when validate's verdict on c is acceptable, else the defect.
func judgeKeyID(c keyIDCase, validate func(string) (string, error)) string {
	vaultURL, err := validate(c.keyID)
	switch c.want {
	case "accept":
		if err != nil {
			return "OVER-BLOCK: " + c.keyID + " refused: " + err.Error()
		}
	case "refuse":
		if err == nil {
			return "ACCEPTED: " + c.keyID + " accepted, vault origin " + vaultURL
		}
	}
	if err != nil {
		return ""
	}
	u, perr := url.Parse(vaultURL)
	if perr != nil {
		return "accepted origin " + vaultURL + " does not re-parse: " + perr.Error()
	}
	host := strings.ToLower(u.Hostname())
	ok := false
	for _, s := range azureKeyVaultHostSuffixes {
		ok = ok || strings.HasSuffix(host, s)
	}
	if !ok || u.User != nil || u.Scheme != "https" || strings.ContainsAny(vaultURL, `\#?@ `) {
		return "accepted origin " + vaultURL + " is unsafe (host " + host + ")"
	}
	return ""
}

func TestKeyID_HostileForms(t *testing.T) {
	for _, c := range keyIDCases {
		t.Run(c.name, func(t *testing.T) {
			if msg := judgeKeyID(c, realValidate); msg != "" {
				t.Fatal(msg)
			}
		})
	}
}

// Red proof: the same table turns red on validators with the classic defects, so the green
// run above is not vacuous.
func TestKeyID_HostileForms_RedOnPlantedValidators(t *testing.T) {
	origin := func(keyID string) string {
		if i := strings.Index(keyID, "//"); i >= 0 {
			keyID = keyID[i+2:]
		}
		host, _, _ := strings.Cut(keyID, "/")
		return "https://" + host
	}
	plants := map[string]func(string) (string, error){
		"substring on raw text": func(k string) (string, error) {
			if strings.Contains(k, ".vault.azure.net") {
				return origin(k), nil
			}
			return "", errNo
		},
		"suffix on the text before the first slash (userinfo confusion)": func(k string) (string, error) {
			if strings.HasSuffix(strings.Split(origin(k), "?")[0], ".vault.azure.net") || strings.Contains(origin(k), ".vault.azure.net@") {
				return origin(k), nil
			}
			return "", errNo
		},
		"accept everything": func(k string) (string, error) { return origin(k), nil },
		"refuse everything": func(string) (string, error) { return "", errNo },
	}
	for name, v := range plants {
		red := false
		for _, c := range keyIDCases {
			if judgeKeyID(c, v) != "" {
				red = true
			}
		}
		if !red {
			t.Errorf("planted defect %q left the table green", name)
		}
	}
}

var errNo = errors.New("refused")

// The dial guard must judge what a name RESOLVES to, in every encoding the resolver can hand
// back. A resolver answer that spells a refused address in IPv6 clothes is the classic
// forms; the answers here are all refused by the private tier, plus one public control.
// The context is cancelled, so no socket is opened: a permitted address ends in a
// context error, a refused one in the guard's own "disallowed address" error.
func TestAzureKMSTransport_ResolvedAnswerEncodings(t *testing.T) {
	orig := azureKMSResolve
	defer func() { azureKMSResolve = orig }()
	tr, ok := azureKMSTransport.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport is %T", azureKMSTransport.Transport)
	}
	for _, c := range []struct {
		name   string
		answer []string
		refuse bool
	}{
		{"loopback", []string{"127.0.0.1"}, true},
		{"loopback 127.1.2.3", []string{"127.1.2.3"}, true},
		{"IPv6 loopback", []string{"::1"}, true},
		{"IPv4-mapped loopback", []string{"::ffff:127.0.0.1"}, true},
		{"IPv4-mapped IMDS", []string{"::ffff:169.254.169.254"}, true},
		{"IPv4-mapped RFC1918", []string{"::ffff:10.1.2.3"}, true},
		{"IPv4-compatible IMDS", []string{"::a9fe:a9fe"}, true},
		{"NAT64 IMDS", []string{"64:ff9b::a9fe:a9fe"}, true},
		{"unspecified v4", []string{"0.0.0.0"}, true},
		{"unspecified v6", []string{"::"}, true},
		{"CGNAT", []string{"100.64.0.1"}, true},
		{"ULA", []string{"fd00::1"}, true},
		{"public then loopback", []string{"203.0.113.9", "127.0.0.1"}, true},
		{"loopback then public", []string{"127.0.0.1", "203.0.113.9"}, true},
		{"public control", []string{"203.0.113.9"}, false},
		{"public via NAT64 control", []string{"64:ff9b::cb00:7109"}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			azureKMSResolve = func(context.Context, string) ([]net.IPAddr, error) {
				var out []net.IPAddr
				for _, s := range c.answer {
					out = append(out, net.IPAddr{IP: net.ParseIP(s)})
				}
				return out, nil
			}
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			conn, err := tr.DialContext(ctx, "tcp", "myvault.vault.azure.net:443")
			if conn != nil {
				_ = conn.Close()
				t.Fatalf("connected despite a cancelled context")
			}
			refused := err != nil && strings.Contains(err.Error(), "disallowed address")
			if refused != c.refuse {
				t.Fatalf("answer %v: refused=%v want %v (err=%v)", c.answer, refused, c.refuse, err)
			}
		})
	}
}
