package admin

// init_certificates.go -- ADR-126 section 2.2 / PR-7: how `admin init` chooses the
// server's certificate source and names, writes the server.certificates block,
// and seeds the passkey identity and the CORS origins from the names.
//
// The choice comes from, in order: flags (--certificates ...) or the question on a
// terminal. With neither, init picks private-ca for localhost with the loopback
// bind (ADR-126 section 2.2, decision 4; the verifier matrix of section 3 ran
// first). The legacy self-signed certificate is only written when asked for:
// --certificates self-signed, or --tls-dns-name alone (it names that certificate).
// Nothing is guessed: names are asked for, the machine's own names are only
// offered, an empty or unparsable answer is an error, and input that ends before
// an answer writes nothing.

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"golang.org/x/term"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/localca"
	"github.com/keyorixhq/keyorix/internal/servercert"
	"github.com/keyorixhq/keyorix/internal/tlsreload"
	"github.com/keyorixhq/keyorix/internal/version"
)

// initHTTPPort is the HTTP listener port of the config template; the seeded
// origins carry it. TestTemplateAnchorsForCertificateRendering holds it to the template.
const initHTTPPort = "8080"

// networkBind is server.http.host when the names are reachable from the network.
const networkBind = "0.0.0.0"

// certModeSelfSigned is the --certificates value that keeps the legacy secure
// baseline: the self-signed certs/server.crt and no server.certificates block
// (ADR-126 2.8: what an existing config without the block keeps doing). It is not
// a server.certificates source.
const certModeSelfSigned = "self-signed"

// certFlags are the `admin init` options that choose the certificate source.
type certFlags struct {
	mode       string
	names      []string
	rootKey    string
	exportPath string
	passFile   string
	proxies    []string
	byoCert    string
	byoKey     string
	byoCA      string
	// acme (ADR-126 PR-11)
	acmeEmail     string
	acmeDirectory string
}

// firstSet names the first option that is set, or "" when none is.
func (f certFlags) firstSet() string {
	switch {
	case f.mode != "":
		return "--certificates"
	case len(f.names) > 0:
		return "--name"
	case f.rootKey != "":
		return "--root-key"
	case f.exportPath != "":
		return "--root-key-export-path"
	case f.passFile != "":
		return "--root-key-passphrase-file"
	case len(f.proxies) > 0:
		return "--trusted-proxy"
	case f.byoCert != "":
		return "--byo-cert-file"
	case f.byoKey != "":
		return "--byo-key-file"
	case f.byoCA != "":
		return "--byo-ca-bundle-file"
	case f.acmeEmail != "":
		return "--acme-email"
	case f.acmeDirectory != "":
		return "--acme-directory-url"
	}
	return ""
}

// certChoice is the decided certificate source, ready to be written.
type certChoice struct {
	Mode           string
	Names          []string // canonical (lower case, DNS names first); empty for proxy
	Bind           string   // "" keeps the loopback default
	RootKey        string
	ExportPath     string
	PassphraseFile string
	TrustedProxies []string
	BYO            config.BYOCertConfig
	ACME           config.ACMECertConfig
}

// acmeHTTPPort is server.http.port for source acme: the public HTTPS port, on
// which the CA validates TLS-ALPN-01 (ADR-126 2.6).
const acmeHTTPPort = "443"

// initAirgap reports the air-gapped build; a variable so a test can stand in
// for it.
var initAirgap = config.IsAirgapProfile

var errACMEAirgap = errors.New("option 3 (a public domain, acme) is not in the air-gapped build: it would need a public ACME CA on the internet. " +
	"For an internal ACME CA use --certificates acme --acme-directory-url <its directory>; otherwise choose private-ca or byo")

// choiceFromFlags turns the flags into a choice: nil, nil when no certificate flag
// is set (the caller asks, or takes the default).
func choiceFromFlags(f certFlags) (*certChoice, error) {
	if first := f.firstSet(); first == "" {
		return nil, nil
	} else if f.mode == "" {
		return nil, fmt.Errorf("%s needs --certificates <mode>: say how clients reach this server (private-ca, acme, byo or proxy), and init will not guess it", first)
	}
	foreign := func(opt, only string) error {
		return fmt.Errorf("%s applies only to --certificates %s, not to %s", opt, only, f.mode)
	}
	if f.mode != config.CertSourceACME && (f.acmeEmail != "" || f.acmeDirectory != "") {
		return nil, foreign("--acme-*", config.CertSourceACME)
	}
	switch f.mode {
	case config.CertSourceACME:
		for opt, set := range map[string]bool{"--root-key": f.rootKey != "", "--root-key-export-path": f.exportPath != "", "--root-key-passphrase-file": f.passFile != ""} {
			if set {
				return nil, foreign(opt, config.CertSourcePrivateCA)
			}
		}
		if len(f.proxies) > 0 {
			return nil, foreign("--trusted-proxy", config.CertSourceProxy)
		}
		if f.byoCert != "" || f.byoKey != "" || f.byoCA != "" {
			return nil, foreign("--byo-*", config.CertSourceBYO)
		}
		return acmeChoice(f)
	case config.CertSourcePrivateCA:
		if len(f.proxies) > 0 {
			return nil, foreign("--trusted-proxy", config.CertSourceProxy)
		}
		if f.byoCert != "" || f.byoKey != "" || f.byoCA != "" {
			return nil, foreign("--byo-*", config.CertSourceBYO)
		}
		return privateCAChoice(f)
	case config.CertSourceBYO:
		for opt, set := range map[string]bool{"--root-key": f.rootKey != "", "--root-key-export-path": f.exportPath != "", "--root-key-passphrase-file": f.passFile != ""} {
			if set {
				return nil, foreign(opt, config.CertSourcePrivateCA)
			}
		}
		if len(f.proxies) > 0 {
			return nil, foreign("--trusted-proxy", config.CertSourceProxy)
		}
		return byoChoice(f)
	case config.CertSourceProxy:
		if len(f.names) > 0 {
			return nil, fmt.Errorf("--name is not used with --certificates proxy: the names and origins clients use are the proxy's, which init cannot know; set server.http.allowed_origins (and webauthn.rp_id) to them in the config")
		}
		for opt, set := range map[string]bool{"--root-key": f.rootKey != "", "--root-key-export-path": f.exportPath != "", "--root-key-passphrase-file": f.passFile != ""} {
			if set {
				return nil, foreign(opt, config.CertSourcePrivateCA)
			}
		}
		if f.byoCert != "" || f.byoKey != "" || f.byoCA != "" {
			return nil, foreign("--byo-*", config.CertSourceBYO)
		}
		return proxyChoice(f)
	}
	return nil, fmt.Errorf("--certificates must be one of private-ca, acme, byo, proxy, self-signed (got %q)", f.mode)
}

// acmeChoice: a public domain (ADR-126 2.2 option 3). The names must be DNS
// names an ACME CA can validate; the server listens on 0.0.0.0:443, where the
// CA validates TLS-ALPN-01. The checks are the server's own (CheckACMEChoice).
func acmeChoice(f certFlags) (*certChoice, error) {
	if len(f.names) == 0 {
		return nil, fmt.Errorf("--certificates acme needs --name with the public domain name clients type (for example --name demo.keyorix.com)")
	}
	a := config.ACMECertConfig{Email: strings.TrimSpace(f.acmeEmail), DirectoryURL: strings.TrimSpace(f.acmeDirectory)}
	names, _, err := parsedNames(f.names)
	if err != nil {
		return nil, err
	}
	if err := config.CheckACMEChoice(names, a, initAirgap()); err != nil {
		return nil, err
	}
	return &certChoice{Mode: config.CertSourceACME, Names: names, ACME: a, Bind: networkBind}, nil
}

func parsedNames(raw []string) ([]string, bool, error) {
	n, err := localca.ParseNames(raw)
	if err != nil {
		return nil, false, fmt.Errorf("--name: %w", err)
	}
	return n.All(), !n.LoopbackOnly(), nil
}

func privateCAChoice(f certFlags) (*certChoice, error) {
	raw := f.names
	if len(raw) == 0 {
		raw = []string{"localhost"}
	}
	names, network, err := parsedNames(raw)
	if err != nil {
		return nil, err
	}
	c := &certChoice{Mode: config.CertSourcePrivateCA, Names: names, RootKey: f.rootKey, ExportPath: f.exportPath, PassphraseFile: f.passFile}
	switch c.RootKey {
	case "":
		c.RootKey = config.CertRootKeyExport
	case config.CertRootKeyExport:
	case config.CertRootKeyDiscard:
		if f.exportPath != "" || f.passFile != "" {
			return nil, fmt.Errorf("--root-key discard destroys the root key, so --root-key-export-path and --root-key-passphrase-file would be ignored: remove them, or use --root-key export")
		}
	default:
		return nil, fmt.Errorf("--root-key must be export (the default: the root key is written once to an encrypted file you keep offline) or discard (destroyed; replacing the issuer later means a new root)")
	}
	if c.ExportPath != "" && !filepath.IsAbs(c.ExportPath) {
		return nil, fmt.Errorf("--root-key-export-path must be an absolute path on the removable media, got %q", c.ExportPath)
	}
	if c.PassphraseFile != "" && !filepath.IsAbs(c.PassphraseFile) {
		return nil, fmt.Errorf("--root-key-passphrase-file must be an absolute path (the server reads it at its first start, from wherever it runs), got %q", c.PassphraseFile)
	}
	if network {
		c.Bind = networkBind
	}
	return c, nil
}

func proxyChoice(f certFlags) (*certChoice, error) {
	if _, err := config.ProxyPeerPrefixes(f.proxies); err != nil {
		return nil, err
	}
	// The proxy reaches the cleartext listener over the network; the peer filter
	// (ADR-126 2.7) limits who it answers.
	return &certChoice{Mode: config.CertSourceProxy, TrustedProxies: f.proxies, Bind: networkBind}, nil
}

func byoChoice(f certFlags) (*certChoice, error) {
	if f.byoCert == "" || f.byoKey == "" {
		return nil, fmt.Errorf("--certificates byo needs --byo-cert-file and --byo-key-file: the certificate chain file and its private key file")
	}
	if len(f.names) == 0 {
		return nil, fmt.Errorf("--certificates byo needs --name for every name and address clients type: the certificate is checked against them now")
	}
	names, network, err := parsedNames(f.names)
	if err != nil {
		return nil, err
	}
	c := &certChoice{Mode: config.CertSourceBYO, Names: names, BYO: config.BYOCertConfig{CertFile: f.byoCert, KeyFile: f.byoKey, CABundleFile: f.byoCA}}
	if network {
		c.Bind = networkBind
	}
	return c, nil
}

// check validates what init can validate now. For byo that is the whole ADR-126 2.5
// judgement of the pair, so a certificate the server would refuse is refused here.
func (c *certChoice) check() error {
	if c.Mode != config.CertSourceBYO {
		return nil
	}
	certs := config.CertificatesConfig{Source: config.CertSourceBYO, Names: c.Names, BYO: c.BYO}
	v, err := servercert.NewBYOValidator(certs, version.BuildDate)
	if err != nil {
		return err
	}
	pair, err := tlsreload.LoadPair(c.BYO.CertFile, c.BYO.KeyFile)
	if err != nil {
		return fmt.Errorf("the byo certificate and key cannot be used: %w", err)
	}
	if err := v.Check(pair).Err(); err != nil {
		return fmt.Errorf("the byo certificate would not be served: %w", err)
	}
	return nil
}

// resolveCertChoice decides the certificate choice of one `admin init` run, before
// anything is written. It returns nil when init writes no certificates block (--dev,
// an existing config that init never changes, or the legacy self-signed certificate
// asked for with --certificates self-signed or --tls-dns-name); defaulted is true
// only for the default, private-ca for localhost, taken because neither a flag nor
// a terminal chose. interactive is true on a terminal.
func resolveCertChoice(f certFlags, tlsDNSNames []string, dev, keepingConfig, interactive bool, in io.Reader, out io.Writer) (choice *certChoice, defaulted bool, err error) {
	flagged := f.firstSet() != ""
	switch {
	case dev:
		if flagged {
			return nil, false, fmt.Errorf("%s cannot be combined with --dev: the dev config has no TLS, and a LAN demo needs --certificates private-ca instead", f.firstSet())
		}
		return nil, false, nil
	case keepingConfig:
		if flagged {
			return nil, false, fmt.Errorf("%s applies only to a config init writes, and init never changes an existing config: init in a fresh directory, or edit server.certificates in it yourself", f.firstSet())
		}
		return nil, false, nil
	}
	if f.mode == certModeSelfSigned {
		// Asked for by name: the legacy secure baseline. Its only option is
		// --tls-dns-name; the ADR-126 options describe the other sources.
		if other := (certFlags{names: f.names, rootKey: f.rootKey, exportPath: f.exportPath, passFile: f.passFile, proxies: f.proxies,
			byoCert: f.byoCert, byoKey: f.byoKey, byoCA: f.byoCA, acmeEmail: f.acmeEmail, acmeDirectory: f.acmeDirectory}).firstSet(); other != "" {
			return nil, false, fmt.Errorf("%s does not apply to --certificates self-signed: its names come from --tls-dns-name", other)
		}
		return nil, false, nil
	}
	if len(tlsDNSNames) > 0 && flagged {
		return nil, false, fmt.Errorf("--tls-dns-name names the legacy self-signed certificate, which init writes only with --certificates self-signed: use --name <name> instead")
	}
	if len(tlsDNSNames) > 0 {
		// --tls-dns-name alone names the legacy self-signed certificate, so it asks for
		// it (no question, even on a terminal).
		return nil, false, nil
	}
	if choice, err = choiceFromFlags(f); err != nil {
		return nil, false, err
	}
	switch {
	case choice != nil:
		return choice, false, choice.check()
	case interactive:
		choice, err = askCertChoice(bufio.NewReader(in), out, machineNames())
		return choice, false, err
	}
	// No flag and no terminal: private-ca for localhost with the loopback bind
	// (ADR-126 2.2, decision 4), the same reach as the template's 127.0.0.1 bind.
	// root_key is export, so the server refuses its first start until it has a
	// passphrase and an export path, or root_key: discard (the notes say so).
	choice, err = choiceFromFlags(certFlags{mode: config.CertSourcePrivateCA})
	if err != nil {
		return nil, false, err
	}
	return choice, true, choice.check()
}

// defaultChoiceNote is what init prints after it wrote the config of the default
// (no flag, no terminal): how to add names, or ask for another source.
const defaultChoiceNote = "  Chosen because neither --certificates nor a terminal chose (ADR-126): localhost only, loopback bind. To add the names clients type, run init in a fresh directory with --certificates private-ca --name <dns-or-ip> (repeatable); for acme, byo or proxy see `keyorix-server admin init --help`; --certificates self-signed writes the self-signed certs/server.crt of earlier releases."

// selfSignedNote is what init prints after it wrote the legacy config, asked for
// with --certificates self-signed or --tls-dns-name.
const selfSignedNote = "Certificates: self-signed certs/server.crt (asked for with --certificates self-signed or --tls-dns-name). Nothing renews it; each client trusts this file, and again after it is replaced. `keyorix-server admin tls migrate --to private-ca` moves to a CA trusted once."

// ---- the question ----

// certQuestion is the ADR-126 2.2 question; %s is option 3's answer, which
// the air-gapped build does not offer.
const certQuestion = `How will clients reach this server?
  1) Only from this machine                         -> private-ca, names: localhost
  2) On a LAN or air-gapped network (name or IP)    -> private-ca, you give the names
  3) From the internet at a public domain           -> %s
  4) Through a load balancer or proxy that does TLS -> proxy, you give the proxy addresses
  5) With a certificate from my organisation's CA   -> byo, you give the files (checked now)
`

const maxAnswerTries = 3

// splitList splits "a, b  c" into its parts.
func splitList(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || unicode.IsSpace(r) })
}

// ask prints prompt, reads one line and returns it trimmed. Input that ends before
// an answer is an error: init writes nothing rather than choose for the user.
func ask(in *bufio.Reader, out io.Writer, prompt string) (string, error) {
	_, _ = fmt.Fprint(out, prompt)
	line, err := in.ReadString('\n')
	if err != nil && line == "" {
		_, _ = fmt.Fprintln(out)
		return "", fmt.Errorf("no answer was given (the input ended), so nothing was written: run init again, or choose with --certificates <mode> --name <name>")
	}
	return strings.TrimSpace(line), nil
}

// askValid asks until accept returns nil, at most maxAnswerTries times, and then
// returns the last problem.
func askValid(in *bufio.Reader, out io.Writer, prompt string, accept func(string) error) (string, error) {
	var last error
	for range maxAnswerTries {
		a, err := ask(in, out, prompt)
		if err != nil {
			return "", err
		}
		if last = accept(a); last == nil {
			return a, nil
		}
		_, _ = fmt.Fprintf(out, "  %v\n", last)
	}
	return "", last
}

// askCertChoice runs the ADR-126 2.2 question. suggested are the machine's own
// names and addresses: shown for option 2, never applied. The legacy self-signed
// certificate is not an answer: it is asked for with --certificates self-signed.
func askCertChoice(in *bufio.Reader, out io.Writer, suggested []string) (*certChoice, error) {
	option3 := "acme (Let's Encrypt), you give the domain and an e-mail"
	if initAirgap() {
		option3 = "not in the air-gapped build"
	}
	_, _ = fmt.Fprintf(out, certQuestion, option3)
	var pick string
	_, err := askValid(in, out, "Choose 1 to 5: ", func(a string) error {
		if len(a) != 1 || a[0] < '1' || a[0] > '5' {
			return fmt.Errorf("answer with a number from 1 to 5")
		}
		pick = a
		return nil
	})
	if err != nil {
		return nil, err
	}
	var c *certChoice
	switch pick {
	case "1":
		c, err = choiceFromFlags(certFlags{mode: config.CertSourcePrivateCA, names: []string{"localhost"}})
	case "2":
		c, err = askLANChoice(in, out, suggested)
	case "3":
		if initAirgap() {
			return nil, errACMEAirgap
		}
		c, err = askACMEChoice(in, out)
	case "4":
		c, err = askProxyChoice(in, out)
	case "5":
		c, err = askBYOChoice(in, out)
	}
	if err != nil {
		return nil, err
	}
	if err := c.check(); err != nil {
		return nil, err
	}
	return c, nil
}

func askLANChoice(in *bufio.Reader, out io.Writer, suggested []string) (*certChoice, error) {
	if len(suggested) > 0 {
		_, _ = fmt.Fprintf(out, "This machine is known as: %s\n(a suggestion only: type the names and addresses your clients will use)\n", strings.Join(suggested, ", "))
	}
	var c *certChoice
	_, err := askValid(in, out, "Names clients will type (DNS names and IP addresses, separated by spaces or commas): ", func(a string) (err error) {
		names := splitList(a)
		if len(names) == 0 {
			return fmt.Errorf("type at least one name or address: init does not choose one for you")
		}
		c, err = choiceFromFlags(certFlags{mode: config.CertSourcePrivateCA, names: names})
		return err
	})
	return c, err
}

func askACMEChoice(in *bufio.Reader, out io.Writer) (*certChoice, error) {
	var domain string
	_, err := askValid(in, out, "Public domain name clients type (its DNS must point at this host, for example demo.keyorix.com): ", func(a string) error {
		if a == "" {
			return fmt.Errorf("type the domain name: init does not choose one for you")
		}
		_, err := choiceFromFlags(certFlags{mode: config.CertSourceACME, names: splitList(a)})
		domain = a
		return err
	})
	if err != nil {
		return nil, err
	}
	var c *certChoice
	_, err = askValid(in, out, "E-mail for the ACME account (the CA's notices; empty for none): ", func(a string) (err error) {
		c, err = choiceFromFlags(certFlags{mode: config.CertSourceACME, names: splitList(domain), acmeEmail: a})
		return err
	})
	return c, err
}

func askProxyChoice(in *bufio.Reader, out io.Writer) (*certChoice, error) {
	var c *certChoice
	_, err := askValid(in, out, "Addresses or networks of the proxy or load balancer (for example 10.0.0.5 or 10.0.0.0/24): ", func(a string) (err error) {
		c, err = choiceFromFlags(certFlags{mode: config.CertSourceProxy, proxies: splitList(a)})
		return err
	})
	return c, err
}

func askBYOChoice(in *bufio.Reader, out io.Writer) (*certChoice, error) {
	var f certFlags
	f.mode = config.CertSourceBYO
	var err error
	if f.byoCert, err = ask(in, out, "Path of the certificate (chain) file: "); err != nil {
		return nil, err
	}
	if f.byoKey, err = ask(in, out, "Path of its private key file: "); err != nil {
		return nil, err
	}
	if f.byoCA, err = ask(in, out, "Path of the CA bundle that signed it (empty = this machine's system CAs): "); err != nil {
		return nil, err
	}
	var names string
	if names, err = ask(in, out, "Names clients will type (the certificate must cover every one): "); err != nil {
		return nil, err
	}
	f.names = splitList(names)
	return choiceFromFlags(f)
}

// machineNames lists what this machine is called and the addresses of its
// non-loopback interfaces, as suggestions for option 2.
func machineNames() []string {
	var out []string
	if h, err := os.Hostname(); err == nil && h != "" && h != "localhost" {
		out = append(out, strings.ToLower(h))
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return out
	}
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(ipn.IP); ok && ip.IsGlobalUnicast() && !ip.IsLoopback() {
				out = append(out, ip.Unmap().String())
			}
		}
	}
	return out
}

// stdinIsTerminal is a variable so a test can stand in for a terminal.
var stdinIsTerminal = func() bool { return term.IsTerminal(int(os.Stdin.Fd())) } // #nosec G115 -- a file descriptor fits an int

// ---- rendering ----

var (
	serverLineRe     = regexp.MustCompile(`(?m)^server:\n`)
	httpHostLineRe   = regexp.MustCompile(`(?m)^    # host: "127\.0\.0\.1"\n`)
	httpPortLineRe   = regexp.MustCompile(`(?m)^    port: "` + initHTTPPort + `"\n`)
	tlsFileLinesRe   = regexp.MustCompile(`(?m)^      (cert_file|key_file): "certs/server\.(crt|key)".*\n`)
	requireTLSLineRe = regexp.MustCompile(`(?m)^  require_transport_tls: true\n`)
	grpcTLSOnRe      = regexp.MustCompile(`(?m)^    tls:\n      enabled: true\n(      # See server\.http\.tls\.allowed_ciphers above)`)
)

const (
	headerCertLine = "#   certs/server.crt, certs/server.key  self-signed TLS certificate (0600)\n"
	headerCertText = `# Replace the self-signed certificate with a CA-issued one for production
# (same paths, or change cert_file/key_file). Copying this file by hand
# without those files makes the server refuse to start (fail closed).
`
	headerCertTextCA = `# The server's certificate is not a file: it comes from server.certificates
# below (ADR-126). Copying this file by hand without secrets/metrics_token
# makes the server refuse to start (fail closed).
`
	httpTLSComment = `      # TLS on the HTTP listener. admin init generated a self-signed certificate
      # at these paths; point them at a CA-issued certificate for production. To
      # terminate TLS at a reverse proxy instead, see docs/SELF_HOSTING.md.
      enabled: true
`
	httpTLSCommentCA = `      # TLS on the HTTP listener. The certificate comes from server.certificates
      # (above), not from files here.
      enabled: true
`
	httpTLSCommentBYO = `      # TLS on the HTTP listener. The certificate is the byo pair of
      # server.certificates.byo; these paths repeat it.
      enabled: true
`
	httpTLSCommentProxy = `      # TLS is terminated by the proxy in front: server.certificates.source is proxy.
      enabled: false
`
)

// replaceOnce replaces the single match of re in b, or fails closed when the
// template no longer has the line init edits.
func replaceOnce(b []byte, re *regexp.Regexp, repl string) ([]byte, error) {
	if n := len(re.FindAllIndex(b, -1)); n != 1 {
		return nil, fmt.Errorf("config template: expected one line matching %s, found %d: the init template and init's certificate rendering are out of step", re, n)
	}
	return re.ReplaceAll(b, []byte(repl)), nil
}

func yamlList(indent string, items []string) string {
	var sb strings.Builder
	for _, it := range items {
		_, _ = fmt.Fprintf(&sb, "%s- %q\n", indent, it)
	}
	return sb.String()
}

// originHost is the host part of an origin for name: IPv6 literals are bracketed.
func originHost(name string) string {
	if strings.Contains(name, ":") {
		return "[" + name + "]"
	}
	return name
}

// seededIdentity derives from the names the CORS origins and the passkey identity:
// rp_id is the first real DNS name (localhost for a machine-local server), and
// only names under it are passkey origins. An IP address is never an rp_id.
func (c *certChoice) seededIdentity() (origins []string, rpID string, rpOrigins []string) {
	for _, n := range c.Names {
		origins = append(origins, c.origin(n))
	}
	for _, n := range c.Names {
		if net.ParseIP(n) == nil && n != "localhost" {
			rpID = n
			break
		}
	}
	if rpID == "" && slices.Contains(c.Names, "localhost") {
		rpID = "localhost"
	}
	if rpID == "" {
		return origins, "", nil
	}
	for _, n := range c.Names {
		if net.ParseIP(n) == nil && (n == rpID || strings.HasSuffix(n, "."+rpID)) {
			rpOrigins = append(rpOrigins, c.origin(n))
		}
	}
	return origins, rpID, rpOrigins
}

// httpPort is server.http.port for c: 443 for acme, the template's otherwise.
func (c *certChoice) httpPort() string {
	if c.Mode == config.CertSourceACME {
		return acmeHTTPPort
	}
	return initHTTPPort
}

// origin is the browser origin of name on c's port (443 is implied).
func (c *certChoice) origin(name string) string {
	if c.httpPort() == "443" {
		return "https://" + originHost(name)
	}
	return "https://" + originHost(name) + ":" + c.httpPort()
}

// certificatesBlock is the server.certificates text for c.
func (c *certChoice) certificatesBlock() string {
	var sb strings.Builder
	sb.WriteString("  # One TLS identity for both listeners, chosen at init (ADR-126). `keyorix-server admin tls status` shows it.\n")
	sb.WriteString("  certificates:\n    source: " + c.Mode + "\n")
	if len(c.Names) > 0 {
		sb.WriteString("    names:\n" + yamlList("      ", c.Names))
	}
	switch c.Mode {
	case config.CertSourcePrivateCA:
		sb.WriteString("    private_ca:\n")
		if c.RootKey == config.CertRootKeyDiscard {
			sb.WriteString("      root_key: discard  # explicit opt-in: the root key is destroyed after the issuer is signed\n")
		} else {
			sb.WriteString("      root_key: export  # the root key is written once, encrypted, to the export path (keep it offline)\n")
			if c.ExportPath != "" {
				_, _ = fmt.Fprintf(&sb, "      root_key_export_path: %q\n", c.ExportPath)
			}
			if c.PassphraseFile != "" {
				_, _ = fmt.Fprintf(&sb, "      root_key_passphrase_file: %q\n", c.PassphraseFile)
			}
		}
	case config.CertSourceACME:
		if c.ACME.Email != "" || c.ACME.DirectoryURL != "" {
			sb.WriteString("    acme:\n")
			if c.ACME.DirectoryURL != "" {
				_, _ = fmt.Fprintf(&sb, "      directory_url: %q\n", c.ACME.DirectoryURL)
			}
			if c.ACME.Email != "" {
				_, _ = fmt.Fprintf(&sb, "      email: %q\n", c.ACME.Email)
			}
		} else {
			sb.WriteString("    # acme.directory_url is empty: the certificate comes from Let's Encrypt.\n")
		}
	case config.CertSourceBYO:
		sb.WriteString("    byo:\n")
		_, _ = fmt.Fprintf(&sb, "      cert_file: %q\n      key_file: %q\n", c.BYO.CertFile, c.BYO.KeyFile)
		if c.BYO.CABundleFile != "" {
			_, _ = fmt.Fprintf(&sb, "      ca_bundle_file: %q\n", c.BYO.CABundleFile)
		}
	}
	return sb.String()
}

// renderCertConfig edits the config template for c. Every line it edits must be
// there: a template that drifted is an error, never a half-edited config.
func renderCertConfig(tpl []byte, c *certChoice) ([]byte, error) {
	out, err := replaceOnce(tpl, serverLineRe, "server:\n"+c.certificatesBlock())
	if err != nil {
		return nil, err
	}
	for _, h := range [][2]string{{headerCertLine, ""}, {headerCertText, headerCertTextCA}} {
		if out, err = replaceOnce(out, regexp.MustCompile(`(?m)^`+regexp.QuoteMeta(h[0])), h[1]); err != nil {
			return nil, err
		}
	}
	if c.Bind != "" {
		if out, err = replaceOnce(out, httpHostLineRe, fmt.Sprintf("    host: %q  # reachable from the network, as the names are (ADR-126)\n", c.Bind)); err != nil {
			return nil, err
		}
	}

	// private-ca and proxy: the certificate does not come from a file, so the
	// listeners name none. byo: config validation still wants the listener's own
	// paths when TLS is on, so they repeat the byo pair (the same files).
	if n := len(tlsFileLinesRe.FindAllIndex(out, -1)); n != 4 {
		return nil, fmt.Errorf("config template: expected the cert_file/key_file lines of both listeners (4), found %d: the init template and init's certificate rendering are out of step", n)
	}
	out = tlsFileLinesRe.ReplaceAllFunc(out, func(m []byte) []byte {
		if c.Mode != config.CertSourceBYO {
			return nil
		}
		if strings.Contains(string(m), "cert_file") {
			return []byte(fmt.Sprintf("      cert_file: %q\n", c.BYO.CertFile))
		}
		return []byte(fmt.Sprintf("      key_file: %q\n", c.BYO.KeyFile))
	})
	comment := httpTLSCommentCA
	switch c.Mode {
	case config.CertSourceProxy:
		comment = httpTLSCommentProxy
	case config.CertSourceBYO:
		comment = httpTLSCommentBYO
	}
	if out, err = replaceOnce(out, regexp.MustCompile(`(?m)^`+regexp.QuoteMeta(httpTLSComment)), comment); err != nil {
		return nil, err
	}
	if c.Mode == config.CertSourceProxy {
		// The gRPC listener is off by default; with a proxy in front it has no TLS either.
		if out, err = replaceOnce(out, grpcTLSOnRe, "    tls:\n      enabled: false  # TLS is terminated by the proxy\n$1"); err != nil {
			return nil, err
		}
	}

	origins, rpID, rpOrigins := c.seededIdentity()
	var port strings.Builder
	if c.Mode == config.CertSourceACME {
		port.WriteString("    # The public HTTPS port: the ACME CA validates TLS-ALPN-01 here (ADR-126). Another port needs port 80 for HTTP-01.\n")
	}
	port.WriteString("    port: \"" + c.httpPort() + "\"\n")
	if c.Mode == config.CertSourceProxy {
		port.WriteString("    # Only these peers (and loopback) are answered in cleartext (ADR-126 2.7).\n    trusted_proxies:\n" + yamlList("      ", c.TrustedProxies))
	} else if len(origins) > 0 {
		port.WriteString("    # Seeded from server.certificates.names.\n    allowed_origins:\n" + yamlList("      ", origins))
	}
	if out, err = replaceOnce(out, httpPortLineRe, port.String()); err != nil {
		return nil, err
	}
	if c.Mode == config.CertSourceProxy {
		if out, err = replaceOnce(out, requireTLSLineRe, "  require_transport_tls: false  # TLS is terminated by the proxy (server.certificates.source: proxy)\n"); err != nil {
			return nil, err
		}
	}
	if rpID != "" {
		out = append(out, []byte("\nwebauthn:\n"+
			"  # Seeded from server.certificates.names. A passkey is bound to rp_id: renaming the server later breaks\n"+
			"  # every passkey, so settle the name now. Passkeys stay off until you set enabled: true.\n"+
			"  enabled: false\n  rp_id: "+fmt.Sprintf("%q", rpID)+"\n  rp_display_name: \"Keyorix\"\n  rp_origins:\n"+yamlList("    ", rpOrigins))...)
	}
	return out, nil
}

// notes are the lines init prints after it wrote the config for c, so the user is
// never left guessing what was chosen and what is still to do.
func (c *certChoice) notes() []string {
	var out []string
	switch c.Mode {
	case config.CertSourcePrivateCA:
		out = append(out, fmt.Sprintf("Certificates: private-ca for %s (a CA for these names is created when the server first starts; clients trust it once, by fingerprint)", strings.Join(c.Names, ", ")))
		if c.RootKey == config.CertRootKeyExport {
			out = append(out, "  Before the first start give the server a passphrase for the root-key export (KEYORIX_CA_ROOT_KEY_PASSPHRASE, its _FILE form, or private_ca.root_key_passphrase_file) and an export path on removable media (private_ca.root_key_export_path): the server reads both from the environment and the config, never from a terminal. Or choose root_key: discard. Until one is done the server refuses to start.")
		}
	case config.CertSourceBYO:
		out = append(out, fmt.Sprintf("Certificates: byo, %s checked now and valid for %s. The server re-checks it at every start and reload.", c.BYO.CertFile, strings.Join(c.Names, ", ")))
	case config.CertSourceProxy:
		out = append(out, fmt.Sprintf("Certificates: proxy. The server listens in cleartext on %s and answers only %s (and loopback). Set server.http.allowed_origins and webauthn.rp_id to the address users type at the proxy.", c.Bind, strings.Join(c.TrustedProxies, ", ")))
	case config.CertSourceACME:
		from := "Let's Encrypt (" + c.ACME.ACMEDirectoryHost() + ")"
		if c.ACME.DirectoryURL != "" {
			from = "the ACME CA at " + c.ACME.ACMEDirectoryHost()
		}
		out = append(out,
			fmt.Sprintf("Certificates: acme for %s from %s. The server obtains the certificate at its first start and renews it a third of its lifetime before expiry (at most 30 days: 30 for a 90-day certificate), through TLS-ALPN-01 on port 443.", strings.Join(c.Names, ", "), from),
			"  Before the first start: point the DNS name(s) at this host, open port 443 to the CA, and let the server bind port 443 (root, or CAP_NET_BIND_SERVICE on Linux). Until a certificate is obtained, HTTPS requests fail; the log says why.",
			"  A CA that needs external account binding: set KEYORIX_ACME_EAB_KEY_ID and KEYORIX_ACME_EAB_HMAC_KEY (or server.certificates.acme.eab_key_id_file and eab_hmac_key_file). `keyorix-server admin tls status` shows the certificate.")
	}
	if _, rpID, _ := c.seededIdentity(); c.Mode != config.CertSourceProxy {
		if rpID == "" {
			out = append(out, "  No passkey identity was seeded: a passkey is bound to a DNS name, not an IP address. Set webauthn.rp_id when the server has a name.")
		} else {
			out = append(out, fmt.Sprintf("  Seeded server.http.allowed_origins and webauthn.rp_id (%s) from the names; passkeys stay off until webauthn.enabled is true. The seeded origins carry port %s: change them too if you change server.http.port.", rpID, c.httpPort()))
		}
	}
	return out
}
