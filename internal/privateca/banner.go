package privateca

import (
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// Status is what the banner and `admin tls status` print: public data only,
// read from the tls_ca row without decrypting anything.
type Status struct {
	Names             []string
	RootFingerprint   string
	IssuerFingerprint string
	RootKeyMode       string
	RootKeyExportPath string
	ExportCAFile      string
	RootNotAfter      time.Time
	CreatedAt         time.Time
	// ServerURL is the HTTPS URL clients use (first configured name and the
	// HTTP port); empty when the HTTP listener is off.
	ServerURL string
	// PendingFingerprint and PendingNames describe a staged rotation's CA
	// (published, not served); empty when none is staged.
	PendingFingerprint string
	PendingNames       []string
}

// ServerURL builds https://<first name>:<port> for the banner's CLI line.
func ServerURL(names []string, port string) string {
	if len(names) == 0 || port == "" {
		return ""
	}
	return "https://" + net.JoinHostPort(names[0], port)
}

// WriteBanner prints the ADR-126 2.3 block: what was created, where the root key
// went, the CA fingerprint and what to type on each client. created is true on
// the start that created the CA. Keyorix prints these commands and never runs
// them on a client.
func WriteBanner(w io.Writer, s Status, created bool) {
	head := "Keyorix private CA"
	if created {
		head = "Keyorix private CA created"
	}
	p := func(format string, args ...any) { _, _ = fmt.Fprintf(w, format+"\n", args...) }
	p("%s (names: %s)", head, strings.Join(s.Names, ", "))
	switch s.RootKeyMode {
	case "discard":
		p("  Root key        discarded at creation (root_key: discard): a new issuer needs a new root and re-trust")
	default:
		p("  Root key        exported, encrypted, to %s: keep it offline, off this box", s.RootKeyExportPath)
	}
	p("  CA fingerprint  %s", s.RootFingerprint)
	p("  CA expires      %s", s.RootNotAfter.UTC().Format(time.RFC3339))
	ca := "ca.pem"
	if s.ExportCAFile != "" {
		ca = s.ExportCAFile
		p("  CA certificate  %s", s.ExportCAFile)
	} else {
		p("  CA certificate  keyorix-server admin tls status --ca-pem > ca.pem")
	}
	if s.ServerURL != "" {
		p("  CLI             keyorix --ca-file %s login --server %s", ca, s.ServerURL)
	}
	if s.PendingFingerprint != "" {
		p("  Next CA         %s (staged rotation, names: %s): not served yet; trust it on every client next to the current CA, then run `keyorix-server admin tls rotate-ca --activate --confirm`",
			s.PendingFingerprint, strings.Join(s.PendingNames, ", "))
	}
	p("  Compare the fingerprint with this console before you trust the CA on a client:")
	p("    macOS    sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain %s", ca)
	p("    Windows  certutil -addstore -f Root %s          (elevated prompt)", ca)
	p("    Debian   sudo cp %s /usr/local/share/ca-certificates/keyorix.crt && sudo update-ca-certificates", ca)
	p("    RHEL     sudo trust anchor %s", ca)
	p("    Firefox  uses its own store unless security.enterprise_roots.enabled; import it there")
}
