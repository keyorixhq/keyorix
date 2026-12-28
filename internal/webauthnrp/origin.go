package webauthnrp

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// Strict origin match (WebAuthn L3 §7.1 step 9, §7.2 step 13: "Verify that the
// value of C.origin is an origin expected by the Relying Party").
//
// The client serializes C.origin itself, as the ASCII serialization of an
// origin (HTML): scheme "://" host, then ":" port only when the port is not the
// scheme's default. The scheme and a domain host are lower-case ASCII (an
// internationalized name arrives as its xn-- form), an IPv6 host is the
// bracketed RFC 5952 text, and there is never a path, user info, query or
// fragment. So the configured origins are brought into that form once, at
// start (normalizeConfiguredOrigin), and every ceremony then compares the
// received value with them byte for byte, folding only the ASCII letters A-Z
// (checkOrigin). Nothing in the received value is normalized: a default port, a
// trailing slash or dot, a non-ASCII character or anything after the host makes
// it differ from every configured origin, and the ceremony is refused.

// errOriginNotAllowed is the refusal of a ceremony whose client data names an
// origin that is not one of the configured origins. Core treats it like any
// other failed verification.
var errOriginNotAllowed = errors.New("webauthnrp: client data origin is not one of the configured origins")

// originQuoteMax caps how much of a refused origin the error repeats.
const originQuoteMax = 64

// checkOrigin returns nil when received is one of allowed (each already the
// output of normalizeConfiguredOrigin), comparing byte for byte except that the
// ASCII letters A-Z match their lower-case form. Folding the whole value is the
// same as folding scheme and host: an allowed origin holds nothing else that
// has letters (its port is digits), so a received value with anything more
// never matches either way. The error carries the received value's length and
// a quoted, ASCII-only, cut form, never the raw value, because callers log it.
func checkOrigin(received string, allowed []string) error {
	if isASCIIPrintable(received) && slices.Contains(allowed, asciiLower(received)) {
		return nil
	}
	return fmt.Errorf("%w (%d bytes: %s)", errOriginNotAllowed, len(received), quoteCut(received))
}

// normalizeConfiguredOrigin brings a configured rp_origin into the form a
// client sends: lower-case scheme and host, no trailing "/", no default port
// (443 for https, 80 for http), an IPv6 host in its RFC 5952 text. A value that
// cannot be an origin (a path, user info, query or fragment, a trailing dot, a
// non-ASCII character, an empty or out-of-range port, a scheme other than http
// or https) is an error that names what is wrong, so the server refuses to
// start instead of refusing every ceremony.
func normalizeConfiguredOrigin(raw string) (string, error) {
	if raw == "" {
		return "", errors.New("is empty")
	}
	if !isASCIIPrintable(raw) {
		return "", errors.New("must be ASCII without spaces (write an internationalized host in its xn-- form)")
	}
	scheme, rest, ok := strings.Cut(raw, "://")
	if !ok {
		return "", errors.New("must be scheme://host[:port]")
	}
	scheme = asciiLower(scheme)
	var defaultPort string
	switch scheme {
	case "https":
		defaultPort = "443"
	case "http":
		defaultPort = "80"
	default:
		return "", fmt.Errorf("scheme %q is not http or https", scheme)
	}
	// A lone trailing "/" is the empty path many URLs are written with; anything
	// more after the host is not part of an origin.
	rest = strings.TrimSuffix(rest, "/")
	if i := strings.IndexAny(rest, "/?#@\\"); i >= 0 {
		return "", fmt.Errorf("must hold only scheme://host[:port], found %q after the host", rest[i:])
	}
	host, port, err := splitOriginHostPort(rest)
	if err != nil {
		return "", err
	}
	if port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return "", fmt.Errorf("port %q is not a number from 1 to 65535", port)
		}
		port = strconv.FormatUint(n, 10)
		if port == defaultPort {
			port = ""
		}
	}
	out := scheme + "://" + host
	if port != "" {
		out += ":" + port
	}
	return out, nil
}

// splitOriginHostPort splits host[:port] (port "" when absent) and checks the
// host: a bracketed IPv6 address without a zone, or dot-separated labels of
// ASCII letters, digits, '-' and '_' with no empty label (so no trailing dot).
func splitOriginHostPort(s string) (host, port string, err error) {
	if strings.HasPrefix(s, "[") {
		end := strings.IndexByte(s, ']')
		if end < 0 {
			return "", "", errors.New("has an unterminated [ in the host")
		}
		addr, perr := netip.ParseAddr(s[1:end])
		if perr != nil || !addr.Is6() || addr.Zone() != "" {
			return "", "", fmt.Errorf("host %q is not an IPv6 address", s[:end+1])
		}
		host, s = "["+addr.String()+"]", s[end+1:]
		if s == "" {
			return host, "", nil
		}
		if s[0] != ':' {
			return "", "", fmt.Errorf("has %q after the host", s)
		}
		port = s[1:]
	} else {
		var hasPort bool
		host, port, hasPort = strings.Cut(s, ":")
		if hasPort && port == "" {
			return "", "", errors.New("has an empty port")
		}
		if host == "" {
			return "", "", errors.New("has no host")
		}
		if strings.HasSuffix(host, ".") {
			return "", "", errors.New("host must not end with a dot")
		}
		for label := range strings.SplitSeq(host, ".") {
			if label == "" {
				return "", "", fmt.Errorf("host %q has an empty label", host)
			}
			for i := 0; i < len(label); i++ {
				c := label[i]
				if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
					return "", "", fmt.Errorf("host %q has the character %q", host, c)
				}
			}
		}
		host = asciiLower(host)
	}
	if port == "" && strings.HasSuffix(s, ":") {
		return "", "", errors.New("has an empty port")
	}
	return host, port, nil
}

// isASCIIPrintable reports whether s is non-empty printable ASCII without
// spaces (0x21-0x7e).
func isASCIIPrintable(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// asciiLower maps A-Z to a-z and leaves every other byte as it is. Unlike
// strings.ToLower or strings.EqualFold it never maps a non-ASCII character
// onto an ASCII one.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// quoteCut is s quoted with only ASCII in the output, cut to originQuoteMax
// bytes of input.
func quoteCut(s string) string {
	if len(s) > originQuoteMax {
		return strconv.QuoteToASCII(s[:originQuoteMax]) + "..."
	}
	return strconv.QuoteToASCII(s)
}
