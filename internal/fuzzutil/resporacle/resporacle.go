// Package resporacle runs passive information-leak checks on one recorded HTTP
// (request, response) pair, offline: stack traces, Go paths, SQL errors, internal
// hosts, missing security headers, cookie flags, verbose banners, version or directory
// disclosure, CORS wildcard with credentials, and the absent/forbidden answer shape.
// List and limits: docs/fuzzing/response-oracles.md. Test tooling only.
//
// A Finding stores a class, a severity hint, an offset/length into the body (or the
// header name) and a digest of the evidence. It never stores response bytes.
package resporacle

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strings"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/retrofit"
)

// EnvEnable is the switch the harness wiring reads; default off.
const EnvEnable = "KX_RESPONSE_ORACLE"

// Finding classes.
const (
	ClassStackTrace  = "stack-trace"
	ClassGoPath      = "go-path"
	ClassSQLError    = "sql-error"
	ClassInternal    = "internal-host"
	ClassMissingHdr  = "missing-header"
	ClassCookie      = "cookie-flags"
	ClassVerboseHdr  = "verbose-header"
	ClassVersion     = "version-disclosure"
	ClassCORS        = "cors-credentials"
	ClassExistShape  = "existence-shape"
	maxScan          = 1 << 20
	digestHexLen     = 16
	secretRouteMatch = `/(secrets|dynamic-secrets|tokens|api-keys|credentials)`
)

// Finding is one hit. Where is "body" or "header:<Name>". Off/Len are byte offsets into
// the body (0,0 for header findings). Digest is a sha256 prefix of the evidence.
type Finding struct {
	Class    string
	Severity string // high | medium | low | info
	Where    string
	Off, Len int
	Digest   string
}

// Check runs every single-response check. The body of resp is read (up to 1 MiB) and
// replaced by an equivalent reader, so callers may read it afterwards. A nil resp
// yields no findings.
func Check(req *http.Request, resp *http.Response) []Finding {
	if resp == nil {
		return nil
	}
	var body []byte
	if resp.Body != nil {
		body, _ = io.ReadAll(io.LimitReader(resp.Body, maxScan))
		_ = resp.Body.Close()
		resp.Body = io.NopCloser(bytes.NewReader(body))
	}
	var out []Finding
	out = append(out, StackTrace(body)...)
	out = append(out, GoPath(body)...)
	out = append(out, SQLError(body)...)
	out = append(out, InternalHost(req, resp.Header, body)...)
	out = append(out, MissingHeaders(req, resp.StatusCode, resp.Header, body)...)
	out = append(out, CookieFlags(req, resp.Header)...)
	out = append(out, VerboseHeaders(resp.Header)...)
	out = append(out, VersionDisclosure(body)...)
	out = append(out, CORSCredentials(req, resp.Header)...)
	return out
}

func digest(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])[:digestHexLen]
}

func scan(body []byte, re *regexp.Regexp, class, sev string) []Finding {
	var out []Finding
	for _, m := range re.FindAllIndex(body, 20) {
		out = append(out, Finding{Class: class, Severity: sev, Where: "body", Off: m[0], Len: m[1] - m[0], Digest: digest(body[m[0]:m[1]])})
	}
	return out
}

var (
	stackRE  = regexp.MustCompile(`goroutine \d+ \[[a-z ,0-9]+\]:|(?m)^panic: |runtime\.gopanic|runtime/debug\.Stack|\ncreated by [\w./]+|\n\s+/[^\s]+\.go:\d+ \+0x[0-9a-f]+`)
	goPathRE = regexp.MustCompile(`(?:/[\w.\-]+)+\.go:\d+|github\.com/keyorixhq/keyorix/[\w./\-]+|/usr/local/go/|GOROOT`)
	sqlRE    = regexp.MustCompile(`(?i)SQLSTATE|\bpq: |syntax error at or near|no such (table|column)|violates (unique|foreign key|check|not-null) constraint|sqlite3?: |gorm\.io|pgx(?:/v\d)?: |ORA-\d{5}|You have an error in your SQL syntax|unterminated quoted string`)
	hostRE   = regexp.MustCompile(`\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|127\.\d{1,3}\.\d{1,3}\.\d{1,3}|169\.254\.\d{1,3}\.\d{1,3})\b|\b[a-z0-9\-]+(?:\.[a-z0-9\-]+)*\.(?:internal|svc|cluster\.local|corp|lan)\b`)
	verRE    = regexp.MustCompile(`(?i)\bIndex of /|<title>\s*Directory listing|\b(?:nginx|apache|caddy|openresty|go)/\d+\.\d+`)
	srvVerRE = regexp.MustCompile(`\d+\.\d+`)
	secretRE = regexp.MustCompile(secretRouteMatch)
)

// StackTrace finds Go panic or goroutine dump text in a body.
func StackTrace(body []byte) []Finding { return scan(body, stackRE, ClassStackTrace, "high") }

// GoPath finds Go file and module paths in a body.
func GoPath(body []byte) []Finding { return scan(body, goPathRE, ClassGoPath, "medium") }

// SQLError finds SQL error fragments in a body.
func SQLError(body []byte) []Finding { return scan(body, sqlRE, ClassSQLError, "high") }

// VersionDisclosure finds directory listings and server version strings in a body.
func VersionDisclosure(body []byte) []Finding { return scan(body, verRE, ClassVersion, "low") }

// InternalHost finds private IPs and internal host names in the body and in the
// Location and Server headers. The request's own Host is excluded.
func InternalHost(req *http.Request, h http.Header, body []byte) []Finding {
	own := ""
	if req != nil {
		own = req.Host
		if own == "" && req.URL != nil {
			own = req.URL.Host
		}
	}
	var out []Finding
	for _, f := range scan(body, hostRE, ClassInternal, "medium") {
		if own != "" && strings.Contains(own, string(body[f.Off:f.Off+f.Len])) {
			continue
		}
		out = append(out, f)
	}
	for _, name := range []string{"Location", "Server", "X-Backend-Server", "Via"} {
		v := h.Get(name)
		if m := hostRE.FindString(v); m != "" && (own == "" || !strings.Contains(own, m)) {
			out = append(out, Finding{Class: ClassInternal, Severity: "medium", Where: "header:" + name, Digest: digest([]byte(m))})
		}
	}
	return out
}

func isTLS(req *http.Request) bool {
	return req != nil && (req.TLS != nil || strings.EqualFold(req.Header.Get("X-Forwarded-Proto"), "https"))
}

func hdrFinding(class, sev, name, why string) Finding {
	return Finding{Class: class, Severity: sev, Where: "header:" + name, Digest: digest([]byte(name + ":" + why))}
}

// MissingHeaders checks the security headers on any response class: nosniff always,
// CSP on HTML, no-store on a secret-bearing route's 2xx, HSTS when the request is TLS.
func MissingHeaders(req *http.Request, status int, h http.Header, body []byte) []Finding {
	var out []Finding
	if !strings.EqualFold(strings.TrimSpace(h.Get("X-Content-Type-Options")), "nosniff") {
		out = append(out, hdrFinding(ClassMissingHdr, "low", "X-Content-Type-Options", "missing"))
	}
	if strings.Contains(strings.ToLower(h.Get("Content-Type")), "text/html") && h.Get("Content-Security-Policy") == "" {
		out = append(out, hdrFinding(ClassMissingHdr, "low", "Content-Security-Policy", "missing-on-html"))
	}
	if req != nil && req.URL != nil && secretRE.MatchString(req.URL.Path) && status >= 200 && status < 300 &&
		!strings.Contains(strings.ToLower(h.Get("Cache-Control")), "no-store") {
		out = append(out, hdrFinding(ClassMissingHdr, "medium", "Cache-Control", "no-store-missing-on-secret-route"))
	}
	if isTLS(req) && h.Get("Strict-Transport-Security") == "" {
		out = append(out, hdrFinding(ClassMissingHdr, "low", "Strict-Transport-Security", "missing-on-tls"))
	}
	_ = body
	return out
}

// CookieFlags checks every Set-Cookie for HttpOnly, SameSite and (on TLS) Secure.
func CookieFlags(req *http.Request, h http.Header) []Finding {
	var out []Finding
	for _, raw := range h.Values("Set-Cookie") {
		l := strings.ToLower(raw)
		name, _, _ := strings.Cut(raw, "=")
		var miss []string
		if !strings.Contains(l, "httponly") {
			miss = append(miss, "HttpOnly")
		}
		if !strings.Contains(l, "samesite") {
			miss = append(miss, "SameSite")
		}
		if isTLS(req) && !strings.Contains(l, "secure") {
			miss = append(miss, "Secure")
		}
		if len(miss) > 0 {
			out = append(out, hdrFinding(ClassCookie, "medium", "Set-Cookie", name+":"+strings.Join(miss, ",")))
		}
	}
	return out
}

// VerboseHeaders flags X-Powered-By, X-AspNet-Version and a Server header with a version.
func VerboseHeaders(h http.Header) []Finding {
	var out []Finding
	for _, n := range []string{"X-Powered-By", "X-Aspnet-Version", "X-Aspnetmvc-Version"} {
		if h.Get(n) != "" {
			out = append(out, hdrFinding(ClassVerboseHdr, "low", n, "present"))
		}
	}
	if s := h.Get("Server"); srvVerRE.MatchString(s) {
		out = append(out, hdrFinding(ClassVerboseHdr, "low", "Server", s))
	}
	return out
}

// CORSCredentials flags a wildcard origin with credentials, or a reflected request
// Origin with credentials.
func CORSCredentials(req *http.Request, h http.Header) []Finding {
	if !strings.EqualFold(h.Get("Access-Control-Allow-Credentials"), "true") {
		return nil
	}
	ao := h.Get("Access-Control-Allow-Origin")
	reflected := req != nil && ao != "" && ao != "null" && ao == req.Header.Get("Origin")
	if ao == "*" || reflected {
		return []Finding{hdrFinding(ClassCORS, "high", "Access-Control-Allow-Origin", ao)}
	}
	return nil
}

// Exchange is a recorded answer, reduced as in retrofit.
type Exchange = retrofit.Exchange

// ExistenceShape compares the answer for a missing object with the answer for a
// forbidden one (same caller) via retrofit.LeakVerdict.
func ExistenceShape(absent, forbidden Exchange) []Finding {
	ok, why := retrofit.LeakVerdict(forbidden, absent)
	if ok {
		return nil
	}
	return []Finding{{Class: ClassExistShape, Severity: "medium", Where: "response", Digest: digest([]byte(why))}}
}

// Classes returns the sorted distinct classes of fs (for logs).
func Classes(fs []Finding) []string {
	m := map[string]bool{}
	for _, f := range fs {
		m[f.Class] = true
	}
	var out []string
	for c := range m {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}
