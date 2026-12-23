package repro2http

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"
)

// Class is the kind of a value the sanitiser replaced. The marker in an artefact
// is "{{<class>}}"; the owner supplies a value for each class used (nuclei:
// -var <class>=<value>) when the artefact is run.
type Class string

const (
	ClassToken    Class = "token_pat"
	ClassKey      Class = "key_pat"
	ClassPassword Class = "password_pat"
	ClassEmail    Class = "email_pat"
	ClassHost     Class = "host_pat"
	ClassCanary   Class = "canary_pat"
)

// Marker returns the placeholder text for c.
func (c Class) Marker() string { return "{{" + string(c) + "}}" }

// MaxBody is the largest body a converted reproducer may carry.
const MaxBody = 8 << 10

// minSecretLen is the shortest exact secret the sanitiser accepts: a shorter
// value would mangle unrelated text when replaced.
const minSecretLen = 6

// Source names the reproducer an artefact came from. Only the path and the
// sha256 of the file are ever recorded, never its content.
type Source struct {
	Target string // fuzz target name
	Path   string // repo-relative path of the corpus file
	SHA256 string
}

// Request is one decoded reproducer, as the harness decoded it, before
// sanitising. Header and Body may carry live secrets.
type Request struct {
	Source Source
	Method string
	Target string // request target: path and optional query, as sent
	Header http.Header
	Body   []byte
	// ExpectClass is the first digit of the status the fixed behaviour returns
	// (2, 4 or 5); it becomes the status-class matcher.
	ExpectClass int
	// Forbid lists values that must not appear in the response (the forbidden
	// effect). Each must be bound in Sanitiser.Secrets so it is written as a class
	// marker, never as the value.
	Forbid []string
}

// Refusal is the error for an entry the converter will not convert. The reason
// is listed in the inventory; it never contains request bytes.
type Refusal struct{ Reason string }

func (r *Refusal) Error() string { return "refused: " + r.Reason }

func refuse(format string, a ...any) error { return &Refusal{Reason: fmt.Sprintf(format, a...)} }

// Sanitiser holds what is ours and secret for one conversion run.
type Sanitiser struct {
	// Secrets maps an exact live value (a token the harness minted, a canary) to
	// its class. Values are matched raw and in their URL, JSON and base64 forms.
	Secrets map[string]Class
	// Hosts are host names of ours, replaced with the host class wherever they
	// appear.
	Hosts []string
}

// Sanitised is a request with every secret-class value replaced by a marker.
type Sanitised struct {
	Source      Source
	Method      string
	Target      string
	Header      []Pair // sorted by name, markers only
	Body        string
	ExpectClass int
	Forbid      []string // class markers
	Classes     []Class  // classes used anywhere in the request, sorted
}

// Pair is one header.
type Pair struct{ Name, Value string }

var (
	reBearer = regexp.MustCompile(`(?i)\b(bearer|basic|token)(\s+)[A-Za-z0-9._~+/=-]{8,}`)
	reKXTok  = regexp.MustCompile(`\bkx[a-z]*_[A-Za-z0-9]{16,}\b`)
	reJWT    = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*`)
	reAWSKey = regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)
	rePEM    = regexp.MustCompile(`-----BEGIN [A-Z ]*KEY-----[\s\S]*?(-----END [A-Z ]*KEY-----|$)`)
	reEmail  = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}`)
	reURL    = regexp.MustCompile(`(?i)\b(https?://)([^/\s"'?#\\]+)`)
	reJSONF  = regexp.MustCompile(`(?i)("(password|passwd|passphrase|secret|value|token|api_key|apikey|access_key|private_key|client_secret)"\s*:\s*")((?:[^"\\]|\\.)*)(")`)
	reFormF  = regexp.MustCompile(`(?i)(^|[?&;])(password|passwd|passphrase|secret|value|token|api_key|apikey|access_token|client_secret|key)=([^&\s]*)`)
	reMarker = regexp.MustCompile(`\{\{[a-z_]+\}\}`)
)

func fieldClass(name string) Class {
	n := strings.ToLower(name)
	switch {
	case strings.HasPrefix(n, "pass"):
		return ClassPassword
	case strings.Contains(n, "token"):
		return ClassToken
	}
	return ClassKey
}

// sensitiveHeader maps headers whose whole value is a credential to the class.
var sensitiveHeader = map[string]Class{
	"Authorization":       ClassToken,
	"Proxy-Authorization": ClassToken,
	"Cookie":              ClassToken,
	"Set-Cookie":          ClassToken,
	"X-Api-Key":           ClassKey,
	"X-Keyorix-Token":     ClassToken,
	"X-Auth-Token":        ClassToken,
}

// dropHeader lists headers that carry the sender's address or are derived at
// send time.
var dropHeader = map[string]bool{"Host": true, "Content-Length": true, "X-Forwarded-For": true, "X-Real-Ip": true}

type subst struct {
	s    *Sanitiser
	used map[Class]bool
}

func (u *subst) mark(c Class) string { u.used[c] = true; return c.Marker() }

// variants returns the forms in which an exact secret can appear in a request.
func variants(v string) []string {
	jb, _ := json.Marshal(v)
	set := map[string]bool{
		v: true, url.QueryEscape(v): true, url.PathEscape(v): true,
		strings.Trim(string(jb), `"`):                   true,
		base64.StdEncoding.EncodeToString([]byte(v)):    true,
		base64.URLEncoding.EncodeToString([]byte(v)):    true,
		base64.RawURLEncoding.EncodeToString([]byte(v)): true,
		base64.RawStdEncoding.EncodeToString([]byte(v)): true,
	}
	out := make([]string, 0, len(set))
	for k := range set {
		if k != "" {
			out = append(out, k)
		}
	}
	return out
}

type exact struct {
	text  string
	class Class
}

func (s *Sanitiser) exacts() ([]exact, error) {
	var out []exact
	for v, c := range s.Secrets {
		if len(v) < minSecretLen {
			return nil, refuse("a registered secret of class %s is shorter than %d bytes and cannot be masked safely", c, minSecretLen)
		}
		for _, t := range variants(v) {
			out = append(out, exact{t, c})
		}
	}
	for _, h := range s.Hosts {
		if h != "" {
			out = append(out, exact{h, ClassHost})
		}
	}
	// longest first, so a secret that contains another is replaced whole
	sort.Slice(out, func(i, j int) bool {
		if len(out[i].text) != len(out[j].text) {
			return len(out[i].text) > len(out[j].text)
		}
		return out[i].text < out[j].text
	})
	return out, nil
}

func (u *subst) text(in string, ex []exact) string {
	for _, e := range ex {
		if strings.Contains(in, e.text) {
			in = strings.ReplaceAll(in, e.text, u.mark(e.class))
		}
	}
	// the class is marked used only when a match is replaced, so Classes (and the
	// variables a template asks the owner for) list what the request really carries
	lazy := func(re *regexp.Regexp, c Class) {
		in = re.ReplaceAllStringFunc(in, func(string) string { return u.mark(c) })
	}
	lazy(rePEM, ClassKey)
	lazy(reJWT, ClassToken)
	lazy(reKXTok, ClassToken)
	lazy(reAWSKey, ClassKey)
	in = reBearer.ReplaceAllStringFunc(in, func(m string) string {
		p := reBearer.FindStringSubmatch(m)
		return p[1] + p[2] + u.mark(ClassToken)
	})
	lazy(reEmail, ClassEmail)
	in = reURL.ReplaceAllStringFunc(in, func(m string) string {
		return reURL.FindStringSubmatch(m)[1] + u.mark(ClassHost)
	})
	in = reJSONF.ReplaceAllStringFunc(in, func(m string) string {
		p := reJSONF.FindStringSubmatch(m)
		if reMarker.MatchString(p[3]) && reMarker.ReplaceAllString(p[3], "") == "" {
			return m // already a marker
		}
		return p[1] + u.mark(fieldClass(p[2])) + p[4]
	})
	in = reFormF.ReplaceAllStringFunc(in, func(m string) string {
		p := reFormF.FindStringSubmatch(m)
		if reMarker.MatchString(p[3]) && reMarker.ReplaceAllString(p[3], "") == "" {
			return m
		}
		return p[1] + p[2] + "=" + u.mark(fieldClass(p[2]))
	})
	return in
}

func printableText(b []byte, allowNL bool) bool {
	if !utf8.Valid(b) {
		return false
	}
	for _, r := range string(b) {
		if r == '\t' || allowNL && (r == '\n' || r == '\r') {
			continue
		}
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

var methods = map[string]bool{"GET": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true, "HEAD": true, "OPTIONS": true}

// Sanitise applies the refusal rules, then replaces every secret-class value.
// It fails closed: if any registered secret survives replacement in any form,
// the entry is refused.
func (s *Sanitiser) Sanitise(r Request) (*Sanitised, error) {
	if !methods[r.Method] {
		return nil, refuse("method %q is not convertible", r.Method)
	}
	if len(r.Body) > MaxBody {
		return nil, refuse("body is %d bytes, over the %d byte limit", len(r.Body), MaxBody)
	}
	if !printableText(r.Body, true) {
		return nil, refuse("body is binary (invalid UTF-8 or control bytes)")
	}
	if !printableText([]byte(r.Target), false) || !strings.HasPrefix(r.Target, "/") {
		return nil, refuse("request target is not a printable absolute path")
	}
	all := []string{r.Target, string(r.Body)}
	for k, vs := range r.Header {
		all = append(all, k)
		all = append(all, vs...)
	}
	for _, f := range all {
		if strings.Contains(f, "{{") || strings.Contains(f, "}}") {
			return nil, refuse("request contains template delimiters that would be evaluated by the tool")
		}
	}
	for k, vs := range r.Header {
		for _, v := range vs {
			if !printableText([]byte(v), false) {
				return nil, refuse("header %s carries non-printable bytes", k)
			}
		}
	}
	ex, err := s.exacts()
	if err != nil {
		return nil, err
	}
	u := &subst{s: s, used: map[Class]bool{}}
	out := &Sanitised{Source: r.Source, Method: r.Method, ExpectClass: r.ExpectClass}
	out.Target = u.text(r.Target, ex)
	out.Body = u.text(string(r.Body), ex)
	for k, vs := range r.Header {
		ck := http.CanonicalHeaderKey(k)
		if dropHeader[ck] {
			continue
		}
		for _, v := range vs {
			switch c, ok := sensitiveHeader[ck]; {
			case ok && ck == "Authorization" && reBearer.MatchString(v):
				parts := strings.Fields(v)
				v = parts[0] + " " + u.mark(c)
			case ok && ck == "Cookie":
				v = u.cookie(v)
			case ok:
				v = u.mark(c)
			default:
				v = u.text(v, ex)
			}
			out.Header = append(out.Header, Pair{ck, v})
		}
	}
	sort.Slice(out.Header, func(i, j int) bool {
		if out.Header[i].Name != out.Header[j].Name {
			return out.Header[i].Name < out.Header[j].Name
		}
		return out.Header[i].Value < out.Header[j].Value
	})
	for _, f := range r.Forbid {
		c, ok := s.Secrets[f]
		if !ok {
			return nil, refuse("a forbidden-effect value is not bound to a class, so it cannot be written as a marker")
		}
		out.Forbid = append(out.Forbid, u.mark(c))
	}
	for c := range u.used {
		out.Classes = append(out.Classes, c)
	}
	slices.Sort(out.Classes)
	if left := s.residual(out); left != "" {
		return nil, refuse("a registered secret of class %s survived replacement", left)
	}
	return out, nil
}

func (u *subst) cookie(v string) string {
	parts := strings.Split(v, ";")
	for i, p := range parts {
		name, _, _ := strings.Cut(strings.TrimSpace(p), "=")
		parts[i] = " " + name + "=" + u.mark(ClassToken)
	}
	return strings.TrimSpace(strings.Join(parts, ";"))
}

// residual returns the class of a registered secret that still appears in the
// sanitised request in any form, or "".
func (s *Sanitiser) residual(o *Sanitised) Class {
	var b strings.Builder
	b.WriteString(o.Target + "\n" + o.Body + "\n")
	for _, h := range o.Header {
		b.WriteString(h.Name + ": " + h.Value + "\n")
	}
	return s.Leaks(b.String())
}

// Leaks reports the class of the first registered secret (in any form) or host
// of ours found in text, or "". Tests use it on every generated artefact.
func (s *Sanitiser) Leaks(text string) Class {
	// case-insensitive on purpose: a header name is re-cased on the way out, and a
	// false positive here only refuses an entry.
	low := strings.ToLower(text)
	for v, c := range s.Secrets {
		for _, t := range variants(v) {
			if strings.Contains(low, strings.ToLower(t)) {
				return c
			}
		}
	}
	for _, h := range s.Hosts {
		if h != "" && strings.Contains(low, strings.ToLower(h)) {
			return ClassHost
		}
	}
	return ""
}

// Materialise binds the class markers to live values and returns the request as
// it would be sent. It is how a self-check proves that the sanitised artefact,
// not the raw request, still reproduces the expected behaviour.
func (o *Sanitised) Materialise(vars map[Class]string) (method, target string, header http.Header, body []byte, err error) {
	bind := func(in string) (string, error) {
		var miss Class
		out := reMarker.ReplaceAllStringFunc(in, func(m string) string {
			c := Class(strings.Trim(m, "{}"))
			v, ok := vars[c]
			if !ok {
				miss = c
				return m
			}
			return v
		})
		if miss != "" {
			return "", fmt.Errorf("no value supplied for %s", miss.Marker())
		}
		return out, nil
	}
	if target, err = bind(o.Target); err != nil {
		return
	}
	bs, err := bind(o.Body)
	if err != nil {
		return
	}
	header = http.Header{}
	for _, h := range o.Header {
		v, e := bind(h.Value)
		if e != nil {
			err = e
			return
		}
		header.Add(h.Name, v)
	}
	return o.Method, target, header, []byte(bs), nil
}
