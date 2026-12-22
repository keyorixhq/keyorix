package sdkdiff

import (
	"bytes"
	"encoding/json"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// RawReq is a request exactly as the test server received it. Authorization is
// reduced to its scheme before anything is stored: no token is ever kept.
type RawReq struct {
	Method  string
	Path    string
	Query   string
	Body    []byte
	Header  map[string][]string
	Status  int
	RespLen int
	Resp    []byte // first bytes of the response body (for Shape only)
}

// WireReq is the normalised form compared between legs.
type WireReq struct {
	Method string
	Path   string // ids replaced by {n}
	Query  string // see normQuery
	Body   string // canonical JSON, *_id numbers masked
	Header string // allow-listed headers only
	Status int
}

var numSeg = regexp.MustCompile(`^[0-9]+$`)

// headerAllow is the allow-list of request headers that count as the SDK's
// choice on the wire. User-Agent, Content-Length, Accept-Encoding and friends
// differ by runtime and are ARTEFACT by construction, so they are not listed.
var headerAllow = []string{"Accept", "Content-Type"}

// Normalise maps a received request to its comparable form.
func Normalise(r RawReq) WireReq {
	segs := strings.Split(r.Path, "/")
	for i, s := range segs {
		if numSeg.MatchString(s) {
			segs[i] = "{n}"
		}
	}
	var hs []string
	for _, k := range headerAllow {
		if v := r.Header[k]; len(v) > 0 && !(k == "Accept" && strings.Join(v, ",") == "*/*") { // */* is the same as no Accept
			hs = append(hs, strings.ToLower(k)+"="+strings.ToLower(strings.Join(v, ",")))
		}
	}
	auth := "none"
	if v := r.Header["Authorization"]; len(v) > 0 {
		auth, _, _ = strings.Cut(v[0], " ")
		auth = strings.ToLower(auth)
	}
	hs = append(hs, "authorization="+auth)
	return WireReq{
		Method: r.Method, Path: strings.Join(segs, "/"), Query: normQuery(r.Method, r.Query),
		Body: CanonJSON(r.Body), Header: strings.Join(hs, ";"), Status: r.Status,
	}
}

// readKeep is the query of a read that is part of the intent: whether the value
// is returned and which project and environment a list is scoped to. The ids are
// identical across fresh worlds. Paging is an SDK implementation detail, as are
// the lookups the raw leg does not make, so it is dropped.
var readKeep = map[string]bool{"include_value": true, "project_id": true, "environment_id": true}

// normQuery keeps the whole sorted query for mutating requests and only the
// readKeep keys for reads.
func normQuery(method, raw string) string {
	q, err := url.ParseQuery(raw)
	if err != nil {
		return "!unparseable"
	}
	keys := make([]string, 0, len(q))
	for k := range q {
		if method != "GET" || readKeep[k] {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		parts = append(parts, k+"="+strings.Join(q[k], ","))
	}
	return strings.Join(parts, "&")
}

// CanonJSON renders a JSON body in canonical form: keys sorted (encoding/json
// sorts map keys), numbers under *_id keys masked, numbers kept as written
// otherwise. Non-JSON or empty input is returned as "<empty>" / "<non-json>".
func CanonJSON(b []byte) string {
	if len(bytes.TrimSpace(b)) == 0 {
		return "<empty>"
	}
	dec := json.NewDecoder(bytes.NewReader(b)) // nosemgrep: keyorix-unbounded-json-decoder -- b is an in-memory response body already held by the caller, not a stream
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return "<non-json>"
	}
	out, err := json.Marshal(maskIDs(v))
	if err != nil {
		return "<non-json>"
	}
	return string(out)
}

func maskIDs(v any) any {
	switch t := v.(type) {
	case map[string]any:
		for k, e := range t {
			if _, isNum := e.(json.Number); isNum && strings.HasSuffix(k, "_id") {
				t[k] = "{n}"
				continue
			}
			t[k] = maskIDs(e)
		}
		return t
	case []any:
		for i := range t {
			t[i] = maskIDs(t[i])
		}
		return t
	}
	return v
}

// Shape reduces a response body to its key structure (values dropped), for
// "response shape after masks" comparison.
func Shape(b []byte) string {
	dec := json.NewDecoder(bytes.NewReader(b)) // nosemgrep: keyorix-unbounded-json-decoder -- b is an in-memory response body already held by the caller, not a stream
	var v any
	if err := dec.Decode(&v); err != nil {
		return "<non-json>"
	}
	return shapeOf(v)
}

func shapeOf(v any) string {
	switch t := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			parts = append(parts, k+":"+shapeOf(t[k]))
		}
		return "{" + strings.Join(parts, ",") + "}"
	case []any:
		if len(t) == 0 {
			return "[]"
		}
		return "[" + shapeOf(t[0]) + "]"
	case string:
		return "s"
	case float64:
		return "n"
	case bool:
		return "b"
	case nil:
		return "null"
	}
	return "?"
}
