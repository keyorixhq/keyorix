package zapscenario

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

// Env resolves the placeholders. kind is USER, PASSWORD, BADPASSWORD,
// NEWPASSWORD, TOTP, BADTOTP, TOKEN or ID; principal is user-a, user-b or ops;
// n is the rotation count for NEWPASSWORD. An implementation may have side
// effects (the in-process one moves its fake clock one TOTP step per
// TOTP/BADTOTP so every code is fresh; a live runner must wait for the next
// 30 s step instead).
type Env interface {
	Secret(kind, principal string, n int) (string, error)
}

// Doer sends a request: an http.Client, or a handler wrapper in-process.
type Doer interface {
	Do(*http.Request) (*http.Response, error)
}

// DoerFunc adapts a function to Doer. server/http's test builds its in-process
// Doer from it rather than declaring a Do method: scripts/ci/guardinputs
// treats a method name declared in a test file as a name every other file of
// the package can reach, and a common one such as Do links the ledger tests to
// the ADR-text readers.
type DoerFunc func(*http.Request) (*http.Response, error)

// Do calls f.
func (f DoerFunc) Do(r *http.Request) (*http.Response, error) { return f(r) }

// EnvFunc adapts a function to Env.
type EnvFunc func(kind, principal string, n int) (string, error)

// Secret calls f.
func (f EnvFunc) Secret(kind, principal string, n int) (string, error) { return f(kind, principal, n) }

// StepResult is the outcome of one step.
type StepResult struct {
	N        int
	Symbol   string
	Status   int
	Observed string // class[=as]/probe, the learner's observation shape
	Err      error  // set when the step's expectation does not hold
}

type cookie struct{ value, path string }

type runner struct {
	sc    *Scenario
	env   Env
	d     Doer
	base  string
	jars  map[string]map[string]cookie
	vars  map[string]string
	pw    string // current password of user-a once rotated
	rot   int
	seq   int
	users map[string]string // username -> label
}

// maxResponseBody bounds what a step reads of a response: the runner only
// looks for a few JSON fields.
const maxResponseBody = 1 << 20

var phRe = regexp.MustCompile(`\$\{([A-Z]+):([^}|]*)(?:\|([^}]*))?\}`)

func (r *runner) subst(s string) (string, error) {
	var ferr error
	out := phRe.ReplaceAllStringFunc(s, func(m string) string {
		g := phRe.FindStringSubmatch(m)
		kind, name, def := g[1], g[2], g[3]
		switch kind {
		case "CAPTURE":
			if v := r.vars[name]; v != "" {
				return v
			}
			return def
		case "SEQ":
			r.seq++
			return strconv.Itoa(r.seq)
		case "PASSWORD":
			if r.pw != "" && name == "user-a" {
				return r.pw
			}
		case "NEWPASSWORD":
			v, err := r.env.Secret(kind, name, r.rot+1)
			if err != nil {
				ferr = err
			}
			r.vars["_new_password"] = v
			return v
		}
		v, err := r.env.Secret(kind, name, r.rot)
		if err != nil {
			ferr = err
		}
		return v
	})
	return out, ferr
}

func statusClass(code int) string {
	switch {
	case code == http.StatusTooManyRequests:
		return "429"
	case code >= 200 && code < 300:
		return "2xx"
	case code >= 400 && code < 500:
		return "4xx"
	}
	return fmt.Sprintf("%dxx", code/100)
}

type response struct {
	status  int
	body    map[string]any
	cookies []*http.Cookie
}

func (r *runner) send(method, path, body, bearer, jar string, extra map[string]string) (*response, error) {
	var rd io.Reader = http.NoBody
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, strings.TrimRight(r.base, "/")+path, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if j := r.jars[jar]; jar != "" {
		for name, ck := range j {
			if strings.HasPrefix(path, ck.path) {
				req.Header.Add("Cookie", name+"="+ck.value) // request-side cookie, not a Set-Cookie
			}
		}
		if method != http.MethodGet {
			if ck, ok := j[r.sc.Conventions.CSRFCookie]; ok {
				req.Header.Set(r.sc.Conventions.CSRFHeader, ck.value)
			}
		}
	}
	for name, v := range extra {
		req.Header.Add("Cookie", name+"="+v)
	}
	res, err := r.d.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close() //nolint:errcheck
	out := &response{status: res.StatusCode, cookies: res.Cookies()}
	raw, _ := io.ReadAll(io.LimitReader(res.Body, maxResponseBody))
	_ = json.Unmarshal(raw, &out.body)
	if jar != "" {
		j := r.jars[jar]
		for _, ck := range res.Cookies() {
			if ck.MaxAge < 0 || ck.Value == "" {
				delete(j, ck.Name)
				continue
			}
			p := ck.Path
			if p == "" {
				p = "/"
			}
			j[ck.Name] = cookie{ck.Value, p}
		}
	}
	return out, nil
}

func dig(m map[string]any, path string) string {
	var cur any = m
	for p := range strings.SplitSeq(path, ".") {
		mm, ok := cur.(map[string]any)
		if !ok {
			return ""
		}
		cur = mm[p]
	}
	switch v := cur.(type) {
	case string:
		return v
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	}
	return ""
}

// whoami mirrors the learner's label of a profile response.
func (r *runner) whoami(res *response) string {
	switch res.status {
	case http.StatusOK:
	case http.StatusUnauthorized:
		return "anon"
	case http.StatusForbidden:
		return "restricted"
	case http.StatusTooManyRequests:
		return "throttled"
	default:
		return fmt.Sprintf("other-%d", res.status)
	}
	d, _ := res.body["data"].(map[string]any)
	name := r.users[dig(d, "username")]
	if name == "" {
		name = "user?"
	}
	if imp, ok := d["impersonation"].(map[string]any); ok && imp != nil {
		name = "imp-" + name
	}
	if steps, ok := d["pending_steps"].([]any); ok && len(steps) > 0 {
		name += "+setup"
	}
	return name
}

func (r *runner) probe() (string, error) {
	res, err := r.send("GET", profilePath, "", "", "main", nil)
	if err != nil {
		return "", err
	}
	label := r.whoami(res)
	if _, ok := r.jars["main"][r.sc.Conventions.AdminSessionCookie]; ok {
		label += "+stash"
	}
	return label, nil
}

func check(e Expect, res *response, as, probe string) error {
	var bad []string
	class := statusClass(res.status)
	if e.Outcome == "allow" && class != "2xx" {
		bad = append(bad, "allow")
	}
	if e.Outcome == "deny" && class != "4xx" && class != "429" {
		bad = append(bad, "deny")
	}
	if e.StatusClass != "" && e.StatusClass != class {
		bad = append(bad, "status_class="+e.StatusClass)
	}
	if e.Status != 0 && e.Status != res.status {
		bad = append(bad, fmt.Sprintf("status=%d", e.Status))
	}
	if e.As != "" && e.As != as {
		bad = append(bad, "as="+e.As)
	}
	if e.Probe != "" && e.Probe != probe {
		bad = append(bad, "probe="+e.Probe)
	}
	if len(bad) > 0 {
		return fmt.Errorf("status %d (%s) as=%q probe=%q: %s fails", res.status, class, as, probe, strings.Join(bad, ","))
	}
	return nil
}

// Run replays a scenario against base through d. It returns one result per
// step; a step whose expectation fails carries Err. The error return is for
// failures of the runner itself (transport, placeholder).
func Run(sc *Scenario, env Env, d Doer, base string) ([]StepResult, error) {
	r := &runner{sc: sc, env: env, d: d, base: base, vars: map[string]string{},
		jars: map[string]map[string]cookie{"main": {}, "other": {}}, users: map[string]string{}}
	ua, err := env.Secret("USER", "user-a", 0)
	if err != nil {
		return nil, err
	}
	ub, err := env.Secret("USER", "user-b", 0)
	if err != nil {
		return nil, err
	}
	r.users[ua], r.users[ub] = "admin", "bob"
	var results []StepResult
	for _, st := range sc.Steps {
		path, err := r.subst(st.Path)
		if err != nil {
			return results, err
		}
		body, err := r.subst(st.Body)
		if err != nil {
			return results, err
		}
		bearer, err := r.subst(st.Bearer)
		if err != nil {
			return results, err
		}
		extra := map[string]string{}
		for k, v := range st.Cookies {
			if extra[k], err = r.subst(v); err != nil {
				return results, err
			}
		}
		res, err := r.send(st.Method, path, body, bearer, st.Jar, extra)
		if err != nil {
			return results, err
		}
		for name, src := range st.Capture {
			switch {
			case strings.HasPrefix(src, "json:"):
				if v := dig(res.body, strings.TrimPrefix(src, "json:")); v != "" {
					r.vars[name] = v
				}
			case strings.HasPrefix(src, "cookie:"):
				if ck, ok := r.jars[st.Jar][strings.TrimPrefix(src, "cookie:")]; ok {
					r.vars[name] = ck.value
				}
			}
		}
		if st.RotatePassword != "" && res.status/100 == 2 {
			r.rot++
			r.pw = r.vars["_new_password"]
		}
		if ck, ok := r.jars["main"][sc.Conventions.SessionCookie]; ok && r.vars["first_session"] == "" {
			r.vars["first_session"] = ck.value
		}
		if ck, ok := r.jars["other"][sc.Conventions.SessionCookie]; ok {
			r.vars["other_session"] = ck.value
		}
		sr := StepResult{N: st.N, Symbol: st.Symbol, Status: res.status}
		as := ""
		if st.Expect.As != "" {
			as = r.whoami(res)
		}
		probe := ""
		if st.Expect.Probe != "" {
			if probe, err = r.probe(); err != nil {
				return results, err
			}
		}
		sr.Observed = statusClass(res.status)
		if as != "" {
			sr.Observed += "=" + as
		}
		if probe != "" {
			sr.Observed += "/" + probe
		}
		sr.Err = check(st.Expect, res, as, probe)
		results = append(results, sr)
	}
	return results, nil
}

// Failed returns the first failed step of a result list, or nil.
func Failed(rs []StepResult) *StepResult {
	for i := range rs {
		if rs[i].Err != nil {
			return &rs[i]
		}
	}
	return nil
}
