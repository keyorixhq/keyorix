// bearer_artefact_oracle_test.go — KBEARER-1: the kinds, the oracle and the red
// proof of the bearer artefact check (docs/fuzzing/bearer-artefacts.md).
//
// Oracle, per kind, per mutated copy m of the issued value:
//
//   - what the server side actually parses out of the request (the "effective"
//     value, read from the parsed request, never from the mutation's name)
//     decides the class: equal to the original = a transport-level equivalent
//     (any non-5xx answer is allowed); empty = no credential, which must answer
//     like a request without one; anything else must answer exactly like a
//     freshly generated unknown value of the same shape (status AND body, so
//     the answer cannot say which byte was wrong);
//   - no answer is 5xx;
//   - after every mutation of a kind the original still works (consuming
//     kinds: it is used exactly once, last).
//
// What it does NOT verify: response timing; that the refusal is audited or
// counted; behaviour behind TLS or a reverse proxy; the gRPC door; artefacts
// that need an identity provider; or that two refusals of different mutations
// took the same code path (only that they answer alike).
package http

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	customMiddleware "github.com/keyorixhq/keyorix/server/middleware"
)

func ctxBG() context.Context { return context.Background() }
func timeNow() time.Time     { return time.Now() }

// bearerSample is one issued artefact and what its kind needs to use it.
type bearerSample struct {
	value string
	aux   map[string]string
}

// bearerSent is the outcome of delivering one value.
type bearerSent struct {
	resp        bearerResp
	effective   string
	deliverable bool
}

// bearerKind describes one artefact kind. send delivers v (nil = leave the
// credential out) through the kind's transport; valid is a non-consuming check
// that the original is still live (nil when the kind has none); final uses the
// original for real and reports whether it was accepted.
type bearerKind struct {
	name   string
	sample func(e *bearerEnv) bearerSample
	send   func(e *bearerEnv, s bearerSample, v *string) bearerSent
	valid  func(e *bearerEnv, s bearerSample) bool
	final  func(e *bearerEnv, s bearerSample) (bool, bearerResp)
}

var jsonHdr = http.Header{"Content-Type": {"application/json"}}

// bearerHeaderToken is the Authorization parse of the auth middleware, applied
// to the parsed request (so wire trimming is already done).
func bearerHeaderToken(req *http.Request) string {
	parts := strings.SplitN(req.Header.Get("Authorization"), " ", 2)
	if len(parts) == 2 && parts[0] == "Bearer" {
		return parts[1]
	}
	return ""
}

func cookieValue(req *http.Request, name string) string {
	if c, err := req.Cookie(name); err == nil {
		return c.Value
	}
	return ""
}

func jsonField(req *http.Request, field string) string {
	if req == nil || req.Body == nil {
		return ""
	}
	var b map[string]any
	if json.NewDecoder(req.Body).Decode(&b) != nil {
		return ""
	}
	s, _ := b[field].(string)
	return s
}

func profileOK(e *bearerEnv, bearer string) bool {
	st, _ := e.apiJSON(http.MethodGet, "/api/v1/auth/profile", bearer, nil)
	return st == http.StatusOK
}

// bearerSend builds a kind whose credential rides an Authorization: Bearer
// header to path.
func bearerHeaderSend(method, path string, body []byte) func(*bearerEnv, bearerSample, *string) bearerSent {
	return func(e *bearerEnv, _ bearerSample, v *string) bearerSent {
		h := http.Header{}
		if body != nil {
			h.Set("Content-Type", "application/json")
		}
		if v != nil {
			h.Set("Authorization", "Bearer "+*v)
		}
		r, req, ok := e.serve(method, path, h, body)
		if !ok {
			return bearerSent{}
		}
		return bearerSent{resp: r, effective: bearerHeaderToken(req), deliverable: true}
	}
}

// sessionAs returns a sample constructor logging in as the kind's own account.
// Every session-holding kind has an account of its own because (1) a user is
// capped at 25 live sessions and a new login evicts the oldest, so kinds
// sharing an account would silently kill each other's originals, and (2)
// replaying a session token a refresh already rotated away revokes the
// account's other sessions. Both were found by the fuzz target, and both are
// harness artefacts, not server defects.
func sessionAs(user string) func(e *bearerEnv) bearerSample {
	return func(e *bearerEnv) bearerSample {
		pass := "Zq#Kx-77-Vb8Lm-Tr4"
		e.ensureUser(user, pass)
		return newSessionFor(e, user, pass)
	}
}

func newSessionFor(e *bearerEnv, user, pass string) bearerSample {
	tok, ck := e.login(user, pass)
	return bearerSample{value: tok, aux: map[string]string{"csrf": ck[customMiddleware.CSRFCookieName], "session": ck[customMiddleware.SessionCookieName]}}
}

func bearerKinds() []bearerKind {
	return []bearerKind{
		{
			name:   "session-bearer",
			sample: sessionAs("kindsessbearer"),
			send:   bearerHeaderSend(http.MethodGet, "/api/v1/auth/profile", nil),
			valid:  func(e *bearerEnv, s bearerSample) bool { return profileOK(e, s.value) },
			final: func(e *bearerEnv, s bearerSample) (bool, bearerResp) {
				st, b := e.apiJSON(http.MethodGet, "/api/v1/auth/profile", s.value, nil)
				return st == http.StatusOK, bearerResp{st, b}
			},
		},
		{
			name:   "session-cookie",
			sample: sessionAs("kindsesscookie"),
			send: func(e *bearerEnv, _ bearerSample, v *string) bearerSent {
				h := http.Header{}
				if v != nil {
					h.Set("Cookie", customMiddleware.SessionCookieName+"="+*v)
				}
				r, req, ok := e.serve(http.MethodGet, "/api/v1/auth/profile", h, nil)
				if !ok {
					return bearerSent{}
				}
				return bearerSent{resp: r, effective: cookieValue(req, customMiddleware.SessionCookieName), deliverable: true}
			},
			valid: func(e *bearerEnv, s bearerSample) bool { return profileOK(e, s.value) },
			final: func(e *bearerEnv, s bearerSample) (bool, bearerResp) {
				r, _ := e.api(http.MethodGet, "/api/v1/auth/profile", http.Header{"Cookie": {customMiddleware.SessionCookieName + "=" + s.value}}, nil)
				return r.Status == http.StatusOK, r
			},
		},
		{
			// POST /auth/refresh rotates the session: the original is spent by
			// its one real use, so a refused copy must leave it unspent.
			name:   "session-refresh",
			sample: sessionAs("kindsessrefresh"),
			send:   bearerHeaderSend(http.MethodPost, "/auth/refresh", []byte(`{}`)),
			valid:  func(e *bearerEnv, s bearerSample) bool { return profileOK(e, s.value) },
			final: func(e *bearerEnv, s bearerSample) (bool, bearerResp) {
				r, _ := e.api(http.MethodPost, "/auth/refresh", http.Header{"Authorization": {"Bearer " + s.value}, "Content-Type": {"application/json"}}, []byte(`{}`))
				return r.Status == http.StatusOK && digString(r.Body, "token") != "", r
			},
		},
		{
			name: "pat",
			sample: func(e *bearerEnv) bearerSample {
				st, b := e.apiJSON(http.MethodPost, "/api/v1/auth/tokens", e.adminToken, map[string]any{"name": fmt.Sprintf("bearer-pat-%d", e.nextMail.Add(1))})
				require.Equal(e.tb, http.StatusCreated, st, b)
				return bearerSample{value: digString(b, "token")}
			},
			send:  bearerHeaderSend(http.MethodGet, "/api/v1/auth/profile", nil),
			valid: func(e *bearerEnv, s bearerSample) bool { return profileOK(e, s.value) },
			final: func(e *bearerEnv, s bearerSample) (bool, bearerResp) {
				st, b := e.apiJSON(http.MethodGet, "/api/v1/auth/profile", s.value, nil)
				return st == http.StatusOK, bearerResp{st, b}
			},
		},
		{
			name: "machine-token",
			sample: func(e *bearerEnv) bearerSample {
				n := e.nextMail.Add(1)
				st, b := e.apiJSON(http.MethodPost, "/api/v1/projects/"+e.projectID+"/machine-identities", e.adminToken,
					map[string]any{"name": fmt.Sprintf("bearer-ci-%d", n), "identity_type": "ci"})
				require.Equal(e.tb, http.StatusCreated, st, b)
				id := digString(b, "id")
				st, b = e.apiJSON(http.MethodPost, "/api/v1/projects/"+e.projectID+"/machine-identities/"+id+"/tokens", e.adminToken,
					map[string]any{"name": "t", "expires_in_days": 30})
				require.Equal(e.tb, http.StatusCreated, st, b)
				return bearerSample{value: digString(b, "token")}
			},
			send: bearerHeaderSend(http.MethodGet, "/api/v1/projects", nil),
			valid: func(e *bearerEnv, s bearerSample) bool {
				st, _ := e.apiJSON(http.MethodGet, "/api/v1/projects", s.value, nil)
				return st != http.StatusUnauthorized
			},
			final: func(e *bearerEnv, s bearerSample) (bool, bearerResp) {
				st, b := e.apiJSON(http.MethodGet, "/api/v1/projects", s.value, nil)
				return st != http.StatusUnauthorized, bearerResp{st, b}
			},
		},
		{
			// The invitation link: GET describes, POST consumes. Both are
			// checked; valid is the non-consuming GET.
			name:   "setup-link-describe",
			sample: newSetupSample,
			send: func(e *bearerEnv, _ bearerSample, v *string) bearerSent {
				seg := ""
				if v != nil {
					seg = pathSegmentFor(*v)
				}
				r, req, ok := e.serve(http.MethodGet, "/auth/setup/"+seg, nil, nil)
				if !ok {
					return bearerSent{}
				}
				eff, _ := url.PathUnescape(strings.TrimPrefix(req.URL.EscapedPath(), "/auth/setup/"))
				return bearerSent{resp: r, effective: eff, deliverable: true}
			},
			valid: setupLive,
			final: func(e *bearerEnv, s bearerSample) (bool, bearerResp) {
				r, _ := e.api(http.MethodGet, "/auth/setup/"+s.value, nil, nil)
				return r.Status == http.StatusOK, r
			},
		},
		{
			name:   "setup-link-consume",
			sample: newSetupSample,
			send: func(e *bearerEnv, _ bearerSample, v *string) bearerSent {
				body := map[string]string{"password": bearerSetupPass}
				if v != nil {
					body["token"] = *v
				}
				b, _ := json.Marshal(body)
				r, req, ok := e.serve(http.MethodPost, "/auth/setup/consume", jsonHdr, b)
				if !ok {
					return bearerSent{}
				}
				req.Body = io.NopCloser(bytes.NewReader(b))
				return bearerSent{resp: r, effective: jsonField(req, "token"), deliverable: true}
			},
			valid: setupLive,
			final: func(e *bearerEnv, s bearerSample) (bool, bearerResp) {
				b, _ := json.Marshal(map[string]string{"token": s.value, "password": bearerSetupPass})
				r, _ := e.api(http.MethodPost, "/auth/setup/consume", jsonHdr, b)
				return r.Status == http.StatusOK, r
			},
		},
		{
			// The MFA challenge id plus a valid recovery code: a refused copy
			// must burn neither the challenge nor the code.
			name: "mfa-challenge",
			sample: func(e *bearerEnv) bearerSample {
				code := e.takeRecoveryCode()
				return bearerSample{value: e.loginChallenge(), aux: map[string]string{"code": code}}
			},
			send: func(e *bearerEnv, s bearerSample, v *string) bearerSent {
				body := map[string]string{"code": s.aux["code"]}
				if v != nil {
					body["mfa_challenge"] = *v
				}
				b, _ := json.Marshal(body)
				r, req, ok := e.serve(http.MethodPost, "/auth/mfa/verify", jsonHdr, b)
				if !ok {
					return bearerSent{}
				}
				req.Body = io.NopCloser(bytes.NewReader(b))
				return bearerSent{resp: r, effective: jsonField(req, "mfa_challenge"), deliverable: true}
			},
			final: func(e *bearerEnv, s bearerSample) (bool, bearerResp) {
				b, _ := json.Marshal(map[string]string{"mfa_challenge": s.value, "code": s.aux["code"]})
				r, _ := e.api(http.MethodPost, "/auth/mfa/verify", jsonHdr, b)
				return r.Status == http.StatusOK && digString(r.Body, "token") != "", r
			},
		},
		csrfKind("csrf-header", false, "kindcsrfheader"),
		csrfKind("csrf-cookie", true, "kindcsrfcookie"),
	}
}

// csrfKind is the double-submit token: the value is mutated either in the
// X-CSRF-Token header (cookie intact) or in the csrf_token cookie (header
// intact). The side effect probed is POST /auth/logout, which revokes the
// session: a refused copy must leave the session live.
func csrfKind(name string, mutateCookie bool, user string) bearerKind {
	return bearerKind{
		name: name,
		sample: func(e *bearerEnv) bearerSample {
			s := sessionAs(user)(e)
			s.value = s.aux["csrf"]
			return s
		},
		send: func(e *bearerEnv, s bearerSample, v *string) bearerSent {
			h := http.Header{"Content-Type": {"application/json"}}
			cookie := customMiddleware.SessionCookieName + "=" + s.aux["session"] + "; " + customMiddleware.CSRFCookieName + "=" + s.value
			header := s.value
			if mutateCookie {
				if v != nil {
					cookie = customMiddleware.SessionCookieName + "=" + s.aux["session"] + "; " + customMiddleware.CSRFCookieName + "=" + *v
				} else {
					cookie = customMiddleware.SessionCookieName + "=" + s.aux["session"]
				}
			} else if v != nil {
				header = *v
			} else {
				header = ""
			}
			h.Set("Cookie", cookie)
			if header != "" {
				h.Set(customMiddleware.CSRFHeaderName, header)
			}
			r, req, ok := e.serve(http.MethodPost, "/auth/logout", h, []byte(`{}`))
			if !ok {
				return bearerSent{}
			}
			eff := req.Header.Get(customMiddleware.CSRFHeaderName)
			if mutateCookie {
				eff = cookieValue(req, customMiddleware.CSRFCookieName)
			}
			return bearerSent{resp: r, effective: eff, deliverable: true}
		},
		valid: func(e *bearerEnv, s bearerSample) bool { return profileOK(e, s.aux["session"]) },
		final: func(e *bearerEnv, s bearerSample) (bool, bearerResp) {
			r, _ := e.api(http.MethodPost, "/auth/logout", http.Header{
				"Cookie":                        {customMiddleware.SessionCookieName + "=" + s.aux["session"] + "; " + customMiddleware.CSRFCookieName + "=" + s.value},
				customMiddleware.CSRFHeaderName: {s.value},
				"Content-Type":                  {"application/json"},
			}, []byte(`{}`))
			return r.Status == http.StatusOK && !profileOK(e, s.aux["session"]), r
		},
	}
}

func newSetupSample(e *bearerEnv) bearerSample {
	n := e.nextMail.Add(1)
	st, b := e.apiJSON(http.MethodPost, "/api/v1/projects/"+e.projectID+"/invitations", e.adminToken,
		map[string]any{"email": fmt.Sprintf("invitee%d@example.com", n), "role": "project_viewer"})
	require.Equal(e.tb, http.StatusCreated, st, b)
	link := digString(b, "link_for_admin")
	i := strings.LastIndex(link, "/auth/setup/")
	require.GreaterOrEqual(e.tb, i, 0, "no setup link in %s", b)
	return bearerSample{value: link[i+len("/auth/setup/"):]}
}

func setupLive(e *bearerEnv, s bearerSample) bool {
	r, _ := e.api(http.MethodGet, "/auth/setup/"+s.value, nil, nil)
	return r.Status == http.StatusOK
}

// ---------------------------------------------------------------- the oracle

// bearerRun is the prepared state of one kind: samples, baselines, mutations.
type bearerRun struct {
	kind    bearerKind
	s, peer bearerSample
	unknown bearerResp   // answer to a fresh unknown value
	absent  []bearerResp // answers to "no credential" and to an empty one
	muts    []bearerMutation
}

type bearerReport struct {
	Kind                                         string
	Tried, Skipped, Equivalent, Refused, Rearmed int
	Violations                                   []string
	OriginalAcceptedAtEnd                        bool
	FinalResp                                    bearerResp
}

func prepareBearerRun(e *bearerEnv, k bearerKind) *bearerRun {
	e.tb.Helper()
	r := &bearerRun{kind: k}
	r.s, r.peer = k.sample(e), k.sample(e)
	u1, u2 := unknownLike(r.s.value), unknownLike(r.s.value)
	a, b := k.send(e, r.s, &u1), k.send(e, r.s, &u2)
	if !a.deliverable || !b.deliverable {
		e.tb.Fatalf("%s: unknown baseline not deliverable", k.name)
	}
	if a.resp != b.resp {
		e.tb.Fatalf("%s: two unknown values answer differently (%s vs %s): the body comparison would be noise", k.name, a.resp, b.resp)
	}
	r.unknown = a.resp
	if r.unknown.Status >= 500 || r.unknown.Status < 400 {
		e.tb.Fatalf("%s: an unknown value answers %s, not a refusal", k.name, r.unknown)
	}
	empty := ""
	for _, v := range []*string{nil, &empty} {
		if s := k.send(e, r.s, v); s.deliverable {
			r.absent = append(r.absent, s.resp)
		}
	}
	r.muts = bearerMutations(r.s.value, r.peer.value)
	return r
}

// judge applies the oracle to one delivered copy. It returns "" when fine.
func (r *bearerRun) judge(m bearerMutation, got bearerSent) (verdict, class string) {
	switch {
	case got.resp.Status >= 500:
		return fmt.Sprintf("%s/%s: server error %s", m.Family, m.Name, got.resp), "5xx"
	case got.effective == r.s.value:
		return "", "equivalent"
	case got.effective == "":
		if slices.Contains(r.absent, got.resp) {
			return "", "refused"
		}
		return fmt.Sprintf("%s/%s: no credential parsed but answer %s differs from the no-credential answers %v", m.Family, m.Name, got.resp, r.absent), "refused-differs"
	case got.resp == r.unknown:
		return "", "refused"
	case got.resp.Status < 400:
		return fmt.Sprintf("%s/%s: MODIFIED COPY ACCEPTED: %s", m.Family, m.Name, got.resp), "accepted"
	default:
		return fmt.Sprintf("%s/%s: refused but the answer %s differs from an unknown value's %s", m.Family, m.Name, got.resp, r.unknown), "refused-differs"
	}
}

func runBearerKind(e *bearerEnv, k bearerKind) bearerReport {
	e.tb.Helper()
	r := prepareBearerRun(e, k)
	rep := bearerReport{Kind: k.name}
	todo := r.muts
	for i := 0; i < len(todo); i++ {
		m := todo[i]
		v := m.Value
		got := k.send(e, r.s, &v)
		rep.Tried++
		if !got.deliverable {
			rep.Skipped++
			continue
		}
		verdict, class := r.judge(m, got)
		switch class {
		case "equivalent":
			rep.Equivalent++
		case "refused":
			rep.Refused++
		}
		if verdict != "" {
			rep.Violations = append(rep.Violations, verdict)
		}
		if k.valid != nil && i%97 == 96 && !k.valid(e, r.s) {
			rep.Violations = append(rep.Violations, fmt.Sprintf("after %s/%s the original is no longer live", m.Family, m.Name))
		}
		if class == "equivalent" && got.resp.Status < 400 && k.valid != nil && !k.valid(e, r.s) {
			// A transport-level equivalent of the original was accepted and
			// that legitimately spent it (a rotating endpoint). Continue the
			// remaining mutations over a fresh sample, matched by name.
			rep.Rearmed++
			r.s, r.peer = k.sample(e), k.sample(e)
			byName := map[string]string{}
			for _, nm := range bearerMutations(r.s.value, r.peer.value) {
				byName[nm.Family+"/"+nm.Name] = nm.Value
			}
			var rest []bearerMutation
			for _, old := range todo[i+1:] {
				if nv, ok := byName[old.Family+"/"+old.Name]; ok {
					rest = append(rest, bearerMutation{old.Family, old.Name, nv})
				}
			}
			todo, i = rest, -1
		}
	}
	if k.valid != nil && !k.valid(e, r.s) {
		rep.Violations = append(rep.Violations, "after all mutations the original is no longer live")
	}
	rep.OriginalAcceptedAtEnd, rep.FinalResp = k.final(e, r.s)
	if !rep.OriginalAcceptedAtEnd {
		rep.Violations = append(rep.Violations, fmt.Sprintf("the original was refused after the refused copies: %s", rep.FinalResp))
	}
	return rep
}

func logBearerReport(t *testing.T, rep bearerReport) {
	t.Helper()
	t.Logf("%-20s tried=%d skipped(undeliverable)=%d equivalent=%d refused-as-unknown=%d rearmed=%d violations=%d",
		rep.Kind, rep.Tried, rep.Skipped, rep.Equivalent, rep.Refused, rep.Rearmed, len(rep.Violations))
}

// TestBearerArtefacts_ModifiedCopiesAreRefused is the oracle over every kind
// the in-process server issues.
func TestBearerArtefacts_ModifiedCopiesAreRefused(t *testing.T) {
	e := newBearerEnv(t)
	for _, k := range bearerKinds() {
		t.Run(k.name, func(t *testing.T) {
			e.tb = t
			rep := runBearerKind(e, k)
			logBearerReport(t, rep)
			if rep.Tried < 100 || rep.Skipped*2 > rep.Tried {
				t.Errorf("too few deliverable mutations: tried=%d skipped=%d", rep.Tried, rep.Skipped)
			}
			for _, v := range rep.Violations {
				t.Error(v)
			}
		})
	}
}

// ------------------------------------------------------------------ red proof

// plantIgnoreLastByte simulates a verifier that does not look at the last byte
// of the value: any request carrying value[:n-1]+X reaches the real router as
// the original value. It works on the raw request bytes, so it applies to
// every transport (header, cookie, JSON field, path segment). It rewrites every
// occurrence, not only the first: a request can carry the value twice (the
// csrf-header kind sends the intact cookie and the mutated header), and which
// one comes first must not decide whether the plant takes effect.
func plantIgnoreLastByte(value string) func([]byte) []byte {
	head := []byte(value[:len(value)-1])
	return func(raw []byte) []byte {
		out := append([]byte{}, raw...)
		for off := 0; ; {
			i := bytes.Index(out[off:], head)
			if i < 0 || off+i+len(head) >= len(out) {
				return out
			}
			off += i + len(head)
			out[off] = value[len(value)-1]
			off++
		}
	}
}

// plantPrefixCompare simulates a verifier that compares a prefix: any request
// carrying a leading part of the value (at least 8 bytes) that is not followed
// by another token character reaches the real router as the full value.
func plantPrefixCompare(value string) func([]byte) []byte {
	return func(raw []byte) []byte {
		for k := len(value) - 1; k >= 8; k-- {
			head := []byte(value[:k])
			// every occurrence is a candidate, not only the first: the
			// csrf-header kind carries the intact value in the cookie too.
			for off := 0; off < len(raw); {
				j := bytes.Index(raw[off:], head)
				if j < 0 {
					break
				}
				i := off + j
				off = i + 1
				if i+k >= len(raw) {
					continue
				}
				if c := raw[i+k]; c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' {
					continue
				}
				out := append([]byte{}, raw[:i]...)
				out = append(out, value...)
				return fixContentLength(append(out, raw[i+k:]...))
			}
		}
		return raw
	}
}

// fixContentLength re-states Content-Length after a plant changed the body size.
func fixContentLength(raw []byte) []byte {
	headB, body, ok := bytes.Cut(raw, []byte("\r\n\r\n"))
	if !ok {
		return raw
	}
	head := string(headB)
	lines := strings.Split(head, "\r\n")
	for j, l := range lines {
		if strings.HasPrefix(l, "Content-Length: ") {
			lines[j] = fmt.Sprintf("Content-Length: %d", len(body))
		}
	}
	return append([]byte(strings.Join(lines, "\r\n")+"\r\n\r\n"), body...)
}

// TestBearerArtefacts_RedProof_PlantedVerifierIsCaught runs the oracle against
// a deliberately weakened verifier for every kind and both weaknesses: each
// must produce at least one MODIFIED COPY ACCEPTED violation. A guard nobody
// has watched fail is not a guard. The plant lives in the harness (it rewrites
// request bytes in front of the real router); no production code is edited.
func TestBearerArtefacts_RedProof_PlantedVerifierIsCaught(t *testing.T) {
	e := newBearerEnv(t)
	plants := map[string]func(string) func([]byte) []byte{
		"ignore-last-byte": plantIgnoreLastByte,
		"prefix-compare":   plantPrefixCompare,
	}
	for _, k := range bearerKinds() {
		for pname, plant := range plants {
			t.Run(k.name+"/"+pname, func(t *testing.T) {
				e.tb = t
				r := prepareBearerRun(e, k)
				e.plant = plant(r.s.value)
				defer func() { e.plant = nil }()
				caught := 0
				for _, m := range r.muts {
					v := m.Value
					got := k.send(e, r.s, &v)
					if !got.deliverable {
						continue
					}
					if verdict, class := r.judge(m, got); verdict != "" && class == "accepted" {
						caught++
					}
				}
				if caught == 0 {
					t.Fatalf("planted %s verifier on %s went unnoticed", pname, k.name)
				}
				t.Logf("planted %s on %s: %d accepted copies caught", pname, k.name, caught)
			})
		}
	}
}
