package zapscenario

import "fmt"

const (
	profilePath = "/api/v1/auth/profile"
	opsBearer   = "${TOKEN:ops}" // #nosec G101 -- placeholder resolved by the runner, not a credential
)

// NonExportable is a symbol (or claim) that cannot be driven over HTTP.
type NonExportable struct {
	Symbol string
	Reason string
}

// NonExportableSymbols are the symbols of the replay alphabets that have no
// HTTP shape, with the reason.
var NonExportableSymbols = map[string]string{
	"cache-expire": "drops the server's in-process auth-cache entries (stands for the 10 s negative-cache TTL running out); no HTTP request does that",
	"clock-4m":     "moves the server's injected clock 4 minutes (SetClockForTesting) and drops the auth cache; a live server's clock cannot be moved over HTTP",
	"clock-6m":     "moves the server's injected clock 6 minutes (SetClockForTesting) and drops the auth cache; a live server's clock cannot be moved over HTTP",
	"clock-25h":    "moves the server's injected clock 25 hours (SetClockForTesting) and drops the auth cache; a live server's clock cannot be moved over HTTP",
}

func jsonPath(p string) string { return "json:" + p }

// stepsFor returns the HTTP steps of one symbol, or false when the symbol is
// not exportable. It mirrors fsmClient.act/step and adrRun.adrStep in
// server/http (the self-check in zap_scenarios_test.go replays the result
// through the same server, so a drift between the two shows as a failure).
func stepsFor(sym string, c Conventions) ([]Step, bool) {
	login := func(pw, jar, capture string) Step {
		return Step{Method: "POST", Path: "/auth/login", Jar: jar,
			Body:    `{"username":"${USER:user-a}","password":"` + pw + `"}`,
			Capture: map[string]string{capture: jsonPath("data.mfa_challenge")}}
	}
	mfa := func(code, chal, jar string) Step {
		return Step{Method: "POST", Path: "/auth/mfa/verify", Jar: jar,
			Body: `{"mfa_challenge":"${CAPTURE:` + chal + `|no-challenge-held}","code":"` + code + `"}`}
	}
	profile := func(s Step) Step { s.Method, s.Path = "GET", profilePath; return s }
	switch sym {
	case "login-ok":
		return []Step{login("${PASSWORD:user-a}", "main", "challenge")}, true
	case "login-bad":
		return []Step{login("${BADPASSWORD:user-a}", "main", "challenge")}, true
	case "mfa-ok":
		return []Step{mfa("${TOTP:user-a}", "challenge", "main")}, true
	case "mfa-fail":
		return []Step{mfa("${BADTOTP:user-a}", "challenge", "main")}, true
	case "refresh":
		return []Step{{Method: "POST", Path: "/auth/refresh", Jar: "main"}}, true
	case "logout":
		return []Step{{Method: "POST", Path: "/auth/logout", Jar: "main"}}, true
	case "impersonate":
		return []Step{{Method: "POST", Path: "/api/v1/admin/impersonate", Jar: "main", Body: `{"user_id":${ID:user-b}}`}}, true
	case "restore":
		return []Step{{Method: "POST", Path: "/api/v1/auth/end-impersonation", Jar: "main"}}, true
	case "forced-reset":
		return []Step{{Method: "POST", Path: "/api/v1/users/${ID:user-a}/require-password-reset", Bearer: opsBearer}}, true
	case "suspend":
		return []Step{{Method: "POST", Path: "/api/v1/users/${ID:user-a}/suspend", Bearer: opsBearer}}, true
	case "suspend-bob":
		return []Step{{Method: "POST", Path: "/api/v1/users/${ID:user-b}/suspend", Bearer: opsBearer}}, true
	case "change-password":
		return []Step{{Method: "POST", Path: "/api/v1/auth/change-password", Jar: "main", RotatePassword: "user-a",
			Body: `{"current_password":"${PASSWORD:user-a}","new_password":"${NEWPASSWORD:user-a}"}`}}, true
	case "pat-create":
		return []Step{{Method: "POST", Path: "/api/v1/auth/tokens", Jar: "main", Body: `{"name":"zap-${SEQ:n}"}`,
			Capture: map[string]string{"pat": jsonPath("data.token"), "pat_id": jsonPath("data.pat.id")}}}, true
	case "pat-revoke":
		return []Step{{Method: "DELETE", Path: "/api/v1/auth/tokens/${CAPTURE:pat_id|999999}", Jar: "main"}}, true
	case "list-tokens":
		return []Step{{Method: "GET", Path: "/api/v1/auth/tokens", Jar: "main"}}, true
	case "use-pat":
		return []Step{profile(Step{Bearer: "${CAPTURE:pat|kx_pat_not-a-real-token-held}"})}, true // #nosec G101 -- placeholder with a deliberately invalid fallback, not a credential
	case "other-login":
		return []Step{login("${PASSWORD:user-a}", "other", "challenge_other"), mfa("${TOTP:user-a}", "challenge_other", "other")}, true
	case "use-other":
		return []Step{profile(Step{Cookies: map[string]string{c.SessionCookie: "${CAPTURE:other_session|not-a-session-held}"}})}, true
	case "use-old-session":
		return []Step{profile(Step{Cookies: map[string]string{c.SessionCookie: "${CAPTURE:first_session|not-a-session-held}"}})}, true
	case "probe":
		return []Step{profile(Step{Jar: "main"})}, true
	}
	return nil, false
}

// principals lists the placeholders a scenario uses.
func principals() []Principal {
	return []Principal{
		{Name: "user-a", Role: "the subject: admin with TOTP enrolled", Placeholders: []string{"${USER:user-a}", "${PASSWORD:user-a}", "${BADPASSWORD:user-a}", "${NEWPASSWORD:user-a}", "${TOTP:user-a}", "${BADTOTP:user-a}", "${ID:user-a}"}},
		{Name: "user-b", Role: "impersonation target / suspend-bob target: default grants only", Placeholders: []string{"${USER:user-b}", "${ID:user-b}"}},
		{Name: "ops", Role: "operator holding the subject's global roles; drives forced-reset and suspend", Placeholders: []string{"${TOKEN:ops}"}},
	}
}

func symbolsOf(word []string) error {
	for _, s := range word {
		if _, ok := stepsFor(s, Conventions{}); !ok {
			if r, bad := NonExportableSymbols[s]; bad {
				return fmt.Errorf("%s: %s", s, r)
			}
			return fmt.Errorf("%s: unknown symbol", s)
		}
	}
	return nil
}
