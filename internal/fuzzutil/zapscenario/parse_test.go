package zapscenario

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

func scenarioJSON(path, jar string) []byte {
	return fmt.Appendf(nil, `{"schema":%q,"id":"T-1","steps":[{"n":1,"symbol":"s","method":"GET","path":%q,"jar":%q,"expect":{}}]}`,
		SchemaVersion, path, jar)
}

// TestParseScenarioRejectsUnsendableSteps: a step that would address another
// host, carry a secret in the URL or panic the runner is refused at parse time.
func TestParseScenarioRejectsUnsendableSteps(t *testing.T) {
	cases := []struct{ name, path, jar, want string }{
		{"authority-in-path", "@other.host/x", "", "does not start with /"},
		{"relative-path", "api/v1/x", "", "does not start with /"},
		{"token-in-path", "/x/${TOKEN:ops}", "", "secret placeholder"},
		{"password-in-path", "/x?p=${PASSWORD:user-a}", "", "secret placeholder"},
		{"totp-in-path", "/x/${TOTP:user-a}", "", "secret placeholder"},
		{"totpseed-in-path", "/x/${TOTPSECRET:user-a}", "", "placeholder"},
		{"session-capture-in-path", "/x/${CAPTURE:first_session}", "", "placeholder"},
		{"pat-capture-in-path", "/x/${CAPTURE:pat}", "", "placeholder"},
		{"unknown-jar", "/x", "x", "jar"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := ParseScenario(scenarioJSON(c.path, c.jar))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("ParseScenario(%q, jar %q) = %v, want an error holding %q", c.path, c.jar, err, c.want)
			}
		})
	}
	for _, ok := range []struct{ path, jar string }{{"/x", ""}, {"/x/${ID:user-b}", "main"}, {"/x/${CAPTURE:pat_id|1}", "other"}, {"/x/${USER:user-a}/${SEQ:n}", ""}} {
		if _, err := ParseScenario(scenarioJSON(ok.path, ok.jar)); err != nil {
			t.Errorf("ParseScenario(%q, jar %q): %v", ok.path, ok.jar, err)
		}
	}
}

// TestParseScenarioRejectsUnknownPlaceholderKinds: a placeholder kind the
// runner does not define (TOTPSECRET is the MFA seed the live environment
// holds) is refused in every field that is substituted, not only in the path.
func TestParseScenarioRejectsUnknownPlaceholderKinds(t *testing.T) {
	const seed = "${TOTPSECRET:user-a}"
	cases := []struct{ name, field string }{
		{"body", `"body":"{\"s\":\"` + seed + `\"}"`},
		{"bearer", `"bearer":"` + seed + `"`},
		{"cookie", `"cookies":{"c":"` + seed + `"}`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			doc := fmt.Sprintf(`{"schema":%q,"id":"T-1","steps":[{"n":1,"symbol":"s","method":"POST","path":"/x",%s,"expect":{}}]}`, SchemaVersion, c.field)
			_, err := ParseScenario([]byte(doc))
			if err == nil || !strings.Contains(err.Error(), "TOTPSECRET") {
				t.Fatalf("ParseScenario with %s = %v, want an error naming TOTPSECRET", c.name, err)
			}
		})
	}
	doc := fmt.Sprintf(`{"schema":%q,"id":"T-1","steps":[{"n":1,"symbol":"s","method":"POST","path":"/x","body":"{\"t\":\"${TOTP:user-a}\"}","bearer":"${TOKEN:ops}","expect":{}}]}`, SchemaVersion)
	if _, err := ParseScenario([]byte(doc)); err != nil {
		t.Errorf("known credential kinds in body and bearer must stay accepted: %v", err)
	}
}

// TestSendReadsBoundedBody: a response larger than maxResponseBody is cut, not
// buffered whole.
func TestSendReadsBoundedBody(t *testing.T) {
	body := strings.NewReader(strings.Repeat("x", 3*maxResponseBody))
	d := DoerFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(body)}, nil
	})
	r := &runner{d: d, base: "http://keyorix.test", jars: map[string]map[string]cookie{}}
	if _, err := r.send("GET", "/x", "", "", "", nil); err != nil {
		t.Fatal(err)
	}
	if got, want := body.Len(), 2*maxResponseBody; got != want {
		t.Fatalf("%d bytes left unread, want %d (read cap %d)", got, want, maxResponseBody)
	}
}
