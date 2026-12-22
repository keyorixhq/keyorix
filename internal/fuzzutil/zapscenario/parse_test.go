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
	for _, ok := range []struct{ path, jar string }{{"/x", ""}, {"/x/${ID:user-b}", "main"}, {"/x/${CAPTURE:a|1}", "other"}} {
		if _, err := ParseScenario(scenarioJSON(ok.path, ok.jar)); err != nil {
			t.Errorf("ParseScenario(%q, jar %q): %v", ok.path, ok.jar, err)
		}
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
