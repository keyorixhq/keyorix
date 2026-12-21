package cmd

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/cli/internal/apiclient"
)

// hostileServerText is hand-built server-side text: a screen-clear CSI, an OSC
// window-title sequence, a CR/LF that would start a forged line, a C1 single-rune CSI and
// a bidi override.
const hostileServerText = "ok\x1b[2J\x1b]0;title\x07\r\nForged: line\u009b2J\u202eevil"

// unsafeOnTerminal reports what in out a terminal would interpret rather than display:
// ESC, CR, BEL, the C1 CSI, a bidi override, or the hostile text's forged line starting
// at column 0.
func unsafeOnTerminal(out string) (string, bool) {
	for _, r := range out {
		switch r {
		case 0x1b, '\r', 0x07, 0x9b, 0x202e:
			return fmt.Sprintf("%U", r), true
		}
	}
	if strings.Contains(out, "\nForged") {
		return "a forged line", true
	}
	return "", false
}

func TestTerminalText_ProjectListEncodesServerText(t *testing.T) {
	body := fmt.Sprintf(`{"data":{"projects":[{"id":1,"name":%q,"description":%q}]}}`, "p", hostileServerText)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/projects" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, jsonEscapeControls(body))
	}))
	defer srv.Close()
	setProjectCreds(t, srv)

	out := captureStdout(t, func() {
		if err := runProjectList(projectListCmd, nil); err != nil {
			t.Fatalf("runProjectList: %v", err)
		}
	})
	if what, bad := unsafeOnTerminal(out); bad {
		t.Fatalf("project list printed %s from server text: %q", what, out)
	}
	if !strings.Contains(out, "titleForged: line") {
		t.Fatalf("printable part of the description lost: %q", out)
	}
}

func TestTerminalText_GroupRoleTableEncodesServerText(t *testing.T) {
	name, desc := hostileServerText, hostileServerText
	out := captureStdout(t, func() {
		printRBACGroupRoleTable([]apiclient.GroupRoleGrant{{Name: &name, Description: &desc}})
	})
	if what, bad := unsafeOnTerminal(out); bad {
		t.Fatalf("group role table printed %s from server text: %q", what, out)
	}
}

// jsonEscapeControls turns the Go-only escapes %q produces (\x1b, \a) into JSON \u
// escapes, so the fixture is valid JSON that decodes back to the hostile text.
func jsonEscapeControls(s string) string {
	r := strings.NewReplacer(`\x1b`, `\u001b`, `\a`, `\u0007`)
	return r.Replace(s)
}
