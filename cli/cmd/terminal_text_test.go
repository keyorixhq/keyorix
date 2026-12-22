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

func TestTerminalText_DependencyNoteEncoded(t *testing.T) {
	id, name, note := 1, "s", hostileServerText
	out := captureStdout(t, func() {
		printSecretDependencies(&apiclient.SecretDependencies{
			DependsOn: &[]apiclient.SecretDependencyEdge{{Id: &id, SecretId: &id, SecretName: &name, Note: &note}},
		})
	})
	if what, bad := unsafeOnTerminal(out); bad {
		t.Fatalf("secret deps printed %s from an edge note: %q", what, out)
	}
	if !strings.Contains(out, "titleForged: line") {
		t.Fatalf("printable part of the note lost: %q", out)
	}
}

func TestTerminalText_SecretTagsEncoded(t *testing.T) {
	out := captureStdout(t, func() { printSecretTags([]string{"a", hostileServerText}) })
	if what, bad := unsafeOnTerminal(out); bad {
		t.Fatalf("secret tags printed %s from a tag: %q", what, out)
	}
}

// The reason is written by the requester and read by the approver, who decides on it;
// the roles and the requester's username are server text as well.
func TestTerminalText_RequestListEncodesServerText(t *testing.T) {
	hostile := jsonEscapeControls(fmt.Sprintf("%q", hostileServerText))
	srv := newNoListingServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/v1/projects/7/access-requests" && r.Method == http.MethodGet:
			_, _ = fmt.Fprintf(w, `{"data":{"access_requests":[{"ID":1,"ProjectID":7,"UserID":2,"State":"pending","SuggestedRole":%[1]s,"GrantedRole":%[1]s,"Reason":%[1]s}]}}`, hostile)
		case r.URL.Path == "/api/v1/users/2" && r.Method == http.MethodGet:
			_, _ = fmt.Fprintf(w, `{"data":{"id":2,"username":%s}}`, hostile)
		default:
			http.NotFound(w, r)
		}
	})
	defer srv.Close()
	setRequestCreds(t, srv)
	requestListProject, requestListProjectID = "", 7
	t.Cleanup(func() { requestListProjectID = 0 })

	out := captureStdout(t, func() {
		if err := runRequestList(requestListCmd, nil); err != nil {
			t.Fatalf("runRequestList: %v", err)
		}
	})
	if what, bad := unsafeOnTerminal(out); bad {
		t.Fatalf("request list printed %s from server text: %q", what, out)
	}
	if !strings.Contains(out, "Forged") {
		t.Fatalf("printable part of the reason lost: %q", out)
	}
}

// dotenv lines are written byte for byte (//textsafety:raw), so a name that would carry
// terminal control or bidi characters is refused instead of written.
func TestTerminalText_DotenvRefusesUnsafeNames(t *testing.T) {
	for _, name := range []string{"A\x1b[2J", "A\u202eB", "A\u009bB", "A\x07", "A\xffB"} {
		var b strings.Builder
		if err := writeDotenv(&b, []exportedSecret{{ID: 1, Name: name, Value: "v"}}); err == nil {
			t.Errorf("name %q: exported, want a refusal; wrote %q", name, b.String())
		} else if b.Len() != 0 {
			t.Errorf("name %q: refused but wrote %q", name, b.String())
		}
	}
	var b strings.Builder
	if err := writeDotenv(&b, []exportedSecret{{ID: 1, Name: "DB_PASSWORD", Value: "v"}}); err != nil || !strings.Contains(b.String(), "DB_PASSWORD=v\n") {
		t.Fatalf("plain name: err=%v out=%q", err, b.String())
	}
}

// secret info prints every field through a local closure, and secret diff through a
// parameter: both paths the guard does not follow.
func TestTerminalText_SecretInfoAndDiffEncodeServerText(t *testing.T) {
	h := jsonEscapeControls(fmt.Sprintf("%q", hostileServerText))
	srv := secretOpsServer(t,
		secretJSONRoute(http.MethodGet, "/api/v1/secrets/1", fmt.Sprintf(`{"data":{"id":1,"name":"s","type":%[1]s,"status":%[1]s,"classification":%[1]s,"owner_id":9,"created_by":%[1]s,"description":%[1]s}}`, h)),
		secretJSONRoute(http.MethodGet, "/api/v1/secrets/1/tags", fmt.Sprintf(`{"data":{"tags":[%s]}}`, h)),
	)
	setPATCreds(t, srv)
	secretInfoID = 1
	t.Cleanup(func() { secretInfoID = 0 })

	out := captureStdout(t, func() {
		if err := secretInfoCmd.RunE(secretInfoCmd, nil); err != nil {
			t.Fatalf("secretInfoCmd: %v", err)
		}
		printSecretDiff(hostileServerText, 1, 2, nil, nil, false)
	})
	if what, bad := unsafeOnTerminal(out); bad {
		t.Fatalf("secret info / diff printed %s from server text: %q", what, out)
	}
	if !strings.Contains(out, "titleForged: line") {
		t.Fatalf("printable part of the server text lost: %q", out)
	}
}
