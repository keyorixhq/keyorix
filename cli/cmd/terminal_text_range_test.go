package cmd

// End-to-end proof for the print sites the range-variable guard rule found
// (TestTerminalText_ForeignFieldsAreEncoded): each command is run against a server that
// answers with a hostile string and its output must carry no raw control sequence.

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/cli/internal/apiclient"
)

func rangeSiteCheck(t *testing.T, what, out string) {
	t.Helper()
	if w, bad := unsafeOnTerminal(out); bad {
		t.Errorf("%s printed %s from server text: %q", what, w, out)
	}
}

func TestTerminalText_RangeSite_RequestListReason(t *testing.T) {
	list := jsonEscapeControls(fmt.Sprintf(`{"data":{"access_requests":[{"ID":7,"ProjectID":1,"UserID":3,"SuggestedRole":"viewer","State":"pending","Reason":%q}]}}`, hostileServerText))
	user := jsonEscapeControls(fmt.Sprintf(`{"data":{"id":3,"username":%q}}`, hostileServerText))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(r.URL.Path, "access-requests"):
			_, _ = fmt.Fprint(w, list)
		case strings.Contains(r.URL.Path, "/users/"):
			_, _ = fmt.Fprint(w, user)
		default:
			t.Logf("unhandled path %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	setProjectCreds(t, srv)
	oldID, oldName, oldFmt := requestListProjectID, requestListProject, requestListFormat
	requestListProjectID, requestListProject, requestListFormat = 1, "", outputTable
	defer func() { requestListProjectID, requestListProject, requestListFormat = oldID, oldName, oldFmt }()
	out := captureStdout(t, func() {
		if err := runRequestList(requestListCmd, nil); err != nil {
			t.Fatalf("runRequestList: %v", err)
		}
	})
	if !strings.Contains(out, "REASON") || !strings.Contains(out, "Forged") {
		t.Fatalf("list not printed: %q", out)
	}
	rangeSiteCheck(t, "request list", out)
}

func TestTerminalText_RangeSite_SecretDepsNote(t *testing.T) {
	note, name := hostileServerText, "db"
	out := captureStdout(t, func() {
		printSecretDependencies(&apiclient.SecretDependencies{DependsOn: &[]apiclient.SecretDependencyEdge{{Note: &note, SecretName: &name}}})
	})
	rangeSiteCheck(t, "secret deps", out)
}

func TestTerminalText_RangeSite_SecretListName(t *testing.T) {
	name := "a\x1b[2J\u202eb"
	out := captureStdout(t, func() {
		displaySecretsTable([]apiclient.SecretListEntry{{Name: &name}}, 1, 1, 20)
	})
	rangeSiteCheck(t, "secret list", out)
}

func TestTerminalText_RangeSite_SecretDiffName(t *testing.T) {
	out := captureStdout(t, func() { printSecretDiff(hostileServerText, 1, 2, nil, nil, false) })
	rangeSiteCheck(t, "secret diff", out)
}

func TestTerminalText_RangeSite_SecretTags(t *testing.T) {
	out := captureStdout(t, func() { printSecretTags([]string{"a\u202eb"}) })
	rangeSiteCheck(t, "secret tags", out)
}

func TestTerminalText_RangeSite_DegradedReasons(t *testing.T) {
	out := captureStdout(t, func() {
		printCampaignDegradedWarning(campaignView{Degraded: true, DegradedReasons: []string{hostileServerText}})
	})
	rangeSiteCheck(t, "access-review degraded warning", out)
	d := true
	out = captureStdout(t, func() { printAccessListDegraded(&d, &[]string{hostileServerText}) })
	rangeSiteCheck(t, "secret access degraded warning", out)
}

func TestTerminalText_RangeSite_ProjectHealth(t *testing.T) {
	out := captureStdout(t, func() {
		printProjectHealthTable(hostileServerText, &projectHealthSummary{TopRiskSecrets: []projectHealthSecretScore{{SecretName: "s", Band: hostileServerText}}})
	})
	rangeSiteCheck(t, "project health", out)
}
