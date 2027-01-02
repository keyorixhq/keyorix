package cmd

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// inviteTestServer wires a project-list handler (so resolveInviteProjectID
// resolves "test-project" -> id 1) plus a caller-supplied handler for the
// invitation-specific route under test.
func inviteTestServer(t *testing.T, path string, method string, respond func(w http.ResponseWriter)) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/projects" && r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprint(w, `{"data":{"projects":[{"id":1,"name":"test-project"}]}}`)
			return
		}
		if r.URL.Path == path && r.Method == method {
			respond(w)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestRunInviteSend_RequiresEmailAndRole(t *testing.T) {
	inviteSendEmail = ""
	inviteSendRole = ""
	if err := runInviteSend(inviteSendCmd, nil); err == nil {
		t.Fatal("expected an error when --email/--role are omitted")
	}
}

func TestRunInviteSend_MatchesOldCLIOutputShape(t *testing.T) {
	srv := inviteTestServer(t, "/api/v1/projects/1/invitations", http.MethodPost, func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = fmt.Fprint(w, `{"data":{"invitation":{"ID":8,"Email":"new@example.test","Role":"viewer","ExpiresAt":null},"setup_link":{"email":"new@example.test","channel":"out_of_band","delivered":false,"link_for_admin":"https://x/accept/tok"}}}`)
	})
	setPATCreds(t, srv)
	inviteSendProject, inviteSendEmail, inviteSendRole = "test-project", "new@example.test", "viewer"
	defer func() { inviteSendProject, inviteSendEmail, inviteSendRole = "", "", "" }()

	out := captureStdout(t, func() {
		if err := runInviteSend(inviteSendCmd, nil); err != nil {
			t.Fatalf("runInviteSend: %v", err)
		}
	})
	if !containsAll(out, "Invitation sent: id=8 email=new@example.test role=viewer project=test-project",
		"Setup link (relay this to new@example.test securely", "https://x/accept/tok") {
		t.Fatalf("output missing expected fields, got: %q", out)
	}
}

// Any other delivery failure still points at credential_delivery and the resend command.
func TestInviteDeliveryError_OtherFailureStillPointsAtConfigAndResend(t *testing.T) {
	msg := inviteDeliveryError("payments", 3, "Storage failed: dial tcp: connection refused").Error()
	if !containsAll(msg, "dial tcp: connection refused", "credential_delivery",
		"keyorix invite resend --project payments --id 3") {
		t.Fatalf("got:\n%s", msg)
	}
	if containsAll(msg, "no credential_delivery.base_url") {
		t.Fatalf("the base_url explanation must not appear for an unrelated failure, got:\n%s", msg)
	}
}

func TestRunInviteList_EmptyPrintsNoInvitationsMessage(t *testing.T) {
	srv := inviteTestServer(t, "/api/v1/projects/1/invitations", http.MethodGet, func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"data":{"invitations":[]}}`)
	})
	setPATCreds(t, srv)
	inviteListProject = "test-project"
	defer func() { inviteListProject = "" }()

	out := captureStdout(t, func() {
		if err := runInviteList(inviteListCmd, nil); err != nil {
			t.Fatalf("runInviteList: %v", err)
		}
	})
	if !containsAll(out, "No invitations found.") {
		t.Fatalf("output missing the empty-state message, got: %q", out)
	}
}

func TestRunInviteList_MatchesOldCLIOutputShape(t *testing.T) {
	srv := inviteTestServer(t, "/api/v1/projects/1/invitations", http.MethodGet, func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"data":{"invitations":[{"ID":3,"Email":"pending@example.test","Role":"editor","State":"pending","ExpiresAt":null}]}}`)
	})
	setPATCreds(t, srv)
	inviteListProject = "test-project"
	defer func() { inviteListProject = "" }()

	out := captureStdout(t, func() {
		if err := runInviteList(inviteListCmd, nil); err != nil {
			t.Fatalf("runInviteList: %v", err)
		}
	})
	if !containsAll(out, "ID", "EMAIL", "ROLE", "STATE", "EXPIRES", "3", "pending@example.test", "editor", "pending") {
		t.Fatalf("output missing expected fields, got: %q", out)
	}
}

func TestRunInviteRevoke_RequiresID(t *testing.T) {
	inviteRevokeID = 0
	if err := runInviteRevoke(inviteRevokeCmd, nil); err == nil {
		t.Fatal("expected an error when --id is omitted")
	}
}

func TestRunInviteRevoke_MatchesOldCLIOutputShape(t *testing.T) {
	srv := inviteTestServer(t, "/api/v1/projects/1/invitations/3", http.MethodDelete, func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"data":null,"message":"Invitation revoked"}`)
	})
	setPATCreds(t, srv)
	inviteRevokeID, inviteRevokeProject = 3, "test-project"
	defer func() { inviteRevokeID, inviteRevokeProject = 0, "" }()

	out := captureStdout(t, func() {
		if err := runInviteRevoke(inviteRevokeCmd, nil); err != nil {
			t.Fatalf("runInviteRevoke: %v", err)
		}
	})
	if !containsAll(out, "Invitation 3 revoked.") {
		t.Fatalf("output missing expected confirmation, got: %q", out)
	}
}

func TestRunInviteResend_RequiresID(t *testing.T) {
	inviteResendID = 0
	if err := runInviteResend(inviteResendCmd, nil); err == nil {
		t.Fatal("expected an error when --id is omitted")
	}
}

func TestRunInviteResend_MatchesOldCLIOutputShape(t *testing.T) {
	srv := inviteTestServer(t, "/api/v1/projects/1/invitations/3/resend", http.MethodPost, func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"data":{"setup_link":{"email":"pending@example.test","channel":"smtp","delivered":true}}}`)
	})
	setPATCreds(t, srv)
	inviteResendID, inviteResendProject = 3, "test-project"
	defer func() { inviteResendID, inviteResendProject = 0, "" }()

	out := captureStdout(t, func() {
		if err := runInviteResend(inviteResendCmd, nil); err != nil {
			t.Fatalf("runInviteResend: %v", err)
		}
	})
	if !containsAll(out, "Invitation link reissued for invitation 3.", "Setup link delivered to pending@example.test via smtp.") {
		t.Fatalf("output missing expected fields, got: %q", out)
	}
}

func TestRunInviteList_AcceptedInviteeGetsMembershipHint(t *testing.T) {
	srv := inviteTestServer(t, "/api/v1/projects/1/invitations", http.MethodGet, func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"data":{"invitations":[{"ID":3,"Email":"bob@example.test","Role":"editor","State":"accepted","ExpiresAt":null},{"ID":4,"Email":"eve@example.test","Role":"editor","State":"accepted","ExpiresAt":null}]}}`)
	})
	setPATCreds(t, srv)
	inviteListProject = "test-project"
	defer func() { inviteListProject, inviteListFormat = "", outputTable }()

	out := captureStdout(t, func() {
		if err := runInviteList(inviteListCmd, nil); err != nil {
			t.Fatalf("runInviteList: %v", err)
		}
	})
	if !containsAll(out, "keyorix project membership list \"test-project\" --state invited") || strings.Count(out, "project membership list") != 1 {
		t.Fatalf("want exactly one hint line naming the membership command, got: %q", out)
	}

	// Structured output stays data only.
	inviteListFormat = outputJSON
	out = captureStdout(t, func() {
		if err := runInviteList(inviteListCmd, nil); err != nil {
			t.Fatalf("runInviteList json: %v", err)
		}
	})
	if strings.Contains(out, "membership") {
		t.Fatalf("json output must not carry the hint, got: %q", out)
	}
}

// inviteHintServer serves the invitations and the memberships list; memberships == ""
// answers 403 (a caller without roles.assign on the project).
func inviteHintServer(t *testing.T, invitations, memberships string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/api/v1/projects":
			_, _ = fmt.Fprint(w, `{"data":{"projects":[{"id":1,"name":"test-project"}]}}`)
		case r.URL.Path == "/api/v1/projects/1/invitations":
			_, _ = fmt.Fprint(w, invitations)
		case r.URL.Path == "/api/v1/projects/1/memberships" && memberships != "":
			_, _ = fmt.Fprint(w, memberships)
		case r.URL.Path == "/api/v1/projects/1/memberships":
			w.WriteHeader(http.StatusForbidden)
			_, _ = fmt.Fprint(w, `{"error":"Forbidden","message":"forbidden"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func runInviteListHint(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	setPATCreds(t, srv)
	inviteListProject = "test-project"
	t.Cleanup(func() { inviteListProject, inviteListFormat = "", outputTable })
	return captureStdout(t, func() {
		if err := runInviteList(inviteListCmd, nil); err != nil {
			t.Fatalf("runInviteList: %v", err)
		}
	})
}

const hintInvitations = `{"data":{"invitations":[` +
	`{"ID":3,"Email":"bob@example.test","invitee_email":"bob@example.test","Role":"editor","State":"accepted","membership_state":"accepted"},` +
	`{"ID":4,"Email":"eve@example.test","invitee_email":"eve@example.test","Role":"editor","State":"accepted","membership_state":"accepted"}]}}`

// With the memberships list the hint is exact: it names the accepted invitee whose
// membership is still onboarding and the one command that advances it, and leaves out
// the invitee whose membership is already active.
func TestRunInviteList_ExactHintFromMembershipState(t *testing.T) {
	srv := inviteHintServer(t, hintInvitations, `{"data":{"memberships":[`+
		`{"ID":7,"UserID":12,"State":"invited","membership_state":"invited","user_email":"BOB@example.test"},`+
		`{"ID":8,"UserID":13,"State":"active","membership_state":"active","user_email":"eve@example.test"}]}}`)
	out := runInviteListHint(t, srv)

	if !containsAll(out, "bob@example.test", `keyorix project membership advance "test-project" 7 --to verify`) {
		t.Fatalf("want the exact advance command for bob's membership 7, got: %q", out)
	}
	if strings.Contains(out, "--state invited") {
		t.Fatalf("every accepted invitee was matched: no generic hint, got: %q", out)
	}
	if strings.Count(out, "advance") != 1 {
		t.Fatalf("eve is active and must not get an advance line, got: %q", out)
	}
}

// Everyone accepted is already active: nothing to do, so no hint at all.
func TestRunInviteList_NoHintWhenEveryAcceptedMembershipIsActive(t *testing.T) {
	srv := inviteHintServer(t, hintInvitations, `{"data":{"memberships":[`+
		`{"ID":7,"UserID":12,"State":"active","membership_state":"active","user_email":"bob@example.test"},`+
		`{"ID":8,"UserID":13,"State":"active","membership_state":"active","user_email":"eve@example.test"}]}}`)
	if out := runInviteListHint(t, srv); strings.Contains(out, "membership") {
		t.Fatalf("all memberships active, no hint expected; got: %q", out)
	}
}

// An accepted invitee that cannot be matched (no user_email because the caller lacks
// users.read, or the memberships list is refused) keeps the generic pointer.
func TestRunInviteList_UnmatchedOrRefusedKeepsGenericHint(t *testing.T) {
	for name, memberships := range map[string]string{
		"no user_email": `{"data":{"memberships":[{"ID":7,"UserID":12,"State":"invited","membership_state":"invited"}]}}`,
		"refused":       "",
	} {
		t.Run(name, func(t *testing.T) {
			out := runInviteListHint(t, inviteHintServer(t, hintInvitations, memberships))
			if !strings.Contains(out, `keyorix project membership list "test-project" --state invited`) || strings.Contains(out, "advance") {
				t.Fatalf("want the generic hint only, got: %q", out)
			}
		})
	}
}

// The table reads invitee_email and membership_state: a pending invitation past its TTL
// arrives as membership_state expired and is listed so (and is not "accepted").
func TestRunInviteList_TableReadsInviteeEmailAndMembershipState(t *testing.T) {
	srv := inviteHintServer(t, `{"data":{"invitations":[{"ID":5,"Email":"old@example.test","invitee_email":"new@example.test","Role":"editor","State":"pending","membership_state":"expired"}]}}`, "")
	out := runInviteListHint(t, srv)
	if !containsAll(out, "new@example.test", "expired") || strings.Contains(out, "old@example.test") || strings.Contains(out, "pending") {
		t.Fatalf("want invitee_email and membership_state in the row, got: %q", out)
	}
}

func TestRunInviteList_PendingOnlyHasNoMembershipHint(t *testing.T) {
	srv := inviteTestServer(t, "/api/v1/projects/1/invitations", http.MethodGet, func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"data":{"invitations":[{"ID":3,"Email":"pending@example.test","Role":"editor","State":"pending","ExpiresAt":null}]}}`)
	})
	setPATCreds(t, srv)
	inviteListProject = "test-project"
	defer func() { inviteListProject = "" }()

	out := captureStdout(t, func() {
		if err := runInviteList(inviteListCmd, nil); err != nil {
			t.Fatalf("runInviteList: %v", err)
		}
	})
	if strings.Contains(out, "membership") {
		t.Fatalf("no accepted invitation, no hint; got: %q", out)
	}
}
