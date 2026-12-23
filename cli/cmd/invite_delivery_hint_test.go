package cmd

import (
	"fmt"
	"net/http"
	"testing"
)

// N16-FIXES-1: on a fresh install the server creates the invitation but answers
// delivery_error "credential_delivery.base_url is required"; the CLI error must name the
// setting, where it is documented, the command that reissues the link and the no-email
// alternative, not just repeat the server text. Own file, and it touches no new symbol,
// so before the fix it fails on its assertion, not on a build error.
func TestRunInviteSend_DeliveryErrorNamesTheMissingConfig(t *testing.T) {
	srv := inviteTestServer(t, "/api/v1/projects/1/invitations", http.MethodPost, func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = fmt.Fprint(w, `{"data":{"invitation":{"ID":8,"Email":"new@example.test","Role":"viewer","ExpiresAt":null},"delivery_error":"Validation error: credential_delivery.base_url is required to issue a setup link"}}`)
	})
	setPATCreds(t, srv)
	inviteSendProject, inviteSendEmail, inviteSendRole = "test-project", "new@example.test", "viewer"
	defer func() { inviteSendProject, inviteSendEmail, inviteSendRole = "", "", "" }()

	var err error
	out := captureStdout(t, func() { err = runInviteSend(inviteSendCmd, nil) })
	if err == nil {
		t.Fatal("a delivery error must fail the command")
	}
	if !containsAll(out, "Invitation created: id=8") {
		t.Fatalf("stdout must still report the created invitation, got: %q", out)
	}
	msg := err.Error()
	if !containsAll(msg,
		"credential_delivery.base_url is required to issue a setup link", // the server's own text is kept
		"keyorix.yaml",
		"docs/CONFIGURATION.md#credential_delivery",
		"keyorix invite resend --project test-project --id 8",
		"printed for you to pass on",
		"user create --one-time-password",
	) {
		t.Fatalf("delivery error lacks the configuration hint, got:\n%s", msg)
	}
}
