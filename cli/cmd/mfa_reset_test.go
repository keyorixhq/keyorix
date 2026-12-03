package cmd

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
)

type mfaResetCall struct {
	method, path, query, auth string
	body                      map[string]any
}

// mfaResetServer answers every request with status/body, records the last one, and
// points the CLI at it with a session token and a step-up code in the environment.
func mfaResetServer(t *testing.T, status int, respBody string) (*httptest.Server, *mfaResetCall, *atomic.Int32) {
	t.Helper()
	var last mfaResetCall
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		last = mfaResetCall{method: r.Method, path: r.URL.Path, query: r.URL.RawQuery, auth: r.Header.Get("Authorization")}
		raw, _ := io.ReadAll(r.Body)
		if len(raw) > 0 {
			_ = json.Unmarshal(raw, &last.body)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = fmt.Fprint(w, respBody)
	}))
	t.Cleanup(srv.Close)
	t.Setenv("KEYORIX_SERVER", srv.URL)
	t.Setenv("KEYORIX_TOKEN", "tok-admin")
	t.Setenv("KEYORIX_MFA_CODE", "123456")
	t.Setenv("KEYORIX_MFA_CODE_FILE", "")
	return srv, &last, &calls
}

// resetMFAResetFlags puts every mfa-reset flag variable back to its default; the
// variables are package-level, so one test would otherwise leak into the next.
func resetMFAResetFlags(t *testing.T) {
	t.Helper()
	zero := func() {
		mfaResetUser, mfaResetReason, mfaResetVerifiedBy, mfaResetEvidence, mfaResetStatus = "", "", "", "", ""
		mfaResetFormat = outputTable
	}
	zero()
	t.Cleanup(zero)
}

func setMFAResetRequestFlags(t *testing.T) {
	t.Helper()
	resetMFAResetFlags(t)
	mfaResetUser, mfaResetReason, mfaResetVerifiedBy, mfaResetEvidence = "alice", "lost phone", "video", "INC-1"
}

func exitCodeOf(err error) int {
	code, _ := classifyError(err, true)
	return code
}

const mfaResetReqJSON = `{"id":7,"target_user_id":42,"requested_by":1,"reason":"lost phone","verified_by":"video","evidence":"INC-1","status":"pending","effective_status":"pending","created_at":"2026-12-02T10:00:00Z","expires_at":"2026-12-03T10:00:00Z"}`

func TestMFAResetRequest_Success(t *testing.T) {
	_, last, _ := mfaResetServer(t, 201, `{"success":true,"message":"MFA reset requested; a different administrator must approve it","data":{"request":`+mfaResetReqJSON+`}}`)
	setMFAResetRequestFlags(t)

	out := captureStdout(t, func() {
		if err := runMFAResetRequest(mfaResetRequestCmd, nil); err != nil {
			t.Fatalf("runMFAResetRequest: %v", err)
		}
	})
	if last.method != http.MethodPost || last.path != "/api/v1/mfa-reset-requests" {
		t.Fatalf("called %s %s", last.method, last.path)
	}
	if last.auth != "Bearer tok-admin" {
		t.Fatalf("Authorization = %q", last.auth)
	}
	for k, want := range map[string]string{"user": "alice", "reason": "lost phone", "verified_by": "video", "evidence": "INC-1", "code": "123456"} {
		if got, _ := last.body[k].(string); got != want {
			t.Errorf("body[%s] = %q, want %q", k, got, want)
		}
	}
	for _, want := range []string{"request 7", "DIFFERENT global administrator", "2026-12-03 10:00 UTC", "keyorix mfa-reset approve 7"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "123456") {
		t.Errorf("output echoes the step-up code:\n%s", out)
	}
}

func TestMFAResetRequest_JSONOutput(t *testing.T) {
	mfaResetServer(t, 201, `{"data":{"request":`+mfaResetReqJSON+`}}`)
	setMFAResetRequestFlags(t)
	mfaResetFormat = outputJSON

	out := captureStdout(t, func() {
		if err := runMFAResetRequest(mfaResetRequestCmd, nil); err != nil {
			t.Fatalf("runMFAResetRequest: %v", err)
		}
	})
	var got map[string]any
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("stdout is not JSON: %v\n%s", err, out)
	}
	if got["id"] != float64(7) || got["target_user_id"] != float64(42) || got["effective_status"] != "pending" {
		t.Fatalf("json = %v", got)
	}
}

func TestMFAResetRequest_ServerRefusals(t *testing.T) {
	cases := []struct {
		name     string
		status   int
		body     string
		wantExit int
		wantText string
	}{
		{"403 no MFA of own (step-up not possible)", 403, `{"error":"MFAEnrollmentRequired","message":"you need MFA of your own to request an MFA reset"}`, exitPermission, "you need MFA of your own"},
		{"403 not an administrator", 403, `{"error":"PermissionDenied","message":"only a global administrator can reset MFA"}`, exitPermission, "only a global administrator"},
		{"404 unknown user", 404, `{"error":"NotFound","message":"user not found"}`, exitNotFound, "user not found"},
		{"409 duplicate pending", 409, `{"error":"Conflict","message":"an MFA reset request is already pending for this user"}`, exitFailure, "already pending"},
		{"401 expired session", 401, `{"error":"Unauthorized","message":"invalid token"}`, exitAuth, "keyorix login"},
		{"400 wrong code", 400, `{"error":"Error","message":"verification failed"}`, exitFailure, "verification failed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mfaResetServer(t, tc.status, tc.body)
			setMFAResetRequestFlags(t)
			err := runMFAResetRequest(mfaResetRequestCmd, nil)
			if err == nil {
				t.Fatal("want an error")
			}
			if got := exitCodeOf(err); got != tc.wantExit {
				t.Errorf("exit code = %d, want %d (%v)", got, tc.wantExit, err)
			}
			if !strings.Contains(err.Error(), tc.wantText) || !strings.Contains(err.Error(), fmt.Sprintf("HTTP %d", tc.status)) {
				t.Errorf("error = %q, want the server text %q and its status", err, tc.wantText)
			}
		})
	}
}

func TestMFAResetRequest_UsageErrorsSendNothing(t *testing.T) {
	cases := map[string]func(){
		"--user is required":        func() { mfaResetUser = "" },
		"--reason is required":      func() { mfaResetReason = "  " },
		"--verified-by is required": func() { mfaResetVerifiedBy = "" },
		"must be one of":            func() { mfaResetVerifiedBy = "telepathy" },
		"unsupported output format": func() { mfaResetFormat = "xml" },
	}
	for want, mutate := range cases {
		t.Run(want, func(t *testing.T) {
			_, _, calls := mfaResetServer(t, 201, `{}`)
			setMFAResetRequestFlags(t)
			mutate()
			err := runMFAResetRequest(mfaResetRequestCmd, nil)
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("err = %v, want %q", err, want)
			}
			if exitCodeOf(err) != exitUsage {
				t.Errorf("exit code = %d, want %d", exitCodeOf(err), exitUsage)
			}
			if calls.Load() != 0 {
				t.Errorf("server was called %d times", calls.Load())
			}
		})
	}
}

func TestMFAReset_NoSessionIsAuthError(t *testing.T) {
	_, _, calls := mfaResetServer(t, 201, `{}`)
	t.Setenv("KEYORIX_TOKEN", "")
	t.Setenv("HOME", t.TempDir())
	setMFAResetRequestFlags(t)
	err := runMFAResetRequest(mfaResetRequestCmd, nil)
	if err == nil || !strings.Contains(err.Error(), "keyorix login") {
		t.Fatalf("err = %v, want the sign-in instruction", err)
	}
	if exitCodeOf(err) != exitAuth {
		t.Errorf("exit code = %d, want %d", exitCodeOf(err), exitAuth)
	}
	if calls.Load() != 0 {
		t.Errorf("server was called %d times", calls.Load())
	}
}

// With no KEYORIX_MFA_CODE and no terminal the step-up code is missing: the command
// must stop before sending anything, not send an empty code.
func TestMFAResetRequest_NoCodeAvailableSendsNothing(t *testing.T) {
	_, _, calls := mfaResetServer(t, 201, `{}`)
	t.Setenv("KEYORIX_MFA_CODE", "")
	setMFAResetRequestFlags(t)

	devNull, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = devNull.Close() }()
	oldStdin := os.Stdin
	os.Stdin = devNull
	resetStdinReader()
	defer func() { os.Stdin = oldStdin; resetStdinReader() }()

	_, stderr := captureStdoutAndStderr(t, func() {
		err = runMFAResetRequest(mfaResetRequestCmd, nil)
	})
	if err == nil || !strings.Contains(err.Error(), "code is required") {
		t.Fatalf("err = %v, want code is required", err)
	}
	if !strings.Contains(stderr, "authenticator (TOTP) code") {
		t.Errorf("no prompt on stderr: %q", stderr)
	}
	if calls.Load() != 0 {
		t.Errorf("server was called %d times", calls.Load())
	}
}

// The step-up code and the one-time password never travel as flags.
func TestMFAReset_NoSecretFlags(t *testing.T) {
	for _, c := range mfaResetCmd.Commands() {
		for _, name := range []string{"code", "password", "one-time-password", "totp"} {
			if c.Flags().Lookup(name) != nil {
				t.Errorf("%s has a --%s flag; secrets must come from env, file or prompt", c.CommandPath(), name)
			}
		}
	}
}

const mfaResetListJSON = `{"data":{"requests":[` + mfaResetReqJSON + `,{"id":6,"target_user_id":40,"requested_by":2,"reason":"old\u001b[31mred","verified_by":"ticket","status":"approved","effective_status":"expired","created_at":"2026-11-01T10:00:00Z","expires_at":"2026-11-02T10:00:00Z"}]}}`

func TestMFAResetList_TablePendingFilterAndSanitising(t *testing.T) {
	_, last, _ := mfaResetServer(t, 200, mfaResetListJSON)
	resetMFAResetFlags(t)
	mfaResetStatus = "pending"

	out := captureStdout(t, func() {
		if err := runMFAResetList(mfaResetListCmd, nil); err != nil {
			t.Fatalf("runMFAResetList: %v", err)
		}
	})
	if last.method != http.MethodGet || last.path != "/api/v1/mfa-reset-requests" || last.query != "status=pending" {
		t.Fatalf("called %s %s?%s", last.method, last.path, last.query)
	}
	for _, want := range []string{"ID", "STATUS", "lost phone", "expired", "2026-12-03 10:00"} {
		if !strings.Contains(out, want) {
			t.Errorf("table lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "\x1b") {
		t.Errorf("a server-sent escape sequence reached the terminal: %q", out)
	}
}

func TestMFAResetList_NoFilterSendsNoQuery(t *testing.T) {
	_, last, _ := mfaResetServer(t, 200, mfaResetListJSON)
	resetMFAResetFlags(t)
	captureStdout(t, func() {
		if err := runMFAResetList(mfaResetListCmd, nil); err != nil {
			t.Fatal(err)
		}
	})
	if last.query != "" {
		t.Fatalf("query = %q, want none", last.query)
	}
}

func TestMFAResetList_JSONAndEmpty(t *testing.T) {
	mfaResetServer(t, 200, mfaResetListJSON)
	resetMFAResetFlags(t)
	mfaResetFormat = outputJSON
	out := captureStdout(t, func() {
		if err := runMFAResetList(mfaResetListCmd, nil); err != nil {
			t.Fatal(err)
		}
	})
	var got []map[string]any
	if err := json.Unmarshal([]byte(out), &got); err != nil || len(got) != 2 || got[0]["id"] != float64(7) {
		t.Fatalf("json = %q (%v)", out, err)
	}

	mfaResetServer(t, 200, `{"data":{"requests":[]}}`)
	mfaResetFormat = outputJSON
	out = captureStdout(t, func() {
		if err := runMFAResetList(mfaResetListCmd, nil); err != nil {
			t.Fatal(err)
		}
	})
	if strings.TrimSpace(out) != "[]" {
		t.Errorf("empty json list = %q, want []", out)
	}

	mfaResetFormat = outputTable
	mfaResetStatus = "pending"
	out = captureStdout(t, func() {
		if err := runMFAResetList(mfaResetListCmd, nil); err != nil {
			t.Fatal(err)
		}
	})
	if !strings.Contains(out, "No pending MFA reset requests.") {
		t.Errorf("empty table = %q", out)
	}
}

func TestMFAResetList_Refusals(t *testing.T) {
	mfaResetServer(t, 403, `{"error":"PermissionDenied","message":"only a global administrator can list MFA reset requests"}`)
	resetMFAResetFlags(t)
	err := runMFAResetList(mfaResetListCmd, nil)
	if err == nil || exitCodeOf(err) != exitPermission || !strings.Contains(err.Error(), "global administrator") {
		t.Fatalf("err = %v (exit %d), want a 403 refusal", err, exitCodeOf(err))
	}

	_, _, calls := mfaResetServer(t, 200, `{}`)
	mfaResetStatus = "approved"
	err = runMFAResetList(mfaResetListCmd, nil)
	if err == nil || exitCodeOf(err) != exitUsage || calls.Load() != 0 {
		t.Fatalf("err = %v, calls = %d; want a usage error and no request", err, calls.Load())
	}
}

const mfaResetApprovalJSON = `{"message":"MFA reset approved","data":{"request_id":7,"user_id":42,"username":"alice","one_time_password":"Otp-Zx81-Qv","expires_at":"2026-12-03T10:00:00Z"}}`

func TestMFAResetApprove_PrintsOneTimePasswordOnceAndSendsCode(t *testing.T) {
	_, last, _ := mfaResetServer(t, 200, mfaResetApprovalJSON)
	resetMFAResetFlags(t)

	out := captureStdout(t, func() {
		if err := runMFAResetApprove(mfaResetApproveCmd, []string{"7"}); err != nil {
			t.Fatalf("runMFAResetApprove: %v", err)
		}
	})
	if last.method != http.MethodPost || last.path != "/api/v1/mfa-reset-requests/7/approve" {
		t.Fatalf("called %s %s", last.method, last.path)
	}
	if got, _ := last.body["code"].(string); got != "123456" {
		t.Errorf("body code = %q", got)
	}
	if n := strings.Count(out, "Otp-Zx81-Qv"); n != 1 {
		t.Errorf("one-time password printed %d times, want exactly once:\n%s", n, out)
	}
	for _, want := range []string{"alice", "out of band", "mfa enroll"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

func TestMFAResetApprove_JSONOutput(t *testing.T) {
	mfaResetServer(t, 200, mfaResetApprovalJSON)
	resetMFAResetFlags(t)
	mfaResetFormat = outputJSON
	out := captureStdout(t, func() {
		if err := runMFAResetApprove(mfaResetApproveCmd, []string{"7"}); err != nil {
			t.Fatal(err)
		}
	})
	var got map[string]any
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("stdout is not JSON: %v\n%s", err, out)
	}
	if got["one_time_password"] != "Otp-Zx81-Qv" || got["request_id"] != float64(7) || got["username"] != "alice" {
		t.Fatalf("json = %v", got)
	}
}

func TestMFAResetApprove_ServerRefusalsNeverPrintThePassword(t *testing.T) {
	cases := []struct {
		name     string
		status   int
		body     string
		wantExit int
		wantText string
	}{
		{"403 self approval", 403, `{"error":"PermissionDenied","message":"you cannot approve your own MFA reset request"}`, exitPermission, "your own"},
		{"403 no MFA of own", 403, `{"error":"MFAEnrollmentRequired","message":"you need MFA of your own"}`, exitPermission, "keyorix mfa enroll"},
		{"404 no such request", 404, `{"error":"NotFound","message":"MFA reset request not found"}`, exitNotFound, "not found"},
		{"409 replay", 409, `{"error":"Conflict","message":"this request was already decided"}`, exitFailure, "already decided"},
		{"409 expired", 409, `{"error":"Conflict","message":"this request has expired"}`, exitFailure, "expired"},
		{"503 audit log down", 503, `{"error":"AuditUnavailable","message":"the audit log is unavailable; nothing was reset"}`, exitFailure, "nothing was reset"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mfaResetServer(t, tc.status, tc.body)
			resetMFAResetFlags(t)
			var err error
			out := captureStdout(t, func() { err = runMFAResetApprove(mfaResetApproveCmd, []string{"7"}) })
			if err == nil {
				t.Fatal("want an error")
			}
			if got := exitCodeOf(err); got != tc.wantExit {
				t.Errorf("exit code = %d, want %d (%v)", got, tc.wantExit, err)
			}
			if !strings.Contains(err.Error(), tc.wantText) {
				t.Errorf("error = %q, want %q", err, tc.wantText)
			}
			if out != "" {
				t.Errorf("stdout = %q, want nothing on a refusal", out)
			}
		})
	}
}

// The generic 403 hint ("ask a project admin, or request access") does not apply to an MFA
// reset; the command names who can do it instead, and keeps the MFA-enrolment hint.
func TestMFAReset_403HintFitsTheFlow(t *testing.T) {
	mfaResetServer(t, 403, `{"error":"PermissionDenied","message":"the requester cannot approve their own MFA reset request"}`)
	resetMFAResetFlags(t)
	err := runMFAResetApprove(mfaResetApproveCmd, []string{"7"})
	if err == nil || !strings.Contains(err.Error(), "approved by a different one") || strings.Contains(err.Error(), "request access") {
		t.Fatalf("err = %v, want the MFA-reset hint and not the generic one", err)
	}
	if exitCodeOf(err) != exitPermission {
		t.Errorf("exit code = %d, want %d", exitCodeOf(err), exitPermission)
	}
}

func TestMFAResetApproveAndCancel_BadIDSendsNothing(t *testing.T) {
	_, _, calls := mfaResetServer(t, 200, `{}`)
	resetMFAResetFlags(t)
	for _, id := range []string{"abc", "0", "-3", "7x"} {
		for name, run := range map[string]func(*testing.T, []string) error{
			"approve": func(_ *testing.T, a []string) error { return runMFAResetApprove(mfaResetApproveCmd, a) },
			"cancel":  func(_ *testing.T, a []string) error { return runMFAResetCancel(mfaResetCancelCmd, a) },
		} {
			err := run(t, []string{id})
			if err == nil || exitCodeOf(err) != exitUsage {
				t.Errorf("%s %q: err = %v (exit %d), want a usage error", name, id, err, exitCodeOf(err))
			}
		}
	}
	if calls.Load() != 0 {
		t.Errorf("server was called %d times", calls.Load())
	}
}

func TestMFAResetCancel_SuccessAndRefusals(t *testing.T) {
	_, last, _ := mfaResetServer(t, 200, `{"message":"MFA reset request cancelled"}`)
	resetMFAResetFlags(t)
	out := captureStdout(t, func() {
		if err := runMFAResetCancel(mfaResetCancelCmd, []string{"7"}); err != nil {
			t.Fatal(err)
		}
	})
	if last.method != http.MethodPost || last.path != "/api/v1/mfa-reset-requests/7/cancel" {
		t.Fatalf("called %s %s", last.method, last.path)
	}
	if len(last.body) != 0 {
		t.Errorf("cancel sent a body: %v", last.body)
	}
	if !strings.Contains(out, "Cancelled MFA reset request 7.") {
		t.Errorf("output = %q", out)
	}

	mfaResetServer(t, 404, `{"error":"NotFound","message":"MFA reset request not found"}`)
	if err := runMFAResetCancel(mfaResetCancelCmd, []string{"9"}); err == nil || exitCodeOf(err) != exitNotFound {
		t.Errorf("404: err = %v (exit %d)", err, exitCodeOf(err))
	}
	mfaResetServer(t, 409, `{"error":"Conflict","message":"this request was already decided"}`)
	if err := runMFAResetCancel(mfaResetCancelCmd, []string{"9"}); err == nil || exitCodeOf(err) != exitFailure {
		t.Errorf("409: err = %v (exit %d)", err, exitCodeOf(err))
	}
}
