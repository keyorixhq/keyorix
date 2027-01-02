package cmd

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// membershipFake is a server that speaks the membership routes with the real state
// machine's refusal text (internal/core: "cannot transition membership from X to Y").
type membershipFake struct {
	mu      sync.Mutex
	rows    []map[string]any // server model keys: ID, ProjectID, UserID, Role, State
	puts    []string         // "<membershipID>:<action>" in arrival order
	stale   bool             // last GET carried ?stale=true
	gotAuth string
}

func (f *membershipFake) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/api/v1/projects" && r.Method == http.MethodGet:
			_, _ = fmt.Fprint(w, `{"data":{"projects":[{"id":1,"name":"test-project"}]}}`)
		case r.URL.Path == "/api/v1/users/by-email":
			switch r.URL.Query().Get("email") {
			case "bob@example.com":
				_, _ = fmt.Fprint(w, `{"data":{"id":12,"email":"bob@example.com"}}`)
			case "nomember@example.com":
				_, _ = fmt.Fprint(w, `{"data":{"id":99,"email":"nomember@example.com"}}`)
			default:
				w.WriteHeader(http.StatusNotFound)
				_, _ = fmt.Fprint(w, `{"error":"NotFound","message":"user not found"}`)
			}
		case r.URL.Path == "/api/v1/projects/1/memberships" && r.Method == http.MethodGet:
			f.stale = r.URL.Query().Get("stale") == "true"
			f.gotAuth = r.Header.Get("Authorization")
			body, _ := json.Marshal(map[string]any{"data": map[string]any{"memberships": f.rows}})
			_, _ = w.Write(body)
		case strings.HasPrefix(r.URL.Path, "/api/v1/projects/1/memberships/") && r.Method == http.MethodPut:
			id, _ := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/api/v1/projects/1/memberships/"))
			var req struct{ Action string }
			_ = json.NewDecoder(r.Body).Decode(&req)
			f.puts = append(f.puts, fmt.Sprintf("%d:%s", id, req.Action))
			for _, row := range f.rows {
				if int(row["ID"].(int)) != id {
					continue
				}
				to := map[string]string{"verify": "identity_verified", "provision": "provisioned", "activate": "active"}[req.Action]
				next := map[string]string{"invited": "identity_verified", "identity_verified": "provisioned", "provisioned": "active"}
				cur := row["State"].(string)
				if next[cur] != to {
					w.WriteHeader(http.StatusConflict)
					_, _ = fmt.Fprintf(w, `{"error":"Error","message":"cannot transition membership from %s to %s"}`, cur, to)
					return
				}
				row["State"] = to
				body, _ := json.Marshal(map[string]any{"data": map[string]any{"membership": row}})
				_, _ = w.Write(body)
				return
			}
			w.WriteHeader(http.StatusNotFound)
			_, _ = fmt.Fprint(w, `{"error":"Error","message":"membership not found"}`)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.String())
			http.NotFound(w, r)
		}
	})
}

// newMembershipFake starts the fake with: 7 = bob (user 12) invited, 8 = user 13
// provisioned, 9 = user 14 revoked, and points the CLI at it.
func newMembershipFake(t *testing.T) *membershipFake {
	t.Helper()
	f := &membershipFake{rows: []map[string]any{
		{"ID": 7, "ProjectID": 1, "UserID": 12, "Role": "developer", "State": "invited"},
		{"ID": 8, "ProjectID": 1, "UserID": 13, "Role": "viewer", "State": "provisioned"},
		{"ID": 9, "ProjectID": 1, "UserID": 14, "Role": "viewer", "State": "revoked"},
	}}
	srv := httptest.NewServer(f.handler(t))
	t.Cleanup(srv.Close)
	setPATCreds(t, srv)
	resetMembershipFlags(t)
	return f
}

func resetMembershipFlags(t *testing.T) {
	t.Helper()
	reset := func() {
		projectMembershipListState, projectMembershipListStale, projectMembershipListFormat = "", false, outputTable
		projectMembershipAdvanceTo, projectMembershipAdvanceUser, projectMembershipAdvanceThrough = "", "", false
		projectMembershipAdvanceFormat = outputTable
	}
	reset()
	t.Cleanup(reset)
}

func TestProjectMembershipList_Table(t *testing.T) {
	f := newMembershipFake(t)
	out := captureStdout(t, func() {
		if err := runProjectMembershipList(projectMembershipListCmd, []string{"test-project"}); err != nil {
			t.Fatalf("list: %v", err)
		}
	})
	if !containsAll(out, "ID", "USER", "STATE", "ROLE", "invited", "developer", "provisioned", "revoked") {
		t.Fatalf("table missing columns or rows:\n%s", out)
	}
	if f.stale {
		t.Fatal("plain list must not send ?stale=true")
	}
	if f.gotAuth != "Bearer tok-abc" {
		t.Fatalf("request not authenticated, Authorization=%q", f.gotAuth)
	}
}

func TestProjectMembershipList_ByProjectID(t *testing.T) {
	newMembershipFake(t)
	out := captureStdout(t, func() {
		if err := runProjectMembershipList(projectMembershipListCmd, []string{"1"}); err != nil {
			t.Fatalf("list by id: %v", err)
		}
	})
	if !strings.Contains(out, "developer") {
		t.Fatalf("got:\n%s", out)
	}
}

func TestProjectMembershipList_StateFilterAndStaleFlag(t *testing.T) {
	f := newMembershipFake(t)
	projectMembershipListState, projectMembershipListStale = "invited", true
	out := captureStdout(t, func() {
		if err := runProjectMembershipList(projectMembershipListCmd, []string{"test-project"}); err != nil {
			t.Fatalf("list: %v", err)
		}
	})
	if !f.stale {
		t.Fatal("--stale must send ?stale=true")
	}
	if !strings.Contains(out, "invited") || strings.Contains(out, "provisioned") || strings.Contains(out, "revoked") {
		t.Fatalf("--state invited must keep only invited rows:\n%s", out)
	}
}

func TestProjectMembershipList_JSON(t *testing.T) {
	newMembershipFake(t)
	projectMembershipListFormat = outputJSON
	out := captureStdout(t, func() {
		if err := runProjectMembershipList(projectMembershipListCmd, []string{"test-project"}); err != nil {
			t.Fatalf("list: %v", err)
		}
	})
	var got []projectMembership
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("stdout is not a JSON array (%v):\n%s", err, out)
	}
	if len(got) != 3 || got[0].ID != 7 || got[0].UserID != 12 || got[0].State != "invited" || got[0].Role != "developer" {
		t.Fatalf("unexpected rows: %+v", got)
	}
}

// A server with MEMBERSHIP-API-FIELDS-1 sends membership_state and (with users.read)
// user_email next to the bare Go keys; the email is shown, a missing one is a "-".
func TestProjectMembershipList_ShowsEmailAndReadsMembershipState(t *testing.T) {
	f := newMembershipFake(t)
	f.rows = []map[string]any{
		{"ID": 7, "ProjectID": 1, "UserID": 12, "Role": "developer", "State": "invited", "membership_state": "invited", "user_email": "bob@example.com"},
		{"ID": 8, "ProjectID": 1, "UserID": 13, "Role": "viewer", "State": "invited", "membership_state": "provisioned"},
	}
	out := captureStdout(t, func() {
		if err := runProjectMembershipList(projectMembershipListCmd, []string{"test-project"}); err != nil {
			t.Fatalf("list: %v", err)
		}
	})
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 3 || !containsAll(lines[0], "EMAIL") {
		t.Fatalf("want a header with EMAIL and two rows:\n%s", out)
	}
	if got := strings.Fields(lines[1]); len(got) != 5 || got[2] != "bob@example.com" || got[3] != "invited" {
		t.Fatalf("row 7 must show the email: %q", lines[1])
	}
	// No user_email (no users.read, deleted user, older server): a dash, never an empty cell;
	// the state comes from membership_state.
	if got := strings.Fields(lines[2]); len(got) != 5 || got[1] != "13" || got[2] != "-" || got[3] != "provisioned" {
		t.Fatalf("row 8 must show - and membership_state: %q", lines[2])
	}

	projectMembershipListState = "provisioned"
	out = captureStdout(t, func() {
		if err := runProjectMembershipList(projectMembershipListCmd, []string{"test-project"}); err != nil {
			t.Fatalf("list --state: %v", err)
		}
	})
	if !strings.Contains(out, "provisioned") || strings.Contains(out, "bob@example.com") {
		t.Fatalf("--state filters on membership_state:\n%s", out)
	}
}

func TestProjectMembershipList_JSONCarriesNewFields(t *testing.T) {
	f := newMembershipFake(t)
	f.rows = []map[string]any{
		{"ID": 7, "ProjectID": 1, "UserID": 12, "Role": "developer", "State": "invited", "membership_state": "invited", "user_email": "bob@example.com"},
	}
	projectMembershipListFormat = outputJSON
	out := captureStdout(t, func() {
		if err := runProjectMembershipList(projectMembershipListCmd, []string{"test-project"}); err != nil {
			t.Fatalf("list: %v", err)
		}
	})
	if !containsAll(out, `"user_email": "bob@example.com"`, `"membership_state": "invited"`) {
		t.Fatalf("json must carry the server's new fields:\n%s", out)
	}
}

func TestProjectMembershipList_EmptyAndBadState(t *testing.T) {
	newMembershipFake(t)
	projectMembershipListState = "bogus"
	if err := runProjectMembershipList(projectMembershipListCmd, []string{"test-project"}); err == nil || !strings.Contains(err.Error(), "--state must be one of") {
		t.Fatalf("bad --state must be a usage error, got %v", err)
	}
	projectMembershipListState = "active"
	out := captureStdout(t, func() {
		if err := runProjectMembershipList(projectMembershipListCmd, []string{"test-project"}); err != nil {
			t.Fatalf("list: %v", err)
		}
	})
	if !strings.Contains(out, "No memberships found") {
		t.Fatalf("got:\n%s", out)
	}
}

func TestProjectMembershipAdvance_EachTransition(t *testing.T) {
	f := newMembershipFake(t)
	for _, step := range []struct{ id, to, wantState string }{
		{"7", "verify", "identity_verified"},
		{"7", "provision", "provisioned"},
		{"7", "activate", "active"},
	} {
		projectMembershipAdvanceTo = step.to
		out := captureStdout(t, func() {
			if err := runProjectMembershipAdvance(projectMembershipAdvanceCmd, []string{"test-project", step.id}); err != nil {
				t.Fatalf("advance --to %s: %v", step.to, err)
			}
		})
		if !containsAll(out, "Membership 7", step.to+" -> now "+step.wantState) {
			t.Fatalf("--to %s output:\n%s", step.to, out)
		}
	}
	if got := strings.Join(f.puts, ","); got != "7:verify,7:provision,7:activate" {
		t.Fatalf("one PUT per transition expected, got %s", got)
	}
}

func TestProjectMembershipAdvance_Conflict409NamesNextAction(t *testing.T) {
	f := newMembershipFake(t)
	projectMembershipAdvanceTo = "activate"
	err := runProjectMembershipAdvance(projectMembershipAdvanceCmd, []string{"test-project", "7"})
	if err == nil {
		t.Fatal("activate on an invited membership must fail")
	}
	msg := err.Error()
	if !containsAll(msg, "cannot transition membership from invited to active", "HTTP 409", "--to verify", "--through") {
		t.Fatalf("409 must keep the server text and name the next valid action, got:\n%s", msg)
	}
	if got := strings.Join(f.puts, ","); got != "7:activate" {
		t.Fatalf("default is exactly one transition, got PUTs %s", got)
	}
}

func TestProjectMembershipAdvance_Conflict409OtherStates(t *testing.T) {
	newMembershipFake(t)
	projectMembershipAdvanceTo = "verify"
	err := runProjectMembershipAdvance(projectMembershipAdvanceCmd, []string{"test-project", "8"})
	if err == nil || !containsAll(err.Error(), "cannot transition membership from provisioned", "--to activate") {
		t.Fatalf("got %v", err)
	}
	err = runProjectMembershipAdvance(projectMembershipAdvanceCmd, []string{"test-project", "9"})
	if err == nil || !containsAll(err.Error(), "from revoked", "invite the user again") {
		t.Fatalf("got %v", err)
	}
}

func TestProjectMembershipAdvance_ThroughRunsMissingSteps(t *testing.T) {
	f := newMembershipFake(t)
	projectMembershipAdvanceTo, projectMembershipAdvanceThrough = "activate", true
	out := captureStdout(t, func() {
		if err := runProjectMembershipAdvance(projectMembershipAdvanceCmd, []string{"test-project", "7"}); err != nil {
			t.Fatalf("advance --through: %v", err)
		}
	})
	if got := strings.Join(f.puts, ","); got != "7:verify,7:provision,7:activate" {
		t.Fatalf("got PUTs %s", got)
	}
	if !containsAll(out, "verify -> now identity_verified", "provision -> now provisioned", "activate -> now active", "role developer granted") {
		t.Fatalf("got:\n%s", out)
	}
	// From provisioned only the last step is missing.
	f.puts = nil
	if err := runProjectMembershipAdvance(projectMembershipAdvanceCmd, []string{"test-project", "8"}); err != nil {
		t.Fatalf("advance 8 --through: %v", err)
	}
	if got := strings.Join(f.puts, ","); got != "8:activate" {
		t.Fatalf("got PUTs %s", got)
	}
	// Already active: nothing to do, and no PUT is sent.
	f.puts = nil
	err := runProjectMembershipAdvance(projectMembershipAdvanceCmd, []string{"test-project", "8"})
	if err == nil || !strings.Contains(err.Error(), "already active") || len(f.puts) != 0 {
		t.Fatalf("got err=%v puts=%v", err, f.puts)
	}
}

func TestProjectMembershipAdvance_ByUserEmail(t *testing.T) {
	f := newMembershipFake(t)
	projectMembershipAdvanceTo, projectMembershipAdvanceUser = "verify", "bob@example.com"
	out := captureStdout(t, func() {
		if err := runProjectMembershipAdvance(projectMembershipAdvanceCmd, []string{"test-project"}); err != nil {
			t.Fatalf("advance --user: %v", err)
		}
	})
	if got := strings.Join(f.puts, ","); got != "7:verify" || !strings.Contains(out, "user 12") {
		t.Fatalf("got PUTs %s out:\n%s", got, out)
	}
}

func TestProjectMembershipAdvance_UnknownUser(t *testing.T) {
	f := newMembershipFake(t)
	projectMembershipAdvanceTo, projectMembershipAdvanceUser = "verify", "ghost@example.com"
	err := runProjectMembershipAdvance(projectMembershipAdvanceCmd, []string{"test-project"})
	if err == nil || !strings.Contains(err.Error(), "user not found") {
		t.Fatalf("unknown user must fail with the server's reason, got %v", err)
	}
	// A real user with no open membership in this project: says so, sends no PUT.
	projectMembershipAdvanceUser = "nomember@example.com"
	err = runProjectMembershipAdvance(projectMembershipAdvanceCmd, []string{"test-project"})
	if err == nil || !containsAll(err.Error(), "has no open membership", "invite send") {
		t.Fatalf("got %v", err)
	}
	if len(f.puts) != 0 {
		t.Fatalf("no PUT expected, got %v", f.puts)
	}
}

func TestProjectMembershipAdvance_UnknownMembershipID(t *testing.T) {
	f := newMembershipFake(t)
	projectMembershipAdvanceTo = "verify"
	err := runProjectMembershipAdvance(projectMembershipAdvanceCmd, []string{"test-project", "4242"})
	if err == nil || !strings.Contains(err.Error(), "membership not found") {
		t.Fatalf("got %v", err)
	}
	_ = f
}

func TestProjectMembershipAdvance_JSON(t *testing.T) {
	newMembershipFake(t)
	projectMembershipAdvanceTo, projectMembershipAdvanceFormat = "verify", outputJSON
	out := captureStdout(t, func() {
		if err := runProjectMembershipAdvance(projectMembershipAdvanceCmd, []string{"test-project", "7"}); err != nil {
			t.Fatalf("advance: %v", err)
		}
	})
	var got projectMembership
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("stdout must be exactly one JSON object (%v):\n%s", err, out)
	}
	if got.ID != 7 || got.State != "identity_verified" {
		t.Fatalf("got %+v", got)
	}
}

func TestProjectMembershipAdvance_UsageErrors(t *testing.T) {
	f := newMembershipFake(t)
	cases := []struct {
		name string
		set  func()
		args []string
		want string
	}{
		{"no --to", func() {}, []string{"test-project", "7"}, "--to is required"},
		{"bad --to", func() { projectMembershipAdvanceTo = "revoke" }, []string{"test-project", "7"}, "--to is required and must be"},
		{"--through with verify", func() { projectMembershipAdvanceTo, projectMembershipAdvanceThrough = "verify", true }, []string{"test-project", "7"}, "--through only applies"},
		{"id and --user", func() { projectMembershipAdvanceTo, projectMembershipAdvanceUser = "verify", "bob@example.com" }, []string{"test-project", "7"}, "not both and not neither"},
		{"neither", func() { projectMembershipAdvanceTo = "verify" }, []string{"test-project"}, "not both and not neither"},
		{"bad id", func() { projectMembershipAdvanceTo = "verify" }, []string{"test-project", "abc"}, "membership id must be a positive number"},
	}
	for _, c := range cases {
		resetMembershipFlags(t)
		c.set()
		err := runProjectMembershipAdvance(projectMembershipAdvanceCmd, c.args)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: want error containing %q, got %v", c.name, c.want, err)
		}
	}
	if len(f.puts) != 0 {
		t.Fatalf("usage errors must send nothing, got PUTs %v", f.puts)
	}
}

func TestProjectMembershipCommands_Registered(t *testing.T) {
	found, _, err := projectCmd.Find([]string{"membership", "advance"})
	if err != nil || found != projectMembershipAdvanceCmd {
		t.Fatalf("project membership advance not registered: %v", err)
	}
	found, _, err = projectCmd.Find([]string{"membership", "list"})
	if err != nil || found != projectMembershipListCmd {
		t.Fatalf("project membership list not registered: %v", err)
	}
}
