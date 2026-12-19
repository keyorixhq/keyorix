package http

import (
	"context"
	"testing"

	"github.com/keyorixhq/keyorix/internal/core"
	customMiddleware "github.com/keyorixhq/keyorix/server/middleware"
)

// The path-consistency oracle over the auth state machine harness (MFA
// subject, the production cache invalidator and clearer wired): after each
// sequence of account-state changes, the subject's session is asked three
// ways (HTTP from the cache, HTTP after its cache entry is dropped, gRPC) and
// the answers must agree on authentication, outside authPathTombstoneWindow.

type authPathEvent struct {
	name     string
	restrict bool // the event restricts the account (for the tolerance)
	apply    func(ctx context.Context, c *core.KeyorixCore, opsID, subjectID uint) error
}

var (
	authPathRestrict = authPathEvent{"require-password-reset", true, func(ctx context.Context, c *core.KeyorixCore, ops, sub uint) error {
		return c.RequirePasswordReset(ctx, ops, sub)
	}}
	authPathSuspend = authPathEvent{"suspend", false, func(ctx context.Context, c *core.KeyorixCore, ops, sub uint) error {
		return c.SuspendUser(ctx, ops, sub)
	}}
	authPathReactivate = authPathEvent{"reactivate", false, func(ctx context.Context, c *core.KeyorixCore, ops, sub uint) error {
		return c.ReactivateUser(ctx, ops, sub)
	}}
)

// authFSMPaths logs the subject in, uses the session once (cached), applies
// events and returns the three answers plus the last event's kind.
func authFSMPaths(t *testing.T, tpl *fsmTemplate, cl *fsmClient, events []authPathEvent) (map[string]string, string) {
	t.Helper()
	ctx := context.Background()
	for _, sym := range []string{symLoginOK, symMFAOK} {
		if out := cl.step(sym); out[:3] != "2xx" {
			t.Fatalf("setup %s: %s", sym, out)
		}
	}
	token := cl.jar[customMiddleware.SessionCookieName].value
	if token == "" {
		t.Fatal("no session cookie after login")
	}
	if got := authPathHTTP(cl.router, token); got != authPathAuthenticated {
		t.Fatalf("premise: new session answers %s", got)
	}
	ops, err := cl.core.Storage().GetUserByUsername(ctx, "ops")
	if err != nil {
		t.Fatal(err)
	}
	last := ""
	for _, ev := range events {
		if err := ev.apply(ctx, cl.core, ops.ID, tpl.subjectID); err != nil {
			t.Fatalf("%s: %v", ev.name, err)
		}
		last = ""
		if ev.restrict {
			last = authPathEventRestrict
		}
	}
	paths := map[string]string{"http-cache": authPathHTTP(cl.router, token)}
	customMiddleware.ClearTokenCacheForToken(token)
	paths["http-storage"] = authPathHTTP(cl.router, token)
	paths["grpc"] = authPathGRPC(t, dialAuthPathGRPC(t, cl.core), token)
	return paths, last
}

func TestAuthFSM_PathConsistency(t *testing.T) {
	tpl, t0 := fsmSetup(t)
	cases := []struct {
		events    []authPathEvent
		want      string // what the storage paths answer
		tolerated bool   // the disagreement authPathTombstoneWindow covers is expected
	}{
		{nil, authPathAuthenticated, false},
		{[]authPathEvent{authPathRestrict}, authPathAuthenticated, true},
		{[]authPathEvent{authPathSuspend}, authPathUnauthenticated, false},
		{[]authPathEvent{authPathSuspend, authPathReactivate}, authPathUnauthenticated, false}, // suspension ends the session
		{[]authPathEvent{authPathRestrict, authPathReactivate}, authPathAuthenticated, false},
		{[]authPathEvent{authPathRestrict, authPathSuspend}, authPathUnauthenticated, false},
		{[]authPathEvent{authPathRestrict, authPathReactivate, authPathRestrict}, authPathAuthenticated, true},
	}
	for _, tc := range cases {
		name := "none"
		for i, ev := range tc.events {
			if i == 0 {
				name = ev.name
			} else {
				name += "," + ev.name
			}
		}
		t.Run(name, func(t *testing.T) {
			cl := newFSMClient(t, tpl, t0)
			defer cl.closeDB()
			paths, last := authFSMPaths(t, tpl, cl, tc.events)
			d, tol := authPathCheck(last, paths)
			if d != "" {
				t.Fatalf("paths disagree on the same session: %s", d)
			}
			if paths["grpc"] != tc.want || paths["http-storage"] != tc.want {
				t.Fatalf("storage paths answer %s, want %s", fmtPaths(paths), tc.want)
			}
			if tc.tolerated && tol == "" {
				t.Fatalf("expected the %q disagreement, paths agree (%s): see TestAuthFSM_KnownOpen_RestrictedSessionCacheWindow", authPathTombstoneWindow.name, fmtPaths(paths))
			}
			if tol != "" {
				t.Logf("tolerated: %s (%s)", tol, authPathTombstoneWindow.reason)
			}
		})
	}
}

// TestAuthFSM_KnownOpen_RestrictedSessionCacheWindow pins the one tolerated
// disagreement: right after a restricting account change, the cache path
// refuses the session while the storage paths authenticate it as restricted,
// until the negative cache entry expires. Tracked in
// https://github.com/keyorixhq/keyorix/issues/5780. When this fails the
// window is gone: delete authPathTombstoneWindow, the tolerated flags in
// TestAuthFSM_PathConsistency and this test, and close the issue.
func TestAuthFSM_KnownOpen_RestrictedSessionCacheWindow(t *testing.T) {
	tpl, t0 := fsmSetup(t)
	cl := newFSMClient(t, tpl, t0)
	defer cl.closeDB()
	paths, last := authFSMPaths(t, tpl, cl, []authPathEvent{authPathRestrict})
	if _, tol := authPathCheck(last, paths); tol == "" {
		t.Fatalf("the restricting-change cache window no longer shows (%s): remove the tolerance and this pin", fmtPaths(paths))
	}
}
