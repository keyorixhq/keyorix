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
// the answers must agree on authentication.

type authPathEvent struct {
	name  string
	apply func(ctx context.Context, c *core.KeyorixCore, opsID, subjectID uint) error
}

var (
	authPathRestrict = authPathEvent{"require-password-reset", func(ctx context.Context, c *core.KeyorixCore, ops, sub uint) error {
		return c.RequirePasswordReset(ctx, ops, sub)
	}}
	authPathSuspend = authPathEvent{"suspend", func(ctx context.Context, c *core.KeyorixCore, ops, sub uint) error {
		return c.SuspendUser(ctx, ops, sub)
	}}
	authPathReactivate = authPathEvent{"reactivate", func(ctx context.Context, c *core.KeyorixCore, ops, sub uint) error {
		return c.ReactivateUser(ctx, ops, sub)
	}}
)

// authFSMPaths logs the subject in, uses the session once (cached), applies
// events and returns the three answers.
func authFSMPaths(t *testing.T, tpl *fsmTemplate, cl *fsmClient, events []authPathEvent) map[string]string {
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
	for _, ev := range events {
		if err := ev.apply(ctx, cl.core, ops.ID, tpl.subjectID); err != nil {
			t.Fatalf("%s: %v", ev.name, err)
		}
	}
	paths := map[string]string{"http-cache": authPathHTTP(cl.router, token)}
	customMiddleware.ClearTokenCacheForToken(token)
	paths["http-storage"] = authPathHTTP(cl.router, token)
	paths["grpc"] = authPathGRPC(t, dialAuthPathGRPC(t, cl.core), token)
	return paths
}

func TestAuthFSM_PathConsistency(t *testing.T) {
	tpl, t0 := fsmSetup(t)
	cases := []struct {
		events []authPathEvent
		want   string // what every path answers
	}{
		{nil, authPathAuthenticated},
		{[]authPathEvent{authPathRestrict}, authPathAuthenticated},
		{[]authPathEvent{authPathSuspend}, authPathUnauthenticated},
		{[]authPathEvent{authPathSuspend, authPathReactivate}, authPathUnauthenticated}, // suspension ends the session
		{[]authPathEvent{authPathRestrict, authPathReactivate}, authPathAuthenticated},
		{[]authPathEvent{authPathRestrict, authPathSuspend}, authPathUnauthenticated},
		{[]authPathEvent{authPathRestrict, authPathReactivate, authPathRestrict}, authPathAuthenticated},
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
			paths := authFSMPaths(t, tpl, cl, tc.events)
			if d := authPathCheck(paths); d != "" {
				t.Fatalf("paths disagree on the same session: %s", d)
			}
			if paths["grpc"] != tc.want {
				t.Fatalf("paths answer %s, want %s", fmtPaths(paths), tc.want)
			}
		})
	}
}
