package http

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/core"
	customMiddleware "github.com/keyorixhq/keyorix/server/middleware"
)

// Same-class-same-effect oracle. The account states fall into classes by the
// predicate that refuses them (core.AccountRestricted, core.AccountLoginBlocked);
// every member of a class must have the same effect on every credential the
// account holds, and a credential derived from the account's session (an
// impersonation session, a personal access token) must be decided like the
// session itself, unless authFSMClassExceptions says why not.

type authFSMClass struct {
	name    string
	members []string
}

var authFSMClasses = []authFSMClass{
	{"active", []string{core.AccountActive}},
	{"restricted", []string{core.AccountPendingFirstLogin, core.AccountPasswordResetRequired}},
	{"blocked", []string{core.AccountSuspended, core.AccountDeprovisioned}},
}

// The credentials: the account's own session, an impersonation session the
// account started, a personal access token it created. Each is obtained while
// the account is active, then the state changes under it.
var authFSMDerived = map[string][]string{
	"own":         {symLoginOK, symMFAOK},
	"impersonate": {symLoginOK, symMFAOK, symImpersonate},
	"pat":         {symLoginOK, symMFAOK, symPATCreate},
}

var authFSMDerivedOrder = []string{"own", "impersonate", "pat"}

// The probes: who am I (on the setup allowlist), and a gated read.
var authFSMClassProbes = []string{"profile", "list-tokens"}

type authFSMClassKey struct{ class, derived, probe string }

// authFSMClassExceptions are the (class, credential, probe) cells allowed to
// differ from the own session. Each needs its reason; a row nothing needs any
// more fails the test, so the table cannot outlive its cause.
var authFSMClassExceptions = map[authFSMClassKey]string{
	{"restricted", "impersonate", "profile"}: "the setup allowlist serves the account holder's own profile so a restricted " +
		"holder can finish setup; an impersonation session is not the holder and gets no setup allowance",
}

// authFSMClassDecide sets up cred, moves the subject to state, drops every
// cached auth entry so the next request reads storage, and returns the
// status class of each probe.
func authFSMClassDecide(t *testing.T, tpl *fsmTemplate, cl *fsmClient, derived, state string) map[string]string {
	t.Helper()
	for _, sym := range authFSMDerived[derived] {
		if out := cl.step(sym); !strings.HasPrefix(out, "2xx") {
			t.Fatalf("%s: setup step %s answered %s", derived, sym, out)
		}
	}
	if state != core.AccountActive {
		if err := cl.core.Storage().SetAccountState(context.Background(), tpl.subjectID, state, cl.clk.Now()); err != nil {
			t.Fatalf("set %s: %v", state, err)
		}
	}
	cl.step(symCacheExpire)
	got := map[string]string{}
	for _, p := range authFSMClassProbes {
		path := "/api/v1/auth/profile"
		if p == "list-tokens" {
			path = "/api/v1/auth/tokens"
		}
		var r fsmResp
		if derived == "pat" {
			r = cl.do(http.MethodGet, path, nil, false, cl.pat)
		} else {
			r = cl.do(http.MethodGet, path, nil, true, "")
		}
		got[p] = statusClass(r.status)
	}
	return got
}

// authFSMClassCheck applies the two rules to a decision table and returns the
// violations, plus the exception rows nothing used.
func authFSMClassCheck(dec map[string]map[string]map[string]string) (violations, stale []string) {
	used := map[authFSMClassKey]bool{}
	for _, cls := range authFSMClasses {
		for _, d := range authFSMDerivedOrder {
			for _, p := range authFSMClassProbes {
				first := dec[cls.members[0]][d][p]
				for _, m := range cls.members[1:] {
					if got := dec[m][d][p]; got != first {
						violations = append(violations, fmt.Sprintf("class %s, %s %s: %s answers %s, %s answers %s",
							cls.name, d, p, cls.members[0], first, m, got))
					}
				}
				if d == "own" || cls.name == "active" {
					continue
				}
				own := dec[cls.members[0]]["own"][p]
				k := authFSMClassKey{cls.name, d, p}
				if first != own {
					if _, ok := authFSMClassExceptions[k]; ok {
						used[k] = true
						continue
					}
					violations = append(violations, fmt.Sprintf("class %s, %s: the account's own session answers %s, its %s credential answers %s",
						cls.name, p, own, d, first))
				}
			}
		}
	}
	for k := range authFSMClassExceptions {
		if !used[k] {
			stale = append(stale, fmt.Sprintf("%s/%s/%s", k.class, k.derived, k.probe))
		}
	}
	slices.Sort(stale)
	return violations, stale
}

func TestAuthFSM_SameClassSameEffect(t *testing.T) {
	tpl, t0 := fsmSetup(t)
	dec := map[string]map[string]map[string]string{}
	var table strings.Builder
	for _, cls := range authFSMClasses {
		for _, state := range cls.members {
			dec[state] = map[string]map[string]string{}
			for _, d := range authFSMDerivedOrder {
				cl := newFSMClient(t, tpl, t0)
				dec[state][d] = authFSMClassDecide(t, tpl, cl, d, state)
				cl.closeDB()
				fmt.Fprintf(&table, "%-10s %-24s %-11s profile=%s list-tokens=%s\n", cls.name, state, d, dec[state][d]["profile"], dec[state][d]["list-tokens"])
			}
		}
	}
	t.Logf("decisions (storage path):\n%s", table.String())
	// The premise: every credential works while the account is active, and
	// the blocked class refuses the own session, so a refusal seen below is
	// the state's effect and not a broken setup.
	for _, d := range authFSMDerivedOrder {
		for _, p := range authFSMClassProbes {
			if got := dec[core.AccountActive][d][p]; got != "2xx" {
				t.Fatalf("premise: active account, %s %s answered %s", d, p, got)
			}
		}
	}
	if got := dec[core.AccountSuspended]["own"]["profile"]; got == "2xx" {
		t.Fatalf("premise: suspended account's own session still answers %s", got)
	}
	violations, stale := authFSMClassCheck(dec)
	for _, v := range violations {
		t.Error(v)
	}
	if len(stale) > 0 {
		t.Errorf("exception rows no longer needed, remove them: %v", stale)
	}
	customMiddleware.ResetTokenAuthFailureLimiterForTest()
}
