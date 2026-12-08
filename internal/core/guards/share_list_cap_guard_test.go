package guards

// share_list_cap_guard_test.go — REVIEW-3018, the family guard for the share-list
// truncation refusal (INV-CORE-share-list-refused-at-fetch-cap).
// storage.ListSharesByUser / ListSharesByOwner return at most maxUnboundedListRows
// rows and cut the rest off silently; a caller that hands such a list on unchecked
// shows a shortened list as if it were complete. ListSharesByUser (gRPC/CLI) was the
// instance that slipped: the HTTP view and the owner-scoped list refused at the cap,
// the gRPC/CLI merge did not. The shared-with-me secret listing and the dashboard's
// share counts were the two siblings this guard found.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"sort"
	"testing"

	"github.com/keyorixhq/keyorix/internal/guardrules"
	"github.com/keyorixhq/keyorix/internal/testutil/srcpath"
)

// shareListFetches are the calls whose result may be silently truncated.
// sharesReceivedAndOwned is the shared two-fetch helper: it is a fetch itself,
// so each of ITS callers is held to the rule.
var shareListFetches = map[string]bool{
	"ListSharesByUser":  true, // c.storage.ListSharesByUser
	"ListSharesByOwner": true, // c.storage.ListSharesByOwner
	// #5248: the per-group fetch is cut off at the same cap. The member's secret listing
	// no longer uses it (it walks ListSharesByGroupsPage to the end and counts what the
	// member can read), so a regression to this fetch there is flagged here.
	"ListSharesByGroup":      true, // c.storage.ListSharesByGroup
	"sharesReceivedAndOwned": true,
}

// shareListCapExempt: "file.go:Func" callers that read a share fetch without the
// refusal, each with why. The guard fails on an entry that no longer calls a fetch.
var shareListCapExempt = map[string]string{
	"sharing_query.go:sharesReceivedAndOwned": "the fetch helper itself; its callers are checked",
	"permissions.go:ListUserPermissions": "no production caller (see its own comment); a truncated list there " +
		"only omits share grants, which fails closed",
	// #5248 follow-up: the two admin views of one group's shares. Each lists what the
	// storage fetch returned and so shows at most the cap of a group's shares; neither
	// feeds a member's list or an authorization decision (ListGroupSharedSecrets only
	// narrows the shares to live secrets). Listed as the open gap it is, not as safe.
	"group_sharing.go:ListGroupShares": "OPEN: admin view of one group's shares, truncated at the storage cap without a " +
		"refusal; no authorization decision reads it",
	"group_sharing.go:ListGroupSharedSecrets": "OPEN: admin view of the secrets shared with one group, truncated at the " +
		"storage cap without a refusal; no authorization decision reads it",
	// #3943: it calls shareFetchMayBeTruncated, but only to log, and uses the capped
	// list as it is. Listed so the exception to the refusal is explicit, not hidden
	// behind a check whose result is ignored.
	"secret_listing_query.go:sharedSecretDecorations": "decorates rows the role already makes visible and never adds " +
		"one; a share past the cap leaves its row undecorated (IsShared/UserPermission under-reported, fails safe) and " +
		"the list stays complete. Refusing let a mass sharer turn the victim's secret listing into an error",
}

// TestShareListFetchCallersRefuseAtTheCap: every core family function that calls a
// share-list fetch must also call shareFetchMayBeTruncated, or be listed in
// shareListCapExempt with its reason.
//
// Population, and what it does not see: every non-test .go file of the core family
// (coreFamilySources), every FuncDecl whose body contains a call whose selector or
// identifier name is in shareListFetches. A fetch reached through a func value or
// another wrapper not named above would not be caught; add such a wrapper to
// shareListFetches with the same rule. It checks that the refusal is called, not
// that its result is acted on.
func TestShareListFetchCallersRefuseAtTheCap(t *testing.T) {
	g := guardrules.Rollout(t)
	callers := map[string]bool{}
	var missing []string
	for _, path := range coreFamilySources(t) {
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		rel := srcpath.CoreFamilyRel(path)
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			fetches, refuses := false, false
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				ce, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				var callee string
				switch fun := ce.Fun.(type) {
				case *ast.Ident:
					callee = fun.Name
				case *ast.SelectorExpr:
					callee = fun.Sel.Name
				}
				fetches = fetches || shareListFetches[callee]
				refuses = refuses || callee == "shareFetchMayBeTruncated"
				return true
			})
			if !fetches {
				continue
			}
			key := rel + ":" + fd.Name.Name
			callers[key] = true
			if _, ok := shareListCapExempt[key]; !ok && !refuses {
				missing = append(missing, key)
			}
		}
	}
	sort.Strings(missing)
	for _, key := range missing {
		g.Errorf("%s reads a share-list fetch that storage may have truncated at its row cap, but never "+
			"calls shareFetchMayBeTruncated: refuse with ErrShareListOverCap (or degrade a count), never "+
			"return a silently shortened list (REVIEW-3018)", key)
	}

	// Non-vacuous: the refusing callers this guard was written for are in the population.
	for _, want := range []string{
		"sharing_query.go:ListSharesByUser", "sharing_query.go:ListUserShareViews",
		"share_owned_list.go:ListOwnedShareViews", "secret_listing_query.go:getSharedSecretsWithSharingInfo",
		"dashboard.go:GetDashboardStats",
	} {
		if !callers[want] {
			g.Errorf("%s is no longer seen as a share-list fetch caller; the guard's population drifted", want)
		}
	}
	var stale []string
	for key := range shareListCapExempt {
		if !callers[key] {
			stale = append(stale, key)
		}
	}
	sort.Strings(stale)
	for _, key := range stale {
		g.Errorf("shareListCapExempt entry %q no longer calls a share-list fetch; remove it", key)
	}
}
