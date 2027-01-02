// authorize_before_target_lookup_guard_test.go — OWNERSHIP-ORACLE-1 item 3.
//
// A core operation that takes a target user ID must authorize the ACTOR before it
// looks the target up: a lookup that runs first answers "user not found" / "email
// domain is not on the allowlist" / "already owned" to a caller with no right to the
// operation, so the refusal says which IDs exist (#3794, and the onboarding paths
// fixed with it). This guard parses the core family sources and fails on a call to
// a target-user lookup that has no authorization call before it in the same
// function.
//
// What it recognises:
//   - target lookups: a call to domainAllowedForUser or domainAllowedForGroupJoin
//     (both load the target user), and a GetUser call whose ID argument is an
//     identifier named newOwnerID, toOwnerID or targetUserID (this package's names
//     for an operation's target user);
//   - authorization: a call to one of authorizeCalls below.
//
// What it does NOT check, by design: whether the authorization call dominates the
// lookup (it compares source positions only, so a check in an earlier sibling
// branch satisfies it); target lookups through any other helper or variable name;
// target STATE checks that are not lookups (a role-set "already holds" compare, an
// owner-ID compare); route gates in the transports. Those were swept by hand in
// OWNERSHIP-ORACLE-1 and AUTHZ-ORACLE-1 (#3815); the sweep tables are in those PRs.
//
// OWNERSHIP-ORACLE-SHARE-1 adds TestTargetParamHandlersHaveOracleTests: the lookup
// rule above cannot see ShareSecret or GrantSecretACL (their target arrives as
// userID or RecipientID, and a request's ID argument is not a name the lookup rule
// can claim without also flagging every self-service call whose userID is the
// caller). The second test instead starts from the PARAMETERS: an exported core
// method that takes a target user (userID, targetUserID, recipientID) next to an
// actor (actorID, adminID, createdBy, invitedBy, grantedBy, sharedBy), or takes a
// request struct with a RecipientID field, must name an oracle test that exists, or
// sit in targetParamNotSwept with the reason. It checks that the named test FUNCTION
// exists in the named package; it does not run it or judge its matrix.
package guards

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/guardrules"
	"github.com/keyorixhq/keyorix/internal/testutil/srcpath"
)

// targetLookupHelpers load the target user.
var targetLookupHelpers = []string{"domainAllowedForUser", "domainAllowedForGroupJoin"}

// targetUserIdents are the argument names that mark a GetUser call as a target lookup.
var targetUserIdents = []string{"newOwnerID", "toOwnerID", "targetUserID"}

// authorizeCalls are the actor authorization checks a target lookup must follow.
var authorizeCalls = []string{
	"requireGranterHoldsRolePermissions",
	"requireGranterHoldsRoleSet",
	"validateGroupJoinRoles",
	"AuthorizePrincipal",
	"Authorize",
}

// targetLookupBeforeAuthorizeAllowlist maps "file.go:FuncName" to why its target
// lookup needs no authorization call of its own. Every key must still exist.
var targetLookupBeforeAuthorizeAllowlist = map[string]string{
	"groups.go:domainAllowedForGroupJoin": "the lookup helper itself: it calls domainAllowedForUser " +
		"for its caller, and its caller (AddUserToGroup) is checked",
	"permission_change_audit.go:resolvePermChangeTarget": "names the target of an already-recorded " +
		"audit row for the permission-change report; no operation on the target, the report's " +
		"own route gate is the authorization",
}

func TestTargetLookupsFollowActorAuthorization(t *testing.T) {
	g := guardrules.Rollout(t)
	fset := token.NewFileSet()
	seen := map[string]bool{}
	var findings []string
	for _, path := range coreFamilySources(g) {
		rel := srcpath.CoreFamilyRel(path)
		src, err := os.ReadFile(path) // #nosec G304 -- core family source file from srcpath.CoreFamilyGoFiles
		if err != nil {
			g.Fatalf("read %s: %v", path, err)
		}
		file, err := parser.ParseFile(fset, path, src, 0)
		if err != nil {
			g.Fatalf("parse %s: %v", path, err)
		}
		for _, f := range targetLookupsBeforeAuthorize(fset, rel, file) {
			if _, ok := targetLookupBeforeAuthorizeAllowlist[f.key]; ok {
				seen[f.key] = true
				continue
			}
			findings = append(findings, f.String())
		}
	}
	sort.Strings(findings)
	for _, f := range findings {
		g.Errorf("%s: target lookup with no actor authorization before it in the same function; "+
			"authorize the actor first, so a refused caller gets one answer for every target "+
			"(OWNERSHIP-ORACLE-1), or add the function to targetLookupBeforeAuthorizeAllowlist with the reason", f)
	}
	for key := range targetLookupBeforeAuthorizeAllowlist {
		if !seen[key] {
			g.Errorf("allowlist entry %s matches no target lookup any more: delete it", key)
		}
	}
}

type targetLookupFinding struct {
	key  string // file.go:FuncName
	pos  token.Position
	call string
}

func (f targetLookupFinding) String() string {
	return f.key + " (" + f.pos.String() + ", " + f.call + ")"
}

// targetLookupsBeforeAuthorize returns, for each function declaration in file, every
// target lookup with no authorization call at an earlier position in that function
// (function literals inside it included).
func targetLookupsBeforeAuthorize(fset *token.FileSet, rel string, file *ast.File) []targetLookupFinding {
	var out []targetLookupFinding
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		firstAuth := token.NoPos
		type lookup struct {
			pos  token.Pos
			call string
		}
		var lookups []lookup
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			name := calleeName(call.Fun)
			switch {
			case slices.Contains(authorizeCalls, name):
				if !firstAuth.IsValid() || call.Pos() < firstAuth {
					firstAuth = call.Pos()
				}
			case slices.Contains(targetLookupHelpers, name):
				lookups = append(lookups, lookup{call.Pos(), name})
			case name == "GetUser" && len(call.Args) == 2:
				if id, ok := call.Args[1].(*ast.Ident); ok && slices.Contains(targetUserIdents, id.Name) {
					lookups = append(lookups, lookup{call.Pos(), "GetUser(" + id.Name + ")"})
				}
			}
			return true
		})
		for _, l := range lookups {
			if firstAuth.IsValid() && firstAuth < l.pos {
				continue
			}
			out = append(out, targetLookupFinding{key: rel + ":" + fn.Name.Name, pos: fset.Position(l.pos), call: l.call})
		}
	}
	return out
}

// TestTargetLookupsFollowActorAuthorization_SelfTest runs the detector on known-bad
// and known-good shapes, including the pre-fix shapes of transferOwnership and
// addProjectMember.
func TestTargetLookupsFollowActorAuthorization_SelfTest(t *testing.T) {
	t.Parallel()
	const src = `package core
func (c *KeyorixCore) transferBefore(ctx context.Context, secretID, newOwnerID, actorID uint) error {
	if _, err := c.storage.GetUser(ctx, newOwnerID); err != nil { return err }
	ok, _ := c.AuthorizePrincipal(ctx, "user", actorID, "roles.assign", Scope{})
	_ = ok
	return nil
}
func (c *KeyorixCore) transferAfter(ctx context.Context, secretID, newOwnerID, actorID uint) error {
	ok, _ := c.AuthorizePrincipal(ctx, "user", actorID, "roles.assign", Scope{})
	_ = ok
	_, err := c.storage.GetUser(ctx, newOwnerID)
	return err
}
func (c *KeyorixCore) addMemberBefore(ctx context.Context, actorID, userID, roleID uint) error {
	if err := c.domainAllowedForUser(ctx, userID); err != nil { return err }
	return c.requireGranterHoldsRolePermissions(ctx, actorID, roleID, Scope{}, false)
}
func (c *KeyorixCore) addMemberAfter(ctx context.Context, actorID, userID, roleID uint) error {
	if err := c.requireGranterHoldsRolePermissions(ctx, actorID, roleID, Scope{}, false); err != nil { return err }
	return c.domainAllowedForUser(ctx, userID)
}
func (c *KeyorixCore) joinInClosure(ctx context.Context, actorID, userID, groupID uint) error {
	return c.storage.WithNamedLock(ctx, "k", func(ctx context.Context) error {
		if err := c.validateGroupJoinRoles(ctx, actorID, false, userID, groupID); err != nil { return err }
		return c.domainAllowedForGroupJoin(ctx, userID, groupID, 0)
	})
}
func (c *KeyorixCore) joinNoAuth(ctx context.Context, userID, groupID uint) error {
	return c.domainAllowedForGroupJoin(ctx, userID, groupID, 0)
}
func (c *KeyorixCore) plainUserRead(ctx context.Context, userID uint) error {
	_, err := c.storage.GetUser(ctx, userID)
	return err
}
`
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "synthetic-src", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, f := range targetLookupsBeforeAuthorize(fset, "synthetic-src", file) {
		got[f.key] = f.call
	}
	want := map[string]string{
		"synthetic-src:transferBefore":  "GetUser(newOwnerID)",
		"synthetic-src:addMemberBefore": "domainAllowedForUser",
		"synthetic-src:joinNoAuth":      "domainAllowedForGroupJoin",
	}
	if len(got) != len(want) {
		t.Fatalf("findings = %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("finding for %s = %q, want %q (all: %v)", k, got[k], v, got)
		}
	}
}

// targetParamNames are the parameter names that carry an operation's target user;
// actorParamNames the ones that carry the caller.
var (
	targetParamNames = []string{"userID", "targetUserID", "recipientID"}
	actorParamNames  = []string{"actorID", "adminID", "createdBy", "invitedBy", "grantedBy", "sharedBy"}
)

// oracleProof names the test that proves a handler answers a refused caller the same
// for an existing and a missing target: the package directory (relative to the repo
// root) and the test function.
type oracleProof struct{ pkg, test string }

// targetParamOracleTests maps a core method that takes a target user to its oracle test.
var targetParamOracleTests = map[string]oracleProof{
	"ShareSecret":          {"server/http", "TestShareSecret_SecretExistenceOracle"},
	"GrantSecretACL":       {"server/http", "TestGrantSecretACL_SecretExistenceOracle"},
	"AddProjectMember":     {"internal/core", "TestMemberGrants_UnauthorizedActorGetsIdenticalRefusal"},
	"SetProjectMemberRole": {"internal/core", "TestMemberGrants_UnauthorizedActorGetsIdenticalRefusal"},
	"InviteMember":         {"internal/core", "TestMemberGrants_UnauthorizedActorGetsIdenticalRefusal"},
	"AddUserToGroup":       {"internal/core", "TestMemberGrants_UnauthorizedActorGetsIdenticalRefusal"},
}

// targetParamNotSwept lists the methods found by the parameter rule that have no oracle
// test yet. Each is a gap OWNERSHIP-ORACLE-SHARE-1 recorded but did not sweep (its scope
// was ShareSecret and GrantSecretACL); the entry leaves when its test lands.
var targetParamNotSwept = map[string]string{
	"AddUserToGroupGlobal":                 notSweptShare1,
	"AssignUserRole":                       notSweptShare1,
	"AssignUserRoleWithExpiry":             notSweptShare1,
	"DeleteSessionsForUserExcept":          notSweptShare1,
	"ListSharedSecretsForUser":             notSweptShare1,
	"ReactivateUser":                       notSweptShare1,
	"ReissueOneTimePassword":               notSweptShare1,
	"RemoveProjectMember":                  notSweptShare1,
	"RemoveUserFromGroup":                  notSweptShare1,
	"RemoveUserFromGroupGlobal":            notSweptShare1,
	"RemoveUserRole":                       notSweptShare1,
	"RequirePasswordReset":                 notSweptShare1,
	"ResendAccountSetupLink":               notSweptShare1,
	"RevokeAllPersonalAccessTokensForUser": notSweptShare1,
	"RevokeUserSessions":                   notSweptShare1,
	"SetUserRoles":                         notSweptShare1,
	"SuspendUser":                          notSweptShare1,
	"UnlinkUserSSO":                        notSweptShare1,
	"UnlockUser":                           notSweptShare1,
}

const notSweptShare1 = "found by the parameter rule in OWNERSHIP-ORACLE-SHARE-1, whose sweep was " +
	"ShareSecret and GrantSecretACL; no oracle test for a refused caller yet"

// targetParamHandlers returns the exported methods of file that take a target user next
// to an actor, or take a request struct (one of recipientStructs) with a RecipientID field.
func targetParamHandlers(file *ast.File, recipientStructs map[string]bool) []string {
	var out []string
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		// Log* methods write an audit event about an operation that already happened;
		// they take the IDs to name, and neither look up nor act on the target.
		if !ok || fn.Recv == nil || !fn.Name.IsExported() || strings.HasPrefix(fn.Name.Name, "Log") {
			continue
		}
		var hasTarget, hasActor, hasRequest bool
		for _, p := range fn.Type.Params.List {
			for _, n := range p.Names {
				hasTarget = hasTarget || slices.Contains(targetParamNames, n.Name)
				hasActor = hasActor || slices.Contains(actorParamNames, n.Name)
			}
			t := p.Type
			if star, ok := t.(*ast.StarExpr); ok {
				t = star.X
			}
			if id, ok := t.(*ast.Ident); ok && recipientStructs[id.Name] {
				hasRequest = true
			}
		}
		if (hasTarget && hasActor) || hasRequest {
			out = append(out, fn.Name.Name)
		}
	}
	return out
}

// recipientRequestStructs returns the names of struct types in file with a RecipientID field.
func recipientRequestStructs(file *ast.File) []string {
	var out []string
	for _, decl := range file.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok {
			continue
		}
		for _, spec := range gd.Specs {
			ts, ok := spec.(*ast.TypeSpec)
			if !ok {
				continue
			}
			st, ok := ts.Type.(*ast.StructType)
			if !ok {
				continue
			}
			for _, f := range st.Fields.List {
				for _, n := range f.Names {
					if n.Name == "RecipientID" {
						out = append(out, ts.Name.Name)
					}
				}
			}
		}
	}
	return out
}

// checkOracleRegistry compares the handlers the parameter rule found with the registry and
// returns one message per problem: a handler with neither a proof nor a not-swept reason, a
// proof whose test does not exist, an entry for a handler that is gone, and a handler
// listed both ways.
func checkOracleRegistry(found []string, proofs map[string]oracleProof, notSwept map[string]string,
	testExists func(oracleProof) bool) []string {
	var out []string
	foundSet := map[string]bool{}
	for _, name := range found {
		foundSet[name] = true
		proof, proven := proofs[name]
		_, swept := notSwept[name]
		switch {
		case proven && swept:
			out = append(out, name+": listed in both targetParamOracleTests and targetParamNotSwept")
		case proven && !testExists(proof):
			out = append(out, name+": oracle test "+proof.test+" not found in "+proof.pkg)
		case !proven && !swept:
			out = append(out, name+": takes a target user but has no oracle test; add one "+
				"(same status, body and audit outcome for an existing and a missing target, for a refused caller) "+
				"and list it in targetParamOracleTests")
		}
	}
	for name := range proofs {
		if !foundSet[name] {
			out = append(out, name+": targetParamOracleTests entry matches no handler any more: delete it")
		}
	}
	for name := range notSwept {
		if !foundSet[name] {
			out = append(out, name+": targetParamNotSwept entry matches no handler any more: delete it")
		}
	}
	sort.Strings(out)
	return out
}

// testFuncExists reports whether a func named proof.test is declared in a _test.go file
// directly in root/proof.pkg.
//
// dir-listing-ok: lists the _test.go files of the package a registry row names (which
// may be internal/core itself, where the proving test lives), not core source files.
func testFuncExists(root string, proof oracleProof) bool {
	dir := filepath.Join(root, filepath.FromSlash(proof.pkg))
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	fset := token.NewFileSet()
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, filepath.Join(dir, e.Name()), nil, parser.SkipObjectResolution)
		if err != nil {
			continue
		}
		for _, decl := range file.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil && fn.Name.Name == proof.test {
				return true
			}
		}
	}
	return false
}

func TestTargetParamHandlersHaveOracleTests(t *testing.T) {
	g := guardrules.Rollout(t)
	fset := token.NewFileSet()
	var files []*ast.File
	recipientStructs := map[string]bool{}
	for _, path := range coreFamilySources(g) {
		src, err := os.ReadFile(path) // #nosec G304 -- core family source file from srcpath.CoreFamilyGoFiles
		if err != nil {
			g.Fatalf("read %s: %v", path, err)
		}
		file, err := parser.ParseFile(fset, path, src, 0)
		if err != nil {
			g.Fatalf("parse %s: %v", path, err)
		}
		files = append(files, file)
		for _, name := range recipientRequestStructs(file) {
			recipientStructs[name] = true
		}
	}
	var found []string
	for _, file := range files {
		found = append(found, targetParamHandlers(file, recipientStructs)...)
	}
	root := srcpath.RepoRoot()
	for _, msg := range checkOracleRegistry(found, targetParamOracleTests, targetParamNotSwept,
		func(p oracleProof) bool { return testFuncExists(root, p) }) {
		g.Errorf("%s (OWNERSHIP-ORACLE-SHARE-1)", msg)
	}
}

// TestTargetParamHandlersHaveOracleTests_SelfTest runs the detector and the registry check
// on synthetic handlers: a handler with a target user and no oracle test must be reported,
// a self-service call (no actor) must not, and a stale or missing proof must be reported.
func TestTargetParamHandlersHaveOracleTests_SelfTest(t *testing.T) {
	t.Parallel()
	const src = `package core
type ShareReq struct { RecipientID uint; SharedBy uint }
type PlainReq struct { Name string }
func (c *KeyorixCore) Grant(ctx context.Context, actorID, secretID, userID uint) error { return nil }
func (c *KeyorixCore) Suspend(ctx context.Context, adminID, userID uint) error { return nil }
func (c *KeyorixCore) Share(ctx context.Context, req *ShareReq) error { return nil }
func (c *KeyorixCore) SelfService(ctx context.Context, userID uint) error { return nil }
func (c *KeyorixCore) Plain(ctx context.Context, req *PlainReq, actorID uint) error { return nil }
func (c *KeyorixCore) unexported(ctx context.Context, actorID, userID uint) error { return nil }
func freeFunc(actorID, userID uint) error { return nil }
`
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "synthetic-src", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	structs := map[string]bool{}
	for _, name := range recipientRequestStructs(file) {
		structs[name] = true
	}
	found := targetParamHandlers(file, structs)
	sort.Strings(found)
	if want := []string{"Grant", "Share", "Suspend"}; !slices.Equal(found, want) {
		t.Fatalf("handlers = %v, want %v", found, want)
	}

	exists := func(p oracleProof) bool { return p.test == "TestGrantOracle" }
	proofs := map[string]oracleProof{
		"Grant": {"pkg", "TestGrantOracle"},
		"Share": {"pkg", "TestMissingOracle"}, // named test does not exist
		"Gone":  {"pkg", "TestGrantOracle"},   // handler no longer exists
	}
	notSwept := map[string]string{"Old": "no such handler"}
	got := checkOracleRegistry(found, proofs, notSwept, exists)
	want := []string{
		"Gone: targetParamOracleTests entry matches no handler any more: delete it",
		"Old: targetParamNotSwept entry matches no handler any more: delete it",
		"Share: oracle test TestMissingOracle not found in pkg",
	}
	// Suspend has neither a proof nor a reason: it must be reported first by name.
	if len(got) != len(want)+1 {
		t.Fatalf("problems = %q, want the %d in %q plus one for Suspend", got, len(want), want)
	}
	for _, w := range want {
		if !slices.Contains(got, w) {
			t.Errorf("missing problem %q in %q", w, got)
		}
	}
	if !slices.ContainsFunc(got, func(s string) bool {
		return strings.HasPrefix(s, "Suspend: takes a target user but has no oracle test")
	}) {
		t.Errorf("a handler with a target user and no oracle test was not reported: %q", got)
	}

	// Fully registered: no problem.
	ok := checkOracleRegistry([]string{"Grant"}, map[string]oracleProof{"Grant": {"pkg", "TestGrantOracle"}}, nil, exists)
	if len(ok) != 0 {
		t.Errorf("a handler with an existing oracle test was reported: %q", ok)
	}
}
