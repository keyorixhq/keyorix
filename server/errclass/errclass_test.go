package errclass

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/core/storage"
)

// TestClassTablesAgree: the two rendering tables are the two renderings of the SAME
// closed set. Every class renders on both transports, a 4xx/5xx REST class is never a
// non-error gRPC code, Internal is the only 500, the two 503 classes are the only
// Unavailable, and the two 409 classes are told apart over gRPC on purpose.
func TestClassTablesAgree(t *testing.T) {
	seenHTTP := map[int][]Class{}
	for _, c := range All() {
		st, code := HTTPStatus(c), GRPCCode(c)
		require.NotEqual(t, codes.OK, code, "%s renders as a gRPC success", c)
		require.GreaterOrEqual(t, st, 400, "%s renders as a REST success", c)
		seenHTTP[st] = append(seenHTTP[st], c)
		assert.Equal(t, st == 500, code == codes.Internal, "%s: 500 <=> Internal", c)
		assert.Equal(t, st == 503, code == codes.Unavailable, "%s: 503 <=> Unavailable", c)
		assert.Equal(t, st == 403, code == codes.PermissionDenied, "%s: 403 <=> PermissionDenied", c)
		assert.Equal(t, st == 404, code == codes.NotFound, "%s: 404 <=> NotFound", c)
		assert.Equal(t, st == 400, code == codes.InvalidArgument, "%s: 400 <=> InvalidArgument", c)
		assert.NotEqual(t, "class(?)", c.String())
	}
	assert.ElementsMatch(t, []Class{Conflict, Precondition}, seenHTTP[409])
	assert.ElementsMatch(t, []Class{Unavailable, AuditUnavailable}, seenHTTP[503])
	assert.Equal(t, []Class{Internal}, seenHTTP[500])
	assert.Equal(t, 500, HTTPStatus(Class(99)), "an unknown class is an internal error, never a success")
	assert.Equal(t, codes.Internal, GRPCCode(Class(99)))
}

// TestOf_EverySentinelClassifiesWrapped: each table row classifies as its class when
// the sentinel is wrapped the way core and storage wrap it (a translated prefix and
// %w), and the table has no duplicate sentinel.
func TestOf_EverySentinelClassifiesWrapped(t *testing.T) {
	seen := map[error]string{}
	for _, s := range Sentinels() {
		if prev, dup := seen[s.Err]; dup {
			t.Errorf("%s and %s are the same sentinel", prev, s.Name)
		}
		seen[s.Err] = s.Name
		wrapped := fmt.Errorf("Operación fallida: %w", s.Err)
		assert.Equal(t, s.Class, Of(wrapped), s.Name)
		assert.Equal(t, s.Class, Of(fmt.Errorf("outer: %w", wrapped)), "%s two levels deep", s.Name)
	}
	require.Greater(t, len(seen), 60, "the table lost rows")
}

// TestOf_TextIsNotAClass: an error that merely SAYS not found / permission denied /
// already exists / validation (an OS error, a driver message, an untyped literal) is
// Internal. This is the half of the contract the old text switches got wrong.
func TestOf_TextIsNotAClass(t *testing.T) {
	for _, txt := range []string{
		"record not found",
		"user not found",
		"open /etc/x: permission denied",
		"insufficient permissions",
		"already exists",
		"UNIQUE constraint failed: roles.name",
		"Validation error: name is required",
		"storage temporarily unavailable, please retry",
		"audit log unavailable",
		"role not assigned",
	} {
		assert.Equal(t, Internal, Of(errors.New(txt)), txt)
	}
	assert.Equal(t, Internal, Of(nil))
}

// TestOf_Priority: a storage read fault whose wrapper says "not found" is a retry
// answer, not a not-found; an audit outage beats everything; a permission refusal
// that also names a missing target is a refusal (no existence oracle); a refusal that
// also carries an input sentinel is a refusal.
func TestOf_Priority(t *testing.T) {
	fault := core.ReadFault(errors.New("driver: connection refused"))
	require.NotNil(t, fault)
	assert.Equal(t, Unavailable, Of(fmt.Errorf("secret not found: %w", fault)))
	assert.Equal(t, Unavailable, Of(fmt.Errorf("%w: %w", storage.ErrSecretNotFound, fault)))
	assert.Equal(t, AuditUnavailable, Of(fmt.Errorf("%w: %w", fault, core.ErrMutationAuditUnavailable)))
	assert.Equal(t, PermissionDenied, Of(fmt.Errorf("%w: %w", storage.ErrSecretNotFound, core.ErrPermissionDenied)))
	assert.Equal(t, PermissionDenied, Of(fmt.Errorf("%w: %w", core.ErrValidation, core.ErrPermissionDenied)))
	assert.Equal(t, NotFound, Of(fmt.Errorf("%w: %w", core.ErrValidation, storage.ErrProjectNotFound)), "not found beats invalid input")
	// The specific permission sentinels match ErrPermissionDenied (INV-CORE-authz-refusal-matches-err-permission-denied).
	assert.Equal(t, PermissionDenied, Of(fmt.Errorf("x: %w", core.ErrBuiltinRole)))
	assert.Equal(t, PermissionDenied, Of(fmt.Errorf("x: %w", core.ErrMachinePrivilegeCeilingDenied)))
	assert.Equal(t, PermissionDenied, Of(fmt.Errorf("x: %w", core.ErrActorLacksPermission)))
}

// secretReadRoots are the core entry points of the secret-read paths (ERRMAP-EXPIRED-
// NOV-1): the unguarded and permission-checked secret and version reads, the value reads,
// the by-reference resolution, and the permission and guard steps they run. The guard
// below follows calls from these.
var secretReadRoots = []string{
	"GetSecret", "GetSecretByName", "GetSecretWithPermissionCheck", "GetSecretByNameWithPermissionCheck",
	"GetSecretForRead", "GetSecretForValueRead", "GetSecretValue", "GetSecretValueResolved",
	"GetSecretValueWithPermissionCheck", "GetSecretVersion", "GetSecretVersionWithPermissionCheck",
	"GetSecretVersions", "GetSecretVersionsWithPermissionCheck", "GetSecretValueByVersion",
	"GetSecretValueByVersionWithPermissionCheck", "GetPermittedSecretValue", "ResolveSecretRef",
	"checkSecretReadPermission", "EnforceSecretReadPermission", "enforceSecretReadGuardsWith", "unexpiredSecret",
}

// secretReadExempt are the sentinels reachable from secretReadRoots that are deliberately
// not rows of sentinelTable. Each carries the reason and a check that the reason still
// holds, so an exemption cannot go stale silently.
var secretReadExempt = map[string]struct {
	err    error
	reason string
	holds  func(t *testing.T, err error)
}{
	"ErrAccessOutsideSchedule": {core.ErrAccessOutsideSchedule, refusalFamilyReason, holdsRefusalFamily},
	"ErrScheduleUnenforceable": {core.ErrScheduleUnenforceable,
		"it wraps ErrAccessOutsideSchedule (a row whose zone or days cannot be evaluated is refused like a read " +
			"outside the window), so ClassifySecretReadRefusal and SecretReadVerdictFault already treat it as that refusal",
		func(t *testing.T, err error) {
			assert.True(t, errors.Is(err, core.ErrAccessOutsideSchedule))
			r, ok := core.ClassifySecretReadRefusal(fmt.Errorf("x: %w", err))
			assert.True(t, ok)
			assert.Equal(t, core.SecretReadRefusalCodeOutsideSchedule, r.Code)
		}},
	"ErrSecretSuspended":         {core.ErrSecretSuspended, refusalFamilyReason, holdsRefusalFamily},
	"ErrSecretMaxReadsExhausted": {core.ErrSecretMaxReadsExhausted, refusalFamilyReason, holdsRefusalFamily},
	"ErrShareActionNotElevated": {core.ErrShareActionNotElevated,
		"a permission sentinel: it matches core.ErrPermissionDenied, which Of consults before the table",
		func(t *testing.T, err error) {
			assert.True(t, errors.Is(err, core.ErrPermissionDenied))
			assert.Equal(t, PermissionDenied, Of(fmt.Errorf("x: %w", err)))
		}},
	"ErrMcpRequiresAgentIdentity": {core.ErrMcpRequiresAgentIdentity, agentRefusalReason, holdsAgentRefusal},
	"ErrSecretRefNotFound": {core.ErrSecretRefNotFound,
		"must stay unclassified: it is one sentinel for 'no such secret' and 'exists, you cannot read it' " +
			"(#181), and only the render handler, which knows the caller's global secrets.read, may tell 404 " +
			"from 403; a table class would answer both the same way for every caller and every route",
		func(t *testing.T, err error) {
			assert.Equal(t, Internal, Of(fmt.Errorf("x: %w", err)))
		}},
}

const refusalFamilyReason = "a secret-state refusal of the value read: every transport renders it through " +
	"core.ClassifySecretReadRefusal (REST sendSecretReadRefusal, gRPC mapSecretReadError) before the table"

func holdsRefusalFamily(t *testing.T, err error) {
	_, ok := core.SecretReadRefusalFamily()[err]
	assert.True(t, ok, "%v is no longer a member of core.SecretReadRefusalFamily", err)
}

const agentRefusalReason = "an agent value-release refusal (ADR-061 A1): a permission sentinel, so Of answers " +
	"PermissionDenied, and the value-read transports render its code through core.ClassifySecretReadRefusal first"

func holdsAgentRefusal(t *testing.T, err error) {
	assert.True(t, errors.Is(err, core.ErrPermissionDenied))
	assert.Equal(t, PermissionDenied, Of(fmt.Errorf("x: %w", err)))
	r, ok := core.ClassifySecretReadRefusal(fmt.Errorf("x: %w", err))
	assert.True(t, ok, "%v is no longer classified by core.ClassifySecretReadRefusal", err)
	assert.Equal(t, core.SecretReadRefusalDenied, r.Kind)
}

var errSentinelName = regexp.MustCompile(`^Err[A-Z]\w*$`)

// secretReadSentinels derives, from the source of package core, the exported Err*
// sentinels that functions reachable from secretReadRoots return or wrap. How the set is
// established, and what it does not see (so it is not read as complete):
//   - calls are followed by NAME within package core (a method and a function with the
//     same name are one node), which can over-include; Is, As, Error and Unwrap are not
//     followed, or every error type would reach every sentinel;
//   - an identifier inside errors.Is / errors.As or a comparison is a check, not a
//     return, and is skipped;
//   - only sentinels declared in package core are seen: storage.Err* and rules.Err*
//     sentinels are covered by TestOf_EverySentinelClassifiesWrapped's table and
//     core's re-exports; a sentinel that reaches the caller only through an error
//     type's Unwrap is seen only where its constructor names it.
func secretReadSentinels(t *testing.T) map[string]string {
	t.Helper()
	dir := filepath.Join("..", "..", "internal", "core")
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	fset := token.NewFileSet()
	var files []*ast.File
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(dir, e.Name()), nil, 0)
		require.NoError(t, err)
		if f.Name.Name == "core" {
			files = append(files, f)
		}
	}
	require.NotEmpty(t, files, "package core not found")

	type node struct{ errs, callees map[string]bool }
	declared := map[string]bool{}
	funcs := map[string]*node{}
	for _, f := range files {
		for _, d := range f.Decls {
			switch d := d.(type) {
			case *ast.GenDecl:
				for _, s := range d.Specs {
					if vs, ok := s.(*ast.ValueSpec); ok {
						for _, n := range vs.Names {
							if errSentinelName.MatchString(n.Name) {
								declared[n.Name] = true
							}
						}
					}
				}
			case *ast.FuncDecl:
				if d.Body == nil {
					continue
				}
				n := funcs[d.Name.Name]
				if n == nil {
					n = &node{errs: map[string]bool{}, callees: map[string]bool{}}
					funcs[d.Name.Name] = n
				}
				ast.Inspect(d.Body, func(x ast.Node) bool {
					switch x := x.(type) {
					case *ast.Ident:
						if errSentinelName.MatchString(x.Name) {
							n.errs[x.Name] = true
						}
					case *ast.BinaryExpr:
						return false
					case *ast.CallExpr:
						switch c := x.Fun.(type) {
						case *ast.Ident:
							n.callees[c.Name] = true
						case *ast.SelectorExpr:
							if p, ok := c.X.(*ast.Ident); ok && p.Name == "errors" && (c.Sel.Name == "Is" || c.Sel.Name == "As") {
								return false
							}
							switch c.Sel.Name {
							case "Is", "As", "Error", "Unwrap":
							default:
								n.callees[c.Sel.Name] = true
							}
						}
					}
					return true
				})
			}
		}
	}

	for _, r := range secretReadRoots {
		require.NotNil(t, funcs[r], "secret-read root %s no longer exists in internal/core: update secretReadRoots", r)
	}
	found := map[string]string{} // sentinel → the function that names it
	seen := map[string]bool{}
	queue := append([]string(nil), secretReadRoots...)
	for len(queue) > 0 {
		name := queue[0]
		queue = queue[1:]
		if seen[name] || funcs[name] == nil {
			continue
		}
		seen[name] = true
		for e := range funcs[name].errs {
			if _, dup := found[e]; !dup && declared[e] {
				found[e] = name
			}
		}
		for c := range funcs[name].callees {
			queue = append(queue, c)
		}
	}
	return found
}

// TestSecretReadSentinels_AreClassedOrExempt: every core.Err* sentinel the secret-read
// paths return is a row of sentinelTable (or core's permission sentinel) or an entry of
// secretReadExempt with its reason, so a new sentinel on those paths cannot become a
// silent 500 on the routes that answer through errclass (ERRMAP-EXPIRED-NOV-1:
// core.ErrSecretExpired was in neither, and every such route answered 500).
func TestSecretReadSentinels_AreClassedOrExempt(t *testing.T) {
	found := secretReadSentinels(t)
	// The derivation must see the sentinel that motivated it; an empty or tiny result
	// means the parse stopped finding the paths, not that they are clean.
	require.Contains(t, found, "ErrSecretExpired")
	require.GreaterOrEqual(t, len(found), 6, "the derivation lost the secret-read sentinels: %v", found)

	tabled := map[string]bool{}
	for _, s := range Sentinels() {
		tabled[strings.TrimPrefix(s.Name, "core.")] = true
	}
	var unclassified []string
	for name, via := range found {
		if tabled[name] {
			continue
		}
		if _, ok := secretReadExempt[name]; !ok {
			unclassified = append(unclassified, name+" (named in "+via+")")
		}
	}
	sort.Strings(unclassified)
	assert.Empty(t, unclassified, "core sentinels returned by the secret-read paths that are in no errclass class: "+
		"add a row to sentinelTable (and its rendering is free), or an entry to secretReadExempt with the reason")

	for name, ex := range secretReadExempt {
		assert.Contains(t, found, name, "exemption %s is no longer reachable from the secret-read paths: remove it", name)
		assert.False(t, tabled[name], "exemption %s is also a table row: remove the exemption", name)
		assert.NotEmpty(t, ex.reason, name)
		ex.holds(t, ex.err)
	}
}

// TestOf_ExpiredSecretIsNotFound: core.GetSecret refuses an expired secret before the
// caller's ownership is judged, so every transport answers it as an absent secret
// (ERRMAP-EXPIRED-NOV-1). It was Internal: a 500 on every such route.
func TestOf_ExpiredSecretIsNotFound(t *testing.T) {
	wrapped := fmt.Errorf("Operación fallida: %w", core.ErrSecretExpired)
	assert.Equal(t, NotFound, Of(wrapped))
	assert.Equal(t, 404, HTTPStatus(Of(wrapped)))
	assert.Equal(t, codes.NotFound, GRPCCode(Of(wrapped)))
}

// TestOfMutation: a permission refusal reached through a recorded transient lookup
// fault is Unavailable; without a recorded fault it stays PermissionDenied; an error
// that is itself an authorize outage is Unavailable; an unrecognised error stays
// Internal; a verdict is never upgraded by a fault that was recorded elsewhere.
func TestOfMutation(t *testing.T) {
	ctx := context.Background()
	denied := fmt.Errorf("access denied: %w", core.ErrPermissionDenied)
	assert.Equal(t, PermissionDenied, OfMutation(ctx, denied, nil))
	_, rec := core.WithAuthorizeFaultRecorder(ctx)
	assert.Equal(t, PermissionDenied, OfMutation(ctx, denied, rec), "an empty recorder changes nothing")
	assert.Nil(t, LookupFault(rec))
	assert.Nil(t, LookupFault(nil))

	outage := fmt.Errorf("resolve permission: dial tcp: %w", syscall.ECONNREFUSED)
	assert.Equal(t, Unavailable, OfMutation(ctx, outage, nil))
	assert.Equal(t, Internal, OfMutation(ctx, errors.New("boom"), rec))
	assert.Equal(t, NotFound, OfMutation(ctx, fmt.Errorf("x: %w", storage.ErrSecretNotFound), rec))

	canceled, cancel := context.WithCancel(ctx)
	cancel()
	assert.Equal(t, Unavailable, OfMutation(canceled, errors.New("boom"), nil), "a canceled request is not a server fault")
	assert.Equal(t, PermissionDenied, OfMutation(canceled, denied, nil), "a verdict stays a verdict")
}
