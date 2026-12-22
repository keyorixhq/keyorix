package http

// AUTHFSM-TRANSPORT-1: the auth state machine learned once per door (REST and
// gRPC) and once per storage backend (SQLite and PostgreSQL), then diffed with
// mealy.Diff. Who is authorised after which sequence must not depend on the
// door or the database unless a row of docs/fuzzing/transport-diff-allowlist.d/
// says so. docs/fuzzing/transport-diff.md explains the observation, the limits
// and how to run it.

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/fuzzutil/mealy"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/testutil/fuzzworld"
	keyorixgrpc "github.com/keyorixhq/keyorix/server/grpc"
	customMiddleware "github.com/keyorixhq/keyorix/server/middleware"
	pb "github.com/keyorixhq/keyorix/server/proto/pb"
)

// Transport events beyond the learner's alphabet. deactivate and activate are
// the only account transitions both doors expose (REST PUT /users/{id},
// gRPC UserService.UpdateUser); role-grant and role-remove assign and remove
// a role without permissions (REST /user-roles, gRPC RoleService). These four
// are driven through the door under test; every other event over REST.
const (
	symReactivate = "reactivate"
	symDeactivate = "deactivate"
	symActivate   = "activate"
	symRoleGrant  = "role-grant"
	symRoleRemove = "role-remove"
)

// transportFSMInputs is the event alphabet of the transport and backend diffs.
// login-bad, mfa-fail (lockout counting at the login door) and use-pat (here
// the PAT is probed after every event) are left out.
var transportFSMInputs = []string{
	symLoginOK, symMFAOK, symRefresh, symLogout, symImpersonate, symRestore,
	symForcedReset, symChangePassword, symPATCreate, symPATRevoke,
	symSuspend, symReactivate, symDeactivate, symActivate,
	symRoleGrant, symRoleRemove,
}

// transportNotExpressible lists the learner's events with no gRPC equivalent:
// the gRPC API has no auth service, it only accepts bearer credentials minted
// over REST. These are driven over REST in both machines; only the
// observation changes door.
var transportNotExpressible = map[string]string{
	symLoginOK:        "no login RPC",
	symLoginBad:       "no login RPC",
	symMFAOK:          "no MFA RPC",
	symMFAFail:        "no MFA RPC",
	symRefresh:        "no session refresh RPC",
	symLogout:         "no logout RPC",
	symImpersonate:    "no impersonation RPC",
	symRestore:        "no end-impersonation RPC",
	symForcedReset:    "UserService has no require-password-reset RPC",
	symChangePassword: "no password change RPC",
	symPATCreate:      "no personal access token RPC",
	symPATRevoke:      "no personal access token RPC",
	symSuspend:        "UserService has no account-state RPC (suspend is not active=false)",
	symReactivate:     "UserService has no account-state RPC",
}

// transportBothDoors are the events each door can drive itself. use-pat is a
// credential use, which every observation performs on the door under test.
var transportBothDoors = []string{symUsePAT, symDeactivate, symActivate, symRoleGrant, symRoleRemove}

const (
	doorREST = "rest"
	doorGRPC = "grpc"
	// fsmMissingSecret is an id no secret has: the existence probe's target.
	fsmMissingSecret = 999999
)

// fsmTransportFixture is what the transport template adds to the learner's
// world: a secret only the subject (a global admin) may read, a principal
// without roles (bob) and one with secrets.read on another project (carol).
type fsmTransportFixture struct {
	secretID   uint
	extraRole  uint // role-grant / role-remove: a role without permissions,
	extraScope uint // held in project fsm-b
	bobToken   string
	carolToken string
}

func (fx *fsmTransportFixture) seed(t *testing.T, db *gorm.DB, c *core.KeyorixCore, tpl *fsmTemplate) {
	ctx := context.Background()
	st := c.Storage()
	mkScope := func(name string) (uint, uint) {
		p, err := st.CreateProject(ctx, &models.Project{Name: name})
		if err != nil {
			t.Fatalf("project %s: %v", name, err)
		}
		e, err := st.CreateEnvironment(ctx, &models.Environment{Name: "prod", ProjectID: p.ID})
		if err != nil {
			t.Fatalf("environment %s: %v", name, err)
		}
		return p.ID, e.ID
	}
	pA, eA := mkScope("fsm-a")
	pB, _ := mkScope("fsm-b")
	sec, err := c.CreateSecret(ctx, &core.CreateSecretRequest{
		Name: "fsm-probe", Value: []byte("fsm-probe-value"), ProjectID: pA, EnvironmentID: eA,
		Type: "password", CreatedBy: fsmSubject, OwnerID: tpl.subjectID,
	})
	if err != nil {
		t.Fatalf("secret: %v", err)
	}
	fx.secretID = sec.ID
	carol, err := c.CreateUser(ctx, &core.CreateUserRequest{Username: "carol", Email: "carol@example.com", Password: "Cw-Pw-3#Hm6$Jt8z"})
	if err != nil {
		t.Fatalf("carol: %v", err)
	}
	// carol reads secrets in project fsm-b only: seeded as a fixture, not
	// through the grant path.
	var perm models.Permission
	if err := db.Where("name = ?", "secrets.read").First(&perm).Error; err != nil {
		t.Fatalf("secrets.read: %v", err)
	}
	role := models.Role{Name: "fsm-reader", NameFolded: "fsm-reader"}
	if err := db.Create(&role).Error; err != nil {
		t.Fatalf("role: %v", err)
	}
	if err := db.Create(&models.RolePermission{RoleID: role.ID, PermissionID: perm.ID}).Error; err != nil {
		t.Fatalf("role permission: %v", err)
	}
	if err := db.Create(&models.UserRole{UserID: carol.ID, RoleID: role.ID, ProjectID: pB}).Error; err != nil {
		t.Fatalf("carol role: %v", err)
	}
	extra := models.Role{Name: "fsm-extra", NameFolded: "fsm-extra"}
	if err := db.Create(&extra).Error; err != nil {
		t.Fatalf("extra role: %v", err)
	}
	fx.extraRole, fx.extraScope = extra.ID, pB
	login := func(user, pw string) string {
		s, _, err := c.Login(ctx, &core.LoginRequest{Username: user, Password: pw})
		if err != nil {
			t.Fatalf("login %s: %v", user, err)
		}
		return s.SessionToken
	}
	fx.bobToken = login("bob", "Zq-Pw-7#Kq2$Lm5x")
	fx.carolToken = login("carol", "Cw-Pw-3#Hm6$Jt8z")
}

// fsmPeerListener gives every accepted connection a loopback peer address,
// so the gRPC trusted-proxy rule honours x-forwarded-for: each probe gets its
// own source address, as every REST request does (the per-IP failed-token
// budget counts requests, not session state).
type fsmPeerListener struct{ net.Listener }

func (l fsmPeerListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return fsmPeerConn{c}, nil
}

type fsmPeerConn struct{ net.Conn }

func (fsmPeerConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40000}
}

// fsmDoorClient is one transport query: the learner's client (REST events,
// cookie jar) plus, on the gRPC door, a real gRPC server over the same core.
type fsmDoorClient struct {
	*fsmClient
	door    string
	fx      *fsmTransportFixture
	secrets pb.SecretServiceClient
	users   pb.UserServiceClient
	roles   pb.RoleServiceClient
	stop    func()
}

func newFSMDoorClient(tb testing.TB, tpl *fsmTemplate, fx *fsmTransportFixture, t0 time.Time, door string) *fsmDoorClient {
	cl := &fsmDoorClient{fsmClient: newFSMClient(tb, tpl, t0), door: door, fx: fx, stop: func() {}}
	if door == doorGRPC {
		cfg := &config.Config{}
		cfg.Server.GRPC.TrustedProxies = []string{"127.0.0.1/32"}
		srv, err := keyorixgrpc.NewServer(cfg, cl.core)
		if err != nil {
			tb.Fatalf("grpc server: %v", err)
		}
		// Small buffers: one listener per query, and every query dials once.
		lis := bufconn.Listen(32 << 10)
		go func() { _ = srv.Serve(fsmPeerListener{lis}) }()
		conn, err := grpc.NewClient("passthrough:///bufnet",
			grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return lis.Dial() }),
			grpc.WithTransportCredentials(insecure.NewCredentials()))
		if err != nil {
			tb.Fatalf("grpc dial: %v", err)
		}
		cl.secrets, cl.users, cl.roles = pb.NewSecretServiceClient(conn), pb.NewUserServiceClient(conn), pb.NewRoleServiceClient(conn)
		cl.stop = func() { _ = conn.Close(); srv.Stop(); _ = lis.Close() }
	}
	return cl
}

func (cl *fsmDoorClient) close() {
	cl.stop()
	cl.closeDB()
}

// restOutcome and grpcOutcome are the observation abstraction: the decision
// class of a response, with the status-to-code pairs ADR-096 states
// (403 = PermissionDenied, 404 = NotFound) and 401 = Unauthenticated.
func restOutcome(code int) string {
	switch {
	case code >= 200 && code < 300:
		return "allow"
	case code == http.StatusUnauthorized:
		return "unauth"
	case code == http.StatusForbidden:
		return "forbidden"
	case code == http.StatusNotFound:
		return "notfound"
	case code == http.StatusTooManyRequests:
		return "throttled"
	}
	return fmt.Sprintf("other-%dxx", code/100)
}

func grpcOutcome(err error) string {
	switch status.Code(err) {
	case codes.OK:
		return "allow"
	case codes.Unauthenticated:
		return "unauth"
	case codes.PermissionDenied:
		return "forbidden"
	case codes.NotFound:
		return "notfound"
	case codes.ResourceExhausted:
		return "throttled"
	}
	return "other-" + status.Code(err).String()
}

// fsmGRPCPeerSeq numbers forwarded source addresses process-wide: the gRPC
// failed-token limiter is global and has no reset hook, so no address may
// recur across queries.
var fsmGRPCPeerSeq atomic.Uint32

// grpcCtx carries cred as bearer metadata and a fresh forwarded source address.
func (cl *fsmDoorClient) grpcCtx(cred string) (context.Context, context.CancelFunc) {
	n := fsmGRPCPeerSeq.Add(1)
	md := metadata.Pairs("x-forwarded-for", fmt.Sprintf("10.%d.%d.%d", 128+(n>>16)%128, (n>>8)%256, n%256))
	if cred != "" {
		md.Set("authorization", "Bearer "+cred)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	return metadata.NewOutgoingContext(ctx, md), cancel
}

// getSecret is the probe action: read secret id with cred ("" = none) on the
// client's door.
func (cl *fsmDoorClient) getSecret(cred string, id uint) string {
	if cl.door == doorGRPC {
		ctx, cancel := cl.grpcCtx(cred)
		defer cancel()
		_, err := cl.secrets.GetSecret(ctx, &pb.GetSecretRequest{Id: uint32(id)}) // #nosec G115 -- fixture ids are small
		return grpcOutcome(err)
	}
	return restOutcome(cl.do(http.MethodGet, fmt.Sprintf("/api/v1/secrets/%d", id), nil, false, cred).status)
}

// session is the subject's current session token as the jar holds it.
func (cl *fsmDoorClient) session() string {
	if ck, ok := cl.jar[customMiddleware.SessionCookieName]; ok {
		return ck.value
	}
	return ""
}

// event performs one transport event and returns the outcome class of its
// own request (an event that is not expressible on the door runs over REST).
func (cl *fsmDoorClient) event(sym string) string {
	uid, rid, pid := uint32(cl.tpl.subjectID), uint32(cl.fx.extraRole), uint32(cl.fx.extraScope) // #nosec G115 -- fixture ids are small
	switch sym {
	case symDeactivate, symActivate:
		active := sym == symActivate
		if cl.door == doorGRPC {
			return cl.grpcEvent(func(ctx context.Context) error {
				_, err := cl.users.UpdateUser(ctx, &pb.UpdateUserRequest{Id: uid, Active: &active})
				return err
			})
		}
		return statusClass(cl.do(http.MethodPut, fmt.Sprintf("/api/v1/users/%d", uid), map[string]any{"active": active}, false, cl.tpl.opsToken).status)
	case symRoleGrant, symRoleRemove:
		if cl.door == doorGRPC {
			return cl.grpcEvent(func(ctx context.Context) error {
				var err error
				if sym == symRoleGrant {
					_, err = cl.roles.AssignRole(ctx, &pb.AssignRoleRequest{UserId: uid, RoleId: rid, ProjectId: &pid})
				} else {
					_, err = cl.roles.RemoveRole(ctx, &pb.RemoveRoleRequest{UserId: uid, RoleId: rid, ProjectId: &pid})
				}
				return err
			})
		}
		method := http.MethodPost
		if sym == symRoleRemove {
			method = http.MethodDelete
		}
		return statusClass(cl.do(method, "/api/v1/user-roles", map[string]any{"user_id": uid, "role_id": rid, "project_id": pid}, false, cl.tpl.opsToken).status)
	}
	return statusClass(cl.act(sym).status)
}

// grpcEvent runs an administrator RPC as ops and maps it to a status class.
func (cl *fsmDoorClient) grpcEvent(call func(context.Context) error) string {
	ctx, cancel := cl.grpcCtx(cl.tpl.opsToken)
	defer cancel()
	if err := call(ctx); err != nil {
		switch status.Code(err) {
		case codes.Internal, codes.Unavailable, codes.Unknown, codes.DataLoss, codes.DeadlineExceeded:
			return "5xx"
		case codes.ResourceExhausted:
			return "429"
		}
		return "4xx"
	}
	return "2xx"
}

// observe is the output of one transport event: the event's own outcome,
// then the probe read of the subject's secret with each credential the
// client holds (s = session, p = personal access token; "-" = none held).
func (cl *fsmDoorClient) observe(sym string) string {
	ev := cl.event(sym)
	s, p := "-", "-"
	if tok := cl.session(); tok != "" {
		s = cl.getSecret(tok, cl.fx.secretID)
	}
	if cl.pat != "" {
		p = cl.getSecret(cl.pat, cl.fx.secretID)
	}
	return ev + "/s=" + s + ",p=" + p
}

// transportSUL answers each query on a fresh world through door.
func transportSUL(tb testing.TB, tpl *fsmTemplate, fx *fsmTransportFixture, t0 time.Time, door string, inputs []string) mealy.SUL {
	return mealy.SULFunc(func(word []int) ([]string, error) {
		cl := newFSMDoorClient(tb, tpl, fx, t0, door)
		defer cl.close()
		outs := make([]string, len(word))
		for i, a := range word {
			outs[i] = cl.observe(inputs[a])
		}
		return outs, nil
	})
}

// transportFSMSeeds are the flows every equivalence check replays first.
var transportFSMSeeds = []string{
	"login-ok mfa-ok pat-create logout refresh",
	"login-ok mfa-ok impersonate pat-create restore pat-revoke",
	"login-ok mfa-ok forced-reset change-password login-ok mfa-ok",
	"login-ok mfa-ok pat-create suspend reactivate",
	"login-ok mfa-ok pat-create deactivate activate refresh",
	"login-ok mfa-ok impersonate suspend restore reactivate",
	"login-ok mfa-ok pat-create forced-reset refresh",
	"login-ok mfa-ok pat-create role-grant role-remove refresh",
}

// transportSetup builds the SQLite transport template.
func transportSetup(t *testing.T) (*fsmTemplate, *fsmTransportFixture, time.Time) {
	t.Helper()
	_, t0 := fsmSetup(t) // i18n, quiet logs and t0; its plain template is not used
	fx := &fsmTransportFixture{}
	return buildFSMTemplateWith(t, fx.seed), fx, t0
}

// fsmAllowRow is one accepted difference of the allowlist.
type fsmAllowRow struct {
	pair, input, reference, other, class, citation string
}

func (r fsmAllowRow) key() string {
	return r.pair + "\x00" + r.input + "\x00" + r.reference + "\x00" + r.other
}

var fsmAllowSlugRe = regexp.MustCompile(`[^A-Za-z0-9]`)

// fileName is the fragment name the row must live in: the pair, the input and
// the two outputs with every character outside [A-Za-z0-9] replaced by '-'.
func (r fsmAllowRow) fileName() string {
	s := func(x string) string { return fsmAllowSlugRe.ReplaceAllString(x, "-") }
	return r.pair + "__" + s(r.input) + "__" + s(r.reference) + "__" + s(r.other) + ".tsv"
}

var fsmAllowClasses = map[string]bool{"intended": true, "known-open": true, "artefact": true}

// loadTransportAllowlist reads every *.tsv fragment of
// docs/fuzzing/transport-diff-allowlist.d/, one row per file: pair, input,
// reference output, other output, class, citation; # comments. The file name
// must equal fsmAllowRow.fileName so a row cannot sit in two files.
func loadTransportAllowlist(t *testing.T) map[string]fsmAllowRow {
	t.Helper()
	dir := filepath.Join("..", "..", "docs", "fuzzing", "transport-diff-allowlist.d")
	// No fragment is the target state: the doors agree everywhere (since
	// #5780 the last rows, the REST negative-cache window, are gone).
	// The directory itself (with its README) must exist, so a moved path
	// does not read as an empty allowlist.
	if _, err := os.Stat(filepath.Join(dir, "README.md")); err != nil {
		t.Fatalf("allowlist: %v", err)
	}
	files, err := filepath.Glob(filepath.Join(dir, "*.tsv"))
	if err != nil {
		t.Fatalf("allowlist: %s: %v", dir, err)
	}
	rows := map[string]fsmAllowRow{}
	for _, file := range files {
		raw, err := os.ReadFile(file) //nolint:gosec // fixed in-repo directory
		if err != nil {
			t.Fatalf("allowlist: %v", err)
		}
		found := 0
		for n, line := range strings.Split(string(raw), "\n") {
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			c := strings.Split(line, "\t")
			if len(c) != 6 || !fsmAllowClasses[c[4]] || strings.TrimSpace(c[5]) == "" {
				t.Fatalf("%s line %d: want 6 tab-separated fields, class intended|known-open|artefact and a citation: %q", filepath.Base(file), n+1, line)
			}
			r := fsmAllowRow{c[0], c[1], c[2], c[3], c[4], c[5]}
			if want := r.fileName(); filepath.Base(file) != want {
				t.Fatalf("%s line %d: file name must be %s", filepath.Base(file), n+1, want)
			}
			if _, dup := rows[r.key()]; dup {
				t.Fatalf("%s line %d duplicates an earlier row", filepath.Base(file), n+1)
			}
			rows[r.key()] = r
			found++
		}
		if found != 1 {
			t.Fatalf("%s holds %d rows, want exactly one", filepath.Base(file), found)
		}
	}
	return rows
}

// fsmPosDiff is one position of a word at which the two SULs answered differently.
type fsmPosDiff struct {
	pos          int
	ref, other   string
	inputName    string // the input at pos
	allowed      bool
	allowedClass string
	allowedCite  string
}

// checkWord replays word on both SULs and returns EVERY position whose
// outputs differ, in order. Stopping at the first one would let an allowlisted
// row hide every later difference of the same word.
func checkWord(ref, other mealy.SUL, word []int) []fsmPosDiff {
	a, _ := ref.Query(word)
	b, _ := other.Query(word)
	var out []fsmPosDiff
	for i := range max(len(a), len(b)) {
		x, y := "<none>", "<none>"
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		if x != y {
			out = append(out, fsmPosDiff{pos: i, ref: x, other: y})
		}
	}
	return out
}

// judgeWord replays word on both SULs and marks each differing position as
// accepted or not by the allowlist: every position needs its own row, not only
// the first one or the last one.
func judgeWord(allow map[string]fsmAllowRow, pair string, inputs []string, ref, other mealy.SUL, word []int) []fsmPosDiff {
	diffs := checkWord(ref, other, word)
	for k := range diffs {
		d := &diffs[k]
		d.inputName = inputs[word[d.pos]]
		r := fsmAllowRow{pair: pair, input: d.inputName, reference: d.ref, other: d.other}
		if row, ok := allow[r.key()]; ok {
			d.allowed, d.allowedClass, d.allowedCite = true, row.class, row.citation
		}
	}
	return diffs
}

// TestAuthFSM_TransportAllowlistWellFormed reads the allowlist in every run.
func TestAuthFSM_TransportAllowlistWellFormed(t *testing.T) {
	rows := loadTransportAllowlist(t)
	for _, r := range rows {
		switch {
		case r.pair != "rest-grpc" && r.pair != "sqlite-postgres" && !strings.HasPrefix(r.pair, "existence-") && !strings.HasPrefix(r.pair, "identity-"):
			t.Errorf("row %v: unknown pair", r)
		case !strings.HasPrefix(r.pair, "existence-") && !strings.HasPrefix(r.pair, "identity-") && !contains(transportFSMInputs, r.input):
			t.Errorf("row %v: input not in the transport alphabet", r)
		}
	}
	for _, w := range transportFSMSeeds {
		if _, err := mealy.ParseWord(transportFSMInputs, w); err != nil {
			t.Errorf("seed %q: %v", w, err)
		}
	}
}

func contains(xs []string, x string) bool {
	return slices.Contains(xs, x)
}

// TestAuthFSM_TransportAlphabetClassified pins the expressibility table of
// docs/fuzzing/transport-diff.md: every learner and transport event is either
// driven by the door under test or listed as NOT EXPRESSIBLE with a reason,
// never both, and the transport alphabet holds no event it cannot drive.
func TestAuthFSM_TransportAlphabetClassified(t *testing.T) {
	all := append(slices.Clone(authFSMInputs), transportFSMInputs...)
	for _, sym := range all {
		_, rest := transportNotExpressible[sym]
		if both := contains(transportBothDoors, sym); rest == both {
			t.Errorf("%s: NOT EXPRESSIBLE=%v and both doors=%v; exactly one must hold", sym, rest, both)
		}
	}
	shared := 0
	for _, sym := range authFSMInputs {
		if contains(transportBothDoors, sym) {
			shared++
		}
	}
	t.Logf("%d of %d learner events expressible on both doors; %d REST only", shared, len(authFSMInputs), len(authFSMInputs)-shared)
}

// TestAuthFSM_TransportSULDeterministic: every seed flow answers the same
// three times on each door, so a learned difference is not noise.
func TestAuthFSM_TransportSULDeterministic(t *testing.T) {
	tpl, fx, t0 := transportSetup(t)
	for _, door := range []string{doorREST, doorGRPC} {
		sul := transportSUL(t, tpl, fx, t0, door, transportFSMInputs)
		for _, w := range transportFSMSeeds {
			word, _ := mealy.ParseWord(transportFSMInputs, w)
			first, _ := sul.Query(word)
			for range 2 {
				if again, _ := sul.Query(word); strings.Join(again, " ") != strings.Join(first, " ") {
					t.Errorf("%s %q: %v then %v", door, w, first, again)
				}
			}
		}
	}
}

// TestAuthFSM_TransportSeedsAgree is the always-on smoke test: every seed
// flow answers the same through both doors, apart from allowlisted rows.
func TestAuthFSM_TransportSeedsAgree(t *testing.T) {
	allow := loadTransportAllowlist(t)
	tpl, fx, t0 := transportSetup(t)
	rest := transportSUL(t, tpl, fx, t0, doorREST, transportFSMInputs)
	grpcSUL := transportSUL(t, tpl, fx, t0, doorGRPC, transportFSMInputs)
	for _, w := range transportFSMSeeds {
		word, _ := mealy.ParseWord(transportFSMInputs, w)
		for _, d := range judgeWord(allow, "rest-grpc", transportFSMInputs, rest, grpcSUL, word) {
			if !d.allowed {
				t.Errorf("%q: the doors answer differently at %q: rest %s, grpc %s (not in docs/fuzzing/transport-diff-allowlist.d/)",
					w, mealy.Words(transportFSMInputs, word[:d.pos+1]), d.ref, d.other)
			}
		}
	}
}

// transportDefaultInputs is the alphabet of a run unless
// KEYORIX_AUTH_FSM_INPUTS names another subset: transportFSMInputs without
// impersonate, restore, role-grant and role-remove. With impersonation the two
// learners do not finish inside the 10 minute cap (the admin-session stash
// doubles the states); the role events are covered by a seed flow of
// TestAuthFSM_TransportSeedsAgree. docs/fuzzing/transport-diff.md.
var transportDefaultInputs = []string{
	symLoginOK, symMFAOK, symRefresh, symLogout,
	symForcedReset, symChangePassword, symPATCreate, symPATRevoke,
	symSuspend, symReactivate, symDeactivate, symActivate,
}

// backendDefaultInputs is the default alphabet of the backend run: each
// PostgreSQL query restores a schema, so the full default does not fit the
// cap. It keeps the events that write the session, token, account-state and
// role tables.
var backendDefaultInputs = []string{
	symLoginOK, symMFAOK, symPATCreate, symPATRevoke,
	symSuspend, symReactivate, symRoleGrant, symRoleRemove,
}

// transportInputs is the alphabet of a run: def, or KEYORIX_AUTH_FSM_INPUTS.
func transportInputs(t *testing.T, def []string) []string {
	v := os.Getenv("KEYORIX_AUTH_FSM_INPUTS")
	if v == "" {
		return def
	}
	in := strings.Split(v, ",")
	for _, s := range in {
		if !contains(transportFSMInputs, s) {
			t.Fatalf("KEYORIX_AUTH_FSM_INPUTS: %q is not a transport event", s)
		}
	}
	t.Logf("alphabet restricted to %v", in)
	return in
}

// learnTransport learns one machine with the shared oracle settings; ref,
// when set, is replayed by the equivalence oracle (the other door's machine).
func learnTransport(t *testing.T, name string, sul mealy.SUL, inputs []string, ref *mealy.Machine, deadline time.Time) *mealy.Result {
	t.Helper()
	var seeds [][]int
	for _, w := range transportFSMSeeds {
		if word, err := mealy.ParseWord(inputs, w); err == nil {
			seeds = append(seeds, word)
		}
	}
	start := time.Now()
	res, err := mealy.Learn(sul, inputs, mealy.Config{
		Budget:       mealy.Budget{MaxQueries: 40000, Deadline: deadline},
		RecheckEvery: 200,
		Eq:           mealy.EqConfig{Seed: 1, RandomWalks: 1500, MaxWalkLen: 8, SeedWords: seeds, Reference: ref},
	})
	if err != nil {
		t.Fatalf("learn %s: %v", name, err)
	}
	// An incomplete or nondeterministic machine must not pass the diff unless
	// the run opts out (KEYORIX_AUTH_FSM_ALLOW_INCOMPLETE=1).
	lenient := os.Getenv("KEYORIX_AUTH_FSM_ALLOW_INCOMPLETE") == "1"
	if res.Nondet != nil {
		for _, o := range res.Nondet.Observed {
			t.Logf("%s nondeterministic on %q (%dx): %v", name, mealy.Words(inputs, res.Nondet.Word), o.Count, o.Outputs)
		}
		if !lenient {
			t.Errorf("learn %s: nondeterministic on %q", name, mealy.Words(inputs, res.Nondet.Word))
		}
	}
	if res.Hypothesis == nil {
		t.Fatalf("learn %s: no hypothesis (%s)", name, res.StopReason)
	}
	if !res.Complete && !lenient {
		t.Errorf("learn %s: incomplete machine (%s); raise the cap or set KEYORIX_AUTH_FSM_ALLOW_INCOMPLETE=1", name, res.StopReason)
	}
	t.Logf("%s: %d states, %d transitions, complete=%v (%s), %d queries, %s",
		name, res.Hypothesis.NumStates(), res.Hypothesis.NumStates()*len(inputs), res.Complete, res.StopReason,
		res.Stats.Queries, time.Since(start).Round(time.Second))
	return res
}

// diffMachines diffs other against ref, replays every transition difference
// on fresh worlds of both SULs and fails on a confirmed one no allowlist row
// accepts. A difference that does not replay is a learner artefact (logged).
func diffMachines(t *testing.T, pair string, ref, other *mealy.Result, refSUL, otherSUL mealy.SUL, inputs []string) {
	t.Helper()
	allow := loadTransportAllowlist(t)
	diffs, err := mealy.Diff(other.Hypothesis, ref.Hypothesis, authFSMClassify)
	if err != nil {
		t.Fatalf("diff: %v", err)
	}
	t.Logf("%s: compared %d x %d states over %d inputs; %d differences", pair,
		ref.Hypothesis.NumStates(), other.Hypothesis.NumStates(), len(inputs), len(diffs))
	// Every difference is replayed on fresh worlds and EVERY differing
	// position of the replay needs its own allowlist row, including the last
	// position of a state difference's distinguishing suffix; none is skipped
	// as a "consequence" of another.
	states, stateArtefacts := 0, 0
	for _, d := range diffs {
		w := mealy.Words(inputs, d.Word)
		stateDiff := d.Kind == mealy.ExtraState || d.Kind == mealy.MissingState
		if stateDiff {
			states++
		}
		pos := judgeWord(allow, pair, inputs, refSUL, otherSUL, d.Word)
		if len(pos) == 0 {
			if stateDiff {
				stateArtefacts++
				continue
			}
			t.Logf("  artefact: %q does not replay (learned %s vs %s)", w, d.Intended, d.Learned)
			continue
		}
		for _, p := range pos {
			if p.allowed {
				t.Logf("  %s (%d state pairs): %q at %d: %s vs %s [%s: %s]", d.Kind, d.Count, w, p.pos, p.ref, p.other, p.allowedClass, p.allowedCite)
				continue
			}
			t.Errorf("%s: %s %q answers %s vs %s at %q (%d state pairs; not in docs/fuzzing/transport-diff-allowlist.d/)",
				pair, d.Kind, w, p.ref, p.other, mealy.Words(inputs, d.Word[:p.pos+1]), d.Count)
		}
	}
	t.Logf("  %d extra or missing states replayed (%d did not replay: learner artefacts)", states, stateArtefacts)
}

// postCheck replays each access word of the learned machine on door and then
// asks two questions of the state reached (run after learning so the extra
// principals do not multiply the state count):
//   - identity swap: when the subject may read its secret, bob (no roles) and
//     carol (secrets.read on another project) must be refused it;
//   - existence: for bob and carol, the refused existing secret and a
//     nonexistent id answer in the same class (ADR-096: 403 for both).
func postCheck(t *testing.T, tpl *fsmTemplate, fx *fsmTransportFixture, t0 time.Time, door string, res *mealy.Result, inputs []string) {
	t.Helper()
	allow := loadTransportAllowlist(t)
	report := func(kind, who, got, want, word string) {
		r := fsmAllowRow{pair: kind + "-" + door, input: who, reference: want, other: got}
		if row, ok := allow[r.key()]; ok {
			t.Logf("  %s %s after %q: %s [%s: %s]", r.pair, who, word, got, row.class, row.citation)
			return
		}
		t.Errorf("%s: %s after %q answers %s, want %s", r.pair, who, word, got, want)
	}
	checked := 0
	for _, acc := range res.Access {
		func() {
			cl := newFSMDoorClient(t, tpl, fx, t0, door)
			defer cl.close()
			out := ""
			for _, a := range acc {
				out = cl.observe(inputs[a])
			}
			w := mealy.Words(inputs, acc)
			for who, tok := range map[string]string{"bob": fx.bobToken, "carol": fx.carolToken} {
				if strings.Contains(out, "=allow") {
					if got := cl.getSecret(tok, fx.secretID); got != "forbidden" {
						report("identity", who, got, "forbidden", w)
					}
				}
				if a, b := cl.getSecret(tok, fx.secretID), cl.getSecret(tok, fsmMissingSecret); a != b {
					report("existence", who, a+"|"+b, "same class", w)
				}
			}
			checked++
		}()
	}
	t.Logf("%s post-checks: %d states, identity swap and existence for bob and carol", door, checked)
}

// TestAuthFSM_TransportDiff learns the machine once per door and diffs them
// (KEYORIX_AUTH_FSM_TRANSPORT=1; minutes). Both learners share a 10 minute cap.
func TestAuthFSM_TransportDiff(t *testing.T) {
	if os.Getenv("KEYORIX_AUTH_FSM_TRANSPORT") != "1" {
		t.Skip("KEYORIX_AUTH_FSM_TRANSPORT=1 not set: learning both doors takes minutes (docs/fuzzing/transport-diff.md)")
	}
	inputs := transportInputs(t, transportDefaultInputs)
	tpl, fx, t0 := transportSetup(t)
	rest := transportSUL(t, tpl, fx, t0, doorREST, inputs)
	grpcSUL := transportSUL(t, tpl, fx, t0, doorGRPC, inputs)
	start := time.Now()
	if os.Getenv("KEYORIX_AUTH_FSM_ONLY") == doorGRPC { // debugging the gRPC learner alone
		learnTransport(t, doorGRPC, grpcSUL, inputs, nil, start.Add(10*time.Minute))
		return
	}
	restRes := learnTransport(t, doorREST, rest, inputs, nil, start.Add(5*time.Minute))
	grpcRes := learnTransport(t, doorGRPC, grpcSUL, inputs, restRes.Hypothesis, start.Add(10*time.Minute))
	diffMachines(t, "rest-grpc", restRes, grpcRes, rest, grpcSUL, inputs)
	postCheck(t, tpl, fx, t0, doorREST, restRes, inputs)
	postCheck(t, tpl, fx, t0, doorGRPC, grpcRes, inputs)
}

// TestAuthFSM_BackendDiff learns the REST machine on SQLite and on
// PostgreSQL and diffs them (KEYORIX_AUTH_FSM_BACKEND=1 and
// KEYORIX_TEST_PG_DSN; minutes).
func TestAuthFSM_BackendDiff(t *testing.T) {
	if os.Getenv("KEYORIX_AUTH_FSM_BACKEND") != "1" {
		t.Skip("KEYORIX_AUTH_FSM_BACKEND=1 not set: learning both backends takes minutes (docs/fuzzing/transport-diff.md)")
	}
	if os.Getenv(fuzzworld.PGDSNEnv) == "" {
		t.Skip(fuzzworld.PGDSNEnv + " not set: the PostgreSQL machine needs a server")
	}
	inputs := transportInputs(t, backendDefaultInputs)
	tpl, fx, t0 := transportSetup(t)
	pgTpl, pgFx := buildPGTransportTemplate(t)
	sq := transportSUL(t, tpl, fx, t0, doorREST, inputs)
	pg := transportSUL(t, pgTpl, pgFx, t0, doorREST, inputs)
	start := time.Now()
	sqRes := learnTransport(t, fuzzworld.BackendSQLite, sq, inputs, nil, start.Add(4*time.Minute))
	pgRes := learnTransport(t, fuzzworld.BackendPostgres, pg, inputs, sqRes.Hypothesis, start.Add(10*time.Minute))
	diffMachines(t, "sqlite-postgres", sqRes, pgRes, sq, pg, inputs)
}

// buildPGTransportTemplate seeds the transport world into one PostgreSQL
// schema and returns a template whose open restores a second, working
// schema from it (TRUNCATE, copy in foreign-key order, sequences) before
// each query.
func buildPGTransportTemplate(t *testing.T) (*fsmTemplate, *fsmTransportFixture) {
	t.Helper()
	src := fuzzworld.OpenPostgres(t, "fsmtpl")
	fuzzworld.Bootstrap(t, src)
	fx := &fsmTransportFixture{}
	tpl := seedFSMWorld(t, src, newFSMEncryptor(t), fx.seed)
	work := fuzzworld.OpenPostgres(t, "fsmwork")
	fuzzworld.Bootstrap(t, work)
	var srcSchema, workSchema string
	src.Raw("SELECT current_schema()").Scan(&srcSchema)
	work.Raw("SELECT current_schema()").Scan(&workSchema)
	var tables []string
	if err := src.Raw(`SELECT table_name FROM information_schema.tables
		WHERE table_schema = current_schema() AND table_type = 'BASE TABLE' ORDER BY table_name`).Scan(&tables).Error; err != nil {
		t.Fatalf("tables: %v", err)
	}
	type fk struct{ Child, Parent string }
	var fks []fk
	if err := src.Raw(`SELECT c.relname AS child, p.relname AS parent FROM pg_constraint k
		JOIN pg_class c ON c.oid = k.conrelid JOIN pg_class p ON p.oid = k.confrelid
		JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE k.contype = 'f' AND n.nspname = current_schema() AND c.oid <> p.oid`).Scan(&fks).Error; err != nil {
		t.Fatalf("foreign keys: %v", err)
	}
	// Parents before children.
	var order []string
	done := map[string]bool{}
	var visit func(string)
	visit = func(tb string) {
		if done[tb] {
			return
		}
		done[tb] = true
		for _, f := range fks {
			if f.Child == tb {
				visit(f.Parent)
			}
		}
		order = append(order, tb)
	}
	for _, tb := range tables {
		visit(tb)
	}
	var seqs []string
	if err := src.Raw(`SELECT sequencename FROM pg_sequences WHERE schemaname = current_schema()`).Scan(&seqs).Error; err != nil {
		t.Fatalf("sequences: %v", err)
	}
	q := func(id string) string { return `"` + id + `"` }
	stmts := []string{"TRUNCATE " + strings.Join(tables, ", ") + " RESTART IDENTITY CASCADE"}
	for _, tb := range order {
		if tb != "system_metadata" {
			stmts = append(stmts, fmt.Sprintf("INSERT INTO %s.%s SELECT * FROM %s.%s", q(workSchema), q(tb), q(srcSchema), q(tb)))
		}
	}
	// Last, as an upsert: copying the role tables fires the generation
	// trigger, which has already inserted its system_metadata row.
	stmts = append(stmts, fmt.Sprintf(`INSERT INTO %s.system_metadata SELECT * FROM %s.system_metadata
		ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = EXCLUDED.updated_at`, q(workSchema), q(srcSchema)))
	for _, s := range seqs {
		stmts = append(stmts, fmt.Sprintf("SELECT setval('%s.%s', last_value, is_called) FROM %s.%s", q(workSchema), q(s), q(srcSchema), q(s)))
	}
	reset := strings.Join(stmts, ";\n")
	tpl.open = func(tb testing.TB) (*gorm.DB, func()) {
		if err := work.Exec(reset).Error; err != nil {
			tb.Fatalf("reset postgres world: %v", err)
		}
		return work, func() {}
	}
	return tpl, fx
}
