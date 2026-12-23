package grpc_test

// grpc_surface_oracle_test.go — GRPC-SURFACE-1, generic oracles for the gRPC surface.
//
// Every registered method (unary and streaming) is driven in-process over bufconn
// against the real services on SQLite (Postgres too when KEYORIX_TEST_PG_DSN is
// set), as four principals (anonymous, garbage token, viewer, admin) with four
// request shapes (empty, typed-max, typed-min, plausible values naming objects
// that do not exist). Oracles:
//
//	G1  the status is never Internal, Unknown or DataLoss.
//	G5  a method that is not public refuses anonymous and a garbage token with
//	    Unauthenticated or PermissionDenied.
//	G3  canary (anti-vacuity): the call reached the handler, i.e. some principal got
//	    a status that is neither Unauthenticated, Unimplemented nor ResourceExhausted.
//	    A method that never does is listed in grpc_surface_pending.tsv with a reason.
//
// The request shapes never name an existing object, so the admin principal cannot
// change the fixture. The calibration test runs the same driver against a scratch
// server whose methods break each oracle.

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/dynamicpb"
	"google.golang.org/protobuf/types/known/emptypb"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	grpcservices "github.com/keyorixhq/keyorix/server/grpc/services"
	httpserver "github.com/keyorixhq/keyorix/server/http"
)

type surfacePrincipal struct {
	name  string
	token string
	// fresh: dial a new connection per call (invalid credentials are rate limited per peer).
	fresh bool
}

const (
	surfAnon    = "anonymous"
	surfGarbage = "garbage-token"
	surfViewer  = "viewer"
	surfAdmin   = "admin"
)

type surfaceCall struct {
	method    string
	principal string
	shape     string
	code      codes.Code
	msg       string
}

// surfaceShapes builds the requests sent to m. noNUL drops the NUL byte from the
// typed-min string: Postgres refuses to bind it (SQLSTATE 22021) and the list
// handlers answer Internal, a known backend difference (class 8,
// pg-text-encoding-reject, internal/storage/store/gorm_identifier_EXPECTED_DIFFERENCE.md).
func surfaceShapes(m walkMethod, noNUL bool) map[string]*dynamicpb.Message {
	return map[string]*dynamicpb.Message{
		"empty":       dynamicpb.NewMessage(m.input),
		"typed-max":   typedMessage(m.input, true, noNUL, 0),
		"typed-min":   typedMessage(m.input, false, noNUL, 0),
		"missing-ids": requestFor(m.input, func(_, _ string) uint64 { return 999999 }),
	}
}

func typedMessage(desc protoreflect.MessageDescriptor, high, noNUL bool, depth int) *dynamicpb.Message {
	msg := dynamicpb.NewMessage(desc)
	if depth >= 2 {
		return msg
	}
	seenOneof := map[protoreflect.Name]bool{}
	fields := desc.Fields()
	for i := 0; i < fields.Len(); i++ {
		fd := fields.Get(i)
		if oo := fd.ContainingOneof(); oo != nil && !oo.IsSynthetic() {
			if seenOneof[oo.Name()] {
				continue
			}
			seenOneof[oo.Name()] = true
		}
		if fd.IsMap() {
			continue
		}
		v := typedValue(fd, high, noNUL, depth)
		if fd.IsList() {
			msg.Mutable(fd).List().Append(v)
		} else {
			msg.Set(fd, v)
		}
	}
	return msg
}

func typedValue(fd protoreflect.FieldDescriptor, high, noNUL bool, depth int) protoreflect.Value {
	switch fd.Kind() {
	case protoreflect.BoolKind:
		return protoreflect.ValueOfBool(high)
	case protoreflect.EnumKind:
		return protoreflect.ValueOfEnum(9999)
	case protoreflect.StringKind:
		if high {
			return protoreflect.ValueOfString(strings.Repeat("A", 4096))
		}
		if noNUL {
			return protoreflect.ValueOfString("'\";%s%n--")
		}
		return protoreflect.ValueOfString("\x00'\";%s%n--")
	case protoreflect.BytesKind:
		if high {
			return protoreflect.ValueOfBytes([]byte(strings.Repeat("B", 4096)))
		}
		return protoreflect.ValueOfBytes(nil)
	case protoreflect.MessageKind, protoreflect.GroupKind:
		return protoreflect.ValueOfMessage(typedMessage(fd.Message(), high, noNUL, depth+1))
	case protoreflect.Int32Kind, protoreflect.Sint32Kind, protoreflect.Sfixed32Kind:
		if high {
			return protoreflect.ValueOfInt32(math.MaxInt32)
		}
		return protoreflect.ValueOfInt32(math.MinInt32)
	case protoreflect.Int64Kind, protoreflect.Sint64Kind, protoreflect.Sfixed64Kind:
		if high {
			return protoreflect.ValueOfInt64(math.MaxInt64)
		}
		return protoreflect.ValueOfInt64(math.MinInt64)
	case protoreflect.Uint32Kind, protoreflect.Fixed32Kind:
		if high {
			return protoreflect.ValueOfUint32(math.MaxUint32)
		}
		return protoreflect.ValueOfUint32(0)
	case protoreflect.Uint64Kind, protoreflect.Fixed64Kind:
		if high {
			return protoreflect.ValueOfUint64(math.MaxUint64)
		}
		return protoreflect.ValueOfUint64(0)
	}
	return fd.Default()
}

type surfaceTarget struct {
	dial  func(testing.TB) *grpc.ClientConn
	drain func()
	// noNUL leaves the NUL byte out of string shapes (Postgres backend).
	noNUL bool
}

// driveSurface calls every method as every principal with every shape.
func driveSurface(t testing.TB, tgt surfaceTarget, methods []walkMethod, principals []surfacePrincipal) []surfaceCall {
	t.Helper()
	shared := tgt.dial(t)
	defer func() { _ = shared.Close() }()
	var out []surfaceCall
	for _, m := range methods {
		shapes := surfaceShapes(m, tgt.noNUL)
		labels := make([]string, 0, len(shapes))
		for l := range shapes {
			labels = append(labels, l)
		}
		sort.Strings(labels)
		for _, p := range principals {
			for _, l := range labels {
				conn := shared
				if p.fresh {
					conn = tgt.dial(t)
				}
				res := call(t, conn, m, p.token, shapes[l])
				if p.fresh {
					_ = conn.Close()
				}
				st := status.Convert(res.err)
				out = append(out, surfaceCall{method: m.key(), principal: p.name, shape: l, code: st.Code(), msg: st.Message()})
			}
		}
		tgt.drain()
	}
	return out
}

// surfaceVerdicts applies G1 and G5 to calls and returns the problems plus the set
// of methods that reached a handler (G3).
func surfaceVerdicts(calls []surfaceCall, public map[string]bool) (problems []string, reached map[string]bool) {
	reached = map[string]bool{}
	for _, c := range calls {
		switch c.code {
		case codes.Internal, codes.Unknown, codes.DataLoss:
			problems = append(problems, fmt.Sprintf("G1 %s as %s [%s]: status %s", c.method, c.principal, c.shape, c.code))
		}
		unauth := c.principal == surfAnon || c.principal == surfGarbage
		if unauth && !public[c.method] && c.code != codes.Unauthenticated && c.code != codes.PermissionDenied {
			problems = append(problems, fmt.Sprintf("G5 %s as %s [%s]: status %s, want Unauthenticated or PermissionDenied", c.method, c.principal, c.shape, c.code))
		}
		switch c.code {
		case codes.Unauthenticated, codes.Unimplemented, codes.ResourceExhausted:
		default:
			if !unauth || public[c.method] {
				reached[c.method] = true
			}
		}
	}
	sort.Strings(problems)
	return problems, reached
}

func publicSurface() map[string]bool {
	out := map[string]bool{}
	for k := range expectedPublicGRPCMethods {
		out[strings.TrimPrefix(k, "/")] = true
	}
	return out
}

func TestGRPCSurfaceGenericOracles(t *testing.T) {
	forEachWalkBackend(t, func(t *testing.T, w *walkWorld) {
		var viewer string
		for _, p := range buildLowPrivPersonas(t, w) {
			if p.name == personaViewer {
				viewer = p.token
			}
		}
		require.NotEmpty(t, viewer)
		principals := []surfacePrincipal{
			{name: surfAnon, fresh: true},
			{name: surfGarbage, token: "garbage-token-0123456789", fresh: true},
			{name: surfViewer, token: viewer},
			{name: surfAdmin, token: w.admin},
		}
		tgt := surfaceTarget{dial: w.dial, noNUL: w.backend == "postgres", drain: func() {
			core.DrainBackgroundGoroutines()
			grpcservices.DrainBackgroundGoroutines()
		}}
		calls := driveSurface(t, tgt, w.methods, principals)
		problems, reached := surfaceVerdicts(calls, publicSurface())
		for _, p := range problems {
			t.Error(p)
		}

		pending := readSurfaceTSV(t, "grpc_surface_pending.tsv")
		var unreached, stale []string
		for _, m := range w.methods {
			_, isPending := pending[m.key()]
			switch {
			case !reached[m.key()] && !isPending:
				unreached = append(unreached, m.key())
			case reached[m.key()] && isPending:
				stale = append(stale, m.key())
			}
		}
		for _, k := range unreached {
			t.Errorf("G3 %s never reached its handler for any principal and is not in grpc_surface_pending.tsv", k)
		}
		for _, k := range stale {
			t.Errorf("stale pending line: %s now reaches its handler, remove it and lower grpcSurfacePendingMax", k)
		}
		t.Logf("[%s] methods=%d calls=%d reached-handler=%d pending=%d", w.backend, len(w.methods), len(calls), len(reached), len(pending))
		require.GreaterOrEqual(t, len(reached), len(w.methods)*3/4, "most methods must reach their handler or the drive is vacuous")
	})
}

// --- calibration: scratch server whose methods break each oracle -------------

type scratchHandler func(ctx context.Context) error

func scratchService(handlers map[string]scratchHandler) *grpc.ServiceDesc {
	sd := &grpc.ServiceDesc{ServiceName: "scratch.v1.Probe", HandlerType: (*any)(nil), Metadata: "scratch"}
	for name, h := range handlers {
		sd.Methods = append(sd.Methods, grpc.MethodDesc{MethodName: name, Handler: func(_ any, ctx context.Context, dec func(any) error, _ grpc.UnaryServerInterceptor) (any, error) {
			if err := dec(&emptypb.Empty{}); err != nil {
				return nil, err
			}
			if err := h(ctx); err != nil {
				return nil, err
			}
			return &emptypb.Empty{}, nil
		}})
	}
	return sd
}

// hasAuthHeader is the scratch server's stand-in for the auth interceptor: only
// the two tokens the calibration principals carry are valid.
func hasAuthHeader(ctx context.Context) bool {
	md, _ := metadata.FromIncomingContext(ctx)
	for _, v := range md.Get("authorization") {
		if v == "Bearer admin" || v == "Bearer viewer" {
			return true
		}
	}
	return false
}

func TestGRPCSurfaceOracleCalibration(t *testing.T) {
	srv := grpc.NewServer() // nosemgrep: go.grpc.security.grpc-server-insecure-connection.grpc-server-insecure-connection -- in-memory bufconn scratch server for oracle calibration, never listens on a network
	srv.RegisterService(scratchService(map[string]scratchHandler{
		// good: refuses a call without credentials, answers InvalidArgument otherwise.
		"Good": func(ctx context.Context) error {
			if !hasAuthHeader(ctx) {
				return status.Error(codes.Unauthenticated, "no credential")
			}
			return status.Error(codes.InvalidArgument, "bad request")
		},
		// breaks G1: Internal for an empty request.
		"Boom": func(ctx context.Context) error {
			if !hasAuthHeader(ctx) {
				return status.Error(codes.Unauthenticated, "no credential")
			}
			return status.Error(codes.Internal, "scratch failure")
		},
		// breaks G5: skips authentication and answers anonymous callers.
		"Open": func(context.Context) error { return nil },
		// breaks G3: never reaches a handler.
		"Never": func(ctx context.Context) error {
			if !hasAuthHeader(ctx) {
				return status.Error(codes.Unauthenticated, "no credential")
			}
			return status.Error(codes.Unimplemented, "not implemented")
		},
	}), struct{}{})
	lis := bufconn.Listen(1 << 20)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)

	var methods []walkMethod
	for _, mi := range srv.GetServiceInfo()["scratch.v1.Probe"].Methods {
		d := (&emptypb.Empty{}).ProtoReflect().Descriptor()
		methods = append(methods, walkMethod{service: "scratch.v1.Probe", name: mi.Name, input: d, output: d})
	}
	require.Len(t, methods, 4)
	tgt := surfaceTarget{drain: func() {}, dial: func(tb testing.TB) *grpc.ClientConn {
		c, err := grpc.NewClient("passthrough:///scratch", grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return lis.Dial() }),
			grpc.WithTransportCredentials(insecure.NewCredentials()))
		require.NoError(tb, err)
		return c
	}}
	principals := []surfacePrincipal{
		{name: surfAnon, fresh: true}, {name: surfGarbage, token: "garbage", fresh: true},
		{name: surfViewer, token: "viewer"}, {name: surfAdmin, token: "admin"},
	}
	problems, reached := surfaceVerdicts(driveSurface(t, tgt, methods, principals), map[string]bool{})
	joined := strings.Join(problems, "\n")

	require.Contains(t, joined, "G1 scratch.v1.Probe/Boom", "an Internal answer must fail G1")
	require.Contains(t, joined, "G5 scratch.v1.Probe/Open as anonymous", "a method that skips authentication must fail G5")
	require.NotContains(t, joined, "scratch.v1.Probe/Good", "the known-good method must pass every oracle")
	require.True(t, reached["scratch.v1.Probe/Good"])
	require.False(t, reached["scratch.v1.Probe/Never"], "an Unimplemented method must not count as reaching a handler")
}

// --- REST/gRPC parity spot check ----------------------------------------------

type surfaceOp struct {
	Key         string   `json:"key"`
	Layer       string   `json:"layer"`
	CoreEntries []string `json:"core_entries"`
}

// surfaceTwins pairs every REST GET op of the matrix with the gRPC read ops whose
// non-generic core entries are exactly the same set (the same core operation behind
// both; a superset is a different operation that merely calls it, e.g. a metrics read
// that counts users, and is not a twin).
func surfaceTwins(t testing.TB) map[string][]string {
	t.Helper()
	b, err := os.ReadFile("../authzdiff/matrix.json")
	require.NoError(t, err)
	var m struct {
		Ops []surfaceOp `json:"ops"`
	}
	require.NoError(t, json.Unmarshal(b, &m))
	specific := func(op surfaceOp) map[string]bool {
		out := map[string]bool{}
		for _, c := range op.CoreEntries {
			if c != "AuthorizePrincipal" && c != "ProjectRequiresMFA" && c != "Storage" { // Storage is the raw accessor every op may touch: sharing it is not a twin
				out[c] = true
			}
		}
		return out
	}
	out := map[string][]string{}
	for _, r := range m.Ops {
		want := specific(r)
		if r.Layer != "rest" || !strings.HasPrefix(r.Key, "REST GET ") || len(want) == 0 {
			continue
		}
		for _, g := range m.Ops {
			if g.Layer == "rest" {
				continue
			}
			have := specific(g)
			covers := len(have) == len(want)
			for c := range want {
				covers = covers && have[c]
			}
			full := strings.TrimPrefix(g.Key, "GRPC ")
			i := strings.LastIndex(full, ".")
			if covers && hasVerb(full[i+1:], grpcReadVerbs) {
				out[r.Key] = append(out[r.Key], full[:i]+"/"+full[i+1:])
			}
		}
		sort.Strings(out[r.Key])
	}
	return out
}

var surfacePathParam = regexp.MustCompile(`\{[^}]+\}`)

// surfaceRESTPath fills a route pattern's parameters with the canary object its
// resource segment names.
func surfaceRESTPath(pattern string, ids walkIDs) string {
	seg, _, _ := strings.Cut(strings.TrimPrefix(pattern, "/api/v1/"), "/")
	id := ids.canaryProject
	switch seg {
	case "secrets", "shared-secrets":
		id = ids.canarySecret
	case "users":
		id = ids.canaryVictim
	case "shares":
		id = ids.canaryShare
	case "roles":
		id = ids.builtinRole
	case "groups":
		id = ids.canaryGroup
	case "machine-identities":
		id = ids.canaryMachine
	}
	return surfacePathParam.ReplaceAllString(pattern, fmt.Sprint(id))
}

// surfaceOutcome reduces a status to allowed/denied, or "" when it says nothing
// about the access decision (validation, not found by shape, server error).
func surfaceRESTOutcome(code int) string {
	switch {
	case code >= 200 && code < 300:
		return "allowed"
	case code == http.StatusUnauthorized || code == http.StatusForbidden:
		return "denied"
	}
	return ""
}

func surfaceGRPCOutcome(c codes.Code) string {
	switch c {
	case codes.OK:
		return "allowed"
	case codes.Unauthenticated, codes.PermissionDenied:
		return "denied"
	}
	return ""
}

// TestGRPCSurfaceRESTParitySpotCheck: for each twin pair, the anonymous and the
// viewer outcome must be the same decision on both transports.
func TestGRPCSurfaceRESTParitySpotCheck(t *testing.T) {
	forEachWalkBackend(t, func(t *testing.T, w *walkWorld) {
		var viewer string
		for _, p := range buildLowPrivPersonas(t, w) {
			if p.name == personaViewer {
				viewer = p.token
			}
		}
		router, err := httpserver.NewRouter(&config.Config{}, w.core)
		require.NoError(t, err)
		byKey := map[string]walkMethod{}
		for _, m := range w.methods {
			byKey[m.key()] = m
		}
		semantic := w.ids.variants()[0].bind
		principals := []surfacePrincipal{{name: surfAnon, fresh: true}, {name: surfViewer, token: viewer}, {name: surfAdmin, token: w.admin}}

		twins := surfaceTwins(t)
		keys := make([]string, 0, len(twins))
		for k := range twins {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		compared, restAdminAllowed := 0, 0
		for _, rk := range keys {
			pattern := strings.TrimPrefix(rk, "REST GET ")
			for _, gk := range twins[rk] {
				m, ok := byKey[gk]
				if !ok {
					continue
				}
				for _, p := range principals {
					rec := httptest.NewRecorder()
					req := httptest.NewRequest(http.MethodGet, surfaceRESTPath(pattern, w.ids), nil)
					if p.token != "" {
						req.Header.Set("Authorization", "Bearer "+p.token)
					}
					router.ServeHTTP(rec, req)
					conn := w.dial(t)
					res := call(t, conn, m, p.token, requestFor(m.input, semantic))
					_ = conn.Close()
					ro, gdec := surfaceRESTOutcome(rec.Code), surfaceGRPCOutcome(status.Code(res.err))
					if p.name == surfAdmin {
						if ro == "allowed" {
							restAdminAllowed++
						}
						continue
					}
					if ro == "" || gdec == "" {
						continue
					}
					compared++
					if ro != gdec {
						t.Errorf("parity: %s vs %s as %s: REST %d (%s), gRPC %s (%s)", rk, gk, p.name, rec.Code, ro, status.Code(res.err), gdec)
					}
				}
			}
			core.DrainBackgroundGoroutines()
			grpcservices.DrainBackgroundGoroutines()
		}
		t.Logf("[%s] twin pairs compared (anonymous+viewer, decisive on both sides)=%d, REST admin allowed=%d", w.backend, compared, restAdminAllowed)
		require.GreaterOrEqual(t, compared, 20, "too few decisive twin comparisons: the spot check is vacuous")
		require.Positive(t, restAdminAllowed, "the REST admin control never succeeded: the REST legs are not reaching handlers")
	})
}
