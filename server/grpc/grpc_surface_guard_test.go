package grpc_test

// grpc_surface_guard_test.go — GRPC-SURFACE-1, inventory guard and ratchet.
//
// The method set is read from the registered server (grpc.Server.GetServiceInfo),
// never from a list in this file. Every registered method must be in one of two
// places: a gRPC row of server/authzdiff/matrix.json (the authz twin matrix), or
// grpc_surface_exempt.tsv with a reason. A stale exempt line (method no longer
// registered, or now in the matrix) fails, as does a matrix row for a method the
// server no longer registers.
//
// The generic oracles (grpc_surface_oracle_test.go) drive every method; the ones
// they cannot yet drive are listed in grpc_surface_pending.tsv. The list can only
// shrink: grpcSurfacePendingMax is the ceiling and must equal the file's length,
// so removing a line forces lowering the constant in the same change.
//
// What this does not do: it does not judge whether a matrix row is correct (the
// authzdiff package owns that), only that the row exists.

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/testhelper"
	keyorixgrpc "github.com/keyorixhq/keyorix/server/grpc"
)

// grpcSurfacePendingMax is PENDING_MAX: the number of methods grpc_surface_pending.tsv
// may list. Lower it when a line is removed; never raise it.
const grpcSurfacePendingMax = 0

const grpcSurfaceMinReasonLen = 20

// readSurfaceTSV reads "method<TAB>reason" lines (blank lines and # comments skipped).
func readSurfaceTSV(t testing.TB, path string) map[string]string {
	t.Helper()
	b, err := os.ReadFile(path)
	require.NoError(t, err)
	out := map[string]string{}
	for i, line := range strings.Split(string(b), "\n") {
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		method, reason, ok := strings.Cut(line, "\t")
		require.Truef(t, ok, "%s:%d: want method<TAB>reason", path, i+1)
		method, reason = strings.TrimSpace(method), strings.TrimSpace(reason)
		_, dup := out[method]
		require.Falsef(t, dup, "%s:%d: %s listed twice", path, i+1, method)
		out[method] = reason
	}
	return out
}

// matrixGRPCMethods returns the gRPC rows of matrix.json as "service/Method".
func matrixGRPCMethods(t testing.TB) map[string]bool {
	t.Helper()
	b, err := os.ReadFile("../authzdiff/matrix.json")
	require.NoError(t, err)
	var m struct {
		Ops []struct {
			Key   string `json:"key"`
			Layer string `json:"layer"`
		} `json:"ops"`
	}
	require.NoError(t, json.Unmarshal(b, &m))
	out := map[string]bool{}
	for _, op := range m.Ops {
		if op.Layer == "rest" {
			continue
		}
		full := strings.TrimPrefix(op.Key, "GRPC ")
		i := strings.LastIndex(full, ".")
		require.Positivef(t, i, "matrix key %q is not GRPC <service>.<Method>", op.Key)
		out[full[:i]+"/"+full[i+1:]] = true
	}
	return out
}

// surfaceInventoryProblems is the guard's decision, separate from how its inputs
// are read so the red proofs can feed it a scratch method.
func surfaceInventoryProblems(registered []string, matrix map[string]bool, exempt map[string]string) []string {
	reg := map[string]bool{}
	var out []string
	for _, k := range registered {
		reg[k] = true
		_, ex := exempt[k]
		switch {
		case !matrix[k] && !ex:
			out = append(out, fmt.Sprintf("%s is registered but has no gRPC row in server/authzdiff/matrix.json and is not in grpc_surface_exempt.tsv", k))
		case matrix[k] && ex:
			out = append(out, fmt.Sprintf("stale exempt line: %s is in the matrix, remove it from grpc_surface_exempt.tsv", k))
		}
	}
	for k := range matrix {
		if !reg[k] {
			out = append(out, fmt.Sprintf("matrix row %s names a method the server does not register", k))
		}
	}
	for k, reason := range exempt {
		if !reg[k] {
			out = append(out, fmt.Sprintf("stale exempt line: %s is not a registered method", k))
		}
		if len(strings.TrimSpace(reason)) < grpcSurfaceMinReasonLen {
			out = append(out, fmt.Sprintf("exempt line %s needs a reason of at least %d characters", k, grpcSurfaceMinReasonLen))
		}
	}
	sort.Strings(out)
	return out
}

func registeredSurface(srv *grpc.Server) []string {
	var out []string
	for k := range registeredMethodKeys(srv) {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func newSurfaceServer(t *testing.T) *grpc.Server {
	t.Helper()
	h := testhelper.NewRBACTestHelper(t)
	t.Cleanup(h.Cleanup)
	srv, err := keyorixgrpc.NewServer(&config.Config{}, h.CoreService)
	require.NoError(t, err)
	t.Cleanup(srv.Stop)
	return srv
}

func TestGRPCSurfaceInventoryGuard(t *testing.T) {
	registered := registeredSurface(newSurfaceServer(t))
	require.GreaterOrEqual(t, len(registered), 80, "enumeration found implausibly few methods")
	problems := surfaceInventoryProblems(registered, matrixGRPCMethods(t), readSurfaceTSV(t, "grpc_surface_exempt.tsv"))
	for _, p := range problems {
		t.Error(p)
	}
}

// A scratch method with no matrix row is named by the guard; a stale or
// unreasoned exempt line fails; the real inventory stays clean.
func TestGRPCSurfaceInventoryGuardCalibration(t *testing.T) {
	registered := registeredSurface(newSurfaceServer(t))
	matrix := matrixGRPCMethods(t)

	clean := surfaceInventoryProblems(registered, matrix, map[string]string{})
	require.Empty(t, clean, "known-good inventory must be clean")

	scratch := "scratch.v1.Probe/Unlisted"
	got := surfaceInventoryProblems(append([]string{scratch}, registered...), matrix, map[string]string{})
	require.Len(t, got, 1)
	require.Contains(t, got[0], scratch)

	got = surfaceInventoryProblems(registered, matrix, map[string]string{scratch: "reason that is long enough"})
	require.Len(t, got, 1)
	require.Contains(t, got[0], "stale exempt line")

	got = surfaceInventoryProblems(append([]string{scratch}, registered...), matrix, map[string]string{scratch: "too short"})
	require.Len(t, got, 1)
	require.Contains(t, got[0], "at least")

	dropped := registered[0]
	delete(matrix, dropped)
	got = surfaceInventoryProblems(registered, matrix, map[string]string{})
	require.Len(t, got, 1)
	require.Contains(t, got[0], dropped)
}

func TestGRPCSurfacePendingRatchet(t *testing.T) {
	registered := map[string]bool{}
	for _, k := range registeredSurface(newSurfaceServer(t)) {
		registered[k] = true
	}
	pending := readSurfaceTSV(t, "grpc_surface_pending.tsv")
	for k, reason := range pending {
		require.Truef(t, registered[k], "grpc_surface_pending.tsv names %s, which is not a registered method", k)
		require.GreaterOrEqualf(t, len(reason), grpcSurfaceMinReasonLen, "pending line %s needs a reason", k)
	}
	require.LessOrEqualf(t, len(pending), grpcSurfacePendingMax, "PENDING grew past grpcSurfacePendingMax: drive the new method instead of listing it")
	require.Equalf(t, grpcSurfacePendingMax, len(pending), "PENDING shrank: lower grpcSurfacePendingMax to %d", len(pending))
}
