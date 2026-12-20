package grpc_test

// grpc_surface_guard_test.go — GRPC-SURFACE-1, inventory guard and ratchet.
//
// The method set is read from the registered server (grpc.Server.GetServiceInfo),
// never from a list in this file. Every registered method must be in one of two
// places: a gRPC row of server/authzdiff/matrix.json (the authz twin matrix), or
// a one-row file in grpc_surface_exempt.d/ with a reason. A stale exempt line (method no longer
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
	"path/filepath"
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

// surfaceExemptFileName is the file name a row must live in: the method key with
// "/" written as "__", plus ".tsv".
func surfaceExemptFileName(method string) string {
	return strings.ReplaceAll(method, "/", "__") + ".tsv"
}

// loadSurfaceDir reads a directory of one-row files: each *.tsv holds exactly one
// "method<TAB>reason" line (blank lines and # comments skipped) and is named
// surfaceExemptFileName(method), so one method cannot sit in two files. Files that
// do not end in .tsv (the README) are ignored.
func loadSurfaceDir(dir string) (map[string]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".tsv") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		var rows int
		for line := range strings.SplitSeq(string(b), "\n") {
			if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
				continue
			}
			rows++
			method, reason, ok := strings.Cut(line, "\t")
			if !ok {
				return nil, fmt.Errorf("%s: want method<TAB>reason", e.Name())
			}
			method, reason = strings.TrimSpace(method), strings.TrimSpace(reason)
			if want := surfaceExemptFileName(method); e.Name() != want {
				return nil, fmt.Errorf("%s: holds %s, file must be named %s", e.Name(), method, want)
			}
			out[method] = reason
		}
		if rows != 1 {
			return nil, fmt.Errorf("%s: want exactly one row, found %d", e.Name(), rows)
		}
	}
	return out, nil
}

// readSurfaceDir is loadSurfaceDir failing the test on a malformed directory.
func readSurfaceDir(t testing.TB, dir string) map[string]string {
	t.Helper()
	out, err := loadSurfaceDir(dir)
	require.NoError(t, err)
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
			out = append(out, fmt.Sprintf("%s is registered but has no gRPC row in server/authzdiff/matrix.json and is not in grpc_surface_exempt.d/", k))
		case matrix[k] && ex:
			out = append(out, fmt.Sprintf("stale exempt line: %s is in the matrix, delete its file in grpc_surface_exempt.d/", k))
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
	problems := surfaceInventoryProblems(registered, matrixGRPCMethods(t), readSurfaceDir(t, "grpc_surface_exempt.d"))
	for _, p := range problems {
		t.Error(p)
	}
}

// The exempt directory loader rejects a misnamed file, a file with two rows and a
// row without a reason column, and accepts a well-formed one (README ignored).
func TestGRPCSurfaceExemptDirCalibration(t *testing.T) {
	write := func(dir, name, body string) {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600))
	}
	good := t.TempDir()
	write(good, "README.md", "ignored\n")
	write(good, "scratch.v1.Probe__Unlisted.tsv", "scratch.v1.Probe/Unlisted\treason that is long enough\n")
	got, err := loadSurfaceDir(good)
	require.NoError(t, err)
	require.Equal(t, map[string]string{"scratch.v1.Probe/Unlisted": "reason that is long enough"}, got)

	for name, files := range map[string]map[string]string{
		"misnamed":   {"other.tsv": "scratch.v1.Probe/Unlisted\treason that is long enough\n"},
		"two rows":   {"a.tsv": "a/B\treason that is long enough\na/C\treason that is long enough\n"},
		"no reason":  {"a__B.tsv": "a/B\n"},
		"empty file": {"a__B.tsv": "# only a comment\n"},
	} {
		dir := t.TempDir()
		for f, body := range files {
			write(dir, f, body)
		}
		_, err := loadSurfaceDir(dir)
		require.Errorf(t, err, "%s must be rejected", name)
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
