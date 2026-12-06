package admin

// No online route reaches a row repair (ADR draft
// docs/adr-draft-audit-modified-row-repair.md §3 requirement 5): a stolen admin
// session must not bless tampering.

import (
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
)

// repairRowEntryPoints are the functions that write a repair, and the files
// allowed to name them outside tests: their definitions and the offline
// command.
var (
	repairRowEntryPoints = regexp.MustCompile(`\b(ApplyAuditRowRepair|RepairAuditRows|PlanAuditRowRepair|RestoreAuditEventRow)\b`)
	repairRowAllowed     = map[string]bool{
		"internal/core/audit_seal_repair.go":               true,
		"internal/core/audit_seal_repair_plan.go":          true,
		"internal/storage/store/local_audit_repair_row.go": true,
		"server/admin/audit_repair_row.go":                 true,
	}
)

// TestRepairRow_NoOnlineRoute: no Go file outside the allowed set names a
// repair entry point (so no HTTP or gRPC handler, CLI-over-HTTP command,
// scheduler or RemoteStorage method can call one); the row writer is not on
// the storage interface (so nothing holding a corestorage.Storage reaches it
// without the admin command's type assertion); and neither the route
// registry nor the gRPC service names a repair. It scans every non-test .go
// file in the repository (operator/, a separate module, excluded), generated
// ones included; it does not see a call made through reflection or a function
// value taken inside an allowed file.
func TestRepairRow_NoOnlineRoute(t *testing.T) {
	_, onIface := reflect.TypeFor[corestorage.Storage]().MethodByName("RestoreAuditEventRow")
	assert.False(t, onIface, "the audit row writer must not be on the storage interface")

	root := filepath.Join("..", "..")
	var scanned int
	var offenders []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			// operator/ is its own Go module: it cannot import this module's internal packages.
			if strings.HasPrefix(d.Name(), ".") && rel != "." || d.Name() == "node_modules" || d.Name() == "testdata" || rel == "operator" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(rel, ".go") || strings.HasSuffix(rel, "_test.go") {
			return nil
		}
		data, err := os.ReadFile(p) // #nosec G304 -- walking this repository's own sources
		if err != nil {
			return err
		}
		scanned++
		if repairRowEntryPoints.Match(data) && !repairRowAllowed[rel] {
			offenders = append(offenders, rel)
		}
		return nil
	})
	require.NoError(t, err)
	require.Greater(t, scanned, 1000, "the walk must cover the repository (run from server/admin)")
	assert.Empty(t, offenders, "only the offline command may reach a row repair")
	for f := range repairRowAllowed {
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(f))) // #nosec G304 -- a fixed path in this repository
		require.NoError(t, err)
		assert.Regexp(t, repairRowEntryPoints, string(data), "%s: the allowed set is stale", f)
	}

	for _, f := range []string{"scripts/e2e/routes.json", "server/proto/keyorix.proto", "server/http/handlers/openapi.yaml"} {
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(f))) // #nosec G304 -- a fixed path in this repository
		require.NoError(t, err)
		assert.NotRegexp(t, `(?i)repair[-_]?row|RowRepair|RepairAudit`, string(data), "%s names a repair route", f)
	}
}
