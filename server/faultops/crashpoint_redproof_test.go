package faultops

// crashpoint_redproof_test.go: CRASHPOINT-1 red/green proof. A guard nobody has
// watched fail is not a guard, so the enumeration is shown to find a planted
// non-atomic step and to stay quiet on the same two writes in one transaction.
//
// The planted step is test-only code (production is not edited): write A (a
// secret node) then write B (its first version) as two autocommit statements.
// A process death between them leaves a secret nobody can read. The invariant is
// the one the real operations are held to ("a visible secret has a committed
// version"); the enumeration must find it at exactly the cut between A and B.

import (
	"context"
	"fmt"
	"testing"

	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

func cpPlantedOp(name string, atomic bool) cpOp {
	return cpOp{
		name: name,
		run: func(t *testing.T, w *cpWorld, _ any) {
			db := w.ls.DB()
			write := func(tx *gorm.DB) error {
				n := &models.SecretNode{ProjectID: 1, EnvironmentID: 1, Name: "planted", IsSecret: true}
				if err := tx.Create(n).Error; err != nil { // write A
					return err
				}
				return tx.Create(&models.SecretVersion{SecretNodeID: n.ID, VersionNumber: 1, EncryptedValue: []byte("x")}).Error // write B
			}
			var err error
			if atomic {
				err = db.Transaction(write)
			} else {
				err = write(db)
			}
			if err != nil {
				t.Fatalf("planted operation: %v", err)
			}
		},
		check: func(t *testing.T, ctx context.Context, _ any, _ string, ls *store.LocalStorage) (int, []string) {
			var nodes []models.SecretNode
			if err := ls.DB().Where("name = ?", "planted").Find(&nodes).Error; err != nil {
				return 0, []string{err.Error()}
			}
			var viol []string
			versions := 0
			for _, n := range nodes {
				vs, err := ls.GetSecretVersions(ctx, n.ID)
				if err != nil {
					return 0, []string{err.Error()}
				}
				versions += len(vs)
				if len(vs) == 0 {
					viol = append(viol, fmt.Sprintf("secret %q exists with no committed version", n.Name))
				}
			}
			return versions, viol
		},
		wantFinal: 1,
	}
}

// RED: the enumeration finds the planted non-atomic step.
func TestCrashpoint_RedProof_PlantedNonAtomicStepIsFound(t *testing.T) {
	res := cpEnumerate(t, cpPlantedOp("planted-non-atomic", false))
	cpReport(t, "planted-non-atomic", res)
	if len(res.Violations) == 0 {
		t.Fatal("the planted write-A-then-write-B outside a transaction was NOT found by the enumeration")
	}
	// gorm wraps each single Create in its own transaction, so the log is
	// A, COMMIT A, B, COMMIT B (calls 1-4). The bad window is exactly from COMMIT A
	// to COMMIT B: calls 2 and 3 (call 3 is B written but not committed, the same
	// crash state). Before A and after COMMIT B must be clean.
	for k := 1; k <= 4; k++ {
		_, bad := res.Violations[k]
		if want := k == 2 || k == 3; bad != want {
			t.Fatalf("cut %d: violation=%v, want %v (violations: %v)", k, bad, want, res.Violations)
		}
	}
}

// GREEN: the same two writes in one transaction have no bad cut.
func TestCrashpoint_RedProof_SameWritesInTransactionAreClean(t *testing.T) {
	res := cpEnumerate(t, cpPlantedOp("planted-atomic", true))
	cpReport(t, "planted-atomic", res)
	cpAssertClean(t, "planted-atomic", res)
}
