package faultops

// crashpoint_wal_test.go: the write-ordering relaxation variant of CRASHPOINT-1
// (SQLite). docs/fuzzing/crashpoint.md says where it applies and where it is
// skipped, and why.
//
// Permitted only where the backend documents the loss: storage.database.
// audit_durability standard commits successful secret-read audits on a
// synchronous=NORMAL connection (ADR-112 Amendment 7), so the -wal may lose a
// SUFFIX of frames after a power cut and recovery stops at the last valid commit
// frame. Every frame count from the full log down to nothing is enumerated,
// which includes cuts inside a transaction. Not permitted, hence skipped: every
// other commit (synchronous=FULL: SQLite does not permit a committed transaction
// to vanish), and any NON-suffix loss (a WAL's frames are checksummed in sequence;
// "drop write 3, keep write 4" is not a state SQLite can produce).

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func TestCrashpoint_ReadAuditNormalWALSuffix(t *testing.T) {
	w := newCPWorldAt(t, "standard")
	ctx := context.Background()
	if err := w.ls.DB().Exec("PRAGMA wal_checkpoint(TRUNCATE)").Error; err != nil {
		t.Fatal(err)
	}
	ok := true
	mk := func(typ string, i int) *models.AuditEvent {
		return &models.AuditEvent{EventType: typ, Description: fmt.Sprintf("%s %d", typ, i), Success: &ok, EventTime: time.Now().UTC()}
	}
	if err := w.ls.LogAuditEvent(ctx, mk("secret.updated", 0)); err != nil { // FULL commit
		t.Fatal(err)
	}
	for i := 1; i <= 4; i++ { // NORMAL read-audit batches
		if err := w.ls.LogAuditEvent(ctx, mk("secret.read", i)); err != nil {
			t.Fatal(err)
		}
	}
	var live []models.AuditEvent
	if err := w.ls.DB().Order("id ASC").Find(&live).Error; err != nil {
		t.Fatal(err)
	}
	prev := len(live) + 1
	distinct := map[int]bool{}
	var frames int
	for j := 0; ; j++ {
		img, n := cpTruncateWAL(t, w.path, j)
		frames = n
		if j > n {
			break
		}
		ls, err := cpReopen(t, img)
		if err != nil {
			t.Errorf("WAL minus %d frames: boot refused: %v", j, err)
			continue
		}
		var got []models.AuditEvent
		if err := ls.DB().Order("id ASC").Find(&got).Error; err != nil {
			t.Errorf("WAL minus %d frames: list audit: %v", j, err)
		}
		if _, viol := cpChain(ctx, ls); len(viol) > 0 {
			t.Errorf("WAL minus %d frames: %v", j, viol)
		}
		if len(got) > len(live) {
			t.Errorf("WAL minus %d frames: %d rows survive, more than the %d written", j, len(got), len(live))
		} else {
			for i := range got {
				if got[i].Description != live[i].Description {
					t.Errorf("WAL minus %d frames: survivors are not a prefix of the commit order at row %d", j, i)
					break
				}
			}
		}
		if len(got) > prev {
			t.Errorf("WAL minus %d frames: more rows (%d) than with a longer log (%d)", j, len(got), prev)
		}
		prev = len(got)
		distinct[len(got)] = true
		cpClose(ls)
	}
	if frames == 0 {
		t.Fatal("the WAL had no frames: the sweep tested nothing")
	}
	if len(distinct) < 3 {
		t.Fatalf("the sweep saw only %d distinct survivor counts: the suffix loss is not observable, the variant would be vacuous", len(distinct))
	}
	t.Logf("CRASHPOINT read-audit NORMAL WAL-suffix: frames=%d (every cut 0..%d reopened), rows written=%d", frames, frames, len(live))
	_ = os.Getenv
}

// TestCrashpoint_RelaxationSkippedWhereSynchronousFull guards the CONDITION of the
// skip: the four enumerated operations commit on a synchronous=FULL pool, so a
// WAL-suffix loss is not a permitted state for them. If the default pool ever
// stops being FULL the skip becomes wrong and this fails.
func TestCrashpoint_RelaxationSkippedWhereSynchronousFull(t *testing.T) {
	w := newCPWorld(t)
	var sync int
	if err := w.ls.DB().Raw("PRAGMA synchronous").Scan(&sync).Error; err != nil {
		t.Fatal(err)
	}
	if sync != 2 {
		t.Fatalf("PRAGMA synchronous = %d on the default pool, want 2 (FULL): the relaxation variant is no longer correctly skipped for the enumerated operations", sync)
	}
}
