package faultops

// crashpoint_selftest_test.go: each recovery invariant is shown to go RED on a
// store damaged the way the invariant names, so a green enumeration means
// something. The damage is applied to a recovered copy in the test; production
// code is not edited.

import (
	"context"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func cpExpectRed(t *testing.T, what string, viol []string, contains string) {
	t.Helper()
	for _, v := range viol {
		if strings.Contains(v, contains) {
			return
		}
	}
	t.Fatalf("%s: the invariant did NOT go red (want a violation containing %q, got %v)", what, contains, viol)
}

func TestCrashpoint_InvariantsGoRed_AuditChain(t *testing.T) {
	op := cpAuditOp
	w, st, log := cpRecordOp(t, op)
	dbp, kd := w.ImagePaths(log[len(log)-1].Image)
	ls, err := cpReopen(t, dbp)
	if err != nil {
		t.Fatal(err)
	}
	defer cpClose(ls)
	ctx := context.Background()
	if _, v := op.check(t, ctx, st, kd, ls); len(v) != 0 {
		t.Fatalf("control: undamaged image must be green, got %v", v)
	}
	// damage: rewrite one chained row's content (a row without a matching hash)
	if err := ls.DB().Model(&models.AuditEvent{}).Where("event_type = ?", "crashpoint.append").Limit(1).
		Update("description", "tampered").Error; err != nil {
		t.Fatal(err)
	}
	_, v := op.check(t, ctx, st, kd, ls)
	cpExpectRed(t, "audit chain", v, "audit chain does not verify")
}

func TestCrashpoint_InvariantsGoRed_JobsLostAndDoubled(t *testing.T) {
	op := cpJobOp()
	w, st, log := cpRecordOp(t, op)
	dbp, kd := w.ImagePaths(log[len(log)-1].Image)
	ls, err := cpReopen(t, dbp)
	if err != nil {
		t.Fatal(err)
	}
	defer cpClose(ls)
	ctx := context.Background()
	if _, v := op.check(t, ctx, st, kd, ls); len(v) != 0 {
		t.Fatalf("control: undamaged image must be green, got %v", v)
	}
	// doubled: the same owed row written a second time
	var row models.AuditEvent
	if err := ls.DB().Where("event_type = ?", "crashpoint.owed").First(&row).Error; err != nil {
		t.Fatal(err)
	}
	dup := models.AuditEvent{EventType: row.EventType, Description: row.Description, EventTime: row.EventTime}
	if err := ls.LogAuditEvent(ctx, &dup); err != nil {
		t.Fatal(err)
	}
	_, v := op.check(t, ctx, st, kd, ls)
	cpExpectRed(t, "job doubled", v, "doubled")
	// lost: a job that is neither pending nor written (a claim whose append vanished)
	if err := ls.DB().Where("event_type = ? AND description LIKE ?", "crashpoint.owed", "cp-owed-1%").
		Delete(&models.AuditEvent{}).Error; err != nil {
		t.Fatal(err)
	}
	_, v = op.check(t, ctx, st, kd, ls)
	cpExpectRed(t, "job lost", v, "lost")
}

func TestCrashpoint_InvariantsGoRed_VersionNeverCommitted(t *testing.T) {
	op := cpSecretVersionOp()
	w, st, log := cpRecordOp(t, op)
	dbp, kd := w.ImagePaths(log[len(log)-1].Image)
	ls, err := cpReopen(t, dbp)
	if err != nil {
		t.Fatal(err)
	}
	defer cpClose(ls)
	ctx := context.Background()
	if _, v := op.check(t, ctx, st, kd, ls); len(v) != 0 {
		t.Fatalf("control: undamaged image must be green, got %v", v)
	}
	// a fourth version the operation never wrote
	var node models.SecretNode
	if err := ls.DB().Where("name = ?", "cpsecret").First(&node).Error; err != nil {
		t.Fatal(err)
	}
	if err := ls.DB().Create(&models.SecretVersion{SecretNodeID: node.ID, VersionNumber: 4, EncryptedValue: []byte("never-committed")}).Error; err != nil {
		t.Fatal(err)
	}
	_, v := op.check(t, ctx, st, kd, ls)
	cpExpectRed(t, "uncommitted version", v, "never wrote")
}

func TestCrashpoint_InvariantsGoRed_EpochWithUndecryptableRows(t *testing.T) {
	op := cpDEKOp()
	w, st, log := cpRecordOp(t, op)
	last := log[len(log)-1].Image
	dbp, kdEnd := w.ImagePaths(last)
	_, kdStart := w.ImagePaths(log[0].Image)
	ls, err := cpReopen(t, dbp)
	if err != nil {
		t.Fatal(err)
	}
	defer cpClose(ls)
	ctx := context.Background()
	if _, v := op.check(t, ctx, st, kdEnd, ls); len(v) != 0 {
		t.Fatalf("control: coherent end image must be green, got %v", v)
	}
	// the database after the committed sweep with the key set from BEFORE it: the
	// pre-rotation DEK cannot open the re-encrypted rows (a key epoch that does not
	// match its rows). A fresh copy of the pre-sweep key dir is used so the control
	// above leaves nothing behind.
	damaged := cpCopyKeysForTest(t, kdStart)
	ls2, err := cpReopen(t, dbp)
	if err != nil {
		t.Fatal(err)
	}
	defer cpClose(ls2)
	_, v := op.check(t, ctx, st, damaged, ls2)
	if len(v) == 0 {
		t.Fatal("the DEK invariant stayed green on rows swept under a DEK the key directory does not hold")
	}
	t.Logf("red as required: %v", v)
}

func cpCopyKeysForTest(t *testing.T, src string) string {
	t.Helper()
	dst := t.TempDir() + "/keys"
	cpCopyDir(t, src, dst)
	return dst
}
