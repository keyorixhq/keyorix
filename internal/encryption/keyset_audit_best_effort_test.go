package encryption

import (
	"bytes"
	"context"
	"errors"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/crypto"
	"github.com/keyorixhq/keyorix/internal/keyfiles"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// TestReconcileKeySet_AuditSinkFailureIsBestEffort pins #4720's decision for
// recordKeySetEvent: a key-set event the sink cannot write does not fail the
// start. The adoption it reports is already durable when the event is written,
// and the next start has nothing left to report, so failing the start would not
// keep the record either; the WARN line is the record.
func TestReconcileKeySet_AuditSinkFailureIsBestEffort(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "keys"), 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := passwordEncConfig()
	open := func() *Service {
		svc := NewService(cfg, dir)
		svc.keyManager.SetKeyProvider(crypto.NewPasswordKeyProvider("pass", dir, "keys/kek.salt"))
		return svc
	}
	if err := open().keyManager.Initialize("pass"); err != nil {
		t.Fatal(err)
	}
	manifest := filepath.Join(dir, "keys", keyfiles.ManifestFileName)
	if err := os.Remove(manifest); err != nil { // a pre-manifest install: the next start adopts it
		t.Fatal(err)
	}

	var logBuf bytes.Buffer
	log.SetOutput(&logBuf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	var attempted []string
	failing := func(_ context.Context, e *models.AuditEvent) error {
		attempted = append(attempted, e.EventType)
		return errors.New("injected audit outage")
	}

	boot := open()
	boot.SetAuditSink(failing)
	if err := boot.ReconcileKeySet(); err != nil {
		t.Fatalf("a failed key-set audit write must not fail the start: %v", err)
	}
	// The adoption (and its event) waits until the set has opened.
	if err := boot.Initialize("pass"); err != nil {
		t.Fatalf("a failed key-set audit write must not fail the start: %v", err)
	}
	if len(attempted) != 1 || attempted[0] != EventKeySetManifestAdopted {
		t.Fatalf("audit writes attempted = %v, want one %s", attempted, EventKeySetManifestAdopted)
	}
	if _, err := os.Stat(manifest); err != nil {
		t.Fatalf("the adoption must be durable before its event is written: %v", err)
	}
	if !strings.Contains(logBuf.String(), "failed to write the "+EventKeySetManifestAdopted+" audit event") {
		t.Fatalf("the failed write must leave a WARN line; log:\n%s", logBuf.String())
	}

	// Why fail-closed would not help: the next start finds the adopted set and
	// has no event to retry.
	attempted = nil
	next := open()
	next.SetAuditSink(failing)
	if err := next.ReconcileKeySet(); err != nil {
		t.Fatal(err)
	}
	if err := next.Initialize("pass"); err != nil {
		t.Fatal(err)
	}
	if len(attempted) != 0 {
		t.Fatalf("the next start reported %v; the adoption is not reported twice", attempted)
	}
}
