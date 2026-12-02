// keymanager_manifest.go — how KeyManager's key writers keep the key-set
// manifest (internal/keyfiles/manifest.go, #2900) current.
//
// Every writer that replaces an active key file brackets the replacement:
// stageKeySet before the first rename (a failure there aborts the operation
// before anything changed), commitKeySet after the last fsync (a failure there
// is logged, not returned: the staged intent already makes the on-disk state
// classifiable, and boot's ReconcileKeySet records the commit). The manifest
// is written through the same fault-injectable durableWriteSync /
// durableRename / durableSyncDir path as the keys, under the seams
// "manifest:write", "manifest:rename" and "manifest:syncdir".
package encryption

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/keyorixhq/keyorix/internal/keyfiles"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// defaultKeySetWriter is the manifest writer for a KeyManager built without an
// encryption config: the salt and the DEK are the whole set.
func defaultKeySetWriter(baseDir, dekPath, saltPath string) *keyfiles.SetWriter {
	if dekPath == "" {
		return nil
	}
	dekFull := filepath.Join(baseDir, dekPath)
	required := []string{dekFull}
	if saltPath != "" {
		required = append([]string{filepath.Join(baseDir, saltPath)}, required...)
	}
	return keyfiles.NewSetWriterForFiles(filepath.Dir(dekFull), required...)
}

func (km *KeyManager) keySetWriter() *keyfiles.SetWriter {
	return km.keySet.WithFS(manifestFS())
}

// manifestFS is the manifest's write path: the key files' fault-injectable
// durability primitives, under their own seams.
func manifestFS() keyfiles.ManifestFS {
	return keyfiles.ManifestFS{
		WriteSync: func(dir, name string, data []byte) error {
			return durableWriteSync(dir, name, data, 0600, "manifest:write")
		},
		Rename: func(oldPath, newPath string) error {
			return durableRename(oldPath, newPath, "manifest:rename")
		},
		SyncDir: func(dir string) error {
			return durableSyncDir(dir, "manifest:syncdir")
		},
	}
}

func (km *KeyManager) saltFullPath() string { return filepath.Join(km.baseDir, km.saltPath) }

// stageKeySet records op's intent to replace files (full path → new content).
func (km *KeyManager) stageKeySet(op string, files map[string][]byte) error {
	return km.keySetWriter().StageManifest(op, files)
}

// commitKeySet records that op replaced files. Not fatal: see the file comment.
func (km *KeyManager) commitKeySet(op string, files map[string][]byte) {
	if err := km.keySetWriter().CommitManifest(op, files); err != nil {
		log.Printf("[WARN] %s: the key files were written but the key-set manifest was not updated (%v); the next server start records it", op, err)
	}
}

// commitKeySetFromDisk records the files op has just produced, hashed as they
// are on disk now; required files that are absent are skipped.
func (km *KeyManager) commitKeySetFromDisk(op string, paths []string) {
	var present []string
	for _, p := range paths {
		if _, err := os.Stat(p); err == nil {
			present = append(present, p)
		}
	}
	if err := km.keySetWriter().CommitManifestFromDisk(op, present...); err != nil {
		log.Printf("[WARN] %s: the key files were written but the key-set manifest was not updated (%v); the next server start adopts them", op, err)
	}
}

// EventKeySetRotationFinished is the audit event recorded when boot finishes an
// interrupted key operation from its staging files (ReconcileKeySet).
const EventKeySetRotationFinished = "encryption.keyset_rotation_finished"

// EventKeySetManifestAdopted is the audit event recorded when boot records key
// files the manifest had no record of: the whole set on the first start after
// the upgrade that introduced the manifest (or over an unparseable one), or a
// file a newly configured provider brought in (#2900 criterion 4).
const EventKeySetManifestAdopted = "encryption.keyset_manifest_adopted"

// ReconcileKeySet is boot's manifest step (keyfiles.ReconcileKeySet): refuse
// a partial, mixed or incoherent key set; finish an interrupted operation the
// manifest proves finishable; record a completed one whose commit was lost;
// warn about leftover staging files. It must run while this Service holds the
// exclusive key lock (or the key-initialisation advisory lock), before
// RecoverInterruptedRotation and Initialize.
func (s *Service) ReconcileKeySet() error {
	res, err := keyfiles.ReconcileKeySet(s.config, s.keyBaseDir, manifestFS())
	if err != nil {
		return err
	}
	if res.AdoptionDeferred {
		s.mu.Lock()
		s.adoptAfterInit = true
		s.mu.Unlock()
	}
	s.reportKeySet(res)
	return nil
}

// adoptDeferredKeySet adopts the manifest-less set ReconcileKeySet left alone
// because of its rotation staging files (keyfiles.AdoptProvenKeySet), once
// Initialize has opened it. Not fatal: until it succeeds the set is exactly as
// checked as before the manifest existed, and the next start tries again.
func (s *Service) adoptDeferredKeySet() {
	s.mu.Lock()
	deferred := s.adoptAfterInit
	s.adoptAfterInit = false
	s.mu.Unlock()
	if !deferred {
		return
	}
	res, err := keyfiles.AdoptProvenKeySet(s.config, s.keyBaseDir, manifestFS())
	if err != nil {
		log.Printf("[WARN] key set: could not adopt the key files into a key-set manifest after opening them: %v; the next start tries again", err)
		return
	}
	s.reportKeySet(res)
}

// reportKeySet logs a manifest step's warnings and records its audit events.
func (s *Service) reportKeySet(res *keyfiles.ReconcileResult) {
	for _, w := range res.Warnings {
		log.Printf("[WARN] key set: %s", w)
	}
	if len(res.Adopted) > 0 {
		s.recordKeySetEvent(EventKeySetManifestAdopted, fmt.Sprintf(
			"boot adopted key files into the key-set manifest without a prior record (%s): %s",
			res.AdoptReason, strings.Join(res.Adopted, ", ")))
	}
	if res.Finished != "" {
		var renamed []string
		for _, r := range res.Renamed {
			renamed = append(renamed, r.From+" -> "+r.To)
		}
		s.recordKeySetEvent(EventKeySetRotationFinished, fmt.Sprintf(
			"boot finished an interrupted %s from its staging files (%s), as the key-set manifest recorded it",
			res.Finished, strings.Join(renamed, ", ")))
	}
}

// recordKeySetEvent writes a key-set audit event through the Service's audit
// sink. Best-effort, like auditKeyProviderDowngrade, and deliberately so
// (#4720): the key-file change it reports (keyfiles' manifest write or staged
// renames) is already durable when this runs, and the next start finds a
// coherent set with nothing left to report, so failing this start over the
// write would lose the record just the same and add a refused boot. The WARN
// log line stays the record when no sink is wired or the write fails.
// TestReconcileKeySet_AuditSinkFailureIsBestEffort pins this.
func (s *Service) recordKeySetEvent(eventType, description string) {
	s.auditSinkMu.RLock()
	sink := s.auditSink
	s.auditSinkMu.RUnlock()
	if sink == nil {
		return
	}
	ok := true
	event := &models.AuditEvent{
		EventType:   eventType,
		Description: description,
		Success:     &ok,
		ActorType:   "system",
		EventTime:   time.Now(),
	}
	if err := sink(context.Background(), event); err != nil {
		log.Printf("[WARN] key set: failed to write the %s audit event: %v", eventType, err)
	}
}
