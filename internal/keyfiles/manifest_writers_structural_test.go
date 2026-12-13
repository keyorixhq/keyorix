package keyfiles

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/guardrules"
)

// manifestWriterPackages are the packages that write key material into the
// active key set (#2900 acceptance criterion 6): internal/encryption (first
// boot, rotate-kek, rotate-dek and its recovery, migrate-provider's re-wrap),
// internal/encryptionops (the testable core of the `admin encryption`
// commands: migrate-provider's rollback, shamir-split) and server/admin
// (restore).
var manifestWriterPackages = []string{"internal/encryption", "internal/encryptionops", "server/admin"}

// keyWriteForms are the call forms this guard recognises as a file write. The
// list was derived by grepping these three packages for every call that
// creates, replaces or renames a file (2026-10-23); a write through any other
// form — a helper in another package, (*os.File).Write on a handle opened
// elsewhere, io.Copy — is invisible to it.
//
// Not covered, by construction: the KEK providers in internal/crypto
// (password salt, KMS/TPM blob). They write only when their file does not
// exist yet (first run), inside Initialize, and the first-boot commit in
// ensureWrappedDEKExists records what they wrote;
// TestFirstBoot_ManifestRecordsProviderFiles in internal/encryption checks that.
var keyWriteForms = []string{
	"os.WriteFile", "os.Rename", "os.Link",
	"securefiles.SecureWriteFileSync", "securefiles.SecureCreateFileSync",
	"durableWriteSync", "durableRename", // internal/encryption's fault-injectable primitives
	"CopyFile",           // internal/encryptionops
	"commitRestoredFile", // server/admin's per-file install primitive
	"writeKeyFileAtomic", // internal/crypto's staged write (the providers' first-run files)
}

// manifestUpdateForms are the calls that count as updating the manifest. The
// names are specific to keyfiles.SetWriter and KeyManager's wrappers around
// it, so an unrelated method (a database tx.Commit) cannot satisfy the guard.
var manifestUpdateForms = []string{
	"StageManifest", "CommitManifest", "CommitManifestFromDisk",
	"stageKeySet", "commitKeySet", "commitKeySetFromDisk",
}

// manifestWriterExemptions are the functions that use a write form but do not
// write into the active key set, each with the reason. Keyed "pkg-dir:Func"
// ("Type.Method" for methods). An entry whose function no longer exists or no
// longer writes fails the guard, so this list cannot go stale silently.
var manifestWriterExemptions = map[string]string{
	// The write primitives themselves; every caller is checked instead.
	"internal/encryption:durableWriteSync": "fault-injectable write primitive",
	"internal/encryption:durableRename":    "fault-injectable rename primitive",
	"internal/encryption:manifestFS":       "the manifest's own write path (writes keyset.manifest.json, not a key file)",
	"server/admin:commitRestoredFile":      "per-file install primitive; its callers are checked",
	"server/admin:installJournalEntry":     "installs restore-journal entries only; every key-file entry of a journal is staged by prepareRestoredKeySet, which stages the key-set manifest recording them as one more entry of the same set, installed in the same step (TestPrepareRestoredKeySet_StagesTheManifestWithTheKeyFiles, TestAdminRestore_Overwrite_KillPoints)",
	// Writes that are not active key material.
	"internal/encryption:KeyManager.movePendingDEKAside": "renames dek.key.pending, which no manifest lists as active, out of the key set (hashless legacy redo marker); dek.key and the manifest stay as they are (TestDEKRotation_LegacyMarkerWithoutHashNeverPromotes)",
	"internal/encryptionops:ShamirSplitWithConfig":       "writes new shares into an empty --out-dir with O_EXCL and never touches the active set; the shares enter it through migrate-provider, which records the target set",
	"internal/encryptionops:CreateMigrateBackup":         "creates only a new .migrate-backup copy (O_EXCL), never an active key file; migrate-provider's re-wrap and target set are recorded by RewrapDEK and the CommitManifestFromDisk at the end",
	"server/admin:writeRestoredFile":                     "the restored database file, not key material",
	"server/admin:moveAsideSQLiteDB":                     "moves the database and its WAL sidecars aside",
	"server/admin:resetWitnessAfterOverride":             "moves the audit high-water witness aside; the witness is never key material (INV-AUDITVERIFY-11, TestRegistry_NeverIncludesAuditHighWaterWitness)",
	"internal/encryptionops:writeKeySecret":              "writes a Kubernetes Secret manifest file (or stdout), not a file of a key directory",
	"internal/encryptionops:UnpackKeySecret":             "unpacks a Secret into an empty workspace directory (O_EXCL), never into the active set of an install; the Secret carries the key-set manifest its exporter wrote (TestKeySecret_GenerateThenUnpack_OpensWithTheSamePassphrase), and one without a manifest is adopted by the first key writer or server start there (ReconcileKeySet)",
	"server/admin:liveKeyMaterial":                       "stages a copy of the key files in a temporary directory to unwrap the backup-manifest key",
	"server/admin:stageKeyFilesForKEKUnwrap":             "stages the archive's key files in a temporary directory to unwrap the backup-manifest key",
	"server/admin:generateAdminConfigFile":               "writes the config template",
	"server/admin:createPrivateFile":                     "writes init's secret files (passwords, tokens), not key material",
}

// stagedWriterPackages are the packages the atomic-write check scans:
// manifestWriterPackages plus internal/crypto (the KEK providers' first-run
// files: password salt, KMS-wrapped KEK, sealed TPM blob) and internal/keyfiles
// (the key-set manifest). KEY-HYGIENE-TAILS-1 item 4.
var stagedWriterPackages = append([]string{"internal/crypto", "internal/keyfiles"}, manifestWriterPackages...)

// createWriteForms are the further file-creating calls the atomic-write check
// counts as a write: os.Create, os.CreateTemp, and os.OpenFile or
// securefiles.SecureOpenBeneath when a flag argument names O_CREATE/O_CREAT.
// The manifest check does not count them (it predates this list and its
// exemptions are written for keyWriteForms). keyWriteForms plus this list were
// checked complete against every securefiles/os/unix/syscall call that creates,
// writes, renames or links a file in stagedWriterPackages (rg, 2026-12-13);
// os.Open, Mkdir* and Remove* are the other file calls there.
var createWriteForms = []string{"os.Create", "os.CreateTemp", "os.OpenFile", "securefiles.SecureOpenBeneath"}

// flaggedCreateForms are the createWriteForms that open as well as create:
// they count only when a flag argument names O_CREATE (opensForCreate).
var flaggedCreateForms = []string{"os.OpenFile", "securefiles.SecureOpenBeneath"}

// stagedCommitForms are the calls that commit a written file by rename or
// link: the function writes a staging file and moves it over the target, so a
// crash leaves the old file or the complete new one, never a torn one.
// writeKeyFileAtomic (internal/crypto) and commitRestoredFile (server/admin)
// are the helpers that do both steps.
var stagedCommitForms = []string{"os.Rename", "os.Link", "durableRename", "writeKeyFileAtomic", "commitRestoredFile"}

// directWriteExemptions are the functions that write a file in place, with no
// staged rename in the same function, each with the reason that is safe. Keyed
// as manifestWriterExemptions. An entry whose function no longer exists, no
// longer writes, or now commits by rename fails the guard.
var directWriteExemptions = map[string]string{
	// Write primitives: the staged-commit paths call them and rename the result.
	"internal/crypto:osKeyFileStore.writeSync":  "writeKeyFileAtomic's staging-file write; it renames the result",
	"internal/encryption:durableWriteSync":      "fault-injectable write primitive; its key-file callers stage and durableRename",
	"server/admin:prepareRestoredFile":          "restore's staging step: a fresh os.CreateTemp file beside the target, which commitRestoredFile renames over it",
	"internal/keyfiles:ManifestFS.withDefaults": "the default WriteSync of the manifest's staging file; StageManifest/CommitManifest rename it",
	"internal/encryption:applyWriteFault":       "test-only torn-write fault path, reached only when a test sets fileFaultHook",
	// Lock files: opened for flock, never written.
	"internal/encryption:KeyManager.acquireExclusiveKeyLock": "the key directory's advisory lock file; no content",
	"internal/encryption:KeyManager.tryAcquireSharedKeyLock": "the key directory's advisory lock file; no content",
	// New key-material files outside any active key set: created with O_EXCL at
	// a path nothing reads as a key until the command has finished, so a crash
	// leaves a partial file the operator sees as unreadable, never a replaced
	// active key.
	"internal/encryptionops:CreateMigrateBackup":   "a new .migrate-backup copy (O_EXCL); the active dek.key is untouched",
	"internal/encryptionops:ShamirSplitWithConfig": "new shares and commitment.hex into an empty --out-dir (O_EXCL)",
	"internal/encryptionops:UnpackKeySecret":       "unpacks into an empty workspace directory (O_EXCL), never into an install's active set",
	"internal/encryptionops:writeKeySecret":        "a Kubernetes Secret manifest file for kubectl, not a key directory",
	"server/admin:reserveRecoveryKeyOutputFile":    "the operator's recovery-key --out file (O_EXCL|O_NOFOLLOW), not a key directory",
	"server/admin:writeCheckpointKeyFile":          "the operator's checkpoint-key output (O_EXCL, 0600), not a key directory; on an error nothing is left behind",
	"server/admin:liveKeyMaterial":                 "copies of the key files in a private temporary directory, removed after unwrapping",
	"server/admin:stageKeyFilesForKEKUnwrap":       "copies of the archive's key files in a private temporary directory, removed after unwrapping",
	// Not key material.
	"internal/encryption:openKeyLockFile":    "the dek.lock flock file; nothing is written to it",
	"internal/encryptionops:CopyFile":        "no non-test caller (migrate-provider backs up with CreateMigrateBackup and restores by rename); its doc comment says it is not for key material",
	"server/admin:generateAdminConfigFile":   "the config template",
	"server/admin:createPrivateFile":         "init's password and token files (O_EXCL), not key material",
	"server/admin:initializeAdminDatabase":   "init's empty database file (O_EXCL)",
	"server/admin:initializeAdminLogging":    "init's empty log file (O_EXCL)",
	"server/admin:runAdminBackup":            "the operator's backup archive output (O_EXCL)",
	"server/admin:writeCheckpointExportFile": "the operator's audit-export checkpoint output (O_EXCL)",
	"server/admin:copyRepairFile":            "a database copy inside the audit-repair run's private temporary directory",
}

func funcKey(fd *ast.FuncDecl) string {
	if fd.Recv == nil || len(fd.Recv.List) == 0 {
		return fd.Name.Name
	}
	typ := fd.Recv.List[0].Type
	if star, ok := typ.(*ast.StarExpr); ok {
		typ = star.X
	}
	if id, ok := typ.(*ast.Ident); ok {
		return id.Name + "." + fd.Name.Name
	}
	return fd.Name.Name
}

func callName(call *ast.CallExpr) (full, short string) {
	switch fn := call.Fun.(type) {
	case *ast.Ident:
		return fn.Name, fn.Name
	case *ast.SelectorExpr:
		if id, ok := fn.X.(*ast.Ident); ok {
			return id.Name + "." + fn.Sel.Name, fn.Sel.Name
		}
		return fn.Sel.Name, fn.Sel.Name
	}
	return "", ""
}

// opensForCreate reports whether an open call's arguments name O_CREATE
// (os.O_CREATE, or unix/syscall.O_CREAT).
func opensForCreate(call *ast.CallExpr) bool {
	found := false
	for _, a := range call.Args {
		ast.Inspect(a, func(n ast.Node) bool {
			if sel, ok := n.(*ast.SelectorExpr); ok && (sel.Sel.Name == "O_CREATE" || sel.Sel.Name == "O_CREAT") {
				found = true
			}
			return true
		})
	}
	return found
}

// fileWriter is one function of the scanned packages that writes a file.
type fileWriter struct {
	key     string   // "pkg-dir:Func"
	writes  []string // keyWriteForms calls (the manifest check's)
	creates []string // createWriteForms calls
	updates bool     // calls a manifestUpdateForms form
	staged  bool     // calls a stagedCommitForms form
}

// scanFileWriters parses every non-test file of pkgs and returns the functions
// that call a keyWriteForms or createWriteForms form, in file order.
func scanFileWriters(g testing.TB, root string, pkgs []string) []fileWriter {
	var out []fileWriter
	for _, pkg := range pkgs {
		dir := filepath.Join(root, pkg)
		entries, err := os.ReadDir(dir)
		if err != nil {
			g.Fatalf("read %s: %v", dir, err)
		}
		fset := token.NewFileSet()
		for _, e := range entries {
			name := e.Name()
			if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			f, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, 0)
			if err != nil {
				g.Fatalf("parse %s/%s: %v", pkg, name, err)
			}
			for _, decl := range f.Decls {
				fd, ok := decl.(*ast.FuncDecl)
				if !ok || fd.Body == nil {
					continue
				}
				w := fileWriter{key: pkg + ":" + funcKey(fd)}
				ast.Inspect(fd.Body, func(n ast.Node) bool {
					call, ok := n.(*ast.CallExpr)
					if !ok {
						return true
					}
					full, short := callName(call)
					bare := !strings.Contains(full, ".")
					if slices.Contains(keyWriteForms, full) || slices.Contains(keyWriteForms, short) && bare {
						w.writes = append(w.writes, full)
					}
					if slices.Contains(createWriteForms, full) && (!slices.Contains(flaggedCreateForms, full) || opensForCreate(call)) {
						w.creates = append(w.creates, full)
					}
					if slices.Contains(manifestUpdateForms, short) {
						w.updates = true
					}
					if slices.Contains(stagedCommitForms, full) || slices.Contains(stagedCommitForms, short) && bare {
						w.staged = true
					}
					return true
				})
				if len(w.writes) > 0 || len(w.creates) > 0 {
					out = append(out, w)
				}
			}
		}
	}
	return out
}

// directWriteProblems is the atomic-write check, separate so its red case can
// be watched (TestDirectWriteCheck_ReportsAnInPlaceKeyWrite).
func directWriteProblems(writers []fileWriter, exempt map[string]string) []string {
	var problems []string
	seen := map[string]bool{}
	for _, w := range writers {
		seen[w.key] = true
		_, ex := exempt[w.key]
		switch {
		case !w.staged && !ex:
			problems = append(problems, w.key+" ("+strings.Join(slices.Concat(w.writes, w.creates), ", ")+") writes a file in place: a crash or full disk can leave a torn key file. Write a staging file and rename it over the target (writeKeyFileAtomic in internal/crypto, durableWriteSync+durableRename in internal/encryption), or add it to directWriteExemptions with the reason an in-place write is safe")
		case w.staged && ex:
			problems = append(problems, "directWriteExemptions has "+w.key+", which now commits by rename: remove the entry")
		}
	}
	for key := range exempt {
		if !seen[key] {
			problems = append(problems, "directWriteExemptions has "+key+", which no longer exists or no longer writes a file: remove the entry")
		}
	}
	slices.Sort(problems)
	return problems
}

// TestEveryKeyMaterialWriterUpdatesTheManifest is #2900's structural guard,
// widened by KEY-HYGIENE-TAILS-1 item 4 with an atomic-write check.
//
// Manifest check: every function in manifestWriterPackages that calls a
// keyWriteForms form also calls a manifestUpdateForms form, or is in
// manifestWriterExemptions with the reason it does not write the active key set.
//
// Atomic-write check: every function in stagedWriterPackages that calls a
// keyWriteForms or createWriteForms form also commits by a stagedCommitForms
// call (write a staging file, rename it over the target), or is in
// directWriteExemptions with the reason an in-place write is safe. Run with -v
// to log every writer and how it commits (the table in the PR body).
//
// What it proves: no NEW writer can appear in these packages, using a
// recognised form, without either updating the manifest / committing by rename
// or someone writing down why not. What it does not prove: that the update
// covers the same files as the write, or that the rename targets the file the
// staging write produced (a function that writes one file in place and renames
// another passes); the behavioural tests do that per writer. A write through a
// form in neither list — (*os.File).Write on a handle opened elsewhere,
// io.Copy, a helper in another package — is invisible to it.
//
// It reports through guardrules.Rollout: report-only on pull requests while
// docs/guard-rollout.d/TestEveryKeyMaterialWriterUpdatesTheManifest.tsv exists
// (docs/guard-rollout-contract.md rule 2).
func TestEveryKeyMaterialWriterUpdatesTheManifest(t *testing.T) {
	g := guardrules.Rollout(t)
	root := repoRoot(t)

	seen := map[string]bool{}
	for _, w := range scanFileWriters(g, root, manifestWriterPackages) {
		if len(w.writes) == 0 {
			continue
		}
		seen[w.key] = true
		if w.updates {
			continue
		}
		if _, ok := manifestWriterExemptions[w.key]; ok {
			continue
		}
		g.Errorf("%s (%s) writes a file but never updates the key-set manifest: call SetWriter.StageManifest before replacing an active key file and CommitManifest after (internal/keyfiles/manifest.go), or add it to manifestWriterExemptions with the reason it does not touch the active key set", w.key, strings.Join(w.writes, ", "))
	}
	for key := range manifestWriterExemptions {
		if !seen[key] {
			g.Errorf("manifestWriterExemptions has %q, which no longer exists or no longer uses a recognised write form: remove the entry", key)
		}
	}

	writers := scanFileWriters(g, root, stagedWriterPackages)
	for _, w := range writers {
		how := "staged write + rename"
		if !w.staged {
			how = "in place: " + directWriteExemptions[w.key]
		}
		t.Logf("| %s | %s | %s |", w.key, strings.Join(slices.Concat(w.writes, w.creates), ", "), how)
	}
	for _, p := range directWriteProblems(writers, directWriteExemptions) {
		g.Errorf("%s", p)
	}
}

// TestDirectWriteCheck_ReportsAnInPlaceKeyWrite watches the atomic-write check
// go red on the writer KEY-HYGIENE-TAILS-1 item 1 fixed: KeyManager's
// no-provider salt, written in place with SecureWriteFileSync, and on stale
// exemptions.
func TestDirectWriteCheck_ReportsAnInPlaceKeyWrite(t *testing.T) {
	writers := []fileWriter{
		{key: "internal/encryption:KeyManager.ensureSaltExists", writes: []string{"securefiles.SecureWriteFileSync"}},
		{key: "internal/crypto:PasswordProvider.ensureSalt", writes: []string{"writeKeyFileAtomic"}, staged: true},
	}
	problems := directWriteProblems(writers, map[string]string{
		"internal/crypto:PasswordProvider.ensureSalt": "stale: it renames",
		"internal/encryption:gone":                    "stale: no such writer",
	})
	if len(problems) != 3 ||
		!strings.Contains(problems[0], "directWriteExemptions has internal/crypto:PasswordProvider.ensureSalt, which now commits by rename") ||
		!strings.Contains(problems[1], "directWriteExemptions has internal/encryption:gone, which no longer exists") ||
		!strings.Contains(problems[2], "internal/encryption:KeyManager.ensureSaltExists (securefiles.SecureWriteFileSync) writes a file in place") {
		t.Fatalf("problems = %q", problems)
	}
}
