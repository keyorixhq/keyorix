package encryptionops

// key_writer_journal_guard_test.go: a static guard that every key writer in
// this package refuses beside an interrupted `admin restore` journal
// (INV-RESTOREJOURNAL-key-writers-refuse-while-present). #5306 was a second
// key writer (openAuthKeyWriter) that copied openKeyWriter's start without the
// journal refusal; `auth-encryption enable` generated keys with none at all.
//
// What it checks, over this package's non-test files:
//
//	A. Every function that constructs a key-directory handle
//	   (encryption.NewService, encryption.NewAuthEncryption) is listed in
//	   keyHandleOpeners as a writer or as a reader with its reason, and no
//	   listed function has lost its constructor. A writer reaches
//	   restorejournal.RefuseIfPresent before its first Initialize (which
//	   generates missing key files).
//	B. Every call of a key-writing method, function or file primitive
//	   (keyWritingCalls) comes after, in the same function, a call that
//	   reaches RefuseIfPresent, unless keyFileWriteExempt says why the
//	   function's writes are not to the configured key set.
//
// "Reaches" is derived, not listed: a function reaches RefuseIfPresent when it
// calls it, or calls a function of this package that reaches it.
//
// Order is source position, not control flow. What it does not check: that the
// refusal is on every branch or outside a closure (a function that refuses on
// one branch, as initLocalKeyOpService does for createKeys only, counts as
// reaching it); function literals assigned to package-level vars; writes
// through a primitive missing from keyWritingCalls (os.WriteFile, os.Rename and
// os.Remove are not listed: the package uses them on paths outside the key
// set); handles passed in from another package; method values or calls
// through interfaces under other names; key writers outside this package
// (server boot, which INV-RESTOREJOURNAL-key-writers-refuse-while-present
// lists with its own tests; server/admin is TestServerAdminKeyWriters_ReachRestoreJournalRefusal below). The behaviour is pinned by TestKeyWriters_RefuseBesideRestoreJournal.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/guardrules"
)

// keyHandleOpeners classifies every function of this package that constructs
// a key-directory handle. A reader's value is why it may run beside a journal.
var keyHandleOpeners = map[string]string{
	"openKeyWriter":                      "writer",
	"openAuthKeyWriter":                  "writer",
	"initLocalKeyOpService":              "writer", // createKeys (init, key-secret generate) generates keys
	"EnableAuthEncryptionWithPassphrase": "writer",
	"MigrateProviderWithPassphrases":     "writer", // its verification Service opens what openKeyWriter's run wrote
	"requireAuthKeysBeforeDB":            "reader: WrappedDEKExists only, no lock, no Initialize",
	"AuthStatusWithConfig":               "reader: requireAuthReaderKeys refuses a missing file before Initialize, shared lock",
	"ValidateAuthEncryptionWithConfig": "reader: requireAuthReaderKeys refuses a missing file before Initialize, " +
		"shared lock",
	"MigrateProviderCleanupWithConfig": "reader: the exclusive lock only excludes a running migrate-provider; it " +
		"deletes <dek>.migrate-backup.* files, which a restore neither stages nor installs (<path>.pre-restore-<ts>): " +
		"admin backup archives only keyfiles.Registry, which excludes them",
}

// keyWritingCalls are the method and function names that write key files,
// promote or discard dek.key.pending, or re-encrypt rows under the DEK.
// Initialize is checked by rule A only (a reader calls it on existing keys).
var keyWritingCalls = map[string]bool{
	// encryption.Service / encryption.AuthEncryption
	"ReconcileKeySet": true, "RecoverInterruptedRotation": true, "CleanPendingDEK": true,
	"RotateDEKWithSweep": true, "RotateKEKPassphrase": true, "RotateKEKPassphraseWithPrepare": true,
	"RewrapDEKWithProvider": true, "RewrapDEKWithProviderPrepare": true,
	"RotateAuthEncryption": true, "UpgradeAuthAAD": true,
	// this package and the file primitives it writes key files with
	"CreateMigrateBackup": true, "RestoreBackup": true, "keySetWriter": true,
	"CommitManifest": true, "CommitManifestFromDisk": true,
	"SecureWriteFileSync": true, "SecureCreateFileSync": true, "SecureDeleteFile": true,
}

// keyFileWriteExempt lists functions that make a keyWritingCalls call without
// reaching the refusal, each with why that call is not a write to the
// configured key set beside a restore.
var keyFileWriteExempt = map[string]string{
	"CreateMigrateBackup": "helper: its only caller, MigrateProviderWithConfig, refuses through openKeyWriter (rule B checks the call)",
	"RestoreBackup":       "helper: its only caller, MigrateProviderWithConfig, refuses through openKeyWriter (rule B checks the call)",
	"writeKeySecret":      "creates the key-secret manifest at --out with O_EXCL (never over an existing file) or writes stdout",
	"removeKeyDir":        "deletes generate's private os.MkdirTemp workspace, never the configured key directory",
	"UnpackKeySecret": "writes a key set into --dir, which must be empty or absent; it never takes a config or the " +
		"configured key directory",
	"ShamirSplitWithConfig": "creates share-N.hex and commitment.hex in --out-dir with O_EXCL; no config, no key file",
	"MigrateProviderCleanupWithConfig": "deletes only <dek>.migrate-backup.* files, which a restore neither stages " +
		"nor installs (it keeps <path>.pre-restore-<ts>; admin backup archives only keyfiles.Registry, which excludes them)",
}

type guardCall struct {
	name string // selector name or identifier
	pkg  string // package qualifier for pkg.Func calls, else ""
	pos  token.Pos
}

// scanJournalGuardCalls parses the non-test Go files of dir and returns every
// function's calls in source order, methods keyed by receiver type.
func scanJournalGuardCalls(t *testing.T, dir string) (*token.FileSet, map[string][]guardCall) {
	t.Helper()
	fset := token.NewFileSet()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	calls := map[string][]guardCall{} // function -> calls in source order
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(dir, e.Name()), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			name := fd.Name.Name
			if fd.Recv != nil && len(fd.Recv.List) == 1 {
				// Methods are keyed by receiver type, so two same-named methods
				// do not share one call list (and one refusal).
				rt := fd.Recv.List[0].Type
				if st, ok := rt.(*ast.StarExpr); ok {
					rt = st.X
				}
				if id, ok := rt.(*ast.Ident); ok {
					name = id.Name + "." + name
				}
			}
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				ce, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				switch fn := ce.Fun.(type) {
				case *ast.Ident:
					calls[name] = append(calls[name], guardCall{name: fn.Name, pos: ce.Pos()})
				case *ast.SelectorExpr:
					c := guardCall{name: fn.Sel.Name, pos: ce.Pos()}
					if id, ok := fn.X.(*ast.Ident); ok {
						c.pkg = id.Name
					}
					calls[name] = append(calls[name], c)
				}
				return true
			})
		}
	}
	for fn := range calls {
		sort.Slice(calls[fn], func(i, j int) bool { return calls[fn][i].pos < calls[fn][j].pos })
	}
	return fset, calls
}

// journalRefusalReach returns the functions that reach RefuseIfPresent: a
// fixed point over local calls. outside reports a call into another package
// that reaches it (nil: none does).
func journalRefusalReach(calls map[string][]guardCall, outside func(guardCall) bool) map[string]bool {
	reaches := map[string]bool{}
	for changed := true; changed; {
		changed = false
		for fn, cs := range calls {
			if reaches[fn] {
				continue
			}
			if firstRefusal(cs, reaches, outside) != token.NoPos {
				reaches[fn], changed = true, true
			}
		}
	}
	return reaches
}

// firstRefusal is the first position in cs at which a refusal is reached.
func firstRefusal(cs []guardCall, reaches map[string]bool, outside func(guardCall) bool) token.Pos {
	for _, c := range cs {
		if (c.pkg == "restorejournal" && c.name == "RefuseIfPresent") || (c.pkg == "" && reaches[c.name]) ||
			(c.pkg != "" && outside != nil && outside(c)) {
			return c.pos
		}
	}
	return token.NoPos
}

func TestKeyWriters_ReachRestoreJournalRefusal(t *testing.T) {
	fset, calls := scanJournalGuardCalls(t, ".")
	if len(calls) < 50 {
		t.Fatalf("parsed only %d functions with calls: the guard is not reading this package", len(calls))
	}

	reaches := journalRefusalReach(calls, nil)
	refusedAt := func(fn string) token.Pos { return firstRefusal(calls[fn], reaches, nil) }

	// Rule A.
	constructs := map[string]bool{}
	for fn, cs := range calls {
		for _, c := range cs {
			if c.pkg == "encryption" && (c.name == "NewService" || c.name == "NewAuthEncryption") {
				constructs[fn] = true
			}
		}
	}
	for fn := range constructs {
		class, ok := keyHandleOpeners[fn]
		if !ok {
			t.Errorf("%s constructs a key-directory handle but is not in keyHandleOpeners: classify it. A writer "+
				"(it generates, replaces, promotes or deletes key files, or re-encrypts rows) must call "+
				"lockKeyDirForWrite or restorejournal.RefuseIfPresent first; a reader needs its reason", fn)
			continue
		}
		if class != "writer" {
			continue
		}
		at := refusedAt(fn)
		for _, c := range calls[fn] {
			if c.name == "Initialize" && (at == token.NoPos || c.pos < at) {
				t.Errorf("%s (writer) calls Initialize at %s before any call reaching restorejournal.RefuseIfPresent",
					fn, fset.Position(c.pos))
			}
		}
	}
	for fn := range keyFileWriteExempt {
		if _, ok := calls[fn]; !ok {
			t.Errorf("keyFileWriteExempt lists %s, which no longer exists: remove the entry", fn)
		}
	}
	for fn := range keyHandleOpeners {
		if !constructs[fn] {
			t.Errorf("keyHandleOpeners lists %s, which no longer constructs a key-directory handle: remove the entry", fn)
		}
	}

	// Rule B.
	for fn, cs := range calls {
		at := refusedAt(fn)
		for _, c := range cs {
			if !keyWritingCalls[c.name] || keyFileWriteExempt[fn] != "" {
				continue
			}
			if at == token.NoPos || c.pos < at {
				t.Errorf("%s calls %s at %s with no earlier call reaching restorejournal.RefuseIfPresent: a key write "+
					"beside an interrupted restore journal. Open the handle with openKeyWriter/openAuthKeyWriter "+
					"(lockKeyDirForWrite) first", fn, c.name, fset.Position(c.pos))
			}
		}
	}
}

// TestServerAdminKeyWriters_ReachRestoreJournalRefusal (KEY-LOCK-TAILS-1
// item 4) applies rules A and B to server/admin's non-test files. A call into
// this package counts as reaching the refusal when the called function does
// here, so an admin command that runs an encryptionops key writer needs no
// refusal of its own. Restore is the journal's owner: its install steps run
// with the journal it wrote and are listed in adminKeyFileWriteExempt. The
// limits above apply (source order, not control flow). It reports through
// guardrules.Rollout while its docs/guard-rollout.d row exists.

// adminKeyHandleOpeners classifies every server/admin function that
// constructs a key-directory handle, as keyHandleOpeners does here.
// A reader that calls Initialize must first call requireKeyFilesPresent or
// requireKeyFilesPresentIn (checked below): Initialize generates missing key
// files, so without that check a reader is a writer.
var adminKeyHandleOpeners = map[string]string{
	"clearStaleSaltPending":        "writer", // removes the KEK salt staging file (removeStaleSaltPending)
	"cleanupOldKeys":               "writer", // `encryption cleanup-old-keys`: shreds leftover key copies; refuses on a journal before Initialize
	"runAdminBackup":               "reader: AcquireKeyFileReadLock only (the live PostgreSQL backup path), no Initialize",
	"unwrapManifestKeyFingerprint": "reader: unwraps the backup-manifest key from an existing set",
	"unlockEncryptionService":      "reader: opens the existing set for the audit checkpoint key",
	"diagnoseEncryptionWith":       "reader: proves the existing set opens; requireKeyFilesPresent runs before the lock and Initialize",
	"acquireRestoreKeyLock":        "reader: takes the exclusive key lock only, no Initialize and no key-file write (restore's journal refusal is its own)",
}

// adminKeyWritingCalls are keyWritingCalls plus server/admin's own writers of
// the configured key set.
var adminKeyWritingCalls = map[string]bool{
	"removeStaleSaltPending": true,
	"installJournalEntries":  true, "installJournalEntry": true, "commitRestoredFile": true,
}

// adminKeyFileWriteExempt lists server/admin functions that make an
// adminKeyWritingCalls call without reaching the refusal, each with why. A
// reason starting "helper:" is checked: every server/admin caller of the
// function reaches the refusal before the call, or is itself exempt.
var adminKeyFileWriteExempt = map[string]string{
	"createPrivateFile":       "writes init's secret files (passwords, tokens), not the key set",
	"generateAdminConfigFile": "writes the config template, not the key set",
	"runAdminRestoreRecover": "`admin restore --recover`, the journal's own recovery: it rolls the interrupted restore " +
		"forward from the journal",
	"runAdminRestoreV2":       "helper: restore's run after runAdminRestore's refusal; it writes the journal it installs from",
	"installJournalEntries":   "helper: installs the journal runAdminRestoreV2 wrote or runAdminRestoreRecover read",
	"installJournalEntry":     "helper: one entry of installJournalEntries",
	"writeRestoredFile":       "helper: a single restored file (the database), not the key set",
	"removeLeftoverKeyCopies": "helper: shreds the leftover key copies cleanupOldKeys selected, after its journal refusal",
}

func TestServerAdminKeyWriters_ReachRestoreJournalRefusal(t *testing.T) {
	g := guardrules.Rollout(t)
	_, opsCalls := scanJournalGuardCalls(t, ".")
	opsReaches := journalRefusalReach(opsCalls, nil)
	fromOps := func(c guardCall) bool { return c.pkg == "encryptionops" && opsReaches[c.name] }

	fset, calls := scanJournalGuardCalls(t, "../../server/admin")
	if len(calls) < 200 {
		t.Fatalf("parsed only %d functions with calls: the guard is not reading server/admin", len(calls))
	}
	reaches := journalRefusalReach(calls, fromOps)
	refusedAt := func(fn string) token.Pos { return firstRefusal(calls[fn], reaches, fromOps) }
	writes := func(name string) bool { return keyWritingCalls[name] || adminKeyWritingCalls[name] }

	// Rule A.
	constructs := map[string]bool{}
	for fn, cs := range calls {
		for _, c := range cs {
			if c.pkg == "encryption" && (c.name == "NewService" || c.name == "NewAuthEncryption") {
				constructs[fn] = true
			}
		}
	}
	for fn := range constructs {
		class, ok := adminKeyHandleOpeners[fn]
		if !ok {
			g.Errorf("server/admin: %s constructs a key-directory handle but is not in adminKeyHandleOpeners: classify "+
				"it. A writer must call restorejournal.RefuseIfPresent (or an encryptionops writer) first; a reader "+
				"needs its reason", fn)
			continue
		}
		if class != "writer" {
			continue
		}
		at := refusedAt(fn)
		for _, c := range calls[fn] {
			if c.name == "Initialize" && (at == token.NoPos || c.pos < at) {
				g.Errorf("server/admin: %s (writer) calls Initialize at %s before any call reaching "+
					"restorejournal.RefuseIfPresent", fn, fset.Position(c.pos))
			}
		}
	}
	for fn, class := range adminKeyHandleOpeners {
		if class == "writer" {
			continue
		}
		var checked token.Pos
		for _, c := range calls[fn] {
			if c.pkg == "" && (c.name == "requireKeyFilesPresent" || c.name == "requireKeyFilesPresentIn") && checked == token.NoPos {
				checked = c.pos
			}
			if c.name == "Initialize" && (checked == token.NoPos || c.pos < checked) {
				g.Errorf("server/admin: %s (reader) calls Initialize at %s before requireKeyFilesPresent(In): "+
					"Initialize generates missing key files, which makes it a writer", fn, fset.Position(c.pos))
			}
		}
	}
	for fn := range adminKeyHandleOpeners {
		if !constructs[fn] {
			g.Errorf("adminKeyHandleOpeners lists %s, which no longer constructs a key-directory handle: remove the entry", fn)
		}
	}
	for fn := range adminKeyFileWriteExempt {
		if _, ok := calls[fn]; !ok {
			g.Errorf("adminKeyFileWriteExempt lists %s, which no longer exists in server/admin: remove the entry", fn)
		}
	}
	for name := range adminKeyWritingCalls {
		if _, ok := calls[name]; !ok {
			g.Errorf("adminKeyWritingCalls lists %s, which no longer exists in server/admin: remove the entry", name)
		}
	}

	// Exempt helpers: their callers are checked instead.
	for helper, why := range adminKeyFileWriteExempt {
		if !strings.HasPrefix(why, "helper:") {
			continue
		}
		for caller, cs := range calls {
			if caller == helper {
				continue
			}
			at := refusedAt(caller)
			for _, c := range cs {
				if c.pkg != "" || c.name != helper || adminKeyFileWriteExempt[caller] != "" {
					continue
				}
				if at == token.NoPos || c.pos < at {
					g.Errorf("server/admin: %s calls %s at %s with no earlier call reaching "+
						"restorejournal.RefuseIfPresent; %s is exempt as a helper whose callers refuse first",
						caller, helper, fset.Position(c.pos), helper)
				}
			}
		}
	}

	// Rule B.
	for fn, cs := range calls {
		at := refusedAt(fn)
		for _, c := range cs {
			if !writes(c.name) || adminKeyFileWriteExempt[fn] != "" {
				continue
			}
			if at == token.NoPos || c.pos < at {
				g.Errorf("server/admin: %s calls %s at %s with no earlier call reaching restorejournal.RefuseIfPresent: "+
					"a key write beside an interrupted restore journal", fn, c.name, fset.Position(c.pos))
			}
		}
	}
}
