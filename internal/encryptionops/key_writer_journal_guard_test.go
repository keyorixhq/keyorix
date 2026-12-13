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
// through interfaces under other names; key writers outside
// this package (server/admin, server boot), which
// INV-RESTOREJOURNAL-key-writers-refuse-while-present lists with their own
// tests. The behaviour is pinned by TestKeyWriters_RefuseBesideRestoreJournal.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"sort"
	"strings"
	"testing"
)

// keyHandleOpeners classifies every function of this package that constructs
// a key-directory handle. A reader's value is why it may run beside a journal.
var keyHandleOpeners = map[string]string{
	"openKeyWriter":                  "writer",
	"openAuthKeyWriter":              "writer",
	"initLocalKeyOpService":          "writer", // createKeys (init, key-secret generate) generates keys
	"EnableAuthEncryptionWithConfig": "writer",
	"MigrateProviderWithConfig":      "writer", // its verification Service opens what openKeyWriter's run wrote
	"requireAuthKeysBeforeDB":        "reader: WrappedDEKExists only, no lock, no Initialize",
	"AuthStatusWithConfig":           "reader: requireAuthReaderKeys refuses a missing file before Initialize, shared lock",
	"ValidateAuthEncryptionWithConfig": "reader: requireAuthReaderKeys refuses a missing file before Initialize, " +
		"shared lock",
	"MigrateProviderCleanupWithConfig": "reader: the exclusive lock only excludes a running migrate-provider; it " +
		"deletes <dek>.migrate-backup.* files, which a restore neither stages nor installs (<path>.pre-restore-<ts>)",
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
		"nor installs (it keeps <path>.pre-restore-<ts>)",
}

type guardCall struct {
	name string // selector name or identifier
	pkg  string // package qualifier for pkg.Func calls, else ""
	pos  token.Pos
}

func TestKeyWriters_ReachRestoreJournalRefusal(t *testing.T) {
	fset := token.NewFileSet()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	calls := map[string][]guardCall{} // function -> calls in source order
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, e.Name(), nil, 0)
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
	if len(calls) < 50 {
		t.Fatalf("parsed only %d functions with calls: the guard is not reading this package", len(calls))
	}

	// Functions that reach RefuseIfPresent: a fixed point over local calls.
	reaches := map[string]bool{}
	for changed := true; changed; {
		changed = false
		for fn, cs := range calls {
			if reaches[fn] {
				continue
			}
			for _, c := range cs {
				if (c.pkg == "restorejournal" && c.name == "RefuseIfPresent") || (c.pkg == "" && reaches[c.name]) {
					reaches[fn], changed = true, true
					break
				}
			}
		}
	}
	// refusedAt: the first position in fn at which a refusal is reached.
	refusedAt := func(fn string) token.Pos {
		for _, c := range calls[fn] {
			if (c.pkg == "restorejournal" && c.name == "RefuseIfPresent") || (c.pkg == "" && reaches[c.name]) {
				return c.pos
			}
		}
		return token.NoPos
	}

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
