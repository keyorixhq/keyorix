package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// retentionPurgeCalls are the core purges whose cutoff the caller computes.
// PurgeAuditLogs reads the clock itself (core.retentionNowFrom), so it is not
// listed.
var retentionPurgeCalls = map[string]bool{
	"PurgeExpiredSoftDeletes":       true,
	"PurgeExpiredComplianceRecords": true,
}

// TestRetentionPurgeCutoffsUseTheDatabaseClock (FABLE-INFOSEC-HA-1 F2, decision
// D4): every function in this package's non-test files that calls a core purge
// taking a caller-computed cutoff must take the instant from
// core.RetentionNow (the database's clock on PostgreSQL) and must not read
// time.Now: with replicas, one replica whose clock runs ahead would otherwise
// delete rows still inside the retention window. Scope is the whole top-level
// function including its closures (the scheduler jobs are closures). Not seen:
// a cutoff computed in another function and passed in.
func TestRetentionPurgeCutoffsUseTheDatabaseClock(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var sites []string
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			var purges, retentionNow bool
			var timeNow []token.Pos
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				switch {
				case retentionPurgeCalls[sel.Sel.Name]:
					purges = true
				case sel.Sel.Name == "RetentionNow":
					retentionNow = true
				case sel.Sel.Name == "Now":
					if id, ok := sel.X.(*ast.Ident); ok && id.Name == "time" {
						timeNow = append(timeNow, sel.Pos())
					}
				}
				return true
			})
			if !purges {
				continue
			}
			sites = append(sites, fn.Name.Name)
			if !retentionNow {
				t.Errorf("%s: %s calls a retention purge without taking its instant from core.RetentionNow (the database clock on PostgreSQL)", fset.Position(fn.Pos()), fn.Name.Name)
			}
			for _, p := range timeNow {
				t.Errorf("%s: %s calls a retention purge and reads time.Now: the cutoff must come from core.RetentionNow, not this replica's clock", fset.Position(p), fn.Name.Name)
			}
		}
	}
	sort.Strings(sites)
	t.Logf("functions calling a retention purge: %v", sites)
	for _, want := range []string{"startDataRetentionScheduler", "startRetentionPurgeScheduler"} {
		if i := sort.SearchStrings(sites, want); i == len(sites) || sites[i] != want {
			t.Errorf("the scan did not find %s among the retention purge callers (%v): the scan is broken", want, sites)
		}
	}
}
