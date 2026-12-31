package main

import (
	"strings"
	"sync"
	"testing"

	"github.com/keyorixhq/keyorix/internal/guardrules"
)

// These are the red proofs of TestEveryGuardIsRegistered: each case takes the
// real (clean) model, breaks exactly one pairing the way a PR could, and
// requires the finding for it. A case that stays green means the check
// guards nothing. Fixture files are added to the in-memory model only.

func wantFinding(t *testing.T, m *regModel, id, subject string) {
	t.Helper()
	for _, f := range registrationFindings(m) {
		if strings.HasPrefix(f, id+findingKeySepa+subject+": ") {
			return
		}
	}
	t.Errorf("mutant not caught: want %s %s, got %v", id, subject, registrationFindings(m))
}

// TestRegistrationMutant_RealTreeIsClean is the one test that reports a registration
// finding in the real tree. The mutants below need a clean tree to prove anything, so
// they skip and point here instead of each failing with the same finding (#5749,
// #5750: one cause showed up as seven failing tests). The finding still fails the run,
// here, whatever KEYORIX_GUARD_ROLLOUT says: this test does not report through
// guardrules.Rollout.
func TestRegistrationMutant_RealTreeIsClean(t *testing.T) {
	for _, f := range realTreeFindings(t) {
		t.Error(f)
	}
}

var (
	realFindingsOnce sync.Once
	realFindings     []string
)

// realTreeFindings is registrationFindings of the unmodified real model, computed
// once: every mutant asks it through cleanModel, and the answer cannot change
// within a test binary (the model is built once and cloned before any mutation).
func realTreeFindings(t *testing.T) []string {
	t.Helper()
	m := loadRegModel(t)
	realFindingsOnce.Do(func() { realFindings = registrationFindings(m) })
	return realFindings
}

func cleanModel(t *testing.T) *regModel {
	t.Helper()
	m := loadRegModel(t).clone()
	if got := realTreeFindings(t); len(got) != 0 {
		t.Skipf("the real tree has %d registration finding(s), so the mutants prove nothing; see TestRegistrationMutant_RealTreeIsClean (first: %s)", len(got), got[0])
	}
	return m
}

func (m *regModel) addFile(f, src string) {
	m.tracked = append(m.tracked, f)
	m.src[f] = src
}

func (m *regModel) dropRow(file string) {
	var keep []Row
	for _, r := range m.guardRows {
		if r.File != file {
			keep = append(keep, r)
		}
	}
	m.guardRows = keep
}

// registeredGuard returns a real guard file whose ledger row is what keeps it clean.
func registeredGuard(t *testing.T, m *regModel) string {
	t.Helper()
	for _, r := range m.guardRows {
		if m.isRegistrableGuard(r.File) {
			return r.File
		}
	}
	t.Fatal("no registered guard with a registrable read in the tree")
	return ""
}

func TestRegistrationMutant_GuardRowRemoved(t *testing.T) {
	m := cleanModel(t)
	f := registeredGuard(t, m)
	m.dropRow(f)
	wantFinding(t, m, "REG-1", f)
}

// The #4076 shape: a guard test whose file name has no "guard" in it, reading
// a docs file, added without a ledger row.
func TestRegistrationMutant_NewGuardWithoutRow_Pr4076Shape(t *testing.T) {
	m := cleanModel(t)
	const f = "internal/zzconfig/ignored_settings_docs_test.go"
	m.addFile(f, "package config\nfunc TestIgnoredSettingPaths_AreInAnUpgradeNote(t *testing.T) {}\n")
	m.readers[f] = &reader{file: f, tests: []string{"TestIgnoredSettingPaths_AreInAnUpgradeNote"}, reads: map[string]string{"docs/UPGRADING.md": `literal "docs/UPGRADING.md"`}}
	wantFinding(t, m, "REG-1", f)
	// ... and the same file with its row is clean.
	m.guardRows = append(m.guardRows, Row{File: f, Inputs: []string{"docs/UPGRADING.md"}, Note: "x", Source: "fixture", Line: 1})
	for _, fnd := range registrationFindings(m) {
		t.Errorf("registered fixture still reported: %s", fnd)
	}
}

func TestRegistrationMutant_RowWithoutTest(t *testing.T) {
	m := cleanModel(t)
	f := registeredGuard(t, m)
	m.removeFile(f)
	wantFinding(t, m, "REG-2", f)
}

func rolloutFixture(m *regModel) {
	m.addFile("zz/roll_test.go", "package zz\nfunc TestZZRolloutGuard(t *testing.T) {\n\tg := guardrules.Rollout(t)\n\t_ = g\n}\n")
	m.rolloutRow["TestZZRolloutGuard"] = guardrules.RolloutRow{Test: "TestZZRolloutGuard", Package: "zz", IntroducedBy: "#1", Reason: "x"}
}

func TestRegistrationMutant_RolloutRow(t *testing.T) {
	const subj = guardrules.RolloutDir + "/TestZZRolloutGuard.tsv"
	base := cleanModel(t)
	rolloutFixture(base)
	if got := registrationFindings(base); len(got) != 0 {
		t.Fatalf("fixture itself reported: %v", got)
	}
	t.Run("test deleted", func(t *testing.T) {
		m := base.clone()
		m.removeFile("zz/roll_test.go")
		wantFinding(t, m, "REG-3", subj)
	})
	t.Run("package column wrong", func(t *testing.T) {
		m := base.clone()
		r := m.rolloutRow["TestZZRolloutGuard"]
		r.Package = "elsewhere"
		m.rolloutRow["TestZZRolloutGuard"] = r
		wantFinding(t, m, "REG-3", subj)
	})
	t.Run("test no longer reports through Rollout", func(t *testing.T) {
		m := base.clone()
		m.src["zz/roll_test.go"] = "package zz\nfunc TestZZRolloutGuard(t *testing.T) {}\n"
		wantFinding(t, m, "REG-3", subj)
	})
}

func TestRegistrationMutant_Invariants(t *testing.T) {
	base := cleanModel(t)
	const inv = "zz/INVARIANTS.d/INV-ZZ-x.md"
	base.addFile("zz/x_guard_test.go", "package zz\nfunc TestEveryZZThing(t *testing.T) {}\n")
	base.addFile(inv, "- **INV-ZZ-x** Rule. Why: y. Guard: `TestEveryZZThing`.\n")
	if got := registrationFindings(base); len(got) != 0 {
		t.Fatalf("fixture itself reported: %v", got)
	}
	t.Run("cited test deleted", func(t *testing.T) {
		m := base.clone()
		m.removeFile("zz/x_guard_test.go")
		wantFinding(t, m, "REG-4", inv)
	})
	t.Run("citation of a prefix pattern with no match", func(t *testing.T) {
		m := base.clone()
		m.src[inv] += "- **INV-ZZ-y** Rule. Guard: `TestNoSuchFamily_*`.\n"
		wantFinding(t, m, "REG-4", inv)
	})
	t.Run("guard not named by any invariant", func(t *testing.T) {
		m := base.clone()
		m.src[inv] = "- **INV-ZZ-x** Rule. UNGUARDED (#1).\n"
		wantFinding(t, m, "REG-5", "zz/x_guard_test.go::TestEveryZZThing")
	})
	t.Run("new guard in a package with invariants", func(t *testing.T) {
		m := base.clone()
		m.addFile("zz/new_sweep_test.go", "package zz\nfunc TestZZSweep(t *testing.T) {}\n")
		wantFinding(t, m, "REG-5", "zz/new_sweep_test.go::TestZZSweep")
	})
}

func TestRegistrationMutant_CIScriptHook(t *testing.T) {
	base := cleanModel(t)
	base.addFile("scripts/ci/zz-check.sh", "#!/bin/sh\n")
	base.addFile(".github/workflows/zz.yml", "run: scripts/ci/zz-check.sh\n")
	if got := registrationFindings(base); len(got) != 0 {
		t.Fatalf("fixture itself reported: %v", got)
	}
	t.Run("workflow step removed", func(t *testing.T) {
		m := base.clone()
		m.src[".github/workflows/zz.yml"] = "run: echo\n"
		wantFinding(t, m, "REG-6", "scripts/ci/zz-check.sh")
	})
	t.Run("only its own self-test names it", func(t *testing.T) {
		m := base.clone()
		m.src[".github/workflows/zz.yml"] = "run: echo\n"
		m.addFile("scripts/ci/zz-check-test.sh", "scripts/ci/zz-check.sh --self-test\n")
		wantFinding(t, m, "REG-6", "scripts/ci/zz-check.sh")
	})
}

func TestRegistrationMutant_StaleBaselineLine(t *testing.T) {
	m := cleanModel(t)
	m.baseline["REG-1 internal/gone/guard_test.go"] = true
	wantFinding(t, m, "REG-7", "internal/gone/guard_test.go")
}
