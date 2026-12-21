package main

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

const fixturePkg = "scripts/fuzzing/statevocab/testdata/fixture"
const fixtureImport = "github.com/keyorixhq/keyorix/" + fixturePkg
const fixtureStatus = fixtureImport + ".Status"

// scanFixture scans the planted fixture. The module root is two levels up from
// the package directory; the fixture is loaded by explicit path because
// ./... skips testdata.
func scanFixture(t *testing.T) *Result {
	t.Helper()
	res, err := Scan(Config{Dir: "../../..", Patterns: []string{"./" + fixturePkg}})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.LoadErrors) > 0 {
		t.Fatalf("load errors: %v", res.LoadErrors)
	}
	return res
}

func TestScanFindsOnlyEnumLikeTypes(t *testing.T) {
	res := scanFixture(t)
	var keys []string
	for _, et := range res.Types {
		keys = append(keys, et.Key)
	}
	want := []string{"field:" + fixtureImport + ".Invite.State", fixtureStatus}
	if strings.Join(keys, ",") != strings.Join(want, ",") {
		t.Fatalf("types = %v, want %v (Pair has two constants)", keys, want)
	}
	if n := len(typeByKey(t, res, fixtureStatus).Consts); n != 4 {
		t.Fatalf("Status constants = %d, want 4", n)
	}
}

func TestScanFlagsPlantedUnreferencedConstant(t *testing.T) {
	res := scanFixture(t)
	var dead []string
	for _, c := range typeByKey(t, res, fixtureStatus).Consts {
		if c.Uses == 0 {
			dead = append(dead, c.Name)
		}
	}
	if strings.Join(dead, ",") != "StatusArchived" {
		t.Fatalf("unreferenced = %v, want [StatusArchived]", dead)
	}
}

func TestScanRecordsSitesAndGuards(t *testing.T) {
	res := scanFixture(t)
	type row struct{ fn, value, from string }
	var got []row
	for _, s := range res.Sites {
		if s.Target != fixtureImport+".Account.Status" {
			continue
		}
		got = append(got, row{s.Func, s.Value, strings.Join(s.From, "|")})
	}
	want := []row{
		{"New", "StatusPending", ""},
		{"Account.Activate", "StatusActive", "StatusPending"},
		{"Account.Revoke", "StatusRevoked", "StatusActive|StatusPending"},
		{"Account.Reopen", "StatusPending", "StatusActive"},
		{"Account.Reset", "<lit>", ""},
	}
	if len(got) != len(want) {
		t.Fatalf("sites = %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("site %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestStateVarsExcludeNonEnumFields(t *testing.T) {
	res := scanFixture(t)
	if len(res.StateVars) != 2 {
		t.Fatalf("state vars = %+v, want Account.Status and Invite.State", res.StateVars)
	}
	v := res.StateVars[1]
	if v.Target != fixtureImport+".Account.Status" {
		t.Fatalf("state vars not sorted by type: %+v", res.StateVars)
	}
	if v.Values != 4 || v.Assignments != 5 || len(v.Assigned) != 3 {
		t.Fatalf("Account.Status = %+v, want 4 values, 5 assignments, 3 distinct constants", v)
	}
}

func TestOutputIsDeterministic(t *testing.T) {
	a, err := writeJSON(scanFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := writeJSON(scanFixture(t))
	if !bytes.Equal(a, b) {
		t.Fatal("two scans of the same tree differ")
	}
	if strings.Contains(string(a), "/Users/") || strings.Contains(string(a), "/home/") {
		t.Fatal("output contains an absolute path")
	}
}

func typeByKey(t *testing.T, res *Result, key string) EnumType {
	t.Helper()
	for _, et := range res.Types {
		if et.Key == key {
			return et
		}
	}
	t.Fatalf("no type %s", key)
	return EnumType{}
}

func TestStringFieldVocabularyAndUpdates(t *testing.T) {
	res := scanFixture(t)
	et := typeByKey(t, res, "field:"+fixtureImport+".Invite.State")
	var vocab []string
	declared := map[string]bool{}
	for _, c := range et.Consts {
		vocab = append(vocab, c.Name)
		declared[c.Name] = c.Declared
	}
	if got := strings.Join(vocab, ","); got != "accepted,expired,pending,revoked" {
		t.Fatalf("vocabulary = %s", got)
	}
	if declared["expired"] || !declared["pending"] {
		t.Fatalf("declared flags wrong: %v (expired is planted outside the comment list)", declared)
	}
	type row struct{ kind, value, from string }
	var got []row
	for _, s := range res.Sites {
		if s.Type == et.Key {
			got = append(got, row{s.Kind, s.Value, strings.Join(s.From, "|")})
		}
	}
	want := []row{{"assign", "accepted", "pending"}, {"update", "revoked", "pending"}, {"update", "expired", ""}, {"update-inferred", "revoked", ""}}
	if len(got) != len(want) {
		t.Fatalf("invite sites = %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("site %d = %+v, want %+v", i, got[i], want[i])
		}
	}
	if len(res.UnresolvedUpdates) != 1 || !strings.HasSuffix(res.UnresolvedUpdates[0], " state=mystery") {
		t.Fatalf("unresolved updates = %v, want the one model-less Update", res.UnresolvedUpdates)
	}
}

func TestCompareFindsPlantedGaps(t *testing.T) {
	rows, err := ReadDoc("testdata/doc.tsv")
	if err != nil {
		t.Fatal(err)
	}
	cmp := Compare(scanFixture(t), rows)
	keys := func(fs []Finding) string {
		var k []string
		for _, f := range fs {
			k = append(k, strings.TrimPrefix(f.Key, fixtureImport+"."))
		}
		return strings.Join(k, ",")
	}
	if got := keys(cmp.CodeOnly); got != "Status=StatusArchived" {
		t.Errorf("code-only = %s, want the planted unreferenced constant", got)
	}
	if got := keys(cmp.DocOnly); got != "ghost=limbo" {
		t.Errorf("doc-only = %s", got)
	}
	var tr []string
	for _, f := range cmp.Transitions {
		tr = append(tr, f.Detail)
	}
	if len(tr) != 1 || !strings.HasPrefix(tr[0], "active -> pending") {
		t.Errorf("transitions = %v, want only the planted Active->Pending edge", tr)
	}
}

func TestReadDocRejectsMalformedRows(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"cols": "a\tb\tstate\n",
		"kind": "a\t-\tweird\tx\tS\tq\n",
		"edge": "a\t-\ttransition\tx\tS\tq\n",
		"cite": "a\t-\tstate\tx\t\t\n",
	} {
		p := dir + "/" + name + ".tsv"
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadDoc(p); err == nil {
			t.Errorf("%s: malformed row accepted", name)
		}
	}
}
