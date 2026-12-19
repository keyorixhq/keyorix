package milestonereach

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// corpusFile renders data exactly as Go's fuzz engine writes a retained
// []byte input (strconv.Quote inside []byte(...)).
func corpusFile(data []byte) string {
	return "go test fuzz v1\n[]byte(" + strconv.Quote(string(data)) + ")\n"
}

func writeFile(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestParseCorpusFile(t *testing.T) {
	cases := []struct {
		name    string
		in      string
		want    []byte
		wantErr error // nil = any error is fine when errSubstr is set
		errSub  string
	}{
		{name: "engine encoding", in: corpusFile([]byte{0, 1, 0xff, '"', '\n'}), want: []byte{0, 1, 0xff, '"', '\n'}},
		{name: "raw string literal", in: "go test fuzz v1\n[]byte(`ab`)\n", want: []byte("ab")},
		{name: "crlf and blank lines", in: "go test fuzz v1\r\n\r\n[]byte(\"x\")\r\n\r\n", want: []byte("x")},
		{name: "empty input", in: "go test fuzz v1\n[]byte(\"\")\n", want: []byte{}},
		{name: "missing header", in: "[]byte(\"x\")\n", errSub: "header"},
		{name: "two values", in: "go test fuzz v1\n[]byte(\"a\")\n[]byte(\"b\")\n", wantErr: ErrNotByteSliceCorpus},
		{name: "string value", in: "go test fuzz v1\nstring(\"a\")\n", wantErr: ErrNotByteSliceCorpus},
		{name: "no value", in: "go test fuzz v1\n", wantErr: ErrNotByteSliceCorpus},
		{name: "bad literal", in: "go test fuzz v1\n[]byte(\"\\q\")\n", errSub: "decoding"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := ParseCorpusFile([]byte(c.in))
			if c.wantErr == nil && c.errSub == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if !bytes.Equal(got, c.want) {
					t.Fatalf("got %q, want %q", got, c.want)
				}
				return
			}
			if err == nil {
				t.Fatalf("want error, got %q", got)
			}
			if c.wantErr != nil && !errors.Is(err, c.wantErr) {
				t.Fatalf("error %v is not %v", err, c.wantErr)
			}
			if c.errSub != "" && !strings.Contains(err.Error(), c.errSub) {
				t.Fatalf("error %v does not mention %q", err, c.errSub)
			}
		})
	}
}

// TestReadCorpusDir_SyntheticCorpus builds a corpus dir the way a retained
// fuzz cache looks, plus the hostile shapes a report must survive: a
// malformed file, an oversized file and a subdirectory.
func TestReadCorpusDir_SyntheticCorpus(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "b2", corpusFile([]byte{2, 2}))
	writeFile(t, dir, "a1", corpusFile([]byte{1}))
	writeFile(t, dir, "c-bad", "not a corpus file\n")
	writeFile(t, dir, "d-big", "go test fuzz v1\n[]byte(\""+strings.Repeat("x", MaxCorpusFileBytes)+"\")\n")
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "sub"), "ignored", corpusFile([]byte{9}))

	got, err := ReadCorpusDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range got {
		names = append(names, e.Name)
	}
	if strings.Join(names, ",") != "a1,b2,c-bad,d-big" {
		t.Fatalf("entries %v, want sorted a1,b2,c-bad,d-big with the subdir skipped", names)
	}
	if got[0].ModTime.IsZero() {
		t.Fatal("a1: ModTime not read")
	}
	if got[0].Err != nil || !bytes.Equal(got[0].Data, []byte{1}) {
		t.Fatalf("a1: %+v", got[0])
	}
	if got[1].Err != nil || !bytes.Equal(got[1].Data, []byte{2, 2}) {
		t.Fatalf("b2: %+v", got[1])
	}
	if got[2].Err == nil {
		t.Fatal("c-bad decoded without error")
	}
	if got[3].Err == nil || !strings.Contains(got[3].Err.Error(), "refused") {
		t.Fatalf("d-big not refused: %v", got[3].Err)
	}

	if _, err := ReadCorpusDir(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("missing dir returned no error")
	}
}

var t0 = time.Unix(1_800_000_000, 0)

func sampleReport() Report {
	return Report{
		Target:     "FuzzX",
		Milestones: []Milestone{{0, "m0"}, {1, "m1"}, {5, "m5"}},
		Rows: []Row{
			{Name: "a", ModTime: t0.Add(30 * time.Second), Mask: 1<<0 | 1<<1},
			{Name: "b", ModTime: t0.Add(10 * time.Second), Mask: 1 << 0},
			{Name: "c", ModTime: t0.Add(90 * time.Second), Mask: 1<<0 | 1<<1 | 1<<5},
			{Name: "d", ModTime: t0, Mask: 1<<0 | 1<<5, Err: "decode: bad"}, // errored rows never count
		},
	}
}

func TestReport_CountTableTSV(t *testing.T) {
	rep := sampleReport()
	for _, c := range []struct{ id, n, of int }{{0, 3, 3}, {1, 2, 3}, {5, 1, 3}, {7, 0, 3}} {
		if n, of := rep.Count(c.id); n != c.n || of != c.of {
			t.Fatalf("Count(%d) = %d/%d, want %d/%d", c.id, n, of, c.n, c.of)
		}
	}

	var tbl bytes.Buffer
	if err := rep.WriteTable(&tbl); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(tbl.String(), "\n"), "\n")
	if len(lines) != 6 {
		t.Fatalf("table has %d lines, want header+4 rows+total:\n%s", len(lines), tbl.String())
	}
	if f := strings.Fields(lines[3]); strings.Join(f, " ") != "c X X X" {
		t.Fatalf("row c = %q", lines[3])
	}
	if f := strings.Fields(lines[4]); strings.Join(f[:4], " ") != "d . . ." {
		t.Fatalf("errored row d must show no marks: %q", lines[4])
	}
	if f := strings.Fields(lines[5]); strings.Join(f, " ") != "TOTAL 3/3 2/3 1/3" {
		t.Fatalf("total = %q", lines[5])
	}

	var tsv bytes.Buffer
	if err := rep.WriteTSV(&tsv); err != nil {
		t.Fatal(err)
	}
	want := "target\tinput\tmtime_unix\tm0\tm1\tm5\terror\n" +
		"FuzzX\ta\t1800000030\t1\t1\t0\t\n" +
		"FuzzX\tb\t1800000010\t1\t0\t0\t\n" +
		"FuzzX\tc\t1800000090\t1\t1\t1\t\n" +
		"FuzzX\td\t1800000000\t0\t0\t0\tdecode: bad\n"
	if tsv.String() != want {
		t.Fatalf("TSV:\n%s\nwant:\n%s", tsv.String(), want)
	}
}

func TestEvaluate(t *testing.T) {
	rep := sampleReport()
	vs := Evaluate(rep, []Criterion{{0, 3}, {1, 3}, {5, 1}})
	if !vs[0].Pass || vs[1].Pass || !vs[2].Pass {
		t.Fatalf("verdicts %v", vs)
	}
	if !strings.HasPrefix(vs[1].String(), "FAIL milestone 1 reached by 2 of 3") {
		t.Fatalf("verdict text %q", vs[1].String())
	}

	// An empty or wholly broken corpus is a failed measurement, never a pass.
	empty := Report{Rows: []Row{{Name: "x", Err: "decode"}}}
	for _, v := range Evaluate(empty, []Criterion{{0, 0}}) {
		if v.Pass {
			t.Fatalf("criterion passed on a corpus with no replayed input: %v", v)
		}
	}
}

// TestReport_FirstReach: the earliest discovery time among rows that reached
// the milestone, ignoring errored rows (row d is older and carries bit 5 but
// errored) and rows without a ModTime.
func TestReport_FirstReach(t *testing.T) {
	rep := sampleReport()
	rep.Rows = append(rep.Rows, Row{Name: "e", Mask: 1 << 5}) // no ModTime
	if got, ok := rep.FirstReach(0); !ok || !got.Equal(t0.Add(10*time.Second)) {
		t.Fatalf("FirstReach(0) = %v %v", got, ok)
	}
	if got, ok := rep.FirstReach(5); !ok || !got.Equal(t0.Add(90*time.Second)) {
		t.Fatalf("FirstReach(5) = %v %v, want c's time", got, ok)
	}
	if _, ok := rep.FirstReach(7); ok {
		t.Fatal("FirstReach of an unreached milestone reported ok")
	}
}
