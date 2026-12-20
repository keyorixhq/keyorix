package errlogcheck

import (
	"fmt"
	"log"
	"log/slog"
	"strings"
	"testing"
)

type fakeT struct{ msgs []string }

func (f *fakeT) Helper() {}
func (f *fakeT) Errorf(format string, args ...any) {
	f.msgs = append(f.msgs, fmt.Sprintf(format, args...))
}

func TestEmbeddedAllowlistLoads(t *testing.T) {
	if Default() == nil {
		t.Fatal("no allowlist")
	}
}

func TestAllowlistRowWithoutReasonIsRefused(t *testing.T) {
	for _, bad := range []string{"h\tmsg\t", "h\tmsg", "\tmsg\treason", "h\t\treason"} {
		if _, err := ParseAllowlist([]byte(bad)); err == nil {
			t.Errorf("row %q was accepted", bad)
		}
	}
	al, err := ParseAllowlist([]byte("# c\n\nh\tboom\tbecause\n"))
	if err != nil || !al.Covers("h", "a boom b") || al.Covers("other", "a boom b") || al.Covers("h", "fine") {
		t.Fatalf("allowlist = %v, %v", al, err)
	}
}

// Planted: a handler that logs a client error at ERROR through the standard
// log package, and one through slog. Both must be reported.
func TestPlantedErrorLevelRecordsAreReported(t *testing.T) {
	r := RecordErrors(t)
	mark := r.Mark()
	log.Printf("ERROR: decode request body failed: %v", "unexpected EOF")
	slog.Error("store write failed", "op", "create")
	var f fakeT
	Require(&f, nil, "h", r, mark, "malformed body")
	if len(f.msgs) != 2 || !strings.Contains(f.msgs[0], "[log]") || !strings.Contains(f.msgs[1], "[slog]") {
		t.Fatalf("reports = %v", f.msgs)
	}
}

// A slog record's attributes are redacted like the standard-log path, since
// the text reaches test failure output.
func TestSlogRecordIsRedacted(t *testing.T) {
	r := RecordErrors(t)
	mark := r.Mark()
	slog.Error("upstream call failed", "authorization", "Bearer abcdefgh12345678")
	got := r.ErrorsSince(mark)
	if len(got) != 1 || strings.Contains(got[0].Msg, "abcdefgh12345678") || !strings.Contains(got[0].Msg, "[REDACTED]") {
		t.Fatalf("records = %+v", got)
	}
}

func TestLowerLevelsAndEarlierRecordsAreNotReported(t *testing.T) {
	r := RecordErrors(t)
	log.Print("ERROR: before the input")
	mark := r.Mark()
	log.Print("WARN: bad request")
	log.Print("plain info line")
	slog.Warn("rejected")
	slog.Info("served")
	var f fakeT
	Require(&f, nil, "h", r, mark, "x")
	if len(f.msgs) != 0 {
		t.Fatalf("reported: %v", f.msgs)
	}
}

func TestAllowlistedRecordIsNotReported(t *testing.T) {
	r := RecordErrors(t)
	mark := r.Mark()
	log.Print("ERROR: known noisy path")
	al, _ := ParseAllowlist([]byte("h\tknown noisy\ta reason\n"))
	var f fakeT
	Require(&f, al, "h", r, mark, "x")
	Require(&f, al, "other", r, mark, "x")
	if len(f.msgs) != 1 || !strings.Contains(f.msgs[0], "other:") {
		t.Fatalf("reports = %v", f.msgs)
	}
}

func TestRequireStatusChecksOnlyClientErrors(t *testing.T) {
	r := RecordErrors(t)
	mark := r.Mark()
	log.Print("SECURITY: forced")
	var f fakeT
	RequireStatus(&f, nil, "h", r, mark, 200, "x")
	RequireStatus(&f, nil, "h", r, mark, 500, "x")
	if len(f.msgs) != 0 {
		t.Fatalf("non-4xx reported: %v", f.msgs)
	}
	RequireStatus(&f, nil, "h", r, mark, 413, "oversize")
	if len(f.msgs) != 1 || !strings.Contains(f.msgs[0], "HTTP 413") {
		t.Fatalf("reports = %v", f.msgs)
	}
}

func TestRecordErrorsRestoresLoggerState(t *testing.T) {
	prevF := log.Flags()
	t.Run("inner", func(t *testing.T) { RecordErrors(t) })
	if log.Flags() != prevF {
		t.Fatalf("log flags %d after capture, want %d", log.Flags(), prevF)
	}
}
