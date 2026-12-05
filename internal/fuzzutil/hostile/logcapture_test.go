package hostile

import (
	"bytes"
	"log"
	"log/slog"
	"testing"
)

// slog.SetDefault of a non-default handler points the std log package at it and zeroes
// its flags; restoring the previous slog logger does not undo either, so restore must put
// back the log flags and writer it found (tests that read log lines saw the leaked flags).
func TestLogCaptureRestorePutsBackStdLogState(t *testing.T) {
	var sink bytes.Buffer
	prevW, prevF, prevL := log.Writer(), log.Flags(), slog.Default()
	t.Cleanup(func() {
		slog.SetDefault(prevL)
		log.SetOutput(prevW)
		log.SetFlags(prevF)
	})
	log.SetOutput(&sink)
	log.SetFlags(log.LstdFlags | log.Lshortfile)
	wantW, wantF := log.Writer(), log.Flags()

	lc := captureLogs()
	log.Print("while captured")
	if got := lc.text(); got == "" {
		t.Fatal("capture saw nothing from the std log package: the premise of the test is gone")
	}
	lc.restore()

	if got := log.Flags(); got != wantF {
		t.Errorf("log.Flags() after restore = %d, want %d", got, wantF)
	}
	if got := log.Writer(); got != wantW {
		t.Errorf("log.Writer() after restore = %v, want the writer found before capture (%v)", got, wantW)
	}
	log.Print("after restore")
	if !bytes.Contains(sink.Bytes(), []byte("after restore")) || bytes.Contains(sink.Bytes(), []byte("while captured")) {
		t.Errorf("std log output after restore went to the wrong place; sink=%q", sink.String())
	}
}
