package streamcheck

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
)

// fakeT records what a check reports so a test can plant a violation and
// assert that it is reported.
type fakeT struct{ msgs []string }

func (f *fakeT) Helper() {}
func (f *fakeT) Errorf(format string, args ...any) {
	f.msgs = append(f.msgs, fmt.Sprintf(format, args...))
}

func (f *fakeT) mentions(s string) bool {
	for _, m := range f.msgs {
		if strings.Contains(m, s) {
			return true
		}
	}
	return false
}

func digest(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

var sample = []byte(strings.Repeat("line of data\n", 40))

// goodParser reads to the end with io.ReadAll and fails when the stream does.
func goodParser(r io.Reader) (string, error) {
	b, err := io.ReadAll(r)
	if err != nil {
		return "", err
	}
	if !bytes.HasSuffix(b, []byte("\n")) {
		return "", errors.New("truncated record")
	}
	return digest(b), nil
}

func TestWellBehavedParserIsClean(t *testing.T) {
	var f fakeT
	CheckChunkInvariance(&f, "good", sample, goodParser, Options{})
	CheckMidStreamError(&f, "good", sample, goodParser, Options{Strict: true})
	if len(f.msgs) != 0 {
		t.Fatalf("a correct parser was reported: %v", f.msgs)
	}
}

// Planted: assumes one Read returns a whole 8-byte header.
func TestPlantedChunkDependentParserIsReported(t *testing.T) {
	bad := func(r io.Reader) (string, error) {
		hdr := make([]byte, 8)
		n, err := r.Read(hdr)
		if err != nil {
			return "", err
		}
		if n < 8 {
			return "", errors.New("short header")
		}
		rest, err := io.ReadAll(r)
		return digest(append(hdr, rest...)), err
	}
	var f fakeT
	CheckChunkInvariance(&f, "bad", sample, bad, Options{})
	if !f.mentions("one-byte reader gave error") {
		t.Fatalf("the chunk dependence was not reported: %v", f.msgs)
	}
}

// Planted: a line scanner that never looks at Scanner.Err, so a read error
// ends the loop like EOF and the prefix is returned as the whole.
func TestPlantedSwallowedReadErrorIsReported(t *testing.T) {
	bad := func(r io.Reader) (string, error) {
		sc := bufio.NewScanner(r)
		var b []byte
		for sc.Scan() {
			b = append(b, sc.Bytes()...)
			b = append(b, '\n')
		}
		return digest(b), nil
	}
	var f fakeT
	CheckMidStreamError(&f, "bad", sample, bad, Options{})
	if !f.mentions("partial data") {
		t.Fatalf("the swallowed read error was not reported: %v", f.msgs)
	}
}

func TestPlantedPanicOnReadErrorIsReported(t *testing.T) {
	bad := func(r io.Reader) (string, error) {
		b, err := io.ReadAll(r)
		if err != nil {
			panic(err)
		}
		return digest(b), nil
	}
	var f fakeT
	CheckMidStreamError(&f, "bad", sample, bad, Options{})
	if !f.mentions("panicked") {
		t.Fatalf("the panic was not reported: %v", f.msgs)
	}
}

// A parser that ignores the tail of the stream returns the right value on a
// truncated read; only Strict calls that a violation.
func TestStrictFlagsSuccessWithoutReadingEverything(t *testing.T) {
	headOnly := func(r io.Reader) (string, error) {
		b := make([]byte, 4)
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		return "head", nil
	}
	var lax, strict fakeT
	CheckMidStreamError(&lax, "head", sample, headOnly, Options{})
	CheckMidStreamError(&strict, "head", sample, headOnly, Options{Strict: true})
	if len(lax.msgs) != 0 {
		t.Fatalf("non-strict reported: %v", lax.msgs)
	}
	if !strict.mentions("without reading the whole stream") {
		t.Fatalf("strict did not report: %v", strict.msgs)
	}
}

func TestParseThatSucceedsWhereWholeBufferFailedIsReported(t *testing.T) {
	var f fakeT
	// The whole-buffer parse fails (no trailing newline) but a truncated one
	// is accepted: the truncation made it look valid.
	data := []byte("abc\ndef")
	bad := func(r io.Reader) (string, error) {
		b, _ := io.ReadAll(r)
		if len(b) < 7 {
			return "x", nil
		}
		return "", errors.New("trailing garbage")
	}
	CheckMidStreamError(&f, "bad", data, bad, Options{})
	if !f.mentions("succeeded where the whole-buffer parse failed") {
		t.Fatalf("not reported: %v", f.msgs)
	}
}

func TestProducerSurfacingWriteErrorsIsClean(t *testing.T) {
	good := func(w io.Writer) error {
		gz := gzip.NewWriter(w)
		if _, err := gz.Write(sample); err != nil {
			return err
		}
		return gz.Close()
	}
	var f fakeT
	CheckShortWrite(&f, "good", good, Options{})
	if len(f.msgs) != 0 {
		t.Fatalf("a correct producer was reported: %v", f.msgs)
	}
}

// Planted: drops the write error.
func TestPlantedIgnoredWriteErrorIsReported(t *testing.T) {
	bad := func(w io.Writer) error {
		for i := 0; i < 5; i++ {
			_, _ = fmt.Fprintf(w, "record %d\n", i)
		}
		return nil
	}
	var f fakeT
	CheckShortWrite(&f, "bad", bad, Options{})
	if !f.mentions("producer reported success") {
		t.Fatalf("the ignored write error was not reported: %v", f.msgs)
	}
}

// Planted: checks the error but not the count, so a silent short write passes.
func TestPlantedIgnoredShortCountIsReportedOnlyInSilentMode(t *testing.T) {
	bad := func(w io.Writer) error {
		for i := 0; i < 5; i++ {
			if _, err := fmt.Fprintf(w, "record %d\n", i); err != nil {
				return err
			}
		}
		return nil
	}
	var def, silent fakeT
	CheckShortWrite(&def, "bad", bad, Options{})
	CheckShortWrite(&silent, "bad", bad, Options{Silent: true})
	if len(def.msgs) != 0 {
		t.Fatalf("default mode reported a contract-breaking writer: %v", def.msgs)
	}
	if !silent.mentions("no error after") {
		t.Fatalf("silent mode did not report: %v", silent.msgs)
	}
}

func TestProducerFailingAgainstHealthyWriterIsReported(t *testing.T) {
	var f fakeT
	CheckShortWrite(&f, "broken", func(io.Writer) error { return errors.New("boom") }, Options{})
	if !f.mentions("healthy writer") {
		t.Fatalf("not reported: %v", f.msgs)
	}
}

func TestWritersCutAtTheLimit(t *testing.T) {
	var sink bytes.Buffer
	w := NewShortWriter(&sink, 5, io.ErrShortWrite)
	n, err := w.Write([]byte("abc"))
	if n != 3 || err != nil {
		t.Fatalf("first write = %d, %v", n, err)
	}
	n, err = w.Write([]byte("defgh"))
	if n != 2 || !errors.Is(err, io.ErrShortWrite) || !w.Triggered() || sink.String() != "abcde" {
		t.Fatalf("crossing write = %d, %v, triggered=%v, sink=%q", n, err, w.Triggered(), sink.String())
	}
	if n, err = w.Write([]byte("x")); n != 0 || err == nil {
		t.Fatalf("write after the cut = %d, %v", n, err)
	}
	silent := NewShortWriter(io.Discard, 1, nil)
	if n, err = silent.Write([]byte("xy")); n != 1 || err != nil {
		t.Fatalf("silent short write = %d, %v", n, err)
	}
	fa := NewFailAfterWriter(io.Discard, 0, nil)
	if _, err = fa.Write([]byte("x")); !errors.Is(err, ErrInjected) {
		t.Fatalf("fail-after default error = %v", err)
	}
}

func TestReadersServeTheSameBytes(t *testing.T) {
	for _, r := range []io.Reader{NewRandomChunkReader(sample, 1, 5), NewErrAfterReader(sample, len(sample), ErrInjected)} {
		b, err := io.ReadAll(r)
		if len(b) != len(sample) {
			t.Fatalf("served %d of %d bytes (err %v)", len(b), len(sample), err)
		}
	}
	b, err := io.ReadAll(NewErrAfterReader(sample, 7, ErrInjected))
	if len(b) != 7 || !errors.Is(err, ErrInjected) {
		t.Fatalf("error-after reader served %d bytes, err %v", len(b), err)
	}
}
