// Package streamcheck holds three cheap oracles for code that reads or writes
// a byte stream: chunk invariance, mid-stream error and short write. The
// wrappers come from testing/iotest plus a few of our own (an error after N
// bytes, a seeded random-chunk reader, writers that accept fewer bytes than
// asked or fail after N bytes).
//
// A parser is wrapped as a Parser: it reads r to the end and returns a
// canonical fingerprint of what it produced (a digest of the parsed value or
// of the extracted tree), or an error. A producer is wrapped as a Producer:
// it writes its whole output to w and returns the error it would report to
// its caller.
//
//	CheckChunkInvariance  same bytes, different read sizes: same fingerprint
//	                      or same error class
//	CheckMidStreamError   a read error after N bytes: an error, never success
//	                      with partial data, never a panic
//	CheckShortWrite       a writer that fails or accepts too few bytes: the
//	                      producer reports an error, never success
//
// The checks report through a Reporter (a *testing.T or *testing.F's T), so a
// harness failure is an ordinary test failure and the unit tests can plant a
// violation and assert that it is reported. See docs/fuzzing/stream-oracles.md.
package streamcheck

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"runtime/debug"
	"sort"
	"testing/iotest"
)

// Reporter is the part of testing.TB the checks use.
type Reporter interface {
	Helper()
	Errorf(format string, args ...any)
}

// Parser reads r to the end and returns a canonical fingerprint of the result.
// Equal inputs must give equal fingerprints; nothing else about the string
// matters.
type Parser func(r io.Reader) (fingerprint string, err error)

// Producer writes its whole output to w. It returns the error it would report
// to its caller; a nil return claims that every byte reached w.
type Producer func(w io.Writer) error

// ErrInjected is the error the mid-stream and failing-writer wrappers return.
var ErrInjected = errors.New("streamcheck: injected stream error")

// Class maps an error to the class chunk invariance compares. nil maps to "ok".
type Class func(err error) string

// DefaultClass separates success, a clean or unexpected EOF, an injected
// error and every other error. It deliberately ignores the message text: a
// parser may name an offset or a line.
func DefaultClass(err error) string {
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, ErrInjected):
		return "injected"
	case errors.Is(err, io.ErrUnexpectedEOF):
		return "unexpected-eof"
	case errors.Is(err, io.EOF):
		return "eof"
	default:
		return "error"
	}
}

// Options tune the checks. The zero value is usable.
type Options struct {
	// Class overrides DefaultClass for chunk invariance.
	Class Class
	// Offsets are extra byte offsets for the mid-stream and write-failure
	// checks, besides the built-in 0, 1, len/2 and len-1.
	Offsets []int
	// Strict makes a successful parse under a mid-stream read error a
	// violation even when the fingerprint equals the whole-buffer one: the
	// parser claims it consumed a stream it did not finish reading. Set it for
	// parsers that must read to EOF (trailer or checksum verified).
	Strict bool
	// RandomChunkSeeds is how many seeded random-chunk readers chunk invariance
	// adds to one-byte, half and data-with-EOF. Default 3.
	RandomChunkSeeds int
	// Silent adds the writer that accepts fewer bytes than asked WITHOUT an
	// error to the short-write check. That writer breaks the io.Writer
	// contract; compress/flate ignores the short count, so a gzip-based
	// producer cannot pass it. Use it only for producers that write to w
	// directly.
	Silent bool
}

func (o Options) class(err error) string {
	if o.Class != nil {
		return o.Class(err)
	}
	return DefaultClass(err)
}

// run calls parse with panics turned into an error value, so one violation
// does not hide the next.
func run(parse Parser, r io.Reader) (fp string, panicked any, stack string, err error) {
	defer func() {
		if p := recover(); p != nil {
			panicked, stack = p, string(debug.Stack())
		}
	}()
	fp, err = parse(r)
	return
}

// CheckChunkInvariance parses data through the whole-buffer reader and through
// OneByteReader, HalfReader, DataErrReader and seeded random-chunk readers,
// and reports every reader whose outcome differs from the whole-buffer one in
// fingerprint (both succeeded) or in error class.
func CheckChunkInvariance(t Reporter, name string, data []byte, parse Parser, o Options) {
	t.Helper()
	base, p, _, baseErr := run(parse, bytes.NewReader(data))
	if p != nil {
		t.Errorf("%s: chunk invariance: whole-buffer parse panicked: %v", name, p)
		return
	}
	seeds := o.RandomChunkSeeds
	if seeds <= 0 {
		seeds = 3
	}
	type variant struct {
		label string
		r     io.Reader
	}
	vs := []variant{
		{"one-byte", iotest.OneByteReader(bytes.NewReader(data))},
		{"half", iotest.HalfReader(bytes.NewReader(data))},
		{"data+eof", iotest.DataErrReader(bytes.NewReader(data))},
	}
	for s := 0; s < seeds; s++ {
		vs = append(vs, variant{fmt.Sprintf("random-chunk(seed=%d)", s), NewRandomChunkReader(data, uint64(s), 17)})
	}
	for _, v := range vs {
		fp, p, _, err := run(parse, v.r)
		switch {
		case p != nil:
			t.Errorf("%s: chunk invariance: %s reader panicked (whole-buffer: %s): %v", name, v.label, o.class(baseErr), p)
		case o.class(err) != o.class(baseErr):
			t.Errorf("%s: chunk invariance: %s reader gave %s (%v), whole-buffer gave %s (%v)",
				name, v.label, o.class(err), err, o.class(baseErr), baseErr)
		case err == nil && fp != base:
			t.Errorf("%s: chunk invariance: %s reader parsed to a different value than the whole-buffer read", name, v.label)
		}
	}
}

// CheckMidStreamError feeds data truncated by a read error (ErrInjected) at a
// set of offsets below len(data), plus the TimeoutReader wrapper, and reports
// a panic, a success whose fingerprint differs from the whole-buffer one
// (partial data taken for the whole), and, with Strict, any success.
func CheckMidStreamError(t Reporter, name string, data []byte, parse Parser, o Options) {
	t.Helper()
	base, p, _, baseErr := run(parse, bytes.NewReader(data))
	if p != nil {
		t.Errorf("%s: mid-stream error: whole-buffer parse panicked: %v", name, p)
		return
	}
	for _, n := range offsets(len(data), o.Offsets) {
		fp, p, _, err := run(parse, NewErrAfterReader(data, n, ErrInjected))
		judge(t, name, fmt.Sprintf("read error after %d of %d bytes", n, len(data)), fp, err, p, base, baseErr, o.Strict)
	}
	fp, p, _, err := run(parse, iotest.TimeoutReader(bytes.NewReader(data)))
	// TimeoutReader fails one read and then recovers; a parser may retry or
	// fail, so only a wrong success or a panic counts.
	judge(t, name, "timeout on the second read", fp, err, p, base, baseErr, false)
}

func judge(t Reporter, name, what, fp string, err error, p any, base string, baseErr error, strict bool) {
	t.Helper()
	switch {
	case p != nil:
		t.Errorf("%s: mid-stream error: %s: parser panicked: %v", name, what, p)
	case err != nil:
	case baseErr != nil:
		t.Errorf("%s: mid-stream error: %s: parse succeeded where the whole-buffer parse failed (%v)", name, what, baseErr)
	case fp != base:
		t.Errorf("%s: mid-stream error: %s: parse succeeded with partial data (value differs from the whole-buffer one)", name, what)
	case strict:
		t.Errorf("%s: mid-stream error: %s: parse reported success without reading the whole stream", name, what)
	}
}

// CheckShortWrite runs produce against a writer that fails with ErrInjected
// after N bytes and one that accepts N bytes and then reports io.ErrShortWrite
// (with Options.Silent also one that accepts fewer bytes than asked without an
// error), for offsets N across the output. It reports a nil return from a
// producer whose writer failed. An offset past the producer's own output never
// triggers the writer and is skipped.
func CheckShortWrite(t Reporter, name string, produce Producer, o Options) {
	t.Helper()
	var ref countingWriter
	if err := produce(&ref); err != nil {
		t.Errorf("%s: short write: producer fails against a healthy writer: %v", name, err)
		return
	}
	type mode struct {
		label string
		mk    func(n int) (io.Writer, func() bool)
	}
	modes := []mode{
		{"fails after", func(n int) (io.Writer, func() bool) {
			w := NewFailAfterWriter(io.Discard, n, ErrInjected)
			return w, w.Triggered
		}},
		{"short count with io.ErrShortWrite after", func(n int) (io.Writer, func() bool) {
			w := NewShortWriter(io.Discard, n, io.ErrShortWrite)
			return w, w.Triggered
		}},
	}
	if o.Silent {
		modes = append(modes, mode{"short count with no error after", func(n int) (io.Writer, func() bool) {
			w := NewShortWriter(io.Discard, n, nil)
			return w, w.Triggered
		}})
	}
	for _, n := range offsets(int(ref.n), o.Offsets) {
		for _, m := range modes {
			w, triggered := m.mk(n)
			p, err := runProducer(produce, w)
			switch {
			case p != nil:
				t.Errorf("%s: short write: writer %s %d bytes: producer panicked: %v", name, m.label, n, p)
			case triggered() && err == nil:
				t.Errorf("%s: short write: writer %s %d of %d bytes but the producer reported success", name, m.label, n, ref.n)
			}
		}
	}
}

func runProducer(produce Producer, w io.Writer) (panicked any, err error) {
	defer func() {
		if p := recover(); p != nil {
			panicked = p
		}
	}()
	return nil, produce(w)
}

// offsets returns the sorted distinct offsets in [0, size) from the built-in
// set and extra.
func offsets(size int, extra []int) []int {
	set := map[int]bool{}
	for _, n := range append([]int{0, 1, size / 2, size - 1}, extra...) {
		if n >= 0 && n < size {
			set[n] = true
		}
	}
	out := make([]int, 0, len(set))
	for n := range set {
		out = append(out, n)
	}
	sort.Ints(out)
	return out
}

type countingWriter struct{ n int64 }

func (c *countingWriter) Write(p []byte) (int, error) { c.n += int64(len(p)); return len(p), nil }

// NewErrAfterReader returns a reader that serves data[:n] and then err instead
// of io.EOF. n is clamped to [0, len(data)].
func NewErrAfterReader(data []byte, n int, err error) io.Reader {
	n = max(0, min(n, len(data)))
	return io.MultiReader(bytes.NewReader(data[:n]), iotest.ErrReader(err))
}

type randomChunkReader struct {
	r        *bytes.Reader
	state    uint64
	maxChunk int
}

// NewRandomChunkReader returns a reader that serves data in chunks of 1 to
// maxChunk bytes, sizes drawn from a splitmix64 stream seeded with seed.
func NewRandomChunkReader(data []byte, seed uint64, maxChunk int) io.Reader {
	return &randomChunkReader{r: bytes.NewReader(data), state: seed, maxChunk: max(1, maxChunk)}
}

// next advances the splitmix64 state. A local generator keeps the chunk
// boundaries reproducible from the seed without a general-purpose PRNG.
func (c *randomChunkReader) next() uint64 {
	c.state += 0x9e3779b97f4a7c15
	z := c.state
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	return z ^ (z >> 31)
}

func (c *randomChunkReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	// The top 31 bits always fit an int, so the size is reduced in int.
	return c.r.Read(p[:min(len(p), 1+int(c.next()>>33)%c.maxChunk)])
}

// ShortWriter accepts limit bytes in total. The write that crosses the limit
// is cut at it and returns the short count with err (nil makes it a silent
// short write); every later write returns 0 and err.
type ShortWriter struct {
	dst       io.Writer
	limit     int
	written   int
	err       error
	triggered bool
}

// NewShortWriter wraps dst. A nil err produces a silent short write.
func NewShortWriter(dst io.Writer, limit int, err error) *ShortWriter {
	return &ShortWriter{dst: dst, limit: limit, err: err}
}

// Triggered reports whether a write was cut short.
func (s *ShortWriter) Triggered() bool { return s.triggered }

// Written is the number of bytes passed on to dst.
func (s *ShortWriter) Written() int { return s.written }

func (s *ShortWriter) Write(p []byte) (int, error) {
	room := s.limit - s.written
	if len(p) <= room {
		n, err := s.dst.Write(p)
		s.written += n
		return n, err
	}
	s.triggered = true
	var n int
	if room > 0 {
		var err error
		if n, err = s.dst.Write(p[:room]); err != nil {
			s.written += n
			return n, err
		}
	}
	s.written += n
	return n, s.err
}

// FailAfterWriter passes n bytes to dst and then fails every write with err; the
// write that crosses the limit is cut at it.
type FailAfterWriter struct{ *ShortWriter }

// NewFailAfterWriter wraps dst. err defaults to ErrInjected.
func NewFailAfterWriter(dst io.Writer, n int, err error) *FailAfterWriter {
	if err == nil {
		err = ErrInjected
	}
	return &FailAfterWriter{NewShortWriter(dst, n, err)}
}
