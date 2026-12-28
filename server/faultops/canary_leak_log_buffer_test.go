package faultops

import (
	"bytes"
	"testing"
)

// The log scan of one input must not get dearer with the log of the inputs before
// it: since used to copy the whole buffer, so FuzzCanaryLeakUnderFault slowed down
// for as long as it ran.
func TestLockedLogBuffer_SinceCopiesOnlyTheTail(t *testing.T) {
	b := &lockedLogBuffer{}
	const before = 8 << 20
	_, _ = b.Write(bytes.Repeat([]byte("a"), before))
	off := b.len()
	_, _ = b.Write([]byte("tail"))

	if got := b.since(off); got != "tail" {
		t.Fatalf("since(%d) = %q, want the text written after it", off, got)
	}
	if got := b.since(off + 5); got != "" {
		t.Fatalf("since past the end = %q, want empty", got)
	}
	res := testing.Benchmark(func(tb *testing.B) {
		tb.ReportAllocs()
		for i := 0; i < tb.N; i++ {
			_ = b.since(off)
		}
	})
	if got := res.AllocedBytesPerOp(); got > 1024 {
		t.Errorf("since allocated %d B for a 4 B tail behind an %d B log", got, before)
	}

	b.reset()
	if b.len() != 0 || b.since(0) != "" {
		t.Errorf("reset left %d B in the buffer", b.len())
	}
	_, _ = b.Write([]byte("next input"))
	if got := b.since(0); got != "next input" {
		t.Errorf("after reset since(0) = %q", got)
	}
}
