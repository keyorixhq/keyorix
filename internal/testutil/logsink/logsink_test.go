package logsink

import (
	"log"
	"strings"
	"sync"
	"testing"
)

// TestSink_ConcurrentLogAndRead: goroutines log through the standard logger
// while the test reads the sink; under -race a bare bytes.Buffer fails here.
func TestSink_ConcurrentLogAndRead(t *testing.T) {
	var s Sink
	prev := log.Writer()
	log.SetOutput(&s)
	t.Cleanup(func() { log.SetOutput(prev) })

	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 200 {
				log.Printf("line")
			}
		})
	}
	for range 200 {
		_ = s.String()
		_ = s.Len()
	}
	wg.Wait()
	log.SetOutput(prev)

	if got := strings.Count(s.String(), "line"); got != 800 {
		t.Fatalf("sink holds %d lines, want 800", got)
	}
	s.Reset()
	if s.Len() != 0 {
		t.Fatalf("Reset left %d bytes", s.Len())
	}
}
