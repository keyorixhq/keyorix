// Package logsink is the capture sink for tests that swap the process-wide
// log output. The standard logger writes from whichever goroutine logs, so a
// bare bytes.Buffer handed to log.SetOutput races with any goroutine that logs
// while the test reads the buffer (REVIEW-6286-DEEP-6). Sink serialises Write
// and every read behind one mutex.
package logsink

import (
	"bytes"
	"sync"
)

// Sink is an io.Writer safe for concurrent Write and read. The zero value is
// ready to use; use it through a pointer (log.SetOutput(&s)).
type Sink struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

// Write appends p.
func (s *Sink) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

// String returns everything written so far.
func (s *Sink) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

// Len returns the number of bytes written and not yet reset.
func (s *Sink) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Len()
}

// Reset empties the sink.
func (s *Sink) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.buf.Reset()
}
