package store

// SEC-LOG-PANIC-1 (#5324): the error built from a recovered panic value stays on one
// line, so a caller that logs it cannot be made to emit a forged log line.

import (
	"context"
	"strings"
	"testing"
)

func TestRunProtected_PanicValueStaysOnOneLine(t *testing.T) {
	err := runProtected(context.Background(), func(context.Context) error {
		panic("boom\nSECURITY: forged line")
	})
	if err == nil {
		t.Fatal("a panicking job must come back as an error")
	}
	if strings.Contains(err.Error(), "\n") {
		t.Fatalf("the error text must stay on one line: %q", err.Error())
	}
	if !strings.Contains(err.Error(), `boom\nSECURITY: forged`) {
		t.Fatalf("the panic text must be carried escaped: %q", err.Error())
	}
}
