package k8ssync

import (
	"errors"
	"net"
	"os"
	"syscall"
	"testing"
)

// TestTransportErrorKeepsEADDRNOTAVAIL pins what the hostile fetcher fuzz relies on to tell
// client port exhaustion from a liveness failure: a dial error wrapped by
// classifyTransportError still matches syscall.EADDRNOTAVAIL.
func TestTransportErrorKeepsEADDRNOTAVAIL(t *testing.T) {
	dial := &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", syscall.EADDRNOTAVAIL)}
	err := classifyTransportError(dial)
	if !errors.Is(err, syscall.EADDRNOTAVAIL) {
		t.Fatalf("EADDRNOTAVAIL lost through classifyTransportError: %v", err)
	}
	if !errors.Is(err, ErrUnreachable) {
		t.Fatalf("not classified unreachable: %v", err)
	}
}
