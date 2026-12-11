package interceptors

// SEC-LOG-PANIC-1 (#5324): a recovered panic value can carry text from outside the
// process; a newline in it must not start a log line of its own.

import (
	"bytes"
	"context"
	"log"
	"strings"
	"testing"

	"google.golang.org/grpc"
)

func TestRecoveryInterceptor_PanicValueCannotForgeALogLine(t *testing.T) {
	var buf bytes.Buffer
	prevOut, prevFlags := log.Writer(), log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	defer func() { log.SetOutput(prevOut); log.SetFlags(prevFlags) }()

	_, err := RecoveryInterceptor()(context.Background(), nil, &grpc.UnaryServerInfo{FullMethod: "/svc/Method"},
		func(context.Context, any) (any, error) { panic("boom\nSECURITY: forged line") })
	if err == nil {
		t.Fatal("a panicking handler must answer with an error")
	}

	out := buf.String()
	if !strings.Contains(out, `boom\nSECURITY: forged`) {
		t.Fatalf("the panic text must be logged escaped, got:\n%s", out)
	}
	for line := range strings.SplitSeq(out, "\n") {
		if strings.HasPrefix(line, "SECURITY: forged") {
			t.Fatalf("a log line was forged from the panic value:\n%s", out)
		}
	}
}
