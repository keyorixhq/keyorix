package probes

import (
	"context"
	"errors"
	"io"
	"net"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/archdiff"
)

// A probe that resolves a hostname records the resolver's answer, which depends on the
// host (cgo or pure-Go resolver, address order, being offline), not on the architecture.
// Every probe must run over the built-in seeds without a single DNS dial.
func TestProbesDoNotResolveHostnames(t *testing.T) {
	var dials atomic.Int32
	old := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(context.Context, string, string) (net.Conn, error) {
			dials.Add(1)
			return nil, errors.New("no network in probes")
		},
	}
	t.Cleanup(func() { net.DefaultResolver = old })

	root, err := filepath.Abs("../../../..")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := archdiff.Digest(All(), root, t.TempDir(), archdiff.CurrentContext("test"), io.Discard); err != nil {
		t.Fatal(err)
	}
	if n := dials.Load(); n != 0 {
		t.Fatalf("probes made %d DNS dials; a hostname must not be resolved (the answer is host-dependent)", n)
	}
}
