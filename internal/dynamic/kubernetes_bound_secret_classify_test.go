package dynamic

import (
	"context"
	"errors"
	"net"
	"net/http"
	"testing"
	"time"
)

// A request that never left (nothing listens) is not ambiguous: nothing was created.
func TestK8sBoundSecretCreateNeverSent_NotAmbiguous(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	m := &realK8sMinter{host: "http://" + addr, token: cleanupAdminBearer, hc: &http.Client{Timeout: 5 * time.Second}}
	_, err = m.createBoundSecret(context.Background(), "ns", "keyorix-dyn-x")
	if err == nil || errors.Is(err, errBoundSecretMaybeCreated) {
		t.Fatalf("err = %v, want a definite (not possibly-created) failure", err)
	}
}
