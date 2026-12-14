package awssource

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/keyorixhq/keyorix/migrate/internal/httpsafe"
)

// TestList_ProductionClientCapsResponseBody drives the production client constructor (the real
// SDK client, pointed at a fake endpoint through AWS_ENDPOINT_URL like a redirected endpoint
// would be) against a ListSecrets response that never ends. The httpsafe transport must stop the
// read at httpsafe.MaxResponseBytes: List fails and the endpoint is not drained to its end.
func TestList_ProductionClientCapsResponseBody(t *testing.T) {
	const streamLimit = 256 << 20
	const chunkSize = 64 << 10
	var written atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		chunk := []byte(strings.Repeat(" ", chunkSize))
		_, _ = w.Write([]byte(`{"SecretList":[`))
		for written.Load() < streamLimit {
			n, err := w.Write(chunk)
			written.Add(int64(n))
			if err != nil {
				return
			}
		}
	}))
	defer srv.Close()

	t.Setenv("AWS_ENDPOINT_URL", srv.URL)
	t.Setenv("AWS_ACCESS_KEY_ID", "kx-test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "kx-test")
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", "/nonexistent")
	t.Setenv("AWS_CONFIG_FILE", "/nonexistent")

	_, _, err := New(Config{Region: "us-east-1"}).List(t.Context())
	if err == nil {
		t.Fatal("List returned success on a response that never ends")
	}
	t.Logf("endpoint wrote %d bytes; List error: %v", written.Load(), err)
	// The transport allows MaxResponseBytes per attempt; socket buffers add a little on top.
	if got, bound := written.Load(), int64(4*httpsafe.MaxResponseBytes); got >= bound {
		t.Fatalf("endpoint wrote %d bytes before List gave up, want under %d (response not capped)", got, bound)
	}
	// Lower bound: the client must have read the whole allowance before the cap cut it, so the
	// endpoint wrote at least MaxResponseBytes (less two chunks of slack: the counter moves
	// when a Write returns, which can lag the client's last read). Without it a stack that
	// fails before reading the body at all (a refused or reset connection, a 0-byte cap)
	// satisfies "List failed" and "wrote little" and passes as capped.
	if got, floor := written.Load(), int64(httpsafe.MaxResponseBytes-2*chunkSize); got < floor {
		t.Fatalf("endpoint wrote only %d bytes, want at least %d: List failed without reading up to the cap, so this run did not exercise it", got, floor)
	}
}
