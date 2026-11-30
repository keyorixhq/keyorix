package azurefuzz

import (
	"bytes"
	"context"
	"runtime"
	"testing"
	"time"
)

// Azure/azure-sdk-for-go#28052: azcore's NewResponseError pretty-prints a nested JSON error
// body eagerly (json.Indent), so a 40 KB body with 20,000 nested arrays costs ~600 MB. The
// resguard budget cannot see this (its per-byte allowance is calibrated on tiny seeds), so
// this test pins the behaviour explicitly.

const (
	nestedErrDepth = 20000
	flatErrCeiling = 5 << 20   // a flat 40 KB error body must stay under 5 MB
	nestedErrFloor = 100 << 20 // the unfixed SDK allocates well above this (observed ~600 MB)
)

func errorBodyAlloc(t *testing.T, depth int) uint64 {
	t.Helper()
	body := bytes.Repeat([]byte("["), depth)
	body = append(body, []byte(`{"error":{"code":"SecretNotFound","message":"x"}}`)...)
	body = append(body, bytes.Repeat([]byte("]"), depth)...)
	if depth == 0 {
		// flat body of the same size: pad the message instead of nesting
		body = []byte(`{"error":{"code":"SecretNotFound","message":"` + string(bytes.Repeat([]byte("x"), 40000)) + `"}}`)
	}
	specs := decodeSpecs(encodeSeeds([]seedSpec{{status: 502, ctSel: ctJSON, body: body}}))
	fs, err := newFakeServer(specs)
	if err != nil {
		t.Fatalf("fake server: %v", err)
	}
	defer fs.Close()
	cl, err := newVaultClient(fs.url())
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	var m0, m1 runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m0)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_, _ = callGetSecret(cl, ctx)
	runtime.ReadMemStats(&m1)
	return m1.TotalAlloc - m0.TotalAlloc
}

// Green control: an error body of the same size without nesting stays cheap.
func TestAzcoreFlatErrorBodyIsCheap(t *testing.T) {
	if got := errorBodyAlloc(t, 0); got > flatErrCeiling {
		t.Fatalf("flat 40 KB error body allocated %d bytes, want <= %d", got, flatErrCeiling)
	}
}

// Documents the unfixed upstream behaviour. When this FAILS, azcore has been fixed:
// delete this test, keep TestAzcoreFlatErrorBodyIsCheap, and assert the nested case
// stays under flatErrCeiling instead.
func TestAzcoreNestedErrorBodyStillAmplifies(t *testing.T) {
	got := errorBodyAlloc(t, nestedErrDepth)
	if got < nestedErrFloor {
		t.Fatalf("nested error body allocated only %d bytes (< %d): azcore #28052 looks fixed; "+
			"flip this test into a no-amplification assertion", got, nestedErrFloor)
	}
}
