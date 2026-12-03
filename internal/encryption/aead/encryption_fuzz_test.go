package aead

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/keyorixhq/keyorix/internal/fuzzutil"
)

// fuzzTestAAD is a fixed, arbitrary AAD value for these two robustness targets — they
// exercise Decrypt/DecryptChunked's tolerance of malformed blobs under SOME non-empty
// AAD, not the specific SecretAAD construction (that's FuzzAEADContextBinding's job,
// in aead_context_binding_fuzz_test.go, which does call the real ports.SecretAAD). A
// local literal avoids pulling internal/core/ports — and its net/http/licenseverify
// imports — into this leaf package's fuzz binary for a seed value that doesn't need to
// be byte-identical to production's format.
var fuzzTestAAD = []byte("keyorix:v2:1:2:3")

// FuzzDecrypt feeds arbitrary JSON-encoded EncryptedData blobs into Decrypt and
// DecryptWithAAD. Neither must ever panic — returning an error for any corrupt,
// truncated, or tampered input is the only acceptable outcome.
func FuzzDecrypt(f *testing.F) {
	// Fixed KEK: deterministic across all runs so the corpus is reproducible.
	kek := make([]byte, 32)
	for i := range kek {
		kek[i] = byte(i + 1)
	}
	svc, err := NewEncryptionService(kek)
	if err != nil {
		f.Fatal(err)
	}

	// Seed 1: a real encrypted blob — gives the mutator a valid JSON shape to work from.
	enc, err := svc.Encrypt([]byte("hello fuzz"), "v1")
	if err != nil {
		f.Fatal(err)
	}
	seed, err := json.Marshal(enc)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(seed)

	// Seed 2: a real AAD-bound blob.
	encAAD, err := svc.EncryptWithAAD([]byte("hello aad fuzz"), "v1", fuzzTestAAD)
	if err != nil {
		f.Fatal(err)
	}
	seedAAD, err := json.Marshal(encAAD)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(seedAAD)

	// Seed 3: structurally valid JSON but wrong-length nonce (exercises the nonce-length guard).
	f.Add([]byte(`{"data":"AAEC","metadata":{"algorithm":"AES-256-GCM","key_version":"v1","encrypted_at":"2026-01-01T00:00:00Z","nonce":"AAAA"}}`))
	f.Add([]byte("{}"))
	f.Add([]byte(""))

	f.Fuzz(func(t *testing.T, data []byte) {
		fuzzutil.Guard(t.Fatalf, "Decrypt", func() {
			ed, err := DeserializeEncryptedData(data)
			if err != nil {
				return // invalid JSON — expected
			}
			_, _ = svc.Decrypt(ed)
			_, _ = svc.DecryptWithAAD(ed, fuzzTestAAD)
			_, _ = svc.DecryptWithAAD(ed, nil)
		})
	})
}

// FuzzDecryptChunked feeds arbitrary JSON-encoded []*EncryptedData arrays into
// DecryptChunked. Reorder, splice, truncation, and corrupt-nonce inputs must all
// return errors, never panics.
func FuzzDecryptChunked(f *testing.F) {
	kek := make([]byte, 32)
	for i := range kek {
		kek[i] = byte(i + 1)
	}
	svc, err := NewEncryptionService(kek)
	if err != nil {
		f.Fatal(err)
	}

	// Seed: a real two-chunk encryption.
	chunks, err := svc.EncryptChunked([]byte("hello chunked fuzz world"), 12, "v1")
	if err != nil {
		f.Fatal(err)
	}
	seed, err := json.Marshal(chunks)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(seed)
	f.Add([]byte("[]"))
	f.Add([]byte("[{}]"))
	f.Add([]byte("[{},{}]"))
	// Chunk-set shape faults that must be refused before any index or allocation
	// is derived from them: index out of range, negative, duplicated, a stream or
	// total that disagrees inside one set, a negative total.
	f.Add([]byte(`[{"metadata":{"total_chunks":1,"chunk_index":5}}]`))
	f.Add([]byte(`[{"metadata":{"total_chunks":1,"chunk_index":-1}}]`))
	f.Add([]byte(`[{"metadata":{"total_chunks":2,"chunk_index":0}},{"metadata":{"total_chunks":2,"chunk_index":0}}]`))
	f.Add([]byte(`[{"metadata":{"total_chunks":2,"chunk_index":0,"chunk_stream_id":"a"}},{"metadata":{"total_chunks":2,"chunk_index":1,"chunk_stream_id":"b"}}]`))
	f.Add([]byte(`[{"metadata":{"total_chunks":2,"chunk_index":0}},{"metadata":{"total_chunks":3,"chunk_index":1}}]`))
	f.Add([]byte(`[{"metadata":{"total_chunks":-1}}]`))

	f.Fuzz(func(t *testing.T, data []byte) {
		fuzzutil.Guard(t.Fatalf, "DecryptChunked", func() {
			var chunks []*EncryptedData
			if err := json.Unmarshal(data, &chunks); err != nil {
				return
			}
			_, _ = svc.DecryptChunked(chunks)
		})
	})
}

// FuzzDecryptChunkedMutation takes a genuine chunked ciphertext and applies one
// tamper chosen by the input, then asserts the tampered set never decrypts to
// anything other than the original plaintext: success with different bytes is a
// silent reorder, truncation or splice. The untampered set must round-trip, and a
// wiped service must refuse to decrypt at all.
func FuzzDecryptChunkedMutation(f *testing.F) {
	kek := make([]byte, 32)
	for i := range kek {
		kek[i] = byte(i + 7)
	}
	svc, err := NewEncryptionService(kek)
	if err != nil {
		f.Fatal(err)
	}
	f.Add([]byte("0123456789abcdefghijklmnopqrstuvwxyz"), uint8(4), uint8(0), uint8(0), uint8(1))
	f.Add([]byte("0123456789abcdefghijklmnopqrstuvwxyz"), uint8(4), uint8(1), uint8(0), uint8(1)) // swap chunk indexes
	f.Add([]byte("0123456789abcdefghijklmnopqrstuvwxyz"), uint8(4), uint8(2), uint8(0), uint8(2)) // duplicate a chunk over another
	f.Add([]byte("0123456789abcdefghijklmnopqrstuvwxyz"), uint8(4), uint8(3), uint8(0), uint8(0)) // truncate and fix up the total
	f.Add([]byte("0123456789abcdefghijklmnopqrstuvwxyz"), uint8(4), uint8(4), uint8(1), uint8(0)) // splice from another stream
	f.Add([]byte("0123456789abcdefghijklmnopqrstuvwxyz"), uint8(4), uint8(5), uint8(0), uint8(0)) // wiped service

	f.Fuzz(func(t *testing.T, plain []byte, chunkSize, op, i, j uint8) {
		if len(plain) == 0 || len(plain) > 4096 {
			return
		}
		fuzzutil.Guard(t.Fatalf, "DecryptChunkedMutation", func() {
			orig, err := svc.EncryptChunked(plain, int(chunkSize%32)+1, "v1")
			if err != nil || len(orig) == 0 {
				return
			}
			clone := func(src []*EncryptedData) []*EncryptedData {
				raw, _ := json.Marshal(src)
				var out []*EncryptedData
				_ = json.Unmarshal(raw, &out)
				return out
			}
			set := clone(orig)
			n := len(set)
			a, b := int(i)%n, int(j)%n
			switch op % 6 {
			case 0: // untampered
				out, derr := svc.DecryptChunked(set)
				if derr != nil || !bytes.Equal(out, plain) {
					t.Fatalf("an untampered chunk set did not round-trip: err=%v", derr)
				}
				return
			case 1: // swap the indexes of two chunks
				if a == b {
					return
				}
				set[a].Metadata.ChunkIndex, set[b].Metadata.ChunkIndex = set[b].Metadata.ChunkIndex, set[a].Metadata.ChunkIndex
			case 2: // one chunk replaces another
				if a == b {
					return
				}
				set[b] = clone([]*EncryptedData{set[a]})[0]
				set[b].Metadata.ChunkIndex = orig[b].Metadata.ChunkIndex
			case 3: // truncate and fix up the advertised total
				if n < 2 {
					return
				}
				set = set[:n-1]
				for _, c := range set {
					c.Metadata.TotalChunks = n - 1
				}
			case 4: // splice a chunk of the same position from another stream
				other, oerr := svc.EncryptChunked(plain, int(chunkSize%32)+1, "v1")
				if oerr != nil || len(other) != n {
					return
				}
				set[a] = other[a]
			case 5: // wiped service
				w, werr := NewEncryptionService(kek)
				if werr != nil {
					return
				}
				w.WipeDEK()
				if _, derr := w.DecryptChunked(clone(orig)); derr == nil {
					t.Fatalf("a wiped service decrypted a chunk set")
				}
				ed, eerr := svc.Encrypt(plain, "v1")
				if eerr != nil {
					return
				}
				if _, derr := w.Decrypt(ed); derr == nil {
					t.Fatalf("a wiped service decrypted a value")
				}
				return
			}
			if out, derr := svc.DecryptChunked(set); derr == nil && !bytes.Equal(out, plain) {
				t.Fatalf("op %d: a tampered chunk set decrypted to different bytes (%d vs %d bytes)", op%6, len(out), len(plain))
			}
		})
	})
}
