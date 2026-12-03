package anchorbundle

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/fuzzutil"
)

// FuzzParseExternalAnchorBundle fuzzes ParseExternalAnchorBundle against
// arbitrary bytes as the `--anchor` bundle JSON (design §3) -- the one
// externally-supplied artifact this package parses that a fuzzer can
// meaningfully mutate as raw bytes, distinct from the SQLite DB file already
// covered by FuzzAuditChainRowDecode in rowdecode_fuzz_test.go. Oracle,
// re-derived independently from ParseExternalAnchorBundle's own doc comment
// (anchor_bundle.go):
//
//  1. Never panics on any byte input, valid JSON or not.
//  2. Returns a non-nil error whenever the input is not valid JSON, OR when
//     it IS valid JSON but head_hash or signature is empty/missing -- the
//     function's own two explicit checks.
//  3. Whenever it returns a non-nil error, the returned bundle is always
//     nil -- buildVerifyAuditOptions (server/admin/audit_verify.go)
//     dereferences the bundle unconditionally on a nil error, so this
//     pairing must hold for every input.
//  4. On success, the returned bundle's HeadHash and Signature are never
//     empty.
func FuzzParseExternalAnchorBundle(f *testing.F) {
	seeds := [][]byte{
		[]byte(`{"chained_events":10,"head_id":5,"head_hash":"abc123","key_version":"v1","signature":"sig123"}`),
		[]byte(`{}`),
		[]byte(`{"head_hash":"","signature":"sig"}`),
		[]byte(`{"head_hash":"abc","signature":""}`),
		[]byte(`null`),
		[]byte(``),
		[]byte(`not json at all`),
		[]byte(`{"head_hash":"abc","signature":"sig","anchor_token":"not-base64!!"}`),
		[]byte(`{"head_id":-1}`),
		[]byte(`[]`),
		[]byte(`{"head_hash":123,"signature":"sig"}`), // wrong JSON type for a string field
		[]byte(`{"head_hash":"h","signature":"s","key_version":"v9","head_id":77,"chained_events":3}`),
		[]byte(`{"head_hash":"h","signature":"s","anchor_token":"AAEC","anchor_provider":"rfc3161"}`),
		[]byte(`{"HEAD_HASH":"h","Signature":"s"}`),                                                        // member names are matched case-insensitively
		[]byte(`{"head_hash":"h","signature":"s","head_id":4294967297,"chained_events":9007199254740993}`), // above 32 and 53 bits
		[]byte(`{"head_hash":"h"}`),
		[]byte(`{"signature":"s"}`),
		[]byte(` {"head_hash":"h","signature":"s"} trailing`),
		[]byte(`{"head_hash":"h","signature":"s","head_id":18446744073709551616}`),
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		var bundle *ExternalAnchorBundle
		var err error
		fuzzutil.Guard(t.Fatalf, "ParseExternalAnchorBundle", func() {
			bundle, err = ParseExternalAnchorBundle(data)
		})

		// Reference reading of the same bytes: an object whose head_hash and signature
		// are non-empty strings is a valid bundle and must parse, with those values.
		var ref struct {
			HeadHash   *string `json:"head_hash"`
			Signature  *string `json:"signature"`
			KeyVersion *string `json:"key_version"`
			HeadID     *uint64 `json:"head_id"`
			// the other documented members, typed as documented, so a wrong type
			// in any of them is a legitimate refusal rather than a bundle to accept
			ChainedEvents  *int64  `json:"chained_events"`
			AnchorToken    *[]byte `json:"anchor_token"`
			AnchorProvider *string `json:"anchor_provider"`
		}
		refOK := json.Unmarshal(data, &ref) == nil && ref.HeadHash != nil && *ref.HeadHash != "" && ref.Signature != nil && *ref.Signature != ""
		if refOK && err != nil && !hasDuplicateKeyFold(data) {
			t.Fatalf("ParseExternalAnchorBundle(%q) rejected a bundle with head_hash and signature: %v", data, err)
		}
		if refOK && err == nil && bundle != nil && !hasDuplicateKeyFold(data) {
			if bundle.HeadHash != *ref.HeadHash || bundle.Signature != *ref.Signature {
				t.Fatalf("ParseExternalAnchorBundle(%q) read head_hash=%q signature=%q, reference %q %q", data, bundle.HeadHash, bundle.Signature, *ref.HeadHash, *ref.Signature)
			}
			if ref.KeyVersion != nil && bundle.KeyVersion != *ref.KeyVersion {
				t.Fatalf("ParseExternalAnchorBundle(%q) read key_version=%q, reference %q", data, bundle.KeyVersion, *ref.KeyVersion)
			}
			if ref.HeadID != nil && bundle.HeadID != *ref.HeadID {
				t.Fatalf("ParseExternalAnchorBundle(%q) read head_id=%d, reference %d", data, bundle.HeadID, *ref.HeadID)
			}
		}
		if err != nil {
			if bundle != nil {
				t.Fatalf("ParseExternalAnchorBundle(%q) returned an error (%v) but a non-nil bundle: %+v", data, err, bundle)
			}
			return
		}
		if bundle == nil {
			t.Fatalf("ParseExternalAnchorBundle(%q) returned nil error and nil bundle", data)
		}
		if bundle.HeadHash == "" {
			t.Fatalf("ParseExternalAnchorBundle(%q) succeeded with an empty HeadHash", data)
		}
		if bundle.Signature == "" {
			t.Fatalf("ParseExternalAnchorBundle(%q) succeeded with an empty Signature", data)
		}
	})
}

// hasDuplicateKeyFold reports whether the top-level object repeats a member name
// (case-folded, as encoding/json matches field names): the last-wins reading is then
// the decoder's, and the reference decode above is the same decoder, so skip.
func hasDuplicateKeyFold(data []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if d, ok := tok.(json.Delim); err != nil || !ok || d != '{' {
		return false
	}
	seen := map[string]bool{}
	for dec.More() {
		k, err := dec.Token()
		if err != nil {
			return false
		}
		ks, _ := k.(string)
		ks = strings.ToLower(ks)
		if seen[ks] {
			return true
		}
		seen[ks] = true
		var skip json.RawMessage
		if dec.Decode(&skip) != nil {
			return false
		}
	}
	return false
}
