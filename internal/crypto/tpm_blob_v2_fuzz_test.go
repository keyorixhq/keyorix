package crypto

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// tpmBlobParseErrors is every error parseTPMBlob may return. Each is a fixed
// text, so no error can quote bytes of the blob.
var tpmBlobParseErrors = []error{errTPMBlobNotJSON, errTPMBlobUnknownFormat, errTPMBlobV2Malformed, errTPMBlobV2Mode}

func validV2Doc(tb testing.TB) []byte {
	tb.Helper()
	name := append([]byte{0x00, 0x0B}, bytes.Repeat([]byte{0x22}, 32)...)
	out, err := encodeTPMBlobV2(tpmSealedBlob{Public: []byte{0, 1, 2}, Private: []byte{3, 4, 5}, srkName: name},
		bytes.Repeat([]byte{0x5A}, KEKSize), time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC))
	if err != nil {
		tb.Fatal(err)
	}
	return out
}

// checkTPMBlobParse is the oracle for one parseTPMBlob call.
//   - every error is one of the fixed errors;
//   - a document without a format field is v1 and decodes exactly as the v1
//     reader (json into {public, private}) decodes it, with no SRK name and
//     no kek_id;
//   - an accepted v2 document has a non-empty public and private, a SHA-256
//     TPM name and a 16-byte kek_id, and re-encodes to a document that parses
//     to the same result.
func checkTPMBlobParse(data []byte) error {
	got, err := parseTPMBlob(data)
	if err != nil {
		for _, e := range tpmBlobParseErrors {
			if errors.Is(err, e) {
				return nil
			}
		}
		return errors.New("parseTPMBlob returned an error outside the fixed set")
	}
	if got.srkName == nil && got.kekID == nil {
		var v1 tpmSealedBlob
		if json.Unmarshal(data, &v1) != nil {
			return errors.New("accepted as v1 a document the v1 reader refuses")
		}
		if !bytes.Equal(v1.Public, got.Public) || !bytes.Equal(v1.Private, got.Private) {
			return errors.New("v1 document decoded differently from the v1 reader")
		}
		return nil
	}
	if len(got.Public) == 0 || len(got.Private) == 0 || len(got.srkName) != tpmSRKNameSHA256Size || len(got.kekID) != tpmKEKIDSize {
		return errors.New("accepted a v2 document with a missing or mis-sized field")
	}
	re, err := json.Marshal(tpmBlobV2{
		Format: tpmBlobFormatV2, Public: got.Public, Private: got.Private,
		Parent: tpmBlobParent{Hierarchy: tpmParentHierarchy, Template: tpmParentTemplate, Name: hex.EncodeToString(got.srkName)},
		Mode:   tpmSealModeNone, KEKID: hex.EncodeToString(got.kekID), SealedAt: "2026-12-16T00:00:00Z",
	})
	if err != nil {
		return err
	}
	again, err := parseTPMBlob(re)
	if err != nil || !bytes.Equal(again.Public, got.Public) || !bytes.Equal(again.Private, got.Private) ||
		!bytes.Equal(again.srkName, got.srkName) || !bytes.Equal(again.kekID, got.kekID) {
		return errors.New("re-encoded v2 document does not parse to the same blob")
	}
	return nil
}

// FuzzTPMBlobV2Parse (T8): parseTPMBlob over arbitrary bytes keeps the oracle
// above and never panics. It does not open a TPM; what the TPM does with an
// accepted blob is FuzzTPMSealedBlob's and FuzzTPMUnsealHostileResponse's part.
func FuzzTPMBlobV2Parse(f *testing.F) {
	v2 := validV2Doc(f)
	f.Add(v2)
	if v1, err := os.ReadFile(filepath.Join("testdata", "tpm-seal-v1-seed117.json")); err == nil {
		f.Add(v1)
	}
	f.Add([]byte(`{"format":null,"public":"AAA=","private":"AAA="}`))
	f.Add([]byte(`{"format":"keyorix-tpm-seal/v3"}`))
	f.Add(bytes.Replace(v2, []byte(`"none"`), []byte(`"signed-uki"`), 1))
	f.Add(append(append([]byte(nil), v2...), '{'))
	f.Add([]byte(`null`))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		if err := checkTPMBlobParse(data); err != nil {
			t.Fatalf("%v (input %q)", err, data)
		}
	})
}

// TestTPMBlobParse_FormatRules: a v2 document keeps its SRK name and kek_id;
// the same document without its format field is read as v1 (no pin); an
// unknown format, another mode and an unknown field are refused.
func TestTPMBlobParse_FormatRules(t *testing.T) {
	v2 := validV2Doc(t)
	got, err := parseTPMBlob(v2)
	if err != nil || got.kekID == nil || got.srkName == nil {
		t.Fatalf("v2 parse: %v", err)
	}
	stripped := bytes.Replace(v2, []byte(`"format":"keyorix-tpm-seal/v2",`), nil, 1)
	if bytes.Equal(stripped, v2) {
		t.Fatal("harness: format field not found")
	}
	if p, err := parseTPMBlob(stripped); err != nil || p.srkName != nil || p.kekID != nil {
		t.Fatalf("a document without a format field must be read as v1: %v", err)
	}
	for name, tc := range map[string]struct {
		data []byte
		want error
	}{
		"unknown format": {[]byte(`{"format":"x","public":"AAA=","private":"AAA="}`), errTPMBlobUnknownFormat},
		"other mode":     {bytes.Replace(v2, []byte(`"none"`), []byte(`"pcrlock"`), 1), errTPMBlobV2Mode},
		"extra field":    {bytes.Replace(v2, []byte(`{`), []byte(`{"pcr_policy":{},`), 1), errTPMBlobV2Malformed},
		"not json":       {[]byte(`{`), errTPMBlobNotJSON},
	} {
		if _, err := parseTPMBlob(tc.data); !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", name, err, tc.want)
		}
	}
}
