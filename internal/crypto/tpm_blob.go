// tpm_blob.go — on-disk formats of the TPM provider's sealed blob (ADR-117 D4,
// design-rd-tpm-seal §4).
//
// v1 is the original `{"public","private"}` document. It has no format field and
// is read for good, exactly as the v1 reader read it.
//
// v2 carries `"format": "keyorix-tpm-seal/v2"` and adds what v1 could not say:
// the seal mode, the storage-root-key (SRK) name the object was sealed under,
// a KEK check value (kek_id) and the seal time. This version writes and reads
// mode "none" only (no PCR policy). A v2 document is decoded strictly: an
// unknown field, a missing field, trailing data or another mode is refused, so
// a blob written by a later version with a policy is never half-read.
//
// A document whose format field is anything other than absent or the v2 value
// is refused. Every parse error is one of the fixed errors below and never
// quotes bytes of the blob.
package crypto

import (
	"bytes"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"time"
)

const (
	tpmBlobFormatV2 = "keyorix-tpm-seal/v2"
	// tpmSealModeNone: no PCR policy; the object is bound to the TPM only.
	tpmSealModeNone      = "none"
	tpmParentHierarchy   = "owner"
	tpmParentTemplate    = "tcg-ecc-p256-srk"
	tpmKEKIDSize         = 16
	tpmKEKIDSalt         = "keyorix/tpm/v2/kek-id"
	tpmSRKNameAlgSHA256  = 0x000B
	tpmSRKNameSHA256Size = 2 + sha256.Size
)

var (
	errTPMBlobNotJSON       = errors.New("corrupt sealed blob: not valid JSON")
	errTPMBlobUnknownFormat = errors.New("sealed blob has an unknown format (written by a newer version or another tool)")
	errTPMBlobV2Malformed   = errors.New("corrupt sealed blob: not a valid " + tpmBlobFormatV2 + " document")
	errTPMBlobV2Mode        = errors.New("sealed blob uses a seal mode this version does not support")
)

// tpmBlobV2 is the v2 document. pcr_policy and recovery (design §4) are not
// part of mode "none"; a document carrying them is refused as malformed.
type tpmBlobV2 struct {
	Format   string        `json:"format"`
	Public   []byte        `json:"public"`
	Private  []byte        `json:"private"`
	Parent   tpmBlobParent `json:"parent"`
	Mode     string        `json:"mode"`
	KEKID    string        `json:"kek_id"`
	SealedAt string        `json:"sealed_at"`
}

type tpmBlobParent struct {
	Hierarchy string `json:"hierarchy"`
	Template  string `json:"template"`
	Name      string `json:"name"`
}

// tpmKEKID is the KEK check value: HKDF-SHA256(KEK, salt "keyorix/tpm/v2/kek-id",
// info "")[:16]. It tells the sealed KEK apart from another one without
// revealing it.
func tpmKEKID(kek []byte) ([]byte, error) {
	return hkdf.Key(sha256.New, kek, []byte(tpmKEKIDSalt), "", tpmKEKIDSize)
}

// encodeTPMBlobV2 writes a mode-"none" v2 document for a blob returned by seal.
func encodeTPMBlobV2(blob tpmSealedBlob, kek []byte, sealedAt time.Time) ([]byte, error) {
	if len(blob.srkName) != tpmSRKNameSHA256Size {
		return nil, errors.New("tpm key provider: seal returned no storage root key name")
	}
	id, err := tpmKEKID(kek)
	if err != nil {
		return nil, err
	}
	return json.Marshal(tpmBlobV2{
		Format:   tpmBlobFormatV2,
		Public:   blob.Public,
		Private:  blob.Private,
		Parent:   tpmBlobParent{Hierarchy: tpmParentHierarchy, Template: tpmParentTemplate, Name: hex.EncodeToString(blob.srkName)},
		Mode:     tpmSealModeNone,
		KEKID:    hex.EncodeToString(id),
		SealedAt: sealedAt.UTC().Format(time.RFC3339),
	})
}

// parseTPMBlob reads a v1 or v2 document. For v1 the result has no SRK name and
// no kek_id. Errors are the fixed errTPMBlob* values.
func parseTPMBlob(data []byte) (tpmSealedBlob, error) {
	var probe struct {
		Format json.RawMessage `json:"format"`
	}
	if json.Unmarshal(data, &probe) != nil {
		return tpmSealedBlob{}, errTPMBlobNotJSON
	}
	if probe.Format == nil {
		// v1, decoded exactly as the v1 reader did.
		var v1 tpmSealedBlob
		if json.Unmarshal(data, &v1) != nil {
			return tpmSealedBlob{}, errTPMBlobNotJSON
		}
		return v1, nil
	}
	var format string
	if json.Unmarshal(probe.Format, &format) != nil || format != tpmBlobFormatV2 {
		return tpmSealedBlob{}, errTPMBlobUnknownFormat
	}
	return parseTPMBlobV2(data)
}

func parseTPMBlobV2(data []byte) (tpmSealedBlob, error) {
	var doc tpmBlobV2
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if dec.Decode(&doc) != nil {
		return tpmSealedBlob{}, errTPMBlobV2Malformed
	}
	if _, err := dec.Token(); err != io.EOF {
		return tpmSealedBlob{}, errTPMBlobV2Malformed
	}
	if doc.Mode != tpmSealModeNone {
		if doc.Mode == "" {
			return tpmSealedBlob{}, errTPMBlobV2Malformed
		}
		return tpmSealedBlob{}, errTPMBlobV2Mode
	}
	name, nerr := hex.DecodeString(doc.Parent.Name)
	id, ierr := hex.DecodeString(doc.KEKID)
	_, terr := time.Parse(time.RFC3339, doc.SealedAt)
	switch {
	case len(doc.Public) == 0, len(doc.Private) == 0,
		doc.Parent.Hierarchy != tpmParentHierarchy, doc.Parent.Template != tpmParentTemplate,
		nerr != nil, len(name) != tpmSRKNameSHA256Size,
		name[0] != tpmSRKNameAlgSHA256>>8, name[1] != tpmSRKNameAlgSHA256&0xff,
		ierr != nil, len(id) != tpmKEKIDSize,
		terr != nil:
		return tpmSealedBlob{}, errTPMBlobV2Malformed
	}
	return tpmSealedBlob{Public: doc.Public, Private: doc.Private, srkName: name, kekID: id}, nil
}

// kekIDMatches reports whether kek is the key the blob's kek_id was made from.
func kekIDMatches(kek, want []byte) bool {
	got, err := tpmKEKID(kek)
	return err == nil && subtle.ConstantTimeCompare(got, want) == 1
}
