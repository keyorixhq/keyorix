package crypto

import (
	"bytes"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"syscall"
	"testing"
	"time"

	"github.com/google/go-tpm-tools/simulator"
	"github.com/google/go-tpm/tpm2/transport"
)

// Sealed blob v2, mode "none" (ADR-117 D4, D7; design-rd-tpm-seal T6, T7).
// These tests drive KEK() and the blob file only, so they compile against the
// v1-only provider and fail there by behaviour.

// ccRecorder passes commands to a simulator and records each command code, so
// a test can tell whether the sealed object was ever sent to the TPM.
type ccRecorder struct {
	inner transport.TPM
	sim   *simulator.Simulator
	ccs   *[]uint32
}

func (r ccRecorder) Send(cmd []byte) ([]byte, error) {
	if len(cmd) >= 10 {
		*r.ccs = append(*r.ccs, binary.BigEndian.Uint32(cmd[6:10]))
	}
	return r.inner.Send(cmd)
}

func (r ccRecorder) Close() error { return r.sim.Close() }

func recordingOpener(t *testing.T, seed int64, ccs *[]uint32) func() (transport.TPMCloser, error) {
	t.Helper()
	return func() (transport.TPMCloser, error) {
		sim, err := simulator.GetWithFixedSeedInsecure(seed)
		if err != nil {
			return nil, err
		}
		return ccRecorder{inner: transport.FromReadWriter(sim), sim: sim, ccs: ccs}, nil
	}
}

func sentCC(ccs []uint32, cc uint32) bool {
	for _, c := range ccs {
		if c == cc {
			return true
		}
	}
	return false
}

// sealV2 runs a first seal on the simulator with the given seed and returns
// the KEK and the blob document as a generic map.
func sealV2(t *testing.T, dir string, seed int64) ([]byte, map[string]any) {
	t.Helper()
	kek, err := newTPMProvider(t, dir, seed).KEK()
	if err != nil {
		t.Fatalf("first seal: %v", err)
	}
	return kek, readBlobDoc(t, dir)
}

func readBlobDoc(t *testing.T, dir string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "kek.tpm"))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("blob is not a JSON object: %v", err)
	}
	return doc
}

func writeBlobDoc(t *testing.T, dir string, doc map[string]any) []byte {
	t.Helper()
	out, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "kek.tpm"), out, 0o600); err != nil {
		t.Fatal(err)
	}
	return out
}

func parentName(t *testing.T, doc map[string]any) []byte {
	t.Helper()
	parent, ok := doc["parent"].(map[string]any)
	if !ok {
		t.Fatalf("blob has no parent object: %v", reflect.ValueOf(doc).MapKeys())
	}
	s, _ := parent["name"].(string)
	name, err := hex.DecodeString(s)
	if err != nil || len(name) != 34 {
		t.Fatalf("parent.name is not a hex SHA-256 TPM name: %q", s)
	}
	return name
}

// TestTPMBlobV2_WrittenOnFirstSeal: a first seal writes a v2 document with
// mode "none", the SRK it was sealed under, a kek_id that is HKDF-SHA256 of
// the KEK, and the seal time; a restart unseals the same KEK from it.
func TestTPMBlobV2_WrittenOnFirstSeal(t *testing.T) {
	dir := t.TempDir()
	before := time.Now().UTC().Add(-time.Second)
	kek, doc := sealV2(t, dir, 61)

	if doc["format"] != "keyorix-tpm-seal/v2" {
		t.Fatalf("format = %v, want keyorix-tpm-seal/v2", doc["format"])
	}
	if doc["mode"] != "none" {
		t.Fatalf("mode = %v, want none", doc["mode"])
	}
	parent, _ := doc["parent"].(map[string]any)
	if parent["hierarchy"] != "owner" || parent["template"] != "tcg-ecc-p256-srk" {
		t.Fatalf("parent = %v", parent)
	}
	parentName(t, doc)
	wantID, err := hkdf.Key(sha256.New, kek, []byte("keyorix/tpm/v2/kek-id"), "", 16)
	if err != nil {
		t.Fatal(err)
	}
	if doc["kek_id"] != hex.EncodeToString(wantID) {
		t.Fatalf("kek_id = %v, want HKDF-SHA256(KEK)[:16] = %x", doc["kek_id"], wantID)
	}
	at, err := time.Parse(time.RFC3339, doc["sealed_at"].(string))
	if err != nil || at.Before(before) || at.After(time.Now().UTC().Add(time.Second)) {
		t.Fatalf("sealed_at = %v (%v)", doc["sealed_at"], err)
	}
	for _, k := range []string{"pcr_policy", "recovery"} {
		if _, ok := doc[k]; ok {
			t.Fatalf("mode none blob carries %q", k)
		}
	}

	again, err := newTPMProvider(t, dir, 61).KEK()
	if err != nil || !bytes.Equal(again, kek) {
		t.Fatalf("restart did not unseal the same KEK: %v", err)
	}
}

// TestTPMBoot_SRKNameMismatchRefuses (T6, ADR-117 D7): when the regenerated
// SRK's name differs from the one recorded at seal time, the provider refuses
// as not-this-tpm before the sealed object is loaded or unsealed. Two cases:
// the recorded name was changed (a swapped or impersonated parent looks like
// this to the provider), and the blob is opened on another TPM.
func TestTPMBoot_SRKNameMismatchRefuses(t *testing.T) {
	t.Run("recorded name differs", func(t *testing.T) {
		dir := t.TempDir()
		_, doc := sealV2(t, dir, 61)
		name := parentName(t, doc)
		name[len(name)-1] ^= 0x01
		doc["parent"].(map[string]any)["name"] = hex.EncodeToString(name)
		stored := writeBlobDoc(t, dir, doc)
		assertRefusedBeforeLoad(t, dir, 61, stored)
	})
	t.Run("other TPM", func(t *testing.T) {
		dir := t.TempDir()
		sealV2(t, dir, 61)
		stored, err := os.ReadFile(filepath.Join(dir, "kek.tpm"))
		if err != nil {
			t.Fatal(err)
		}
		assertRefusedBeforeLoad(t, dir, 62, stored)
	})
}

func assertRefusedBeforeLoad(t *testing.T, dir string, seed int64, stored []byte) {
	t.Helper()
	var ccs []uint32
	p := NewTPMKeyProvider("", dir, "kek.tpm")
	p.open = recordingOpener(t, seed, &ccs)
	p.SetHasDataProbe(noExistingData)
	kek, err := p.KEK()
	if err == nil || kek != nil {
		t.Fatalf("KEK() returned a key: err=%v", err)
	}
	if got := tpmClassOf(err); got != "not-this-tpm" {
		t.Fatalf("class = %q, want not-this-tpm; error: %v", got, err)
	}
	if sentCC(ccs, tpmCCLoad) || sentCC(ccs, tpmCCUnseal) {
		t.Fatalf("the sealed object was sent to the TPM before the SRK name was checked (commands %x)", ccs)
	}
	after, _ := os.ReadFile(filepath.Join(dir, "kek.tpm"))
	if !bytes.Equal(after, stored) {
		t.Fatal("the blob was rewritten")
	}
}

// TestTPMBlobV1_StillUnseals (T7, ADR-117 D4): a v1 blob written by the v1
// writer keeps unsealing, and reading it does not rewrite it as v2. The
// fixture testdata/tpm-seal-v1-seed117.json was written at origin/main
// 29ac7f609 by the v1 path (seal, then json.Marshal of {public, private}) on
// the reference simulator with fixed seed 117, sealing 32 bytes of 0x5A.
func TestTPMBlobV1_StillUnseals(t *testing.T) {
	fixture, err := os.ReadFile(filepath.Join("testdata", "tpm-seal-v1-seed117.json"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "kek.tpm"), fixture, 0o600); err != nil {
		t.Fatal(err)
	}
	kek, err := newTPMProvider(t, dir, 117).KEK()
	if err != nil {
		t.Fatalf("v1 blob no longer unseals: %v", err)
	}
	if !bytes.Equal(kek, bytes.Repeat([]byte{0x5A}, KEKSize)) {
		t.Fatal("v1 blob unsealed to another key")
	}
	after, _ := os.ReadFile(filepath.Join(dir, "kek.tpm"))
	if !bytes.Equal(after, fixture) {
		t.Fatal("reading a v1 blob rewrote it")
	}
}

// TestTPMBlobUnknownFormatRefused (T7): a document with a format value other
// than absent or v2, a v2 document in another mode, and a v2 document with a
// field this version does not know or without one it needs are all refused as
// blob-unreadable. The TPM is never opened and the file is not touched. Each
// case keeps a public/private pair that the v1 reader would unseal, so a
// reader that ignores the format would return a key.
func TestTPMBlobUnknownFormatRefused(t *testing.T) {
	src := t.TempDir()
	_, base := sealV2(t, src, 61)

	edit := func(f func(map[string]any)) map[string]any {
		raw, _ := json.Marshal(base)
		var doc map[string]any
		_ = json.Unmarshal(raw, &doc)
		f(doc)
		return doc
	}
	cases := map[string]map[string]any{
		"format v3":        edit(func(d map[string]any) { d["format"] = "keyorix-tpm-seal/v3" }),
		"format empty":     edit(func(d map[string]any) { d["format"] = "" }),
		"format null":      edit(func(d map[string]any) { d["format"] = nil }),
		"format number":    edit(func(d map[string]any) { d["format"] = 2 }),
		"mode signed-uki":  edit(func(d map[string]any) { d["mode"] = "signed-uki" }),
		"mode missing":     edit(func(d map[string]any) { delete(d, "mode") }),
		"pcr_policy field": edit(func(d map[string]any) { d["pcr_policy"] = map[string]any{"pcrs": []int{7}} }),
		"recovery field":   edit(func(d map[string]any) { d["recovery"] = map[string]any{"type": "code-v1"} }),
		"kek_id missing":   edit(func(d map[string]any) { delete(d, "kek_id") }),
		"kek_id short":     edit(func(d map[string]any) { d["kek_id"] = "00" }),
		"parent missing":   edit(func(d map[string]any) { delete(d, "parent") }),
		"sealed_at bad":    edit(func(d map[string]any) { d["sealed_at"] = "yesterday" }),
	}
	for name, doc := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			stored := writeBlobDoc(t, dir, doc)
			opens := 0
			p := NewTPMKeyProvider("", dir, "kek.tpm")
			p.open = osErrOpener(DefaultTPMDevice, syscall.ENOENT, &opens)
			p.SetHasDataProbe(noExistingData)
			kek, err := p.KEK()
			if err == nil || kek != nil {
				t.Fatalf("KEK() accepted the document: err=%v", err)
			}
			if got := tpmClassOf(err); got != "blob-unreadable" {
				t.Fatalf("class = %q, want blob-unreadable; error: %v", got, err)
			}
			if opens != 0 {
				t.Fatal("the TPM was opened for a document this version does not read")
			}
			after, _ := os.ReadFile(filepath.Join(dir, "kek.tpm"))
			if !bytes.Equal(after, stored) {
				t.Fatal("the blob was rewritten")
			}
		})
	}
	t.Run("trailing data", func(t *testing.T) {
		dir := t.TempDir()
		raw, _ := json.Marshal(base)
		stored := append(raw, []byte(` {"format":"x"}`)...)
		if err := os.WriteFile(filepath.Join(dir, "kek.tpm"), stored, 0o600); err != nil {
			t.Fatal(err)
		}
		kek, err := newTPMProvider(t, dir, 61).KEK()
		if err == nil || kek != nil || tpmClassOf(err) != "blob-unreadable" {
			t.Fatalf("trailing data accepted or misclassified: %v", err)
		}
	})
}

// TestTPMBlobV2_KEKIDMismatchRefuses: a kek_id that does not match the key the
// TPM unseals (the document's fields come from two seals) is refused as
// blob-unreadable and no key is returned.
func TestTPMBlobV2_KEKIDMismatchRefuses(t *testing.T) {
	dir := t.TempDir()
	_, doc := sealV2(t, dir, 61)
	doc["kek_id"] = hex.EncodeToString(bytes.Repeat([]byte{0x11}, 16))
	stored := writeBlobDoc(t, dir, doc)
	kek, err := newTPMProvider(t, dir, 61).KEK()
	if err == nil || kek != nil {
		t.Fatalf("KEK() returned a key whose kek_id does not match: err=%v", err)
	}
	if got := tpmClassOf(err); got != "blob-unreadable" {
		t.Fatalf("class = %q, want blob-unreadable; error: %v", got, err)
	}
	after, _ := os.ReadFile(filepath.Join(dir, "kek.tpm"))
	if !bytes.Equal(after, stored) {
		t.Fatal("the blob was rewritten")
	}
}

// TestTPMBlobV2_V1ReaderStillUnseals: in mode "none" a downgrade keeps working.
// The v1 reader (json into {public, private}, then unseal with no SRK check)
// unseals a v2 blob to the same KEK, so an older binary is not locked out of a
// blob this version wrote. This holds for mode "none" only; a policy mode will
// need its own downgrade rule (ADR-117 D21.4).
func TestTPMBlobV2_V1ReaderStillUnseals(t *testing.T) {
	dir := t.TempDir()
	kek, _ := sealV2(t, dir, 61)
	raw, err := os.ReadFile(filepath.Join(dir, "kek.tpm"))
	if err != nil {
		t.Fatal(err)
	}
	var v1 struct {
		Public  []byte `json:"public"`
		Private []byte `json:"private"`
	}
	if err := json.Unmarshal(raw, &v1); err != nil {
		t.Fatal(err)
	}
	p := NewTPMKeyProvider("", dir, "kek.tpm")
	p.open = simOpener(t, 61)
	got, err := p.unseal(tpmSealedBlob{Public: v1.Public, Private: v1.Private})
	if err != nil || !bytes.Equal(got, kek) {
		t.Fatalf("v1 reader could not unseal a mode-none v2 blob: %v", err)
	}
}
