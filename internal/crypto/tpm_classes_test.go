package crypto

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// Classified refusals of the TPM provider (ADR-117 D5, design-rd-tpm-seal T2,
// T3). Each failure class has its own class name, keeps the OS error or TPM
// response code that caused it, and carries no key or blob bytes.
//
// The tests read the class through a method (TPMClass) rather than a type, so
// they compile against a provider without classes and fail there by behaviour.

func tpmClassOf(err error) string {
	var c interface{ TPMClass() string }
	if errors.As(err, &c) {
		return c.TPMClass()
	}
	return ""
}

// osErrOpener fails like transport.OpenTPM does on a host without a usable
// device node.
func osErrOpener(device string, errno syscall.Errno, opens *int) func() (transport.TPMCloser, error) {
	return func() (transport.TPMCloser, error) {
		*opens++
		return nil, &fs.PathError{Op: "open", Path: device, Err: errno}
	}
}

// TestTPMBoot_DeviceMissing_Class: a device that is absent (ENOENT) or not
// openable by the service user (EACCES) is "tpm-unavailable" on both the
// unseal path (a blob exists) and the first-seal path, never "not the sealing
// TPM, or the sealed blob is corrupt". The OS error stays in the chain, no key
// is returned and the key directory is not touched.
func TestTPMBoot_DeviceMissing_Class(t *testing.T) {
	for _, errno := range []syscall.Errno{syscall.ENOENT, syscall.EACCES} {
		t.Run("unseal/"+errno.Error(), func(t *testing.T) {
			dir := t.TempDir()
			if _, err := newTPMProvider(t, dir, 31).KEK(); err != nil {
				t.Fatal(err)
			}
			blob, err := os.ReadFile(filepath.Join(dir, "kek.tpm"))
			if err != nil {
				t.Fatal(err)
			}
			opens := 0
			p := NewTPMKeyProvider("", dir, "kek.tpm")
			p.open = osErrOpener(DefaultTPMDevice, errno, &opens)
			kek, err := p.KEK()
			assertDeviceUnavailable(t, kek, err, errno)
			if opens != 1 {
				t.Fatalf("device opened %d times, want 1", opens)
			}
			after, rerr := os.ReadFile(filepath.Join(dir, "kek.tpm"))
			if rerr != nil || string(after) != string(blob) {
				t.Fatalf("the sealed blob changed after a device failure (read err %v)", rerr)
			}
		})
		t.Run("first-seal/"+errno.Error(), func(t *testing.T) {
			dir := t.TempDir()
			opens := 0
			p := NewTPMKeyProvider("", dir, "kek.tpm")
			p.open = osErrOpener(DefaultTPMDevice, errno, &opens)
			if s, ok := any(p).(interface{ SetHasDataProbe(func() (bool, error)) }); ok {
				s.SetHasDataProbe(func() (bool, error) { return false, nil })
			}
			kek, err := p.KEK()
			assertDeviceUnavailable(t, kek, err, errno)
			if ents, _ := os.ReadDir(dir); len(ents) != 0 {
				t.Fatalf("a failed first seal left %d file(s) in the key directory", len(ents))
			}
		})
	}
}

func assertDeviceUnavailable(t *testing.T, kek []byte, err error, errno syscall.Errno) {
	t.Helper()
	if err == nil || kek != nil {
		t.Fatalf("KEK() with no usable device returned key=%v err=%v", kek != nil, err)
	}
	if got := tpmClassOf(err); got != "tpm-unavailable" {
		t.Fatalf("class = %q, want tpm-unavailable; error: %v", got, err)
	}
	if !errors.Is(err, errno) {
		t.Fatalf("the OS error %v is not in the chain: %v", errno, err)
	}
	msg := err.Error()
	for _, wrong := range []string{"not the sealing TPM", "corrupt"} {
		if strings.Contains(msg, wrong) {
			t.Fatalf("a device failure is described as %q: %v", wrong, err)
		}
	}
	if !strings.Contains(msg, DefaultTPMDevice) {
		t.Fatalf("the message does not name the device %s: %v", DefaultTPMDevice, err)
	}
}

// TestTPMBoot_NotThisTPM_Class: a blob sealed by one TPM (simulator seed 1)
// presented to another (seed 2) is "not-this-tpm", with TPM_RC_INTEGRITY in
// the chain. The sealing TPM still unseals it. The blob is presented in the v1
// form, which carries no SRK name, so the refusal comes from the TPM's Load; a
// v2 blob is refused earlier by the SRK-name pin
// (TestTPMBoot_SRKNameMismatchRefuses).
func TestTPMBoot_NotThisTPM_Class(t *testing.T) {
	dir := t.TempDir()
	want, err := newTPMProvider(t, dir, 1).KEK()
	if err != nil {
		t.Fatal(err)
	}
	v1, err := json.Marshal(readSealedBlob(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "kek.tpm"), v1, 0o600); err != nil {
		t.Fatal(err)
	}
	kek, err := newTPMProvider(t, dir, 2).KEK()
	if err == nil || kek != nil {
		t.Fatalf("another TPM unsealed the blob: key=%v err=%v", kek != nil, err)
	}
	if got := tpmClassOf(err); got != "not-this-tpm" {
		t.Fatalf("class = %q, want not-this-tpm; error: %v", got, err)
	}
	if !errors.Is(err, tpm2.TPMRCIntegrity) {
		t.Fatalf("TPM_RC_INTEGRITY is not in the chain: %v", err)
	}
	if strings.Contains(err.Error(), "PCR") {
		t.Fatalf("the message suggests a PCR policy this provider does not enforce: %v", err)
	}
	got, err := newTPMProvider(t, dir, 1).KEK()
	if err != nil || string(got) != string(want) {
		t.Fatalf("the sealing TPM no longer unseals its blob: %v", err)
	}
}

// TestTPMBoot_BlobUnreadable_Class: a blob that is not JSON, or whose TPM
// structures do not decode, is "blob-unreadable"; the TPM is never opened, the
// file is never regenerated, and the decoder's text (which can quote input
// bytes) is not in the message.
func TestTPMBoot_BlobUnreadable_Class(t *testing.T) {
	for name, stored := range map[string][]byte{
		"not json":         []byte("Zq#not-a-sealed-blob"),
		"truncated json":   []byte(`{"public":"AAEC`),
		"public undecodes": []byte(`{"public":"bm90IGEgVFBNMkI=","private":"AAA="}`),
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "kek.tpm"), stored, 0o600); err != nil {
				t.Fatal(err)
			}
			opens := 0
			p := NewTPMKeyProvider("", dir, "kek.tpm")
			p.open = osErrOpener(DefaultTPMDevice, syscall.ENOENT, &opens)
			kek, err := p.KEK()
			if err == nil || kek != nil {
				t.Fatalf("KEK() accepted a corrupt blob: key=%v err=%v", kek != nil, err)
			}
			if got := tpmClassOf(err); got != "blob-unreadable" {
				t.Fatalf("class = %q, want blob-unreadable; error: %v", got, err)
			}
			if opens != 0 {
				t.Fatalf("the TPM was opened for a blob that does not decode")
			}
			for _, leak := range []string{"Zq#", "invalid character", "AAEC", "bm90"} {
				if strings.Contains(err.Error(), leak) {
					t.Fatalf("the message quotes blob content or decoder text %q: %v", leak, err)
				}
			}
			after, _ := os.ReadFile(filepath.Join(dir, "kek.tpm"))
			if string(after) != string(stored) {
				t.Fatal("a corrupt blob was rewritten")
			}
		})
	}
}

// TestTPMKeyProvider_NeverMintsWithoutNoDataProof (ADR-117 D5/D21.1, the
// provider half of T1): a missing blob is sealed fresh only when a has-data
// probe positively reports no existing key material. No probe, a probe that
// reports data, and a probe that fails all refuse as "blob-missing" before the
// TPM is opened, and write nothing.
func TestTPMKeyProvider_NeverMintsWithoutNoDataProof(t *testing.T) {
	probeErr := errors.New("stat dek.key: input/output error")
	for name, probe := range map[string]func() (bool, error){
		"no probe":     nil,
		"data exists":  func() (bool, error) { return true, nil },
		"probe failed": func() (bool, error) { return false, probeErr },
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			opens := 0
			p := NewTPMKeyProvider("", dir, "kek.tpm")
			inner := simOpener(t, 41)
			p.open = func() (transport.TPMCloser, error) { opens++; return inner() }
			if probe != nil {
				s, ok := any(p).(interface{ SetHasDataProbe(func() (bool, error)) })
				if !ok {
					t.Fatal("TPMKeyProvider has no has-data probe (SetHasDataProbe)")
				}
				s.SetHasDataProbe(probe)
			}
			kek, err := p.KEK()
			if err == nil || kek != nil {
				t.Fatalf("a KEK was generated without proof that no data exists: key=%v err=%v", kek != nil, err)
			}
			if got := tpmClassOf(err); got != "blob-missing" {
				t.Fatalf("class = %q, want blob-missing; error: %v", got, err)
			}
			if opens != 0 {
				t.Fatalf("the TPM was opened %d times before the refusal", opens)
			}
			if name == "probe failed" && !errors.Is(err, probeErr) {
				t.Fatalf("the probe's error is not in the chain: %v", err)
			}
			if ents, _ := os.ReadDir(dir); len(ents) != 0 {
				t.Fatalf("the refusal wrote %d file(s)", len(ents))
			}
		})
	}
}

// TestTPMErrors_CarryNoKeyOrBlobBytes: no classified refusal holds the KEK or
// the sealed blob's bytes in its text, in any of the encodings a log line
// would show them in.
func TestTPMErrors_CarryNoKeyOrBlobBytes(t *testing.T) {
	dir := t.TempDir()
	kek, err := newTPMProvider(t, dir, 51).KEK()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "kek.tpm"))
	if err != nil {
		t.Fatal(err)
	}
	blob := readSealedBlob(t, dir)

	var errs []error
	_, e := newTPMProvider(t, dir, 52).KEK() // not this TPM
	errs = append(errs, e)
	failing := newTPMProvider(t, dir, 51)
	failing.open = failAfterOpener(t, 51, 2) // Unseal command fails
	_, e = failing.KEK()
	errs = append(errs, e)
	tampered := tpmSealedBlob{Public: blob.Public, Private: append([]byte(nil), blob.Private...)}
	tampered.Private[len(tampered.Private)-1] ^= 0xFF
	_, e = newTPMProvider(t, dir, 51).unseal(tampered)
	errs = append(errs, e)

	needles := []string{}
	for _, b := range [][]byte{kek, blob.Public, blob.Private, raw} {
		for _, n := range []string{hex.EncodeToString(b), base64.StdEncoding.EncodeToString(b), string(b)} {
			if len(n) >= 16 {
				n = n[len(n)/2-8 : len(n)/2+8]
			}
			needles = append(needles, n)
		}
	}
	for i, e := range errs {
		if e == nil {
			t.Fatalf("case %d did not fail", i)
		}
		if tpmClassOf(e) == "" {
			t.Fatalf("case %d is not classified: %v", i, e)
		}
		for _, n := range needles {
			if strings.Contains(e.Error(), n) {
				t.Fatalf("case %d leaks key or blob bytes (%q): %v", i, n, e)
			}
		}
	}
}
