// recovery_key_encrypt.go — optional age-encrypted output for
// `admin recovery-key rotate --recipient ...` (F8). Uses filippo.io/age
// (BSD-3-Clause, pure Go, works air-gapped, no GPG dependency -- license
// verified against this repo's dependency allowlist, see
// .github/workflows/ci.yml's `licenses` job and the PR description for
// this change) so the printed key can be delivered pre-encrypted even to
// an operator with no GPG installed.
package admin

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"

	"filippo.io/age"
	"filippo.io/age/agessh"
	"filippo.io/age/armor"
	"golang.org/x/crypto/ssh"

	"github.com/keyorixhq/keyorix/internal/secretenv"
)

// parseRecoveryKeyRecipient accepts either a raw age recipient string
// ("age1...") or a path to a file containing a single ssh-ed25519 PUBLIC
// key (the "ssh-ed25519 AAAA... comment" line `ssh-keygen` produces) and
// returns the corresponding age.Recipient. Only ssh-ed25519 is supported --
// other SSH key types (agessh itself also supports ssh-rsa) are refused
// explicitly rather than silently accepted, keeping the supported input
// shape narrow and exactly what's documented.
func parseRecoveryKeyRecipient(spec string) (age.Recipient, error) {
	// Hybrid ML-KEM-768 + X25519 recipients ("age1pq1...") also start with
	// "age1", so they must be matched before the classical X25519 branch.
	if strings.HasPrefix(spec, "age1pq1") {
		r, err := age.ParseHybridRecipient(spec)
		if err != nil {
			return nil, fmt.Errorf("invalid hybrid age recipient (age1pq1...): %w", err)
		}
		return r, nil
	}
	if strings.HasPrefix(spec, "age1") {
		r, err := age.ParseX25519Recipient(spec)
		if err != nil {
			return nil, fmt.Errorf("invalid age recipient %q: %w", spec, err)
		}
		return r, nil
	}
	data, err := secretenv.ReadRegularFile("recipient public key file", spec) // operator-supplied path; a FIFO is refused, not waited on
	if err != nil {
		return nil, fmt.Errorf("read recipient public key file %q: %w", spec, err)
	}
	pk, _, _, _, err := ssh.ParseAuthorizedKey(bytes.TrimSpace(data))
	if err != nil {
		return nil, fmt.Errorf("parse %q as an SSH public key: %w", spec, err)
	}
	if pk.Type() != ssh.KeyAlgoED25519 {
		return nil, fmt.Errorf("recipient key in %q is %q, not ssh-ed25519 (only ssh-ed25519 is supported)", spec, pk.Type())
	}
	r, err := agessh.NewEd25519Recipient(pk)
	if err != nil {
		return nil, fmt.Errorf("build age recipient from %q: %w", spec, err)
	}
	return r, nil
}

// warnIfClassicalRecoveryKeyRecipient writes a one-time warning to w when
// recipient is not a hybrid (post-quantum) age recipient. It warns rather
// than refuses: classical recipients stay supported. The text names no
// recipient or key material.
func warnIfClassicalRecoveryKeyRecipient(w io.Writer, recipient age.Recipient) {
	if _, ok := recipient.(*age.HybridRecipient); ok {
		return
	}
	_, _ = fmt.Fprintln(w, "WARNING: this --recipient is a classical (X25519 / ssh-ed25519) key, which is not quantum-resistant: "+
		"an age-encrypted recovery key harvested today can be opened by a future quantum attacker. "+
		"Prefer a hybrid post-quantum recipient (age1pq1..., from `age-keygen -pq`).")
}

// encryptRecoveryKeyForRecipient ASCII-armors rawKey encrypted to recipient
// -- armored (not binary), so the output is always safe to print to a
// terminal or paste into a text file, matching age's own `-a`/`--armor` CLI
// convention. Decrypt with: age -d -i <identity file> <output>. rawKey is []byte
// in the command (so the caller can wipe it) and a string in tests.
func encryptRecoveryKeyForRecipient[K string | []byte](rawKey K, recipient age.Recipient) ([]byte, error) {
	var buf bytes.Buffer
	aw := armor.NewWriter(&buf)
	w, err := age.Encrypt(aw, recipient)
	if err != nil {
		return nil, fmt.Errorf("age encrypt: %w", err)
	}
	if _, err := w.Write([]byte(rawKey)); err != nil {
		return nil, fmt.Errorf("age encrypt write: %w", err)
	}
	if err := w.Close(); err != nil {
		return nil, fmt.Errorf("age encrypt close: %w", err)
	}
	if err := aw.Close(); err != nil {
		return nil, fmt.Errorf("age armor close: %w", err)
	}
	return buf.Bytes(), nil
}

// reserveRecoveryKeyOutputFile O_EXCL-creates path (mode 0600), refusing to
// overwrite an existing file, and returns the open handle for
// finishRecoveryKeyOutputFile to write the encrypted key into once it's
// ready. Split into reserve/finish (rather than one open+write+close call)
// so the CALLER can reserve --output BEFORE rotating the key: an --output
// failure (the path already exists, or its parent directory isn't writable)
// must be caught before any state changes, exactly like a bad --recipient --
// not discovered only after the OLD key has already been invalidated (F8
// coordinator follow-up). O_EXCL-creating now, rather than a separate
// exists-check followed by a later open, also closes the TOCTOU gap a
// two-step check-then-open would leave. O_NOFOLLOW adds nothing to O_EXCL
// (which already refuses any existing name, a symlink included) except saying
// so at the call.
func reserveRecoveryKeyOutputFile(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600) // #nosec G304 -- operator-supplied output path
	if err != nil {
		if os.IsExist(err) {
			return nil, fmt.Errorf("output file %q already exists -- refusing to overwrite", path)
		}
		return nil, fmt.Errorf("create output file %q: %w", path, err)
	}
	return f, nil
}

// finishRecoveryKeyOutputFile writes data into f (opened by
// reserveRecoveryKeyOutputFile), syncs it and closes it: the caller stores the
// key only after this returned nil.
func finishRecoveryKeyOutputFile(f *os.File, path string, data []byte) error {
	if _, err := writeRecoveryKeyFile(f, data); err != nil {
		_ = f.Close()
		return fmt.Errorf("write output file %q: %w", path, err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("sync output file %q: %w", path, err)
	}
	return f.Close()
}
