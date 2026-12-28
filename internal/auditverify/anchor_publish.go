// anchor_publish.go writes one export-checkpoint file into an anchor
// directory (ADR-127 §5.1): the server's publication of each checkpoint
// (internal/auditanchor) and `admin audit export-checkpoint` share the bytes
// (MarshalAnchorBundle), so `verify-audit --anchor` and `--anchor-dir` read
// both the same way. Nothing here overwrites, renames over or deletes an
// anchor file, and the directory is never created.
package auditverify

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/keyorixhq/keyorix/internal/auditverify/anchorbundle"
)

// MarshalAnchorBundle is the export-checkpoint file format
// (anchorbundle.MarshalAnchorBundle).
func MarshalAnchorBundle(b *ExternalAnchorBundle) ([]byte, error) {
	return anchorbundle.MarshalAnchorBundle(b)
}

// AnchorFileName is ADR-127 §5.1's name for b:
// anchor-<chained_events>-<head_id>-<first 12 hex of the signature>.json.
// Two checkpoints that certify the same count and head under different
// signatures (another key epoch, another seal list) get different names.
func AnchorFileName(b *ExternalAnchorBundle) (string, error) {
	sig := strings.ToLower(b.Signature)
	if len(sig) < 12 {
		return "", fmt.Errorf("checkpoint signature %q is too short to name an anchor file", b.Signature)
	}
	if _, err := hex.DecodeString(sig[:12]); err != nil {
		return "", fmt.Errorf("checkpoint signature is not hex, cannot name an anchor file: %w", err)
	}
	return fmt.Sprintf("anchor-%d-%d-%s.json", b.ChainedEvents, b.HeadID, sig[:12]), nil
}

// AnchorFilePublished reports whether dir holds a file named for b. It
// compares names only (ADR-127 A1.2 catch-up: publish when no file of that
// name exists).
func AnchorFilePublished(dir string, b *ExternalAnchorBundle) (bool, error) {
	name, err := AnchorFileName(b)
	if err != nil {
		return false, err
	}
	_, err = os.Lstat(filepath.Join(dir, name))
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	default:
		return false, err
	}
}

// PublishAnchorFile writes b into dir as AnchorFileName(b), mode 0600. The
// bytes go to a temporary file in dir first (not *.json, so readers ignore
// it), are synced, then hard-linked to the final name: the link is the
// exclusive create (it fails when the name exists, like O_EXCL), and a crash
// never leaves a torn file under an anchor name. Then the directory is
// synced. An existing file with identical bytes is success (a retry, or
// another replica published the same checkpoint); one with other bytes is an
// error and is left as it is.
func PublishAnchorFile(dir string, b *ExternalAnchorBundle) (string, error) {
	name, err := AnchorFileName(b)
	if err != nil {
		return "", err
	}
	data, err := MarshalAnchorBundle(b)
	if err != nil {
		return "", fmt.Errorf("encode anchor: %w", err)
	}
	path := filepath.Join(dir, name)
	if done, err := sameAnchorFile(path, data); done || err != nil {
		return path, err
	}
	tmp, err := os.CreateTemp(dir, ".anchor-*.tmp") // 0600
	if err != nil {
		return path, err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) //nolint:errcheck // the link below holds the data; the temp name is never an anchor
	if _, err := tmp.Write(data); err != nil {
		tmp.Close() //nolint:errcheck,gosec
		return path, err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close() //nolint:errcheck,gosec
		return path, err
	}
	if err := tmp.Close(); err != nil {
		return path, err
	}
	if err := os.Link(tmpName, path); err != nil {
		if errors.Is(err, fs.ErrExist) {
			if done, serr := sameAnchorFile(path, data); done || serr != nil {
				return path, serr
			}
		}
		return path, err
	}
	return path, syncDir(dir)
}

// sameAnchorFile reports done=true when path already holds exactly data, and
// an error when it holds anything else (or is not a regular file).
func sameAnchorFile(path string, data []byte) (done bool, err error) {
	fi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > MaxAnchorFileBytes {
		return false, fmt.Errorf("%s exists and is not this checkpoint's anchor file (left as it is)", path)
	}
	// Non-blocking open + fstat on the same descriptor: a FIFO swapped in after
	// the Lstat above is refused instead of hanging open(2).
	got, err := readRegularFile("anchor file", path, MaxAnchorFileBytes+1)
	if err != nil {
		return false, err
	}
	if !bytes.Equal(got, data) {
		return false, fmt.Errorf("%s exists with other content than this checkpoint's anchor (left as it is)", path)
	}
	return true, nil
}

// syncDir makes the new directory entry durable. Windows cannot open a
// directory for syncing; NTFS journals the entry itself.
func syncDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := os.Open(dir) // #nosec G304 -- the configured anchor directory
	if err != nil {
		return err
	}
	defer d.Close() //nolint:errcheck
	return d.Sync()
}
