// anchor_dir.go reads a directory of export-checkpoint files, the witness
// ADR-127 §5.2 and ADR-129 §5.1 put outside the database: every `*.json`
// entry is read and parsed as an ExternalAnchorBundle. It only reads: no
// file in the directory is ever created, renamed or removed (ADR-129
// requirement 4). Authentication is the caller's (AuthenticateAnchor here,
// or internal/core's own signature check for accept-loss), because it needs
// the seal list of the database being checked.
package auditverify

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// MaxAnchorFileBytes bounds one anchor file. export-checkpoint writes well
// under 1 KiB without an RFC 3161 token and a few KiB with one; anything
// larger is not an anchor and is not read into memory.
const MaxAnchorFileBytes = 256 << 10

// AnchorDirFile is one `*.json` entry of an anchor directory. Bundle is nil
// when Problem says why the entry is not an anchor (not a regular file, too
// large, does not parse); such an entry is reported, never trusted.
type AnchorDirFile struct {
	Path    string
	SHA256  string
	Bundle  *ExternalAnchorBundle
	Problem string
}

// AnchorDir is what ReadAnchorDir found: the `*.json` entries in name order
// and how many other entries it ignored.
type AnchorDir struct {
	Path    string
	Files   []AnchorDirFile
	Ignored int
}

// ReadAnchorDir reads every `*.json` entry of dir. A directory that is
// missing, not a directory or unreadable is an error naming the path, as is
// an anchor file that exists but cannot be read (fail closed: an unreadable
// newest anchor must not lower the reference silently). An entry that is not
// a regular file, is larger than MaxAnchorFileBytes or does not parse is
// returned with its Problem.
func ReadAnchorDir(dir string) (*AnchorDir, error) {
	return ReadAnchorDirContext(context.Background(), dir)
}

// ReadAnchorDirContext is ReadAnchorDir that stops between entries once ctx
// is done, with an error (never a partial list: a read cut short must not
// drop the newest anchor silently). A single blocked system call is not
// interrupted; the server bounds the read from outside
// (internal/core AuditAnchorIOTimeout).
func ReadAnchorDirContext(ctx context.Context, dir string) (*AnchorDir, error) {
	return ReadAnchorDirProgress(ctx, dir, nil)
}

// ReadAnchorDirProgress is ReadAnchorDirContext that calls progress (when not
// nil) after the listing and after each entry, so a caller can tell a large
// directory that is still being read from a call blocked on a hung mount.
func ReadAnchorDirProgress(ctx context.Context, dir string, progress func()) (*AnchorDir, error) {
	if progress == nil {
		progress = func() {}
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("anchor directory %s was not read: %w", dir, err)
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("anchor directory %s cannot be read: %w", dir, unwrapPathError(err))
	}
	progress()
	out := &AnchorDir{Path: dir}
	for _, ent := range ents {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("anchor directory %s: the read stopped before %s: %w", dir, ent.Name(), err)
		}
		if !strings.HasSuffix(ent.Name(), ".json") {
			out.Ignored++
			continue
		}
		f, err := readAnchorFile(filepath.Join(dir, ent.Name()))
		if err != nil {
			return nil, err
		}
		out.Files = append(out.Files, f)
		progress()
	}
	return out, nil
}

func readAnchorFile(path string) (AnchorDirFile, error) {
	f := AnchorDirFile{Path: path}
	fi, err := os.Stat(path)
	if err != nil {
		return f, fmt.Errorf("anchor file %s cannot be read: %w", path, unwrapPathError(err))
	}
	switch {
	case !fi.Mode().IsRegular():
		f.Problem = "not a regular file"
		return f, nil
	case fi.Size() > MaxAnchorFileBytes:
		f.Problem = fmt.Sprintf("larger than %d bytes, not an anchor", MaxAnchorFileBytes)
		return f, nil
	}
	data, err := readRegularFile("anchor file", path, MaxAnchorFileBytes+1)
	_, notRegular := errors.AsType[*notRegularError](err)
	switch {
	case notRegular:
		f.Problem = "not a regular file"
		return f, nil
	case err != nil:
		return f, fmt.Errorf("anchor file %s cannot be read: %w", path, unwrapPathError(err))
	case len(data) > MaxAnchorFileBytes:
		f.Problem = fmt.Sprintf("larger than %d bytes, not an anchor", MaxAnchorFileBytes)
		return f, nil
	}
	sum := sha256.Sum256(data)
	f.SHA256 = hex.EncodeToString(sum[:])
	b, err := ParseExternalAnchorBundle(data)
	if err != nil {
		f.Problem = "does not parse as an export-checkpoint file"
		return f, nil
	}
	f.Bundle = b
	return f, nil
}

func unwrapPathError(err error) error {
	if pe, ok := errors.AsType[*os.PathError](err); ok {
		return pe.Err
	}
	return err
}

// AnchorBinding is a seal list an anchor may have been exported under: the
// number of accepted losses and the newest seal record's digest (0 and ""
// before any).
type AnchorBinding struct {
	Seals  int
	Digest string
}

// AnchorBindings is every seal list a checkpoint of a trail with seal
// records recs may have been exported under, oldest first: none, the first
// record, ..., all of them. Index k is the binding of the first k records,
// so the binding index AuthenticateAnchor returns is the anchor's seal count.
func AnchorBindings(recs []*Seal) []AnchorBinding {
	out := make([]AnchorBinding, 0, len(recs)+1)
	for k := 0; k <= len(recs); k++ {
		b := sealBindingOf(recs[:k])
		out = append(out, AnchorBinding{Seals: b.N, Digest: b.Digest})
	}
	return out
}

// AuthenticateAnchor reports under which key of keys (the current checkpoint
// key first, then each --previous-checkpoint-key-file) and which binding of
// bindings b's signature verifies. An export-checkpoint file does not carry
// its seal binding, so the caller passes every binding it accepts; it does
// carry its deployment id (#5291), which each binding is tried under.
func AuthenticateAnchor(b *ExternalAnchorBundle, keys [][]byte, bindings []AnchorBinding) (key, binding int, ok bool) {
	for i, k := range keys {
		if len(k) == 0 {
			continue
		}
		for j, sb := range bindings {
			if CheckpointSignatureValid(checkpointFromAnchorBundle(b).bound(sealBinding{N: sb.Seals, Digest: sb.Digest, DeploymentID: b.DeploymentID}), k) {
				return i, j, true
			}
		}
	}
	return -1, -1, false
}
