package releaseverify

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// signatureFiles are the names checksums.txt's own signature material may have in
// a release directory. They are not listed in checksums.txt (they sign it), so they
// are allowed to be unlisted; they are still refused when they are not regular
// files. Verify does not read them: see the package comment.
var signatureFiles = map[string]bool{
	ChecksumsFile + ".sig":           true,
	ChecksumsFile + ".pem":           true,
	ChecksumsFile + ".sigstore.json": true,
	ChecksumsFile + ".bundle":        true,
}

// File statuses in Result.Files.
const (
	StatusOK       = "ok"
	StatusMismatch = "MISMATCH"
	StatusMissing  = "MISSING"
	StatusExtra    = "EXTRA"
	StatusRefused  = "REFUSED"
)

// FileResult is the outcome for one file.
type FileResult struct {
	Name   string
	Status string
	Detail string // empty for ok
}

// Result is what Verify found. It is returned together with the error so a caller
// can print every finding, not only the first.
type Result struct {
	Files []FileResult // sorted by name
	// SignatureVerified is always false: this package does not check the signature
	// of checksums.txt. It exists so that no caller can print "verified" without
	// having looked at it.
	SignatureVerified bool
}

// Problems returns the findings that are not StatusOK.
func (r *Result) Problems() []FileResult {
	var out []FileResult
	for _, f := range r.Files {
		if f.Status != StatusOK {
			out = append(out, f)
		}
	}
	return out
}

// VerifyError reports that a release directory did not verify. Result holds every finding.
type VerifyError struct {
	Problems []FileResult
}

func (e *VerifyError) Error() string {
	return fmt.Sprintf("release directory does not match %s: %d problem(s)", ChecksumsFile, len(e.Problems))
}

// Verify checks every file in dir against dir/checksums.txt. It returns a nil
// error only when all of these hold; any other outcome is a non-nil error and the
// caller must treat the release as not verified (no partial pass):
//   - checksums.txt is a regular file (not a symlink) and parses (see ParseChecksums)
//   - every listed file exists in dir, is a regular file (a symlink is refused) and
//     its SHA-256 equals the listed digest (constant-time compare)
//   - dir holds no file that checksums.txt does not list, other than checksums.txt
//     and its signature files (checksums.txt.sig, .pem, .sigstore.json, .bundle)
//   - checksums.txt does not list itself
//
// A *VerifyError means the directory was read and found wrong; any other error
// means it could not be examined (missing directory, unreadable manifest, a
// malformed manifest). The returned Result is non-nil for a *VerifyError.
//
// Verify is ReadManifest followed by VerifyManifest. A caller that also checks the
// signature of checksums.txt must not use it: it must read the manifest once with
// ReadManifest, verify the signature over those bytes and hand the same bytes to
// VerifyManifest, so the list the files are compared with is the list that was signed.
func Verify(dir string) (*Result, error) {
	manifest, err := ReadManifest(dir)
	if err != nil {
		return nil, err
	}
	return VerifyManifest(manifest, dir)
}

// ReadManifest reads dir/checksums.txt once: a regular file that is not a symlink (a
// swap between the check and the open is refused), at most maxChecksumsSize bytes.
func ReadManifest(dir string) ([]byte, error) {
	if err := checkDir(dir); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, ChecksumsFile)
	f, err := openRegular(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%s not found in %s", ChecksumsFile, dir)
		}
		return nil, fmt.Errorf("%s: %w", ChecksumsFile, err)
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxChecksumsSize+1))
	if err != nil {
		return nil, fmt.Errorf("%s: read: %w", ChecksumsFile, err)
	}
	if len(b) > maxChecksumsSize {
		return nil, fmt.Errorf("%s is larger than %d bytes", ChecksumsFile, maxChecksumsSize)
	}
	return b, nil
}

// VerifyManifest is Verify with the content of checksums.txt given as manifest (as
// ReadManifest returned it) instead of read from dir: dir/checksums.txt is never
// opened, so what is on disk now cannot change the list the files are compared with.
func VerifyManifest(manifest []byte, dir string) (*Result, error) {
	if err := checkDir(dir); err != nil {
		return nil, err
	}
	entries, err := ParseChecksums(bytes.NewReader(manifest))
	if err != nil {
		return nil, err
	}
	listed := make(map[string]Entry, len(entries))
	for _, e := range entries {
		if e.Name == ChecksumsFile {
			return nil, fmt.Errorf("%s lists itself", ChecksumsFile)
		}
		listed[e.Name] = e
	}

	dirEntries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read release directory: %w", err)
	}
	present := make(map[string]os.DirEntry, len(dirEntries))
	for _, de := range dirEntries {
		present[de.Name()] = de
	}

	res := &Result{}
	add := func(name, status, detail string) {
		res.Files = append(res.Files, FileResult{Name: name, Status: status, Detail: detail})
	}

	for _, e := range entries {
		if !filepath.IsLocal(e.Name) {
			add(e.Name, StatusRefused, "name is not a plain file name inside the release directory")
			continue
		}
		de, ok := present[e.Name]
		if !ok {
			add(e.Name, StatusMissing, "listed in "+ChecksumsFile+" but not in the directory")
			continue
		}
		if why := notRegular(de); why != "" {
			add(e.Name, StatusRefused, why)
			continue
		}
		got, err := hashFile(filepath.Join(dir, e.Name))
		if err != nil {
			add(e.Name, StatusRefused, err.Error())
			continue
		}
		if subtle.ConstantTimeCompare(got[:], e.Digest[:]) != 1 {
			add(e.Name, StatusMismatch, fmt.Sprintf("sha256 is %x, %s lists %x", got, ChecksumsFile, e.Digest))
			continue
		}
		add(e.Name, StatusOK, "")
	}

	for _, de := range dirEntries {
		name := de.Name()
		if _, isListed := listed[name]; isListed {
			continue
		}
		if name != ChecksumsFile && !signatureFiles[name] {
			add(name, StatusExtra, "in the directory but not listed in "+ChecksumsFile)
			continue
		}
		if why := notRegular(de); why != "" {
			add(name, StatusRefused, why)
		}
	}

	sort.Slice(res.Files, func(i, j int) bool { return res.Files[i].Name < res.Files[j].Name })
	if p := res.Problems(); len(p) > 0 {
		return res, &VerifyError{Problems: p}
	}
	return res, nil
}

func notRegular(de os.DirEntry) string {
	switch t := de.Type(); {
	case t&os.ModeSymlink != 0:
		return "is a symlink (refused)"
	case !t.IsRegular():
		return "is not a regular file (refused)"
	}
	return ""
}

func checkDir(dir string) error {
	info, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("release directory: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("release directory %q is not a directory", dir)
	}
	return nil
}

// openRegular opens path only if it is a regular file that is not a symlink, and
// checks that the opened file is the one that was examined (a swap between the
// check and the open is refused).
func openRegular(path string) (*os.File, error) {
	li, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if li.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("is a symlink (refused)")
	}
	if !li.Mode().IsRegular() {
		return nil, errors.New("is not a regular file (refused)")
	}
	f, err := os.Open(path) // #nosec G304 -- operator-named release dir; Lstat above refuses symlinks and SameFile below refuses a swap
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil || !os.SameFile(li, fi) {
		_ = f.Close()
		if err == nil {
			err = errors.New("changed while it was being opened (refused)")
		}
		return nil, err
	}
	return f, nil
}

func hashFile(path string) ([32]byte, error) {
	var sum [32]byte
	f, err := openRegular(path)
	if err != nil {
		return sum, err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return sum, fmt.Errorf("read: %w", err)
	}
	h.Sum(sum[:0])
	return sum, nil
}

// Summary is a one-line description of the findings for an error message.
func (e *VerifyError) Summary() string {
	counts := map[string]int{}
	for _, p := range e.Problems {
		counts[p.Status]++
	}
	var parts []string
	for _, s := range []string{StatusMismatch, StatusMissing, StatusExtra, StatusRefused} {
		if counts[s] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", counts[s], strings.ToLower(s)))
		}
	}
	return strings.Join(parts, ", ")
}
