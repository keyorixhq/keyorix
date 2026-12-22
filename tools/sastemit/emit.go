package sastemit

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ManifestHeader is the first line of MANIFEST.tsv.
const ManifestHeader = "id\tfile\tfuzz\tstatus"

// DefaultOut is where drafts go when -out is not given.
const DefaultOut = ".scratch/sast-emit"

// CheckOut refuses an output directory that the go tool would compile or that
// belongs to the fuzz wiring. out is taken relative to root; an absolute path
// must lie inside root. At least one path element must start with "." or "_",
// the names `./...` skips.
func CheckOut(root, out string) (string, error) {
	abs := out
	if !filepath.IsAbs(abs) {
		abs = filepath.Join(root, out)
	}
	rel, err := filepath.Rel(root, abs)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("-out %s is outside the module root", out)
	}
	rel = filepath.ToSlash(rel)
	if rel == "scripts/fuzzing" || strings.HasPrefix(rel, "scripts/fuzzing/") {
		return "", fmt.Errorf("-out %s is under scripts/fuzzing: drafts are never wired in", out)
	}
	for el := range strings.SplitSeq(rel, "/") {
		if len(el) > 1 && el != ".." && (el[0] == '.' || el[0] == '_') {
			return abs, nil
		}
	}
	return "", fmt.Errorf("-out %s has no directory starting with . or _; the go tool would compile the drafts", out)
}

// Emit writes one draft per tuple under out and a MANIFEST.tsv beside them. It
// returns the manifest rows ("id\tfile\tfuzz\tstatus"). An existing file that
// is not a draft is left alone and reported as skipped.
func Emit(root, out string, ts []Tuple) ([]string, error) {
	dir, err := CheckOut(root, out)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	mp := filepath.Join(dir, "MANIFEST.tsv")
	if b, err := os.ReadFile(mp); err == nil && !strings.HasPrefix(string(b), ManifestHeader) { // #nosec G304 -- path built from the validated -out directory
		return nil, fmt.Errorf("%s exists and is not a sast-emit manifest", mp)
	}
	rows := []string{ManifestHeader}
	for _, t := range ts {
		name := DraftFile(t)
		status := "emitted"
		src, err := Render(t)
		switch {
		case err != nil:
			status = "skipped:" + err.Error()
		case !writable(filepath.Join(dir, name)):
			status = "skipped:exists-not-draft"
		default:
			if err := os.WriteFile(filepath.Join(dir, name), src, 0o600); err != nil {
				return nil, err
			}
		}
		rows = append(rows, fmt.Sprintf("%s\t%s\t%s\t%s", t.ID, name, FuzzName(t), clean(status)))
	}
	return rows, os.WriteFile(mp, []byte(strings.Join(rows, "\n")+"\n"), 0o600)
}

// writable reports whether p is absent or already a draft.
func writable(p string) bool {
	b, err := os.ReadFile(p) // #nosec G304 -- path built from the validated -out directory
	if err != nil {
		return os.IsNotExist(err)
	}
	return bytes.Contains(b, []byte(DraftMarker))
}
