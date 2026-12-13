package backupfmt

import (
	"fmt"
	"path/filepath"
	"strings"
)

// StagedPath returns the path of a manifest entry's staged file in
// stagingDir, refusing a tarName that could name a file outside it (#5333).
//
// ExtractArchive already refuses such an entry before anything is staged, and
// every staged reader opens only names the manifest lists, so this is defence
// in depth: a reader stays inside stagingDir even if a future change stages
// or matches names differently. Refused: an absolute path, any ".." escape
// (filepath.IsLocal), and a backslash, the Windows separator, which the writer
// never produces ("tables/<name>.ndjson", "keyfiles/<n>") and which on Windows
// would turn "a\..\..\x" into an escape.
func StagedPath(stagingDir, tarName string) (string, error) {
	if !filepath.IsLocal(tarName) || strings.ContainsRune(tarName, '\\') {
		return "", fmt.Errorf("archive entry name %q is not a safe relative path (absolute path or path traversal) -- restore refuses it", tarName)
	}
	return filepath.Join(stagingDir, filepath.FromSlash(tarName)), nil
}
