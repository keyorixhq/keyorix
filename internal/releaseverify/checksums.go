// Package releaseverify checks a downloaded release directory against its
// checksums.txt without any network access.
//
// It verifies the checksum half only: every artifact is hashed (SHA-256) and
// compared in constant time with the digest checksums.txt lists for it. It does
// NOT verify the signature of checksums.txt: no Sigstore verification library is
// in go.mod (see the PR for the dependency decision), so a successful Verify says
// "these files are the ones checksums.txt names", never "checksums.txt came from
// the Keyorix release workflow". Result.SignatureVerified is always false for
// that reason and callers must say so.
package releaseverify

import (
	"bufio"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// ChecksumsFile is the manifest every release directory carries.
	ChecksumsFile = "checksums.txt"

	// maxChecksumsSize bounds what the parser reads. A real manifest is about
	// 3 KB (29 lines); the bound only stops a hostile file from exhausting memory.
	maxChecksumsSize = 1 << 20
	// maxNameLen is far above any release file name and below any file system limit.
	maxNameLen = 255
)

// Entry is one line of checksums.txt.
type Entry struct {
	Name   string
	Digest [32]byte
}

// ParseChecksums reads a checksums.txt. The accepted form is the one `sha256sum`
// writes in text mode and verify-release.sh accepts: "<64 lowercase hex>  <name>"
// (two spaces), one per line. It refuses, with the line number:
//   - an empty file, blank lines, CRLF line ends, uppercase or short digests
//   - the binary-mode form ("<hex> *name") and any other separator
//   - a name that is empty, absolute, contains a path separator, ".", "..",
//     a space, a backslash (so no path traversal) or a rune that is not printable
//     (C0/C1 controls, DEL, format characters such as bidi overrides, non-ASCII spaces)
//   - a repeated name, including one that differs only by letter case (two files
//     that collide on a case-insensitive file system)
//
// The order of lines does not matter and is not preserved as meaningful.
func ParseChecksums(r io.Reader) ([]Entry, error) {
	lr := io.LimitReader(r, maxChecksumsSize+1)
	br := bufio.NewReader(lr)
	var (
		entries []Entry
		seen    = map[string]int{} // lower-cased name -> line
		total   int
	)
	for line := 1; ; line++ {
		raw, err := br.ReadString('\n')
		total += len(raw)
		if total > maxChecksumsSize {
			return nil, fmt.Errorf("%s is larger than %d bytes", ChecksumsFile, maxChecksumsSize)
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("read %s: %w", ChecksumsFile, err)
		}
		if raw == "" && errors.Is(err, io.EOF) {
			break
		}
		text := strings.TrimSuffix(raw, "\n")
		e, perr := parseLine(text)
		if perr != nil {
			return nil, fmt.Errorf("%s line %d: %w", ChecksumsFile, line, perr)
		}
		key := strings.ToLower(e.Name)
		if first, dup := seen[key]; dup {
			return nil, fmt.Errorf("%s line %d: %q is listed twice (first on line %d)", ChecksumsFile, line, e.Name, first)
		}
		seen[key] = line
		entries = append(entries, e)
		if errors.Is(err, io.EOF) {
			break
		}
	}
	if len(entries) == 0 {
		return nil, fmt.Errorf("%s lists no files", ChecksumsFile)
	}
	return entries, nil
}

func parseLine(s string) (Entry, error) {
	var e Entry
	if s == "" {
		return e, errors.New("blank line")
	}
	if len(s) < 64+2+1 {
		return e, errors.New("not '<sha256>  <name>': line too short")
	}
	digest, sep, name := s[:64], s[64:66], s[66:]
	if sep != "  " {
		return e, errors.New("not '<sha256>  <name>': digest must be followed by exactly two spaces")
	}
	for i := 0; i < len(digest); i++ {
		c := digest[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return e, errors.New("digest is not 64 lowercase hex characters")
		}
	}
	if err := checkName(name); err != nil {
		return e, err
	}
	if _, err := hex.Decode(e.Digest[:], []byte(digest)); err != nil {
		return e, errors.New("digest is not 64 lowercase hex characters")
	}
	e.Name = name
	return e, nil
}

// checkName accepts only a plain file name that can be joined onto the release
// directory without leaving it.
func checkName(name string) error {
	switch {
	case name == "":
		return errors.New("empty file name")
	case len(name) > maxNameLen:
		return errors.New("file name is too long")
	case name == "." || name == "..":
		return fmt.Errorf("file name %q is not a file", name)
	case strings.HasPrefix(name, "/"):
		return fmt.Errorf("absolute file name %q", name)
	case strings.ContainsAny(name, "/\\"):
		return fmt.Errorf("file name %q contains a path separator (path traversal refused)", name)
	case strings.HasPrefix(name, "*"):
		return fmt.Errorf("file name %q: binary-mode entries are not accepted", name)
	case strings.Contains(name, ":"):
		// A drive or stream designator ("C:x", "file:stream") on Windows.
		return fmt.Errorf("file name %q contains ':'", name)
	}
	for _, r := range name {
		if r == ' ' || !isPlainRune(r) {
			return fmt.Errorf("file name %q contains a space, control, non-printable, bidirectional-control or invalid character", name)
		}
	}
	return nil
}

// isPlainRune reports whether r is safe to print to a terminal as it is: a
// printable rune that is not a bidirectional control. It rejects C0 and C1
// controls (U+009B is a one-byte CSI), DEL, Unicode format characters such as
// U+202E, non-ASCII spaces and U+FFFD (what invalid UTF-8 decodes to).
func isPlainRune(r rune) bool {
	return r != utf8.RuneError && unicode.IsPrint(r) && !unicode.Is(unicode.Bidi_Control, r)
}

// Quote returns s unchanged when every rune is plain (see isPlainRune) and a
// Go-quoted, escaped form otherwise. Anything built from file names or OS errors
// goes through it before it is printed, so a name in the directory being checked
// cannot move the cursor, erase lines or hide text on the operator's terminal.
func Quote(s string) string {
	if utf8.ValidString(s) {
		plain := true
		for _, r := range s {
			if !isPlainRune(r) {
				plain = false
				break
			}
		}
		if plain {
			return s
		}
	}
	return strconv.QuoteToGraphic(s)
}
