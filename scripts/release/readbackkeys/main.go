// Command readbackkeys prints the "keyID=base64[,keyID=base64...]" strings a Go binary holds in
// string variables, one per line, for binary-readback.sh keys (READBACK-KEYS-1).
//
//	go run ./scripts/release/readbackkeys BINARY
//	go run ./scripts/release/readbackkeys purpose CLI UPDATE_SPEC LICENSE_SPEC        (probe.go)
//	go run ./scripts/release/readbackkeys probes CLI PROBE_DIR UPDATE_SPEC LICENSE_SPEC (probe.go)
//
// pkg/trust's updateKeysB64 and licenseKeysB64 are set by -X ldflags: the linker stores the text in
// read-only data and a string header {pointer, length} for each variable in a writable data
// section. Release binaries are stripped (-s -w), so the variables cannot be found by name; instead
// every pointer-aligned {pointer, length} pair in the writable data sections that points into the
// file is read, and a string whose exact bytes have the key-list shape is printed. Grepping the raw
// bytes is not enough: Go packs string literals without separators, so unrelated neighbours such as
// "tls" "preferred" "allowAllFiles" "compress" read as a 44-character id=value pair, and a key list
// next to an alphanumeric literal gains a prefix. A header gives the exact start and length.
//
// The shape is deliberately looser than a valid Ed25519 key (any base64 value of 16 or more
// characters), so a malformed or truncated embedded list is printed and fails the comparison
// instead of being skipped.
//
// An entry may end in "@YYYY-MM-DD" (the last day, UTC, the key is trusted). A malformed suffix makes
// the tool exit 2 naming the key id and the suffix, so the release readback stops with a clear reason.
//
// Supports ELF and Mach-O (the release targets). Exit: 0 printed (possibly nothing) | 2 unreadable,
// unsupported or malformed-suffix binary.
package main

import (
	"bufio"
	"debug/elf"
	"debug/macho"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	minLen = 18      // shortest list the loose shape accepts: "a=" + 16 base64 chars
	maxLen = 1 << 16 // far above any key list; bounds the read for a stray header
)

// Each entry is "keyID=base64" with an optional "@suffix" (pkg/trust: "@YYYY-MM-DD", the last day the
// key is trusted). The shape takes any suffix of letters, digits and "-" (including an empty one) so a
// malformed suffix is found and reported by checkSuffixes instead of the list being skipped.
var listShape = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}=[A-Za-z0-9+/]{16,}={0,2}(@[A-Za-z0-9-]*)?(,[A-Za-z0-9._-]{1,64}=[A-Za-z0-9+/]{16,}={0,2}(@[A-Za-z0-9-]*)?)*$`)

// dateShape is the strict form of a validity end, as pkg/trust and trust-keys.sh read it.
var dateShape = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`)

type section struct {
	addr     uint64
	data     []byte
	writable bool
}

type image struct {
	ptrSize  int
	order    binary.ByteOrder
	sections []section
}

func load(path string) (*image, error) {
	if f, err := elf.Open(path); err == nil {
		defer func() { _ = f.Close() }()
		img := &image{order: f.ByteOrder, ptrSize: 4}
		if f.Class == elf.ELFCLASS64 {
			img.ptrSize = 8
		}
		for _, s := range f.Sections {
			if s.Type == elf.SHT_NOBITS || s.Flags&elf.SHF_ALLOC == 0 || s.Size == 0 {
				continue
			}
			data, err := s.Data()
			if err != nil {
				return nil, fmt.Errorf("read ELF section %s: %w", s.Name, err)
			}
			img.sections = append(img.sections, section{addr: s.Addr, data: data, writable: s.Flags&elf.SHF_WRITE != 0})
		}
		return img, nil
	}
	f, err := macho.Open(path)
	if err != nil {
		return nil, fmt.Errorf("%s is neither an ELF nor a Mach-O binary", path)
	}
	defer func() { _ = f.Close() }()
	img := &image{order: f.ByteOrder, ptrSize: 4}
	if f.Magic == macho.Magic64 {
		img.ptrSize = 8
	}
	for _, s := range f.Sections {
		// Zero-fill sections (__bss, __noptrbss) have no file data and hold no -X value.
		if s.Size == 0 || s.Offset == 0 {
			continue
		}
		data, err := s.Data()
		if err != nil {
			return nil, fmt.Errorf("read Mach-O section %s,%s: %w", s.Seg, s.Name, err)
		}
		img.sections = append(img.sections, section{addr: s.Addr, data: data, writable: strings.HasPrefix(s.Seg, "__DATA")})
	}
	return img, nil
}

// at returns the n bytes at virtual address addr, or nil when they are not all in one section.
func (img *image) at(addr, n uint64) []byte {
	for _, s := range img.sections {
		if addr >= s.addr && addr-s.addr <= uint64(len(s.data)) && n <= uint64(len(s.data))-(addr-s.addr) {
			off := addr - s.addr
			return s.data[off : off+n]
		}
	}
	return nil
}

func (img *image) word(b []byte) uint64 {
	if img.ptrSize == 8 {
		return img.order.Uint64(b)
	}
	return uint64(img.order.Uint32(b))
}

// lists returns every distinct key-list-shaped string some string header points to.
func (img *image) lists() []string {
	seen := map[string]bool{}
	step := img.ptrSize
	for _, s := range img.sections {
		if !s.writable {
			continue
		}
		start := (step - int(s.addr%uint64(step))) % step // #nosec G115 -- step is 4 or 8, so the remainder is below 8
		for i := start; i+2*step <= len(s.data); i += step {
			n := img.word(s.data[i+step:])
			if n < minLen || n > maxLen {
				continue
			}
			b := img.at(img.word(s.data[i:]), n)
			if b == nil || !listShape.Match(b) {
				continue
			}
			seen[string(b)] = true
		}
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// checkSuffixes returns a message naming the first entry of list whose "@" suffix is not a calendar
// date YYYY-MM-DD, or "" when every suffix is absent or valid. The message carries the key id and the
// suffix only, never the key value.
func checkSuffixes(list string) string {
	for entry := range strings.SplitSeq(list, ",") {
		id, rest, _ := strings.Cut(entry, "=")
		_, suffix, ok := strings.Cut(rest, "@")
		if !ok {
			continue
		}
		if !dateShape.MatchString(suffix) {
			return fmt.Sprintf("key %q has the validity suffix %q: want @YYYY-MM-DD (the last day the key is trusted)", id, "@"+suffix)
		}
		if _, err := time.Parse("2006-01-02", suffix); err != nil {
			return fmt.Sprintf("key %q has the validity suffix %q: not a calendar date", id, "@"+suffix)
		}
	}
	return ""
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "purpose" {
		return runPurpose(args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "probes" {
		return runProbes(args[1:], stdout, stderr)
	}
	if len(args) != 1 {
		_, _ = fmt.Fprintln(stderr, "usage: readbackkeys BINARY")
		return 2
	}
	img, err := load(args[0])
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "readbackkeys: %v\n", err)
		return 2
	}
	found := img.lists()
	for _, l := range found {
		if msg := checkSuffixes(l); msg != "" {
			_, _ = fmt.Fprintf(stderr, "readbackkeys: embedded key list is malformed: %s\n", msg)
			return 2
		}
	}
	w := bufio.NewWriter(stdout)
	for _, l := range found {
		_, _ = w.WriteString(l + "\n") // a write error sticks to w and is reported by Flush
	}
	if err := w.Flush(); err != nil {
		_, _ = fmt.Fprintf(stderr, "readbackkeys: write: %v\n", err)
		return 2
	}
	return 0
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }
