// SPDX-License-Identifier: LicenseRef-Keyorix-LICENSE-1-pending

// Command dictgen writes a fuzz dictionary (one token per line, the
// fuzzkit/stdkit/dict format) from the comparison literals of a Go package,
// plus a sidecar file with every token's source positions.
//
//	dictgen -o testdata/fuzz.dict ./internal/pqwrap
//	dictgen -o all.dict ./internal/...        (recursive)
//
// With -o the sidecar defaults to <out>.pos; without -o the dictionary goes to
// stdout and no sidecar is written unless -sidecar is given. A summary line
// goes to stderr.
package main

import (
	"bytes"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/keyorixhq/keyorix/fuzzkit/stdkit/dict"
	"github.com/keyorixhq/keyorix/fuzzkit/stdkit/dictgen"
)

func main() {
	out := flag.String("o", "", "dictionary output file (default stdout)")
	sidecar := flag.String("sidecar", "", "position sidecar file (default <o>.pos when -o is set)")
	maxTokens := flag.Int("max-tokens", 256, "keep at most this many tokens (most-referenced first)")
	maxLen := flag.Int("max-len", 64, "skip literals longer than this many bytes")
	tests := flag.Bool("tests", false, "also read _test.go files")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: dictgen [flags] <package dir>[/...]")
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() != 1 {
		flag.Usage()
		os.Exit(2)
	}
	dir, recursive := strings.CutSuffix(flag.Arg(0), "/...")
	if dir == "" {
		dir = "."
	}
	if *out != "" && *sidecar == "" {
		*sidecar = *out + ".pos"
	}
	fmt.Fprintf(os.Stderr, "dictgen: reading %s (recursive=%v)\n", dir, recursive)
	res, err := dictgen.Generate(dir, recursive, dictgen.Options{MaxTokens: *maxTokens, MaxLen: *maxLen, IncludeTests: *tests})
	if err != nil {
		fail(err)
	}
	var dbuf bytes.Buffer
	if err := dict.Write(&dbuf, res.Values()); err != nil {
		fail(err)
	}
	if *out == "" {
		if _, err := os.Stdout.Write(dbuf.Bytes()); err != nil {
			fail(err)
		}
	} else if err := os.WriteFile(*out, dbuf.Bytes(), 0o600); err != nil {
		fail(err)
	}
	if *sidecar != "" {
		var sbuf bytes.Buffer
		if err := dictgen.WriteSidecar(&sbuf, res); err != nil {
			fail(err)
		}
		if err := os.WriteFile(*sidecar, sbuf.Bytes(), 0o600); err != nil {
			fail(err)
		}
	}
	dest := *out
	if dest == "" {
		dest = "stdout"
	}
	fmt.Fprintf(os.Stderr, "dictgen: %d tokens from %d files -> %s (dropped by -max-tokens: %d, skipped by -max-len: %d)\n",
		len(res.Tokens), res.Files, dest, res.Dropped, res.TooLong)
	if res.Files == 0 {
		fmt.Fprintln(os.Stderr, "dictgen: no Go files found: check the directory, or add /... to recurse")
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "dictgen:", err)
	os.Exit(1)
}
