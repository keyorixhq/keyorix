package libconformance

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/BurntSushi/toml"
	"github.com/beevik/etree"
	"github.com/fxamacker/cbor/v2"
	jsonschema "github.com/santhosh-tekuri/jsonschema/v6"
	yaml "go.yaml.in/yaml/v4"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/streamcheck"
)

// Stream oracles (internal/fuzzutil/streamcheck) on the reader and writer entry
// points of the third-party codecs Keyorix links: the same bytes must give the
// same result however they are chunked, a read error must never read as a
// complete document, and an encoder must report a writer that fails.
//
// Each entry point is one row of streamParsers or streamProducers. To add a
// library, see "Adding a library entry point" in docs/fuzzing/stream-oracles.md.
//
// Which call sites are ours (inventory at the pinned versions):
//
//	yaml v4  Decoder.Decode  internal/config/config.go, cli/internal/credstore/file.go
//	yaml v4  Encoder.Encode  cli/cmd/output.go, cli/cmd/secret_export.go
//	etree    ReadFrom/WriteTo   reached through crewjam/saml and goxmldsig, which call
//	                            the byte-slice forms; the stream forms share the parser
//	cbor     Decoder/Encoder    webauthncbor calls the byte-slice forms; the stream forms
//	                            share the decoder
//	jsonschema UnmarshalJSON    test-only dependency (cryptoinventory tests)
//	toml     Decoder/Encoder    test-only dependency (fuzz/thirdparty/burnttoml)

// itemOpener opens a stream of items and returns a function that decodes the
// next one: its fingerprint, or io.EOF at a clean end.
type itemOpener func(r io.Reader) func() (string, error)

// seqParser reads every item to EOF. The item count is part of the
// fingerprint, so a chunking that loses or invents an item is a violation.
func seqParser(open itemOpener) streamcheck.Parser {
	return func(r io.Reader) (string, error) {
		next := open(r)
		h := sha256.New()
		n := 0
		for {
			s, err := next()
			if err == io.EOF {
				break
			}
			if err != nil {
				return "", err
			}
			n++
			_, _ = fmt.Fprintf(h, "%d:%s\n", n, s)
		}
		return fmt.Sprintf("%d/%s", n, hex.EncodeToString(h.Sum(nil))), nil
	}
}

// itemsBeforeStop returns the fingerprints of the items that decode before the
// first error or EOF, and the class of that stop.
func itemsBeforeStop(open itemOpener, r io.Reader) (items []string, stop string) {
	defer func() {
		if p := recover(); p != nil {
			stop = fmt.Sprintf("panic: %v", p)
		}
	}()
	next := open(r)
	for {
		s, err := next()
		if err == io.EOF {
			return items, "eof"
		}
		if err != nil {
			return items, "error"
		}
		items = append(items, s)
	}
}

func isPrefix(short, long []string) bool {
	if len(short) > len(long) {
		return false
	}
	for i := range short {
		if short[i] != long[i] {
			return false
		}
	}
	return true
}

// checkItemCount: the items a multi-item stream yields must not depend on
// chunking. A stream that ends cleanly yields the same items however it is
// read. A stream that ends in an error may yield fewer or more items before
// the error, because a decoder validates the whole window it has read before it
// hands out the first item (yaml reports an invalid byte in a later document
// ahead of an earlier valid one when the bytes arrive together); the shorter
// list must then still be a prefix of the longer, so no item is lost or
// altered in the middle.
func checkItemCount(t streamcheck.Reporter, name string, data []byte, open itemOpener) {
	t.Helper()
	want, wantStop := itemsBeforeStop(open, bytes.NewReader(data))
	readers := map[string]io.Reader{
		"one-byte": iotest.OneByteReader(bytes.NewReader(data)),
		"half":     iotest.HalfReader(bytes.NewReader(data)),
		"data+eof": iotest.DataErrReader(bytes.NewReader(data)),
	}
	for s := range uint64(3) {
		readers[fmt.Sprintf("random-chunk(seed=%d)", s)] = streamcheck.NewRandomChunkReader(data, s, 17)
	}
	for label, r := range readers {
		got, stop := itemsBeforeStop(open, r)
		switch {
		case stop != wantStop:
			t.Errorf("%s: item count: %s reader ended with %s after %d items, whole-buffer ended with %s after %d",
				name, label, stop, len(got), wantStop, len(want))
		case stop == "eof" && !(len(got) == len(want) && isPrefix(got, want)):
			t.Errorf("%s: item count: %s reader decoded %d items, whole-buffer decoded %d", name, label, len(got), len(want))
		case stop != "eof" && !isPrefix(got, want) && !isPrefix(want, got):
			t.Errorf("%s: item count: %s reader and whole-buffer read decoded different items before the error (%d vs %d)",
				name, label, len(got), len(want))
		}
	}
}

func yamlOpen(r io.Reader) func() (string, error) {
	dec := yaml.NewDecoder(r)
	return func() (string, error) {
		var v any
		if err := dec.Decode(&v); err != nil {
			return "", err
		}
		return fmt.Sprintf("%#v", v), nil
	}
}

func cborOpen(r io.Reader) func() (string, error) {
	dec := cbor.NewDecoder(r)
	return func() (string, error) {
		var v any
		if err := dec.Decode(&v); err != nil {
			return "", err
		}
		return fmt.Sprintf("%#v", v), nil
	}
}

var (
	yamlStream = seqParser(yamlOpen)
	cborStream = seqParser(cborOpen)
)

func etreeParse(r io.Reader) (string, error) {
	doc := etree.NewDocument()
	if _, err := doc.ReadFrom(r); err != nil {
		return "", err
	}
	out, err := doc.WriteToBytes()
	return string(out), err
}

func jsonschemaParse(r io.Reader) (string, error) {
	v, err := jsonschema.UnmarshalJSON(r)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%#v", v), nil
}

func tomlParse(r io.Reader) (string, error) {
	var v map[string]any
	if _, err := toml.NewDecoder(r).Decode(&v); err != nil {
		return "", err
	}
	return fmt.Sprintf("%#v", v), nil
}

type parserEntry struct {
	name  string
	parse streamcheck.Parser
	open  itemOpener // non-nil for multi-item streams: adds the item-count check
	seeds []string
	// doubledLeadingBOMChunkDependent marks an entry whose chunk and item-count
	// checks do not apply to a stream that starts with two byte-order marks in
	// the same encoding. go.yaml.in/yaml/v4 v4.0.0 decodes such a stream
	// differently by read size: on a whole-buffer read it drops the first byte
	// after the first line break, on a one-byte read it keeps it. The midstream
	// check still runs, and every other input is still compared. Tracking:
	// fuzz-corpus#515 (intake #516). Delete this field when
	// TestYAMLV4DoubledLeadingBOMDropsByte goes red after an upstream fix.
	doubledLeadingBOMChunkDependent bool
}

// hasDoubledLeadingBOM reports whether data starts with exactly two byte-order
// marks (U+FEFF) in the same encoding: UTF-8 EF BB BF EF BB BF, UTF-16LE
// FF FE FF FE or UTF-16BE FE FF FE FF. A mark anywhere else, or a third one
// right after the two, is not this shape (measured chunk-invariant) and is still
// compared for every chunking.
func hasDoubledLeadingBOM(data []byte) bool {
	for _, bom := range [][]byte{
		{0xEF, 0xBB, 0xBF},
		{0xFF, 0xFE},
		{0xFE, 0xFF},
	} {
		two := append(bytes.Clone(bom), bom...)
		if bytes.HasPrefix(data, two) {
			return !bytes.HasPrefix(data[len(two):], bom)
		}
	}
	return false
}

var streamParsers = []parserEntry{
	{
		name: "yaml/v4 Decoder.Decode", parse: yamlStream, open: yamlOpen,
		doubledLeadingBOMChunkDependent: true,
		seeds: []string{
			"a: 1\nb: [x, y]\n",
			"---\na: 1\n---\n- 2\n- 3\n---\n\"three\"\n",
			"a: &x [1, 2]\nb: *x\n---\nc: *x\n",
			"---\na: 1\n---\n{unclosed: [\n",
			"a: 1\n---\nb: \xff\n", // later invalid byte: error read-ahead
			"",
			"# only a comment\n",
		},
	},
	{
		name: "cbor Decoder.Decode", parse: cborStream, open: cborOpen,
		seeds: []string{
			"\xa2\x61a\x01\x61b\x82\x01\x02",
			"\x01\x02\x03\x82\x61x\x61y\x63abc",
			"\xbf\x61a\x01\xff\x9f\x01\x02\xff",
			"\x01\x02\x82\x01",
			"\xa1\x61a",
			"",
		},
	},
	{
		name: "etree Document.ReadFrom", parse: etreeParse,
		seeds: []string{
			`<a><b x="1">t</b><c/></a>`,
			`<r xmlns:z="urn:z"><z:e a="1" b="2">x</z:e></r>`,
			`<?xml version="1.0" encoding="UTF-8"?><!-- c --><a>&amp;<![CDATA[<raw>]]></a>`,
			`<a><b>`,
			`<a></b>`,
			``,
		},
	},
	{
		name: "jsonschema UnmarshalJSON", parse: jsonschemaParse,
		seeds: []string{
			`{"type":"object","properties":{"a":{"type":"integer","minimum":1}}}`,
			`[1, 2.5, "x", null, true, {"k": []}]`,
			`{"a": 12345678901234567890123}`,
			`{"a": [1, 2`,
			`1 2`,
			`123456789`, // a top-level number: a cut stream is still valid JSON
			``,
		},
	},
	{
		name: "toml Decoder.Decode", parse: tomlParse,
		seeds: []string{
			"a = 1\nb = [1, 2]\n[t]\nc = \"x\"\n",
			"[[arr]]\nk = 1\n[[arr]]\nk = 2\n",
			"d = 1979-05-27T07:32:00Z\ns = '''multi\nline'''\n",
			"a = [1, 2",
			"a = 1\na = 2\n",
			"",
		},
	},
}

// producerEntry builds a Producer from sample bytes: it parses the sample with
// the library, and the Producer writes the parsed value back through the
// library's stream writer. ok is false when the sample does not parse.
type producerEntry struct {
	name  string
	build func(data []byte) (streamcheck.Producer, bool)
	seeds []string
}

var streamProducers = []producerEntry{
	{
		name: "yaml/v4 Encoder.Encode",
		build: func(data []byte) (streamcheck.Producer, bool) {
			var docs []any
			dec := yaml.NewDecoder(bytes.NewReader(data))
			for {
				var v any
				if err := dec.Decode(&v); err != nil {
					if err != io.EOF {
						return nil, false
					}
					break
				}
				docs = append(docs, v)
			}
			if len(docs) == 0 {
				return nil, false
			}
			return func(w io.Writer) error {
				enc := yaml.NewEncoder(w)
				for _, d := range docs {
					if err := enc.Encode(d); err != nil {
						return err
					}
				}
				return enc.Close()
			}, true
		},
		seeds: []string{
			"---\na: 1\nb: [x, y, z]\nlong: " + strings.Repeat("word ", 40) + "\n---\n- 2\n- 3\n",
			"a: &x [1, 2]\nb: *x\n",
		},
	},
	{
		name: "cbor Encoder.Encode",
		build: func(data []byte) (streamcheck.Producer, bool) {
			var items []any
			dec := cbor.NewDecoder(bytes.NewReader(data))
			for {
				var v any
				if err := dec.Decode(&v); err != nil {
					if err != io.EOF {
						return nil, false
					}
					break
				}
				items = append(items, v)
			}
			if len(items) == 0 {
				return nil, false
			}
			return func(w io.Writer) error {
				enc := cbor.NewEncoder(w)
				for _, it := range items {
					if err := enc.Encode(it); err != nil {
						return err
					}
				}
				return nil
			}, true
		},
		seeds: []string{
			"\xa2\x61a\x01\x61b\x82\x01\x02\x01\x02\x03\x82\x61x\x61y",
			"\x78\x28" + strings.Repeat("z", 40) + "\x01",
		},
	},
	{
		name: "etree Document.WriteTo",
		build: func(data []byte) (streamcheck.Producer, bool) {
			doc := etree.NewDocument()
			if err := doc.ReadFromBytes(data); err != nil {
				return nil, false
			}
			return func(w io.Writer) error {
				_, err := doc.WriteTo(w)
				return err
			}, true
		},
		seeds: []string{
			`<a><b x="1">some text</b><c/><d>` + strings.Repeat("y", 60) + `</d></a>`,
			`<?xml version="1.0"?><r xmlns:z="urn:z"><z:e a="1">x</z:e></r>`,
		},
	},
	{
		name: "toml Encoder.Encode",
		build: func(data []byte) (streamcheck.Producer, bool) {
			var v map[string]any
			if _, err := toml.NewDecoder(bytes.NewReader(data)).Decode(&v); err != nil {
				return nil, false
			}
			return func(w io.Writer) error { return toml.NewEncoder(w).Encode(v) }, true
		},
		seeds: []string{
			"a = 1\nb = [1, 2]\n[t]\nc = \"" + strings.Repeat("x", 50) + "\"\n",
			"[[arr]]\nk = 1\n[[arr]]\nk = 2\n",
		},
	},
}

// streamAllowlist reads testdata/stream_oracles.d/*.tsv: one file per known
// violation holding one row, `entry<TAB>check<TAB>reason`. A row without a
// reason is refused, and so is a file whose name is not
// `<entry with every run of characters outside [A-Za-z0-9.] as "-">__<check>.tsv`
// (one file per key, so two PRs adding an entry never conflict). It returns
// the map "entry|check" -> reason.
func streamAllowlist(t testing.TB) map[string]string {
	t.Helper()
	const dir = "testdata/stream_oracles.d"
	files, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read allowlist dir: %v", err)
	}
	out := map[string]string{}
	for _, de := range files {
		if de.IsDir() || !strings.HasSuffix(de.Name(), ".tsv") {
			continue
		}
		b, err := os.ReadFile(dir + "/" + de.Name())
		if err != nil {
			t.Fatalf("read allowlist: %v", err)
		}
		var rows [][]string
		for line := range strings.SplitSeq(string(b), "\n") {
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			rows = append(rows, strings.Split(line, "\t"))
		}
		if len(rows) != 1 {
			t.Fatalf("allowlist %s: want exactly one row, got %d", de.Name(), len(rows))
		}
		f := rows[0]
		if len(f) != 3 || strings.TrimSpace(f[2]) == "" {
			t.Fatalf("allowlist %s: want entry<TAB>check<TAB>reason with a non-empty reason", de.Name())
		}
		if want := allowlistFileName(f[0], f[1]); de.Name() != want {
			t.Fatalf("allowlist %s: file name must match the key, want %s", de.Name(), want)
		}
		key := f[0] + "|" + f[1]
		if _, dup := out[key]; dup {
			t.Fatalf("allowlist %s: duplicate key %q", de.Name(), key)
		}
		out[key] = f[2]
	}
	return out
}

// allowlistFileName is the fragment file name for an (entry, check) key.
func allowlistFileName(entry, check string) string {
	var sb strings.Builder
	dash := false
	for _, r := range entry {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' {
			sb.WriteRune(r)
			dash = false
		} else if !dash {
			sb.WriteByte('-')
			dash = true
		}
	}
	return sb.String() + "__" + check + ".tsv"
}

// filterReporter forwards a violation to t unless the (entry, check) pair is
// allowlisted, in which case it logs it with the reason.
type filterReporter struct {
	t     *testing.T
	name  string
	check string
	allow map[string]string
	// logged limits the allowlisted note to one line per check run.
	logged *bool
}

func (f filterReporter) Helper() { f.t.Helper() }
func (f filterReporter) Errorf(format string, args ...any) {
	f.t.Helper()
	if why, ok := f.allow[f.name+"|"+f.check]; ok {
		if !*f.logged {
			*f.logged = true
			f.t.Logf("allowlisted (%s): "+format, append([]any{why}, args...)...)
		}
		return
	}
	f.t.Errorf(format, args...)
}

func runParserEntry(t *testing.T, e parserEntry, data []byte, allow map[string]string) {
	t.Helper()
	rep := func(check string) filterReporter { return filterReporter{t, e.name, check, allow, new(bool)} }
	skipChunk := e.doubledLeadingBOMChunkDependent && hasDoubledLeadingBOM(data)
	if !skipChunk {
		streamcheck.CheckChunkInvariance(rep("chunk"), e.name, data, e.parse, streamcheck.Options{})
	}
	streamcheck.CheckMidStreamError(rep("midstream"), e.name, data, e.parse, streamcheck.Options{})
	if e.open != nil && !skipChunk {
		checkItemCount(rep("itemcount"), e.name, data, e.open)
	}
}

func runProducerEntry(t *testing.T, e producerEntry, data []byte, allow map[string]string) {
	t.Helper()
	produce, ok := e.build(data)
	if !ok {
		return
	}
	// A failing writer and one that returns io.ErrShortWrite must always surface.
	streamcheck.CheckShortWrite(filterReporter{t, e.name, "shortwrite", allow, new(bool)}, e.name, produce, streamcheck.Options{})
	// A writer that accepts fewer bytes without an error breaks the io.Writer
	// contract; it is checked separately so an entry can be allowlisted for it.
	streamcheck.CheckShortWrite(filterReporter{t, e.name, "shortwrite-silent", allow, new(bool)}, e.name, produce, streamcheck.Options{Silent: true})
}

// TestStreamOracles_LibraryEntryPoints runs the seeds of every entry point
// through the three stream oracles.
func TestStreamOracles_LibraryEntryPoints(t *testing.T) {
	allow := streamAllowlist(t)
	for _, e := range streamParsers {
		for i, s := range e.seeds {
			t.Run(fmt.Sprintf("%s/seed%d", e.name, i), func(t *testing.T) {
				runParserEntry(t, e, []byte(s), allow)
			})
		}
	}
	for _, e := range streamProducers {
		for i, s := range e.seeds {
			t.Run(fmt.Sprintf("%s/seed%d", e.name, i), func(t *testing.T) {
				runProducerEntry(t, e, []byte(s), allow)
			})
		}
	}
}

// FuzzLibraryStreamOracles drives the same checks with fuzzed bytes. Selector
// picks the entry point; the checks never use more than a few dozen parses of
// the input, so it is cheap per input.
func FuzzLibraryStreamOracles(f *testing.F) {
	for i, e := range streamParsers {
		for _, s := range e.seeds {
			f.Add(uint8(i), []byte(s))
		}
	}
	for i, e := range streamProducers {
		for _, s := range e.seeds {
			f.Add(uint8(len(streamParsers)+i), []byte(s))
		}
	}
	f.Fuzz(func(t *testing.T, sel uint8, data []byte) {
		if len(data) > 4<<10 {
			return
		}
		allow := streamAllowlist(t)
		i := int(sel) % (len(streamParsers) + len(streamProducers))
		if i < len(streamParsers) {
			runParserEntry(t, streamParsers[i], data, allow)
			return
		}
		runProducerEntry(t, streamProducers[i-len(streamParsers)], data, allow)
	})
}
