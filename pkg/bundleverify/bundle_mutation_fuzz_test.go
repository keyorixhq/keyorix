package bundleverify

import (
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/fuzzutil"
	"github.com/keyorixhq/keyorix/pkg/trust"
)

// FuzzBundleExtractMutated starts from a genuinely signed bundle and applies
// byte-level edits to its tar stream (or to the gzip stream itself), then extracts it.
// FuzzBundleVerify feeds arbitrary bytes, which almost never get past the gzip
// header, and only checks that nothing panics. The properties asserted here need a
// valid starting point:
//
//   - an unchanged bundle extracts, and the files hold exactly the signed bytes;
//   - an extraction that succeeds returns the signed manifest and leaves exactly the
//     signed component bytes at every pinned path, whatever was edited (a digest, size,
//     signature, completeness or archive-tail check that stops working shows up as a
//     success on bytes the signer never produced);
//   - an extraction that fails leaves the destination empty (nothing half-installed).
func FuzzBundleExtractMutated(f *testing.F) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	reg := trust.NewRegistry()
	if err := reg.Add(trust.PurposeUpdate, "fuzz-key-1", pub); err != nil {
		f.Fatal(err)
	}

	src := f.TempDir()
	files := map[string][]byte{
		"a.txt":      []byte("alpha component\n"),
		"sub/b.bin":  bytes.Repeat([]byte{0xAB, 0xCD}, 700),
		"sub/c.conf": []byte("key = value\n"),
	}
	for name, b := range files {
		p := filepath.Join(src, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			f.Fatal(err)
		}
		if err := os.WriteFile(p, b, 0o600); err != nil {
			f.Fatal(err)
		}
	}
	m, err := BuildManifest(src, "1.2.3", "fuzz-key-1", "", time.Unix(1700000000, 0).UTC())
	if err != nil {
		f.Fatal(err)
	}
	sig, err := Sign(m, priv)
	if err != nil {
		f.Fatal(err)
	}
	var gold bytes.Buffer
	if err := WriteBundle(&gold, src, m, sig); err != nil {
		f.Fatal(err)
	}
	goldGz := gold.Bytes()
	zr, err := gzip.NewReader(bytes.NewReader(goldGz))
	if err != nil {
		f.Fatal(err)
	}
	goldTar, err := io.ReadAll(zr)
	if err != nil {
		f.Fatal(err)
	}
	wantManifest, err := m.MarshalCanonical()
	if err != nil {
		f.Fatal(err)
	}

	gz := func(b []byte) []byte {
		var out bytes.Buffer
		w := gzip.NewWriter(&out)
		_, _ = w.Write(b)
		_ = w.Close()
		return out.Bytes()
	}

	// Seeds aimed at each component's header and body, and at the manifest's version.
	for name, content := range files {
		body := bytes.Index(goldTar, content)
		if body < 512 {
			f.Fatalf("component %s not found in the tar", name)
		}
		entry := goldTar[body-512 : body+((len(content)+511)/512)*512]
		f.Add(uint8(0), uint32(body), []byte{content[0] ^ 1}) // body byte flipped
		f.Add(uint8(0), uint32(body+len(content)-1), []byte{content[len(content)-1] ^ 1})
		f.Add(uint8(2), uint32(body-512), append([]byte(nil), entry...)) // entry removed
		f.Add(uint8(1), uint32(body-512), append([]byte(nil), entry...)) // entry duplicated
	}
	if v := bytes.Index(goldTar, []byte("1.2.3")); v > 0 {
		f.Add(uint8(0), uint32(v+4), []byte{'4'}) // signed version changed
	}
	f.Add(uint8(0), uint32(0), []byte{})                        // unchanged
	f.Add(uint8(0), uint32(len(goldTar)/2), []byte{0x00})       // flip a byte mid-archive
	f.Add(uint8(0), uint32(600), []byte{0x41})                  // inside a component body
	f.Add(uint8(1), uint32(len(goldTar)-1024), []byte("extra")) // insert before the end marker
	f.Add(uint8(2), uint32(512), []byte{1, 2, 3, 4})            // delete bytes after a header
	f.Add(uint8(3), uint32(len(goldTar)-1), []byte{0xff})       // overwrite the last byte
	f.Add(uint8(4), uint32(len(goldGz)-5), []byte{0x00})        // gzip trailer CRC
	f.Add(uint8(4), uint32(len(goldGz)-1), []byte{0x7f})        // gzip trailer length
	f.Add(uint8(5), uint32(0), []byte("trailing garbage"))      // bytes after the gzip member
	f.Add(uint8(5), uint32(0), gz([]byte("second member")))     // a second gzip member
	f.Add(uint8(6), uint32(0), []byte{})                        // tar truncated at the end marker
	f.Add(uint8(6), uint32(len(goldTar)/3), []byte{})           // tar truncated mid-way

	f.Fuzz(func(t *testing.T, op uint8, off uint32, blob []byte) {
		if len(blob) > 4096 {
			blob = blob[:4096]
		}
		tarB := append([]byte(nil), goldTar...)
		var in []byte
		o := int(off) % (len(tarB) + 1)
		switch op % 7 {
		case 0: // overwrite bytes
			for i, b := range blob {
				if o+i < len(tarB) {
					tarB[o+i] = b
				}
			}
			in = gz(tarB)
		case 1: // insert
			tarB = append(tarB[:o], append(append([]byte(nil), blob...), tarB[o:]...)...)
			in = gz(tarB)
		case 2: // delete
			n := len(blob)
			if o+n > len(tarB) {
				n = len(tarB) - o
			}
			tarB = append(tarB[:o], tarB[o+n:]...)
			in = gz(tarB)
		case 3: // overwrite one byte
			if len(tarB) > 0 && len(blob) > 0 {
				tarB[o%len(tarB)] = blob[0]
			}
			in = gz(tarB)
		case 4: // edit the gzip stream directly
			in = append([]byte(nil), goldGz...)
			if len(in) > 0 && len(blob) > 0 {
				in[int(off)%len(in)] = blob[0]
			}
		case 5: // append after the gzip member
			in = append(append([]byte(nil), goldGz...), blob...)
		case 6: // truncate the tar
			in = gz(tarB[:o])
		}

		dest := t.TempDir()
		var got *Manifest
		var xerr error
		fuzzutil.Guard(t.Fatalf, "bundle.Extract", func() {
			got, xerr = Extract(bytes.NewReader(in), reg, dest, "")
		})

		if bytes.Equal(in, goldGz) && xerr != nil {
			t.Fatalf("the signed bundle was refused: %v", xerr)
		}
		if xerr != nil {
			ents, _ := os.ReadDir(dest)
			if len(ents) != 0 {
				t.Fatalf("extraction failed (%v) but left %d entries in the destination (first: %s)", xerr, len(ents), ents[0].Name())
			}
			return
		}
		gotManifest, err := got.MarshalCanonical()
		if err != nil || !bytes.Equal(gotManifest, wantManifest) {
			t.Fatalf("extraction succeeded with a manifest that is not the signed one (op=%d off=%d)", op, off)
		}
		for name, want := range files {
			b, err := os.ReadFile(filepath.Join(dest, name))
			if err != nil || !bytes.Equal(b, want) {
				t.Fatalf("extraction succeeded but %s does not hold the signed bytes (read err %v, op=%d off=%d)", name, err, op, off)
			}
		}
		// A successful extraction vouches for the whole gzip stream: it inflates to EOF
		// with a valid CRC-32 and length, with nothing after the member. (The tar
		// reader never reads past its end marker, so only the tail drain notices a
		// damaged trailer or appended bytes.)
		if zr, zerr := gzip.NewReader(bytes.NewReader(in)); zerr != nil {
			t.Fatalf("extraction succeeded on a stream whose gzip header does not parse: %v (op=%d off=%d)", zerr, op, off)
		} else if _, rerr := io.Copy(io.Discard, zr); rerr != nil {
			t.Fatalf("extraction succeeded on a gzip stream that does not inflate cleanly: %v (op=%d off=%d)", rerr, op, off)
		}
	})
}
