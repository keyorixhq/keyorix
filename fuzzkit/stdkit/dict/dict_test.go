// SPDX-License-Identifier: LicenseRef-Keyorix-LICENSE-1-pending

package dict

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

func TestDecode_ByteIndex(t *testing.T) {
	d := FromStrings(ByteIndex, "KXKS", "v2:", "KXKS", "")
	if d.Len() != 2 {
		t.Fatalf("Len = %d, want 2 (duplicate and empty dropped)", d.Len())
	}
	cases := []struct{ in, want string }{
		{"", ""},
		{"\x00", "KXKS"},
		{"\x00\x01", "KXKSv2:"},
		{"\x00\x02z", "KXKS\x02z"}, // unknown index falls through raw
		{"abc", "abc"},
		{"\x01\xff", "v2:\xff"},
	}
	for _, c := range cases {
		if got := d.Decode([]byte(c.in)); string(got) != c.want {
			t.Errorf("Decode(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestDecode_VarintIndex(t *testing.T) {
	toks := make([]string, 300)
	for i := range toks {
		toks[i] = "t" + strings.Repeat("x", i)
	}
	d := FromStrings(VarintIndex, toks...)
	// 299 = 0xab 0x02 as a uvarint; 300 is out of range and stays raw; a
	// truncated varint at the end stays raw.
	in := []byte{0x00, 0xab, 0x02, 0xac, 0x02, 0x80}
	want := "t" + toks[299] + "\xac\x02\x80"
	if got := d.Decode(in); string(got) != want {
		t.Errorf("Decode = %q, want %q", got, want)
	}
}

func TestDecode_ZeroDictIsIdentity(t *testing.T) {
	var d *Dict
	if got := d.Decode([]byte("raw")); string(got) != "raw" {
		t.Errorf("nil Dict Decode = %q", got)
	}
	if got := New(ByteIndex).Decode([]byte{0, 1}); !bytes.Equal(got, []byte{0, 1}) {
		t.Errorf("empty Dict Decode = %v", got)
	}
}

func TestEncode_RoundTrip(t *testing.T) {
	for _, mode := range []Mode{ByteIndex, VarintIndex} {
		d := FromStrings(mode, "KXKS", "\x01")
		parts := [][]byte{[]byte("KXKS"), []byte("\x01"), []byte("payload")}
		in, err := d.Encode(parts...)
		if err != nil {
			t.Fatalf("mode %d: %v", mode, err)
		}
		if got := d.Decode(in); string(got) != "KXKS\x01payload" {
			t.Errorf("mode %d: Decode(Encode) = %q", mode, got)
		}
		if _, err := d.Encode([]byte{0x00}); !errors.Is(err, ErrNotRepresentable) {
			t.Errorf("mode %d: raw byte 0x00 encoded, err = %v", mode, err)
		}
	}
}

func TestFileFormat_RoundTrip(t *testing.T) {
	toks := [][]byte{
		[]byte("plain"), []byte("two words"), []byte(" lead"), []byte("trail "),
		[]byte("#hash"), []byte(`"quoted"`), []byte("new\nline"), {0xff, 0x00},
		[]byte("ünïcode"),
	}
	var buf bytes.Buffer
	if err := Write(&buf, toks); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(buf.String(), "plain\ntwo words\n\" lead\"\n") {
		t.Errorf("unexpected encoding:\n%s", buf.String())
	}
	got, err := Parse(strings.NewReader("# comment\n\n" + buf.String()))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.EqualFunc(got, toks, bytes.Equal) {
		t.Errorf("round trip: got %q, want %q", got, toks)
	}
	if _, err := Parse(strings.NewReader("\"unterminated\n")); err == nil || !strings.Contains(err.Error(), "line 1") {
		t.Errorf("bad quoted line: err = %v", err)
	}
}

func TestLoad(t *testing.T) {
	fsys := fstest.MapFS{"m.dict": {Data: []byte("KXKS\n\"\\x01\"\n")}}
	d, err := Load(ByteIndex, fsys, "m.dict")
	if err != nil {
		t.Fatal(err)
	}
	if got := d.Decode([]byte{0, 1}); string(got) != "KXKS\x01" {
		t.Errorf("Decode = %q", got)
	}
	if _, err := Load(ByteIndex, fsys, "missing.dict"); err == nil {
		t.Error("missing file loaded")
	}
}

func TestWrap_PassesDecodedBytes(t *testing.T) {
	d := FromStrings(ByteIndex, "KXKS")
	var seen []byte
	body := Wrap(d, func(tag string, data []byte) {
		if tag != "t" {
			t.Errorf("tag = %q", tag)
		}
		seen = data
	})
	body("t", []byte{0, 'x'})
	if string(seen) != "KXKSx" {
		t.Errorf("body got %q", seen)
	}
}
