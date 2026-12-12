package crypto

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// KEY-HYGIENE-1 F11: the env and exec providers leave no encoded copy of the
// KEK unwiped (exec_error_output_test.go: the exec error carries no helper
// output).

// TestExecStdoutBuffer_WipedOnEveryPath: once KEK returns, the stdout buffer is
// all zero, except when it IS the returned raw KEK (the caller wipes that).
func TestExecStdoutBuffer_WipedOnEveryPath(t *testing.T) {
	kek := testKEK()
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	hexFile := write("hex", []byte(hex.EncodeToString(kek)+"\n"))
	b64File := write("b64", []byte(base64.StdEncoding.EncodeToString(kek)))
	rawFile := write("raw", kek)
	shortFile := write("short", []byte(hex.EncodeToString(kek)[:50]))
	bigFile := write("big", bytes.Repeat([]byte(hex.EncodeToString(kek)), execMaxStdoutBytes/64+2))

	var seen *limitedBuffer
	execStdoutDone = func(b *limitedBuffer) { seen = b }
	t.Cleanup(func() { execStdoutDone = nil })

	for _, c := range []struct {
		name    string
		argv    []string
		ok, raw bool
	}{
		{"hex", []string{"cat", hexFile}, true, false},
		{"base64", []string{"cat", b64File}, true, false},
		{"raw", []string{"cat", rawFile}, true, true},
		{"decode-refused", []string{"cat", shortFile}, false, false},
		{"exit-after-output", []string{"sh", "-c", "cat \"$0\"; exit 2", hexFile}, false, false},
		{"over-the-cap", []string{"cat", bigFile}, false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			seen = nil
			got, err := NewExecKeyProvider(c.argv).KEK()
			if (err == nil) != c.ok {
				t.Fatalf("err = %v, want ok=%v", err, c.ok)
			}
			if c.ok && !bytes.Equal(got, kek) {
				t.Fatal("wrong KEK")
			}
			if seen == nil || cap(seen.buf) == 0 {
				t.Fatal("the stdout buffer was not observed")
			}
			whole := seen.buf[:cap(seen.buf)]
			if c.raw {
				if &got[0] != &whole[0] {
					t.Fatal("a raw KEK is expected to be the buffer itself")
				}
				return
			}
			if !validateAllZero(whole) {
				t.Fatalf("the stdout buffer (%d bytes) was not wiped", len(whole))
			}
		})
	}
}

// TestLimitedBuffer_GrowWipesTheOldArray: when the buffer outgrows its backing
// array the old one, which holds a copy of the output, is zeroed.
func TestLimitedBuffer_GrowWipesTheOldArray(t *testing.T) {
	b := &limitedBuffer{max: 1 << 16}
	first := bytes.Repeat([]byte{0xAB}, limitedBufferMinGrow-1)
	_, _ = b.Write(first)
	old := b.buf[:cap(b.buf)]
	_, _ = b.Write(bytes.Repeat([]byte{0xCD}, 700))
	if &old[0] == &b.buf[0] {
		t.Fatal("the buffer did not move; the test needs a write that outgrows it")
	}
	if !validateAllZero(old) {
		t.Fatal("the old backing array still holds the output")
	}
	if want := append(append([]byte{}, first...), bytes.Repeat([]byte{0xCD}, 700)...); !bytes.Equal(b.Bytes(), want) {
		t.Fatal("the output was not kept across the move")
	}
}

// TestLimitedBuffer_ReadFromCap: ReadFrom keeps output of exactly max bytes,
// flags one byte more as exceeded (keeping max bytes), and drains the rest.
func TestLimitedBuffer_ReadFromCap(t *testing.T) {
	for _, c := range []struct {
		max, n   int
		exceeded bool
	}{{10, 10, false}, {10, 11, true}, {1000, 999, false}, {1000, 1001, true}, {600, 5000, true}, {64, 0, false}} {
		in := bytes.Repeat([]byte("k"), c.n)
		b := &limitedBuffer{max: c.max}
		total, err := b.ReadFrom(bytes.NewReader(in))
		if err != nil || total != int64(c.n) {
			t.Fatalf("max=%d n=%d: ReadFrom = %d, %v", c.max, c.n, total, err)
		}
		if b.exceeded != c.exceeded || len(b.Bytes()) != min(c.n, c.max) {
			t.Fatalf("max=%d n=%d: exceeded=%v len=%d", c.max, c.n, b.exceeded, len(b.Bytes()))
		}
	}
}

// TestDecodeOwnedKeyMaterial_WipesTheEncodedCopy: the env provider's []byte
// copy of the variable (and the file and exec buffers) are zeroed after an
// encoded KEK is decoded or refused; a raw KEK is returned as the buffer.
func TestDecodeOwnedKeyMaterial_WipesTheEncodedCopy(t *testing.T) {
	kek := testKEK()
	for _, c := range []struct {
		name string
		in   string
		ok   bool
	}{
		{"hex", hex.EncodeToString(kek), true},
		{"base64", base64.StdEncoding.EncodeToString(kek), true},
		{"refused", hex.EncodeToString(kek)[:40], false},
		{"all-zero-hex", strings.Repeat("0", 64), false},
	} {
		t.Run(c.name, func(t *testing.T) {
			buf := []byte(c.in)
			got, err := decodeOwnedKeyMaterial(buf, buf, "env")
			if (err == nil) != c.ok || (c.ok && !bytes.Equal(got, kek)) {
				t.Fatalf("decode = %x, %v", got, err)
			}
			if !validateAllZero(buf[:cap(buf)]) {
				t.Fatal("the encoded copy was not wiped")
			}
		})
	}
	raw := append([]byte(nil), kek...)
	got, err := decodeOwnedKeyMaterial(raw, raw, "env")
	if err != nil || &got[0] != &raw[0] || !bytes.Equal(got, kek) {
		t.Fatalf("a raw KEK must be returned as is: %v", err)
	}
	t.Setenv("KEY_HYGIENE_ENV_KEK", hex.EncodeToString(kek))
	if got, err := NewEnvKeyProvider("KEY_HYGIENE_ENV_KEK").KEK(); err != nil || !bytes.Equal(got, kek) {
		t.Fatalf("env provider: %v", err)
	}
}
