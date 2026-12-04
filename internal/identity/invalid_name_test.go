package identity

import (
	"strings"
	"testing"
)

// The rejected name is caller input and must not be quoted back in the error
// (request-echo canary, fuzz-corpus#186); the position of the first bad rune is.
func TestInvalidNameErrorDoesNotEchoInput(t *testing.T) {
	const canary = "kxfM-ah914g"
	raw := "ab" + "\x00" + canary
	for name, fn := range map[string]func(string) error{
		"folded":  func(s string) error { _, err := NewFoldedName(s); return err },
		"address": func(s string) error { _, err := NewAddressName(s); return err },
	} {
		err := fn(raw)
		if err == nil {
			t.Fatalf("%s: NUL accepted", name)
		}
		msg := err.Error()
		if strings.Contains(msg, canary) || strings.Contains(msg, "ab") || strings.Contains(msg, "\x00") {
			t.Errorf("%s: error echoes the input: %q", name, msg)
		}
		if !strings.Contains(msg, "position 2") {
			t.Errorf("%s: error does not locate the bad rune: %q", name, msg)
		}
	}
}

// The position scan covers the first maxPositionScan runes and no more: a bad rune at
// the last scanned offset is located, one just past it is reported without a position,
// so an enormous rejected input costs a bounded scan.
func TestInvalidNamePositionScanIsBounded(t *testing.T) {
	for name, fn := range map[string]func(string) error{
		"folded":  func(s string) error { _, err := NewFoldedName(s); return err },
		"address": func(s string) error { _, err := NewAddressName(s); return err },
	} {
		last := strings.Repeat("a", maxPositionScan-1) + "\x00"
		if msg := fn(last).Error(); !strings.Contains(msg, "position 255") {
			t.Errorf("%s: bad rune at the last scanned offset not located: %q", name, msg)
		}
		past := strings.Repeat("a", maxPositionScan) + "\x00"
		if msg := fn(past).Error(); strings.Contains(msg, "position") {
			t.Errorf("%s: bad rune past the scan bound was located: %q", name, msg)
		}
	}
}
