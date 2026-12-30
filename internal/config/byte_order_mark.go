package config

import (
	"bytes"
	"fmt"
)

// utf8BOM is the UTF-8 encoding of U+FEFF, the byte-order mark.
var utf8BOM = []byte("\xef\xbb\xbf")

// refuseRepeatedLeadingBOM refuses config bytes that start with more than one
// byte-order mark, before anything decodes them: Keyorix reads a config file
// only in a form it can read back as written, and one leading mark (an
// editor's "UTF-8 with BOM") is the most it accepts. SaveFields refuses too, so
// it never rewrites such a file. What it does not check: a mark elsewhere in
// the file (at the start of a later line it reaches the strict decode as part
// of the key, which refuses it as unknown).
func refuseRepeatedLeadingBOM(data []byte) error {
	n := 0
	for bytes.HasPrefix(data, utf8BOM) {
		data = data[len(utf8BOM):]
		n++
	}
	if n < 2 {
		return nil
	}
	return fmt.Errorf("it starts with %d UTF-8 byte-order marks (U+FEFF) and at most one is accepted: remove the "+
		"extra marks (save the file as UTF-8 without BOM) and try again; nothing was read or written", n)
}
