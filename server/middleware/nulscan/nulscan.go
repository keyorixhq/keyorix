package nulscan

import "bytes"

// JSONHasNUL reports a raw 0x00 byte, or the six-character escape \u0000 that is not
// itself escaped (an even run of backslashes before the backslash that starts it).
func JSONHasNUL(b []byte) bool {
	if bytes.IndexByte(b, 0) >= 0 {
		return true
	}
	const esc = `\u0000`
	for off := 0; ; {
		i := bytes.Index(b[off:], []byte(esc))
		if i < 0 {
			return false
		}
		i += off
		n := 0
		for j := i - 1; j >= 0 && b[j] == '\\'; j-- {
			n++
		}
		if n%2 == 0 {
			return true
		}
		off = i + 1
	}
}
