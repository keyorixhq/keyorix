// SPDX-License-Identifier: LicenseRef-Keyorix-LICENSE-1-pending

// Package magicpkg is the synthetic target of the dictgen and dict tests: two
// blocks guarded the way real parsers guard them, a 4-byte magic plus a
// version byte, and a string prefix.
package magicpkg

import (
	"bytes"
	"strings"
)

var fileMagic = [4]byte{'K', 'X', 'K', 'S'}

const (
	fileVersion = 0x01
	textPrefix  = "secret-v2:"
)

// Reach names the guarded block the input reached ("" for none).
func Reach(b []byte) string {
	if len(b) >= 5 && [4]byte(b[:4]) == fileMagic && b[4] == fileVersion {
		return "magic"
	}
	if strings.HasPrefix(string(b), textPrefix) {
		return "prefix"
	}
	if bytes.Equal(b, []byte("PING")) {
		return "ping"
	}
	switch string(b) {
	case "alpha":
		return "case"
	}
	if routes[string(b)] {
		return "map"
	}
	return ""
}

var routes = map[string]bool{"/v1/health": true}
