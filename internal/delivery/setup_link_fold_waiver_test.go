package delivery

import (
	"net/mail"
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestStdlibCollapsesFoldedAddress pins the M3 waiver for fuzz-corpus#229 to its
// exact shape: a folded To line, an address that differs in whitespace only.
func TestStdlibCollapsesFoldedAddress(t *testing.T) {
	t.Parallel()
	want := &mail.Address{Address: "aaaa  @example.test"}
	oneSpace := &mail.Address{Address: "aaaa @example.test"}
	folded := []byte("Date: x\r\nTo: <\"aaaa \r\n \"@example.test>\r\nSubject: s\r\n\r\nbody")
	unfolded := []byte("Date: x\r\nTo: <\"aaaa  \"@example.test>\r\nSubject: s\r\n\r\nbody")
	foldedInBody := []byte("Date: x\r\nTo: <a@example.test>\r\n\r\nTo: z\r\n y")

	assert.True(t, stdlibCollapsesFoldedAddress(want, oneSpace, folded), "folded To, whitespace-only difference")
	assert.False(t, stdlibCollapsesFoldedAddress(want, oneSpace, unfolded), "an unfolded To line is not this defect")
	assert.False(t, stdlibCollapsesFoldedAddress(want, oneSpace, foldedInBody), "a fold after the header block does not count")
	assert.False(t, stdlibCollapsesFoldedAddress(want, &mail.Address{Address: "aaab @example.test"}, folded), "a non-whitespace difference still fails")
	assert.False(t, stdlibCollapsesFoldedAddress(want, &mail.Address{Address: "aaaa  @example.test"}, folded), "equal addresses need no waiver")
	assert.False(t, stdlibCollapsesFoldedAddress(nil, oneSpace, folded))
	assert.False(t, stdlibCollapsesFoldedAddress(want, nil, folded))
}
