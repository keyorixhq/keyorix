package delivery

import (
	"net/mail"
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestStdlibCollapsesFoldedAddress pins the M3 waiver for fuzz-corpus#229 to its
// exact shape: a folded To line that, unfolded as RFC 5322 section 2.2.3 says,
// encodes the recipient exactly, while net/textproto's reading of it differs.
func TestStdlibCollapsesFoldedAddress(t *testing.T) {
	t.Parallel()
	want := &mail.Address{Address: "aaaa  @example.test"}
	oneSpace := &mail.Address{Address: "aaaa @example.test"}
	folded := []byte("Date: x\r\nTo: <\"aaaa \r\n \"@example.test>\r\nSubject: s\r\n\r\nbody")
	unfolded := []byte("Date: x\r\nTo: <\"aaaa  \"@example.test>\r\nSubject: s\r\n\r\nbody")
	foldedInBody := []byte("Date: x\r\nTo: <a@example.test>\r\n\r\nTo: z\r\n y")
	foldedOtherAddress := []byte("Date: x\r\nTo: <\"aaab \r\n \"@example.test>\r\nSubject: s\r\n\r\nbody")
	foldedInDisplayName := []byte("Date: x\r\nTo: \"Long Name\"\r\n <a@example.test>\r\nSubject: s\r\n\r\nbody")

	assert.True(t, stdlibCollapsesFoldedAddress(want, oneSpace, folded), "folded To, textproto lost one space")
	assert.False(t, stdlibCollapsesFoldedAddress(want, oneSpace, unfolded), "an unfolded To line is not this defect")
	assert.False(t, stdlibCollapsesFoldedAddress(want, oneSpace, foldedInBody), "a fold after the header block does not count")
	assert.False(t, stdlibCollapsesFoldedAddress(want, &mail.Address{Address: "aaab @example.test"}, folded), "a non-whitespace difference still fails")
	assert.False(t, stdlibCollapsesFoldedAddress(want, &mail.Address{Address: "aaaa  @example.test"}, folded), "equal addresses need no waiver")
	assert.False(t, stdlibCollapsesFoldedAddress(nil, oneSpace, folded))
	assert.False(t, stdlibCollapsesFoldedAddress(want, nil, folded))

	// The waiver is a positive check on the header: shapes net/textproto cannot
	// produce, or a header that does not itself encode want, still fail M3.
	assert.False(t, stdlibCollapsesFoldedAddress(want, &mail.Address{Address: "a aaa @example.test"}, folded), "a space in a different position")
	assert.False(t, stdlibCollapsesFoldedAddress(want, &mail.Address{Address: "aaaa   @example.test"}, folded), "an added space, which textproto never produces")
	assert.False(t, stdlibCollapsesFoldedAddress(want, &mail.Address{Address: "aaaa@example.test"}, folded), "every space dropped")
	assert.False(t, stdlibCollapsesFoldedAddress(want, oneSpace, foldedOtherAddress), "the folded header unfolds to a different address")
	assert.False(t, stdlibCollapsesFoldedAddress(
		&mail.Address{Address: "a  b@example.test"}, &mail.Address{Address: "a b@example.test"}, foldedInDisplayName),
		"a fold in the display name does not excuse a changed address")
}
