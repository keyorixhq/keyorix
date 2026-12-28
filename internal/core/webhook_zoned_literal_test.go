package core

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// REVIEW-6160 LOW: the SSRF fuzz oracle (sast2fuzzRefIsDisallowed) parses the host
// with net.ParseIP, which rejects RFC 4007 zone syntax, so a zoned IPv6 literal such
// as [fe80::1%25eth0] was never compared against the reference table. These tests
// pin what production does with the zoned forms: the literal check in
// parseWebhookURLLiteral and the create-time validator must refuse every zoned
// literal whose address is in the disallowed table, and accept a zoned public one
// only where the resolver agrees.
var zonedLiteralCases = []struct {
	name string
	raw  string
}{
	{"link-local zoned", "https://[fe80::1%25eth0]/hook"},
	{"loopback zoned", "https://[::1%25lo]/hook"},
	{"unique-local zoned", "https://[fc00::1%25eth0]/hook"},
	{"v4-mapped private zoned", "https://[::ffff:10.0.0.5%25eth0]/hook"},
	{"nat64 imds zoned", "https://[64:ff9b::a9fe:a9fe%25eth0]/hook"},
}

func TestParseWebhookURLLiteral_RefusesZonedDisallowedIPv6(t *testing.T) {
	for _, tc := range zonedLiteralCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseWebhookURLLiteral(tc.raw)
			require.Error(t, err, "%s must be refused by the send-time literal check", tc.raw)
			assert.Contains(t, err.Error(), "private/link-local")
		})
	}
}

func TestValidateWebhookURL_RefusesZonedDisallowedIPv6(t *testing.T) {
	for _, tc := range zonedLiteralCases {
		t.Run(tc.name, func(t *testing.T) {
			require.Error(t, validateWebhookURL(tc.raw), "%s must be refused at create", tc.raw)
		})
	}
}
