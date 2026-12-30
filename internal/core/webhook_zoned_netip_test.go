package core

// webhook_zoned_netip_test.go — CORE-AUTHZ-LOWS-1 item 4. webhook_zoned_literal_test.go pins five
// zoned spellings through the two literal checks. This file widens that in two ways: the
// reference is net/netip (ParseAddr then WithZone("")), a parser that shares no code with the
// guard's netutil.ParseHostIP, and every case is also driven through the real send path
// (postJSONToURL) with an injected *http.Client, the case validateWebhookSendTimeURL exists for:
// the client's own dial guard is not there, so the literal check is the only thing between a
// stored URL and the request.

import (
	"context"
	"net/http"
	"net/netip"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWebhookZonedLiteral_AgreesWithNetipAndIsNeverSent(t *testing.T) {
	t.Parallel()
	refused := []string{
		"[fe80::1%25eth0]", "[fe80::1%25ETH0]", "[FE80::1%25eth0]", "[fe80::%25eth0]", "[::%25eth0]",
		"[::1%25lo]", "[::1%2525]", "[0:0:0:0:0:0:0:1%25lo]", "[0::1%25lo]",
		"[fe80::1%25eth0%25x]", "[fe80::1%25%65th0]", "[fe80::1%250]", "[fe80::1%2525eth0]", "[fe80::1%25-]", "[fe80::1%25é]",
		"[fe80::1%25eth0.]", "[fe80::1%25eth0]:443",
		"[::ffff:127.0.0.1%25lo]", "[::ffff:7f00:1%25lo]", "[::127.0.0.1%25lo]",
		"[64:ff9b::7f00:1%25lo]", "[64:ff9b::a9fe:a9fe%25eth0]", "[2002:7f00:1::%25lo]",
		"[fc00::1%25eth0]", "[fd12::1%25eth0]",
	}
	for _, h := range refused {
		raw := "https://" + h + "/hook"
		t.Run(h, func(t *testing.T) {
			u, err := url.Parse(raw)
			require.NoError(t, err)
			addr, err := netip.ParseAddr(u.Hostname())
			require.NoError(t, err, "the reference must read %q as an address", u.Hostname())
			require.True(t, sast2fuzzRefIsDisallowed(addr.WithZone("").AsSlice()), "the case must be in the disallow table")

			_, err = parseWebhookURLLiteral(raw)
			require.Error(t, err, "the send-time literal check must refuse %s", raw)
			assert.Contains(t, err.Error(), "private/link-local")

			called := false
			c := &KeyorixCore{httpClient: &http.Client{Transport: recordingNoNetworkRoundTripper{called: &called}}}
			_ = c.postJSONToURL(context.Background(), raw, map[string]string{"k": "v"})
			assert.False(t, called, "no request may be attempted to %s through an injected client", raw)
		})
	}

	// The control: a zoned address that is NOT in the table is not refused by the literal
	// check, so the refusals above are the address's doing and not a blanket refusal of zones.
	t.Run("zoned public address is not refused", func(t *testing.T) {
		raw := "https://[2001:4860:4860::8888%25eth0]/hook"
		u, err := url.Parse(raw)
		require.NoError(t, err)
		addr, err := netip.ParseAddr(u.Hostname())
		require.NoError(t, err)
		require.False(t, sast2fuzzRefIsDisallowed(addr.WithZone("").AsSlice()))
		_, err = parseWebhookURLLiteral(raw)
		assert.NoError(t, err)
	})
}
