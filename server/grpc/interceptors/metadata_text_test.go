package interceptors

import (
	"context"
	"net"
	"strings"
	"testing"
	"unicode"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"

	"github.com/keyorixhq/keyorix/internal/logging"
	"github.com/keyorixhq/keyorix/pkg/textsafety"
)

// KXSAN-5 item 3: the gRPC metadata keys the server reads, and what each does with text a
// client chose. Keys read (server/grpc): authorization (token, never printed),
// x-forwarded-for / x-real-ip (parsed as IP addresses), x-request-id (log field),
// the keyorix client key (an authorization tag, compared, never printed), user-agent
// (stored on secret access logs). The proto has no bytes fields.
//
// Hostile values are built in code.

func metadataHostile() map[string]string {
	return map[string]string{
		"esc-sequence": "a" + string(rune(0x1b)) + "[2Kb",
		"line-feed":    "a" + string(rune(0x0a)) + "forged: line",
		"bidi":         "a" + string(rune(0x202e)) + "b",
		"very-long":    strings.Repeat("a", 100000),
	}
}

// A client x-request-id reaches the log only as a sanitised, length-capped field.
func TestMetadata_ClientRequestID_LogFieldIsSanitised(t *testing.T) {
	for label, v := range metadataHostile() {
		t.Run(label, func(t *testing.T) {
			ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs(RequestIDMetadataKey, v))
			ctx, _ = withServerRequestID(ctx)
			got := logging.HolderFrom(ctx).Snapshot().ClientRequestID
			assert.False(t, strings.ContainsFunc(got, func(r rune) bool { return r < 0x21 || r > 0x7e }),
				"the logged client request id holds a character outside printable ASCII")
			assert.LessOrEqual(t, len(got), 256, "the logged client request id must stay bounded")
		})
	}
}

// The user-agent is returned as sent: it is stored on secret access logs without a text
// rule (core.writeAccessLog). Pinned so a boundary rule for it changes this test on purpose;
// the readers of an access-log row encode it on output.
func TestMetadata_UserAgent_ReturnedAsSent(t *testing.T) {
	for label, v := range metadataHostile() {
		t.Run(label, func(t *testing.T) {
			ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs("user-agent", v))
			assert.Equal(t, v, ClientUserAgent(ctx))
			if label != "very-long" {
				// What every output encoder starts from: the shared line encoder leaves no
				// unsafe rune in it.
				enc := textsafety.Line(ClientUserAgent(ctx))
				for _, r := range enc {
					assert.False(t, textsafety.IsUnsafeRune(r) || unicode.IsControl(r), "encoded user-agent holds U+%04X", r)
				}
			}
		})
	}
}

// The forwarding headers count only as IP addresses: text that is not an address never
// becomes the attributed client address.
func TestMetadata_ForwardedFor_OnlyAddressesAttributed(t *testing.T) {
	for label, v := range metadataHostile() {
		t.Run(label, func(t *testing.T) {
			_, trusted, err := net.ParseCIDR("10.0.0.0/8")
			require.NoError(t, err)
			ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs("x-forwarded-for", v, "x-real-ip", v))
			ctx = peer.NewContext(ctx, &peer.Peer{Addr: &net.TCPAddr{IP: net.ParseIP("10.1.2.3"), Port: 1}})
			got := withForwardedPeer(ctx, []*net.IPNet{trusted})
			p, ok := peer.FromContext(got)
			require.True(t, ok)
			assert.Equal(t, "10.1.2.3", p.Addr.(*net.TCPAddr).IP.String(), "the peer must stay the TCP peer")
		})
	}
}
