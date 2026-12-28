// hardened_client_aws.go — the one piece of the shared hardened-client
// tooling (hardened_client.go) that needs the AWS SDK: awsBaseTransport,
// called only from awssm.go's client() (itself gated !noaws, ADR-109 step 6).
// Split into its own !noaws-gated file so a noaws build never links
// aws-sdk-go-v2/aws/transport/http.
//
//go:build !noaws

package connect

import (
	"net/http"

	"github.com/keyorixhq/keyorix/internal/awstransport"
)

// awsBaseTransport returns a REAL clone of aws-sdk-go-v2's own default
// transport, via the SDK's own exported constructor (through
// awstransport.Transport, the one place every Keyorix AWS client gets its
// transport) — not a hand-copied literal, so it tracks the SDK's timeouts and
// pool sizes automatically across version bumps. The one deliberate
// difference: the SDK's FIPS-mode TLS group list
// (DefaultHTTPTransportTLSCurvePreferencesFIPS) is cleared, so Go's own
// FIPS-approved defaults, which include the hybrid X25519MLKEM768, apply
// (ADR-143, docs/post-quantum-transport.md).
func awsBaseTransport() *http.Transport {
	return awstransport.Transport()
}
