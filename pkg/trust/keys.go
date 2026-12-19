package trust

// Build-time-embedded trusted public keys (ADR-062). These are set via -ldflags at
// release time, each a comma-separated list of "keyID=base64publickey", optionally with the
// key's last valid day (UTC) as "keyID=base64publickey@YYYY-MM-DD" (see parseKeySpec):
//
//	go build -ldflags "\
//	  -X github.com/keyorixhq/keyorix/pkg/trust.updateKeysB64=upd-2026=<base64> \
//	  -X github.com/keyorixhq/keyorix/pkg/trust.licenseKeysB64=lic-2026=<base64>"
//
// They default to empty, so a plain `go build` trusts no keys and every Verify fails
// closed. `keyorix trust keygen` prints the key line and the exact -ldflags snippet for a
// generated key; `keyorix trust list` prints the keys a binary embeds.
// The Makefile wires these from the TRUST_UPDATE_KEYS / TRUST_LICENSE_KEYS variables.
var (
	updateKeysB64  string
	licenseKeysB64 string
)

// DefaultRegistry builds the registry from the embedded keys. It errors only if an
// embedded spec is malformed (a build/release misconfiguration), not if it is empty.
func DefaultRegistry() (*KeyRegistry, error) {
	r := NewRegistry()
	for purpose, spec := range map[Purpose]string{
		PurposeUpdate:  updateKeysB64,
		PurposeLicense: licenseKeysB64,
	} {
		parsed, err := parseKeySpec(spec)
		if err != nil {
			return nil, err
		}
		for keyID, key := range parsed {
			if err := r.add(purpose, keyID, key.pub, key.expires); err != nil {
				return nil, err
			}
		}
	}
	return r, nil
}
