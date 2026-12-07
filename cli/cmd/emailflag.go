package cmd

import (
	"encoding/json"
	"strings"

	types "github.com/oapi-codegen/runtime/types"
)

// cliEmailAddress turns an --email style flag value into the generated client's
// Email type, refusing a value the client would not send as typed.
//
// The oapi-codegen runtime's MarshalJSON parses an Email with net/mail and sends
// only m.Address. A quoted local part ("a b"@example.com) is therefore sent as the
// unquoted a b@example.com, and a display name ("Bob <bob@example.com>") is
// dropped: a value typed on the command line would silently become a different
// address. (Since v1.10.0 UnmarshalJSON rejects such values on decode; MarshalJSON
// still rewrites them.) The runtime is third-party code, so the check lives here:
// one error that names the flag, raised before anything is sent. The value is not
// echoed back.
//
// hint is appended to the "not a valid email address" error (may be empty).
func cliEmailAddress(flag, value, hint string) (types.Email, error) {
	value = strings.TrimSpace(value)
	e := types.Email(value)
	b, err := e.MarshalJSON()
	if err != nil {
		return "", usageErrorf("--%s is not a valid email address.%s", flag, hint)
	}
	var sent string
	if err := json.Unmarshal(b, &sent); err != nil || sent != value {
		return "", usageErrorf("--%s must be a plain name@domain.tld address: a quoted local part or a display name "+
			"cannot be sent unchanged by this client.%s", flag, hint)
	}
	return e, nil
}
