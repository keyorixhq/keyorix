package acmecert

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/acme"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/secretenv"
)

// EABKeyIDEnv and EABHMACKeyEnv carry the external account binding when it
// does not come from server.certificates.acme.eab_key_id_file and
// eab_hmac_key_file. Their _FILE forms work like every other Keyorix secret
// variable. Never a command-line argument.
const (
	EABKeyIDEnv   = "KEYORIX_ACME_EAB_KEY_ID"   // #nosec G101 -- environment variable name, not a credential
	EABHMACKeyEnv = "KEYORIX_ACME_EAB_HMAC_KEY" // #nosec G101 -- environment variable name, not a credential
)

// minEABKeyBytes refuses a decoded HMAC key too short to be one a CA issued
// (CAs issue 32 bytes or more); a shorter value is a wrong or truncated paste.
const minEABKeyBytes = 16

// LoadEAB returns the external account binding of source acme, or nil when
// none is configured. It comes either from the two config files or from the
// two environment variables, never half from each. The HMAC key is a secret:
// its file must be regular, 0600/0400 and owned by the server user or root,
// and no error text carries the key id or the key.
func LoadEAB(a config.ACMECertConfig) (*acme.ExternalAccountBinding, error) {
	// The literal is EABKeyIDEnv: the live-lookup guard in internal/config
	// judges secretenv.Lookup names only when they are string literals.
	kidEnv, kidFound, err := secretenv.Lookup("KEYORIX_ACME_EAB_KEY_ID")
	if err != nil {
		return nil, err
	}
	keyEnv, keyFound, err := secretenv.LookupChecked(EABHMACKeyEnv)
	if err != nil {
		return nil, err
	}
	filesSet := a.EABKeyIDFile != "" || a.EABHMACKeyFile != ""
	switch {
	case filesSet && (kidFound || keyFound):
		return nil, fmt.Errorf("the ACME external account binding is set twice: server.certificates.acme.eab_*_file and %s/%s; set it in one place", EABKeyIDEnv, EABHMACKeyEnv)
	case !filesSet && kidFound != keyFound:
		return nil, fmt.Errorf("%s and %s go together: external account binding needs both the key id and the HMAC key, or neither", EABKeyIDEnv, EABHMACKeyEnv)
	case !filesSet && !kidFound:
		return nil, nil
	}

	kidWhere, keyWhere := EABKeyIDEnv, EABHMACKeyEnv
	if filesSet {
		// Validate already refuses one file without the other; repeated here for
		// a caller that skipped it.
		if a.EABKeyIDFile == "" || a.EABHMACKeyFile == "" {
			return nil, errors.New("server.certificates.acme.eab_key_id_file and eab_hmac_key_file go together: set both or neither")
		}
		kidWhere, keyWhere = "server.certificates.acme.eab_key_id_file", "server.certificates.acme.eab_hmac_key_file"
		if kidEnv, err = readEABFile(kidWhere, a.EABKeyIDFile, false); err != nil {
			return nil, err
		}
		if keyEnv, err = readEABFile(keyWhere, a.EABHMACKeyFile, true); err != nil {
			return nil, err
		}
	}
	kid := strings.TrimSpace(kidEnv)
	if kid == "" {
		return nil, fmt.Errorf("the ACME external account binding key id (%s) is empty", kidWhere)
	}
	key, err := decodeEABKey(strings.TrimSpace(keyEnv))
	if err != nil {
		return nil, fmt.Errorf("the ACME external account binding HMAC key (%s) %w", keyWhere, err)
	}
	return &acme.ExternalAccountBinding{KID: kid, Key: key}, nil
}

// readEABFile reads one binding file. secret applies the secret-file
// ownership and mode rule (the HMAC key); the key id is an identifier.
func readEABFile(key, path string, secret bool) (string, error) {
	f, info, err := secretenv.OpenRegular(path, 0)
	if err != nil {
		return "", fmt.Errorf("%s: %w", key, err)
	}
	defer func() { _ = f.Close() }()
	if secret {
		if err := secretenv.CheckInfo(info); err != nil {
			return "", fmt.Errorf("%s: %w", key, err)
		}
	}
	data, err := secretenv.ReadCapped(f, info)
	if err != nil {
		return "", fmt.Errorf("%s: %w", key, err)
	}
	s := string(data)
	clear(data)
	return s, nil
}

// decodeEABKey decodes the HMAC key, which CAs hand out base64url-encoded
// (RFC 8555 section 7.3.4), padded or not. The returned errors never carry
// the input or the decoder's position in it.
func decodeEABKey(s string) ([]byte, error) {
	if s == "" {
		return nil, errors.New("is empty")
	}
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding} {
		if b, err := enc.DecodeString(s); err == nil {
			if len(b) < minEABKeyBytes {
				clear(b)
				return nil, fmt.Errorf("is too short (%d bytes after decoding, a CA's key has at least %d): check that the whole value was copied", len(b), minEABKeyBytes)
			}
			return b, nil
		}
	}
	return nil, errors.New("is not base64url, the encoding ACME CAs hand it out in: copy it exactly as the CA shows it")
}
