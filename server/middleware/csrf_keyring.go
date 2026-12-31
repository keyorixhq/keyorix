package middleware

import (
	"context"
	"errors"
	"fmt"

	"github.com/keyorixhq/keyorix/server/middleware/csrfguard"
)

// csrfKeyringMetadataKey is the system_metadata row that holds the CSRF HMAC
// key ring. Every replica reads the same row, so a token minted by one replica
// verifies on every other, and the ring survives a restart.
const csrfKeyringMetadataKey = "csrf_hmac_keyring" // #nosec G101 -- metadata key name, not a credential

// CSRFKeyringMetadataKey is csrfKeyringMetadataKey for the admin command that
// reads the row before rotating it.
const CSRFKeyringMetadataKey = csrfKeyringMetadataKey

const casAttempts = 3

// CSRFKeyStore is the slice of storage the key ring needs: the system_metadata
// singleton row and its compare-and-set (so two replicas starting at once
// settle on one ring).
type CSRFKeyStore interface {
	GetSystemMetadata(ctx context.Context, key string) (value string, found bool, err error)
	CompareAndSetSystemMetadata(ctx context.Context, key, old string, oldFound bool, value string) (bool, error)
}

// LoadCSRFKeyring returns the stored key ring, creating it with one fresh
// random key on first use. A stored ring that does not parse is an error, not
// a silent regeneration: the caller fails closed.
func LoadCSRFKeyring(ctx context.Context, store CSRFKeyStore) (*csrfguard.Keyring, error) {
	for range casAttempts {
		raw, found, err := store.GetSystemMetadata(ctx, csrfKeyringMetadataKey)
		if err != nil {
			return nil, fmt.Errorf("read CSRF key ring: %w", err)
		}
		if found {
			return csrfguard.ParseKeyring(raw)
		}
		ring, err := csrfguard.NewKeyring(nil)
		if err != nil {
			return nil, err
		}
		swapped, err := store.CompareAndSetSystemMetadata(ctx, csrfKeyringMetadataKey, "", false, ring.Encode())
		if err != nil {
			return nil, fmt.Errorf("store CSRF key ring: %w", err)
		}
		if swapped {
			return ring, nil
		}
		// Another replica stored its ring first: read and use that one.
	}
	return nil, errors.New("CSRF key ring: the stored row kept changing; retry the start")
}

// RotateCSRFKeyring puts a fresh key at the front of the stored ring and keeps
// the key it replaces as the only previous one. Running servers load the ring
// once and keep it, so every replica must be restarted after a rotation.
func RotateCSRFKeyring(ctx context.Context, store CSRFKeyStore) (*csrfguard.Keyring, error) {
	for range casAttempts {
		raw, found, err := store.GetSystemMetadata(ctx, csrfKeyringMetadataKey)
		if err != nil {
			return nil, fmt.Errorf("read CSRF key ring: %w", err)
		}
		var prev *csrfguard.Keyring
		if found {
			if prev, err = csrfguard.ParseKeyring(raw); err != nil {
				return nil, err
			}
		}
		ring, err := csrfguard.NewKeyring(prev)
		if err != nil {
			return nil, err
		}
		swapped, err := store.CompareAndSetSystemMetadata(ctx, csrfKeyringMetadataKey, raw, found, ring.Encode())
		if err != nil {
			return nil, fmt.Errorf("store CSRF key ring: %w", err)
		}
		if swapped {
			return ring, nil
		}
	}
	return nil, errors.New("CSRF key ring: the stored row kept changing during rotation; retry")
}
