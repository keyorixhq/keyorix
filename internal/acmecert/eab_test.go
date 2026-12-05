package acmecert

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
)

const (
	testKID = "kid-SECRETISH-4711"
	// 32 bytes, base64url without padding, as CAs show it; the marker makes a
	// leak into an error text easy to spot.
	testHMACMarker = "HMACMARKERxxxxxxxxxxxxxxxxxxxxxx"
)

var testHMAC = base64.RawURLEncoding.EncodeToString([]byte(testHMACMarker))

func writeSecret(t *testing.T, dir, name, content string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(p, []byte(content), mode))
	require.NoError(t, os.Chmod(p, mode))
	return p
}

func clearEABEnv(t *testing.T) {
	for _, v := range []string{EABKeyIDEnv, EABHMACKeyEnv, EABKeyIDEnv + "_FILE", EABHMACKeyEnv + "_FILE"} {
		t.Setenv(v, "")
	}
}

func TestLoadEAB_Sources(t *testing.T) {
	t.Run("none configured", func(t *testing.T) {
		clearEABEnv(t)
		eab, err := LoadEAB(config.ACMECertConfig{})
		require.NoError(t, err)
		assert.Nil(t, eab)
	})
	t.Run("files", func(t *testing.T) {
		clearEABEnv(t)
		dir := t.TempDir()
		a := config.ACMECertConfig{
			EABKeyIDFile:   writeSecret(t, dir, "kid", testKID+"\n", 0o644),
			EABHMACKeyFile: writeSecret(t, dir, "hmac", testHMAC+"\n", 0o600),
		}
		eab, err := LoadEAB(a)
		require.NoError(t, err)
		assert.Equal(t, testKID, eab.KID)
		assert.Equal(t, []byte(testHMACMarker), eab.Key)
	})
	t.Run("environment, padded encoding", func(t *testing.T) {
		clearEABEnv(t)
		t.Setenv(EABKeyIDEnv, testKID)
		t.Setenv(EABHMACKeyEnv, base64.URLEncoding.EncodeToString([]byte(testHMACMarker+"x")))
		eab, err := LoadEAB(config.ACMECertConfig{})
		require.NoError(t, err)
		assert.Equal(t, testKID, eab.KID)
		assert.Equal(t, []byte(testHMACMarker+"x"), eab.Key)
	})
}

// TestLoadEAB_Refusals: every refusal names where the value came from and
// never carries the key id or the HMAC key (ADR-126 PR-11 brief: "never
// logged, never in an error text").
func TestLoadEAB_Refusals(t *testing.T) {
	cases := []struct {
		name    string
		setup   func(t *testing.T, dir string) config.ACMECertConfig
		wantErr string
	}{
		{"key id in the environment only", func(t *testing.T, _ string) config.ACMECertConfig {
			t.Setenv(EABKeyIDEnv, testKID)
			return config.ACMECertConfig{}
		}, "go together"},
		{"hmac key in the environment only", func(t *testing.T, _ string) config.ACMECertConfig {
			t.Setenv(EABHMACKeyEnv, testHMAC)
			return config.ACMECertConfig{}
		}, "go together"},
		{"files and environment", func(t *testing.T, dir string) config.ACMECertConfig {
			t.Setenv(EABHMACKeyEnv, testHMAC)
			return config.ACMECertConfig{EABKeyIDFile: writeSecret(t, dir, "kid", testKID, 0o600), EABHMACKeyFile: writeSecret(t, dir, "hmac", testHMAC, 0o600)}
		}, "set twice"},
		{"hmac file readable by others", func(t *testing.T, dir string) config.ACMECertConfig {
			return config.ACMECertConfig{EABKeyIDFile: writeSecret(t, dir, "kid", testKID, 0o600), EABHMACKeyFile: writeSecret(t, dir, "hmac", testHMAC, 0o644)}
		}, "eab_hmac_key_file"},
		{"hmac file missing", func(t *testing.T, dir string) config.ACMECertConfig {
			return config.ACMECertConfig{EABKeyIDFile: writeSecret(t, dir, "kid", testKID, 0o600), EABHMACKeyFile: filepath.Join(dir, "nope")}
		}, "eab_hmac_key_file"},
		{"hmac key not base64url", func(t *testing.T, _ string) config.ACMECertConfig {
			t.Setenv(EABKeyIDEnv, testKID)
			t.Setenv(EABHMACKeyEnv, testHMACMarker+"!!")
			return config.ACMECertConfig{}
		}, "is not base64url"},
		{"hmac key too short", func(t *testing.T, _ string) config.ACMECertConfig {
			t.Setenv(EABKeyIDEnv, testKID)
			t.Setenv(EABHMACKeyEnv, base64.RawURLEncoding.EncodeToString([]byte("HMACMARKER")))
			return config.ACMECertConfig{}
		}, "is too short"},
		{"empty key id file", func(t *testing.T, dir string) config.ACMECertConfig {
			return config.ACMECertConfig{EABKeyIDFile: writeSecret(t, dir, "kid", "\n", 0o600), EABHMACKeyFile: writeSecret(t, dir, "hmac", testHMAC, 0o600)}
		}, "key id (server.certificates.acme.eab_key_id_file) is empty"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clearEABEnv(t)
			eab, err := LoadEAB(tc.setup(t, t.TempDir()))
			require.Error(t, err)
			assert.Nil(t, eab)
			assert.Contains(t, err.Error(), tc.wantErr)
			for _, secret := range []string{testKID, testHMAC, "HMACMARKER"} {
				assert.NotContains(t, err.Error(), secret, "an EAB refusal must not echo the key id or the key")
			}
		})
	}
}

// TestLoadEAB_StringRedactsKey: the binding is handed to autocert, whose
// errors may format it; acme's own String keeps the key out.
func TestLoadEAB_StringRedactsKey(t *testing.T) {
	clearEABEnv(t)
	t.Setenv(EABKeyIDEnv, testKID)
	t.Setenv(EABHMACKeyEnv, testHMAC)
	eab, err := LoadEAB(config.ACMECertConfig{})
	require.NoError(t, err)
	assert.NotContains(t, eab.String(), "HMACMARKER")
}

// TestEABKeyIDEnvMatchesLookup: LoadEAB spells the variable as a literal (the
// live-lookup guard needs one); it must be the exported name.
func TestEABKeyIDEnvMatchesLookup(t *testing.T) {
	clearEABEnv(t)
	t.Setenv(EABKeyIDEnv, testKID)
	t.Setenv(EABHMACKeyEnv, testHMAC)
	eab, err := LoadEAB(config.ACMECertConfig{})
	require.NoError(t, err)
	require.NotNil(t, eab)
	assert.Equal(t, testKID, eab.KID)
}
