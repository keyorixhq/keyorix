package admin

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/i18n"
)

// COMPOSE-RESTORE-WIPED-VOLUMES-1 (#5356): the documented Compose restore runs
// `backend ./keyorix-server admin restore` as a one-off container on freshly
// wiped volumes. That run skips the entrypoint's first-boot generation, so none
// of the files the SHIPPED keyorix.docker.yaml names under /app/tls exist yet
// (server.crt, server.key, metrics_token). This loads the real shipped file,
// with only the container paths moved under a temp dir, and requires restore's
// config loader to accept the wiped state.
func TestLoadConfigForRestore_ShippedComposeConfigOnWipedVolumes(t *testing.T) {
	require.NoError(t, i18n.InitializeForTesting())
	orig := configPathFlag
	t.Cleanup(func() { configPathFlag = orig })

	raw, err := os.ReadFile(filepath.Join("..", "..", "keyorix.docker.yaml")) // #nosec G304 -- fixed repo-relative name
	require.NoError(t, err)
	body := string(raw)

	dir := t.TempDir()
	// The postgres CA is a Docker secret, present on a wiped host (compose
	// mounts it from secrets/); everything under /app/tls and /app/keys is not.
	caPath := filepath.Join(dir, "postgres_tls_cert")
	require.NoError(t, os.WriteFile(caPath, selfSignedCertPEM(t), 0o600))
	for from, to := range map[string]string{
		"/run/secrets/postgres_tls_cert": caPath,
		"/app/tls":                       filepath.Join(dir, "tls"),
		"/app/keys":                      filepath.Join(dir, "keys"),
	} {
		require.Contains(t, body, from, "the shipped config no longer names %s; update this test", from)
		body = strings.ReplaceAll(body, from, to)
	}
	cfgPath := filepath.Join(dir, "keyorix.yaml")
	require.NoError(t, os.WriteFile(cfgPath, []byte(body), 0o600))
	configPathFlag = cfgPath

	cfg, err := loadConfigForRestore()
	require.NoError(t, err, "restore must load the shipped compose config with /app/tls empty")
	require.Equal(t, filepath.Join(dir, "tls", "metrics_token"), cfg.Server.HTTP.MetricsTokenFile)
	_, statErr := os.Stat(filepath.Join(dir, "tls"))
	require.ErrorIs(t, statErr, os.ErrNotExist, "loading the config must not create the TLS dir")

	_, err = loadConfig()
	require.Error(t, err, "every other admin command keeps refusing the missing token file")
}

func selfSignedCertPEM(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "postgres"},
		DNSNames:              []string{"postgres"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}
