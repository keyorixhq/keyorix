package cabundle

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const setting = "identity_providers.ca_bundle_file"

// throwawayCA returns a self-signed CA generated for this test only.
func throwawayCA(t *testing.T, cn string) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	c, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return c
}

func writeFile(t *testing.T, content []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(p, content, 0o600))
	return p
}

func pemOf(c *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
}

func TestLoad_Refusals(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "absent.pem")
	noCert := writeFile(t, []byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"))
	empty := writeFile(t, nil)
	badCert := writeFile(t, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("not der")}))
	tooBig := writeFile(t, make([]byte, MaxSize+1))

	for name, tc := range map[string]struct{ path, want string }{
		"empty path": {"", "cannot be read"},
		"unreadable": {missing, "cannot be read"},
		"empty file": {empty, "holds no certificate"},
		"no cert":    {noCert, "holds no certificate"},
		"bad cert":   {badCert, "holds a certificate that cannot be read"},
		"too large":  {tooBig, "larger than"},
	} {
		t.Run(name, func(t *testing.T) {
			certs, err := Load(setting, tc.path)
			require.Error(t, err)
			assert.Nil(t, certs)
			assert.Contains(t, err.Error(), setting, "the error names the setting")
			assert.Contains(t, err.Error(), tc.want)
		})
	}
}

func TestLoad_ValidSkipsOtherBlocks(t *testing.T) {
	a, b := throwawayCA(t, "a"), throwawayCA(t, "b")
	content := append(pemOf(a), []byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n")...)
	content = append(content, pemOf(b)...)
	certs, err := Load(setting, writeFile(t, content))
	require.NoError(t, err)
	require.Len(t, certs, 2)
	assert.Equal(t, "a", certs[0].Subject.CommonName)
	assert.Equal(t, "b", certs[1].Subject.CommonName)
	assert.True(t, Pool(certs).Equal(Pool([]*x509.Certificate{a, b})))
}

// The bundle is added to the system roots, never replaces them, and the shared
// system pool other clients use does not gain it.
func TestAddedToSystemRoots_IsAdditiveAndLeavesSystemPoolAlone(t *testing.T) {
	sysCA, bundleCA := throwawayCA(t, "system"), throwawayCA(t, "bundle")
	prev := systemCertPool
	t.Cleanup(func() { systemCertPool = prev })
	systemCertPool = func() (*x509.CertPool, error) {
		p := x509.NewCertPool()
		p.AddCert(sysCA)
		return p, nil
	}

	pool, err := AddedToSystemRoots([]*x509.Certificate{bundleCA})
	require.NoError(t, err)
	for _, c := range []*x509.Certificate{sysCA, bundleCA} {
		_, err := c.Verify(x509.VerifyOptions{Roots: pool})
		assert.NoError(t, err, "%s must be trusted", c.Subject.CommonName)
	}
	fresh, _ := systemCertPool()
	_, err = bundleCA.Verify(x509.VerifyOptions{Roots: fresh})
	assert.Error(t, err, "the system pool must not gain the bundle")

	// The real system store: the bundle CA is not in it afterwards either.
	systemCertPool = prev
	real, err := AddedToSystemRoots([]*x509.Certificate{bundleCA})
	require.NoError(t, err)
	_, err = bundleCA.Verify(x509.VerifyOptions{Roots: real})
	assert.NoError(t, err)
	sys, err := x509.SystemCertPool()
	require.NoError(t, err)
	_, err = bundleCA.Verify(x509.VerifyOptions{Roots: sys})
	assert.Error(t, err)
}

func TestAddedToSystemRoots_UnreadableSystemStoreIsAnError(t *testing.T) {
	prev := systemCertPool
	t.Cleanup(func() { systemCertPool = prev })
	systemCertPool = func() (*x509.CertPool, error) { return nil, errors.New("no store") }
	pool, err := AddedToSystemRoots([]*x509.Certificate{throwawayCA(t, "b")})
	require.Error(t, err)
	assert.Nil(t, pool, "never silently fall back to a bundle-only pool")
}
