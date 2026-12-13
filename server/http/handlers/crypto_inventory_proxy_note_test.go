package handlers

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/cryptoinventory"
	"github.com/keyorixhq/keyorix/internal/servercert"
)

// Under server.certificates.source: proxy the listeners normally serve cleartext
// behind the proxy (the demo container does exactly this). The inventory must
// still say why no transport certificate is listed, not stay silent about it.
func TestCryptoInventoryHandler_ProxySourceWithCleartextListenersNotesTheProxy(t *testing.T) {
	f := newCryptoInvFixture(t)
	f.cfg.Server.HTTP.TLS.Enabled = false
	f.cfg.Server.GRPC.Enabled = false
	f.cfg.Server.Certificates = config.CertificatesConfig{Source: config.CertSourceProxy}

	w := f.get(t, "", true)
	require.Equal(t, http.StatusOK, w.Code)
	var env struct {
		Data cryptoinventory.Inventory `json:"data"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &env))
	assert.Contains(t, strings.Join(env.Data.Notes, " "), "TLS ends at the proxy")
	for _, a := range env.Data.Assets {
		assert.NotContains(t, a.ID, "tls.", "a cleartext listener behind the proxy holds no certificate to inventory")
	}
}

// A certificate source that fails with its own error text: the inventory says so
// in a fixed phrase, the text itself stays in the server log.
func TestTransportSourceErrText_KeepsSourceErrorsOutOfTheResponse(t *testing.T) {
	got := transportSourceErrText("HTTP", errors.New("private CA: read /var/lib/keyorix/ca.key: permission denied"))
	assert.Contains(t, got, "certificate source returned an error")
	assert.NotContains(t, got, "/var/lib")
	assert.Equal(t, servercert.ErrNoServedCertificate.Error(), transportSourceErrText("HTTP", servercert.ErrNoServedCertificate))
	// A source's state (#5245) is its own fixed text, passed on as is.
	state := &servercert.UnobservableError{Reason: "no ACME certificate for keyorix.example.com has been obtained from ca.example yet"}
	assert.Equal(t, state.Reason, transportSourceErrText("HTTP", state))
}
