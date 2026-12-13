package handlers

// pg_too_many_clients_503_test.go — PG-STORAGE-UNAVAILABLE-1 item 2 (REST).
//
// A Postgres that refuses a connection with SQLSTATE 53300 hands the layers above a
// *storage.PostgresTooManyClientsError. It used to match no classification, so every
// route that maps errors by sentinel answered it 500 generic (or, on SCIM, a bare 500).
// The typed error now unwraps to core.ErrStorageReadUnavailable: the same 503 +
// Retry-After + code storage_unavailable as any other storage read fault, with the
// driver text (host, user, SQLSTATE prose) kept out of the body.

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/i18n"
	kxstorage "github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/keyorixhq/keyorix/internal/testutil/sqlitetest"
)

// tooManyClientsErr is what a refused connection produces: the typed error around a
// driver error that names the host and user (which must never reach a client).
func tooManyClientsErr() error {
	return kxstorage.NewPostgresTooManyClientsError(
		fmt.Errorf("failed to connect to `host=db.internal user=keyorix`: %w",
			&pgconn.PgError{Code: "53300", Message: "sorry, too many clients already"}))
}

func requireNoDriverText(t *testing.T, body string) {
	t.Helper()
	for _, leak := range []string{"db.internal", "user=keyorix", "too many clients", "53300"} {
		assert.NotContains(t, body, leak, "the driver cause must not reach the client")
	}
}

func TestTooManyClients_IsAStorageReadUnavailable(t *testing.T) {
	err := fmt.Errorf("listing things: %w", tooManyClientsErr())
	assert.ErrorIs(t, err, core.ErrStorageReadUnavailable)
	assert.True(t, core.IsStorageReadUnavailable(err))
	assert.ErrorIs(t, err, kxstorage.ErrPostgresTooManyClients, "still reachable as the capacity error")
}

// Each row is one way a handler turns an error into an answer.
func TestTooManyClients_RESTMappersAnswer503(t *testing.T) {
	require.NoError(t, i18n.InitializeForTesting())
	wrapped := fmt.Errorf("core: reading project: %w", tooManyClientsErr())

	cases := []struct {
		name   string
		answer func(w http.ResponseWriter, r *http.Request)
	}{
		{"sendStorageUnavailable (handlers that classify by hand)", func(w http.ResponseWriter, r *http.Request) {
			require.True(t, sendStorageUnavailable(w, wrapped))
		}},
		{"answerCoreError (shared adapter, most mutation and read routes)", func(w http.ResponseWriter, r *http.Request) {
			answerCoreError(w, r, wrapped, coreErrorAnswer{op: "test"})
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			tc.answer(w, httptest.NewRequest(http.MethodGet, "/", nil))
			requireStorageUnavailable503(t, w)
			requireNoDriverText(t, w.Body.String())
		})
	}

	t.Run("SCIM user and group errors", func(t *testing.T) {
		for _, what := range []string{"user create", "group replace"} {
			w := httptest.NewRecorder()
			writeSCIMWriteError(w, httptest.NewRequest(http.MethodPost, "/", nil), what, wrapped)
			assert.Equal(t, http.StatusServiceUnavailable, w.Code, what)
			assert.NotEmpty(t, w.Header().Get("Retry-After"), what)
			requireNoDriverText(t, w.Body.String())
		}
	})
}

// Real routes whose core call returns a raw storage error, armed with the typed error.
func TestTooManyClients_RealRoutesAnswer503(t *testing.T) {
	require.NoError(t, i18n.InitializeForTesting())
	db := sqlitetest.Open(t, "kxtoomanyclients_")
	require.NoError(t, db.AutoMigrate(kxstorage.AllModels()...))
	faulty := faultstorage.NewFaultyStorage(store.NewLocalStorage(db), nil)
	cs := core.NewKeyorixCore(faulty)
	ensureActiveActorUser(t, cs.Storage(), 1)
	cat := NewCatalogHandler(cs)

	proj := &models.Project{Name: "tmc-proj"}
	require.NoError(t, db.Create(proj).Error)
	pid := suID(proj.ID)
	machine := &models.MachineIdentity{ProjectID: proj.ID, Name: "tmc-m", IdentityType: "other", State: "active"}
	require.NoError(t, db.Create(machine).Error)
	mid := suID(machine.ID)
	cred := &models.MachineIdentityCredential{MachineIdentityID: machine.ID, Name: "c", TokenHash: "h1", TokenPrefix: "kx_m"}
	require.NoError(t, db.Create(cred).Error)
	inv := &models.ProjectInvitation{ProjectID: proj.ID, Email: "tmc@example.com", Role: "viewer", State: core.InvitationPending, CreatedAt: time.Now()}
	require.NoError(t, db.Create(inv).Error)

	cases := []struct {
		name   string
		fault  string
		handle func(http.ResponseWriter, *http.Request)
		req    func() *http.Request
	}{
		{"catalog: list OIDC bindings", "GetMachineIdentity", cat.ListOIDCBindings, func() *http.Request {
			return suReq(http.MethodGet, "", map[string]string{"id": pid, "machineId": mid})
		}},
		{"catalog: revoke machine token", "GetMachineIdentityCredentialByID", cat.RevokeMachineToken, func() *http.Request {
			return suReq(http.MethodDelete, "", map[string]string{"id": pid, "machineId": mid, "tokenId": suID(cred.ID)})
		}},
		{"catalog: revoke invitation", "GetProjectInvitation", cat.RevokeInvitation, func() *http.Request {
			return suReq(http.MethodDelete, "", map[string]string{"id": pid, "invitationId": suID(inv.ID)})
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			faulty.Arm(&faultstorage.FaultSpec{Method: tc.fault, NthCall: 1, Kind: faultstorage.KindError, Err: tooManyClientsErr()})
			w := httptest.NewRecorder()
			tc.handle(w, tc.req())
			fired := faulty.Fired()
			faulty.Arm(nil)
			require.True(t, fired, "the fault on %s must be reached", tc.fault)
			requireStorageUnavailable503(t, w)
			requireNoDriverText(t, w.Body.String())
		})
	}
}

func TestTooManyClients_SecretRoutesAnswer503(t *testing.T) {
	_, db, fx := newSecretsHandlerWithDB(t, "en")
	faulty := faultstorage.NewFaultyStorage(store.NewLocalStorage(db), nil)
	h, err := NewSecretHandler(core.NewKeyorixCore(faulty))
	require.NoError(t, err)

	do := func(fn http.HandlerFunc, method, target, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req = withChiParam(withUserCtxID(req, secretsAdminID, "actor"), "id", fx.id())
		w := httptest.NewRecorder()
		fn(w, req)
		return w
	}
	cases := []struct {
		name, method string
		call         func() *httptest.ResponseRecorder
	}{
		{"get secret", "GetSecret", func() *httptest.ResponseRecorder { return do(h.GetSecret, http.MethodGet, "/", "") }},
		{"copy secret", "GetSecret", func() *httptest.ResponseRecorder {
			return do(h.CopySecret, http.MethodPost, "/", fmt.Sprintf(`{"environment_id":%d,"name":"copy"}`, fx.envID))
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			faulty.Arm(&faultstorage.FaultSpec{Method: tc.method, NthCall: 1, Kind: faultstorage.KindError, Err: tooManyClientsErr()})
			w := tc.call()
			fired := faulty.Fired()
			faulty.Arm(nil)
			require.True(t, fired)
			requireStorageUnavailable503(t, w)
			requireNoDriverText(t, w.Body.String())
		})
	}
}

// Anything else the pool says is still not a storage outage by this rule: a plain
// error that merely mentions the SQLSTATE stays an internal error.
func TestTooManyClients_OnlyTheTypedErrorIsReclassified(t *testing.T) {
	plain := errors.New("pq: 53300 sorry, too many clients already")
	assert.NotErrorIs(t, plain, core.ErrStorageReadUnavailable)
	w := httptest.NewRecorder()
	assert.False(t, sendStorageUnavailable(w, plain))
}
