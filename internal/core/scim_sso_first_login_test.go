// scim_sso_first_login_test.go: a SCIM-provisioned account starts in
// pending_first_login with a random, discarded password. Its owner signs in
// through the IdP, so the first SSO login must clear that state; otherwise the
// session is confined to change-password, which needs a current password nobody
// knows (#3655). The clear is scoped to accounts whose credential the IdP owns:
// a local-password account keeps the restriction, and a suspended, deprovisioned
// or locked account stays blocked. The clear is a conditional write: a state that
// moved meanwhile decides (CAS miss), and it commits with its audit row or not at
// all (ADR-112 Amendment 9).
package core

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
)

// scimSSOHarness drives CompleteSSO against REAL storage (not the mock) so the
// account_state write is what the assertions read back.
type scimSSOHarness struct {
	t   *testing.T
	c   *KeyorixCore
	key *rsa.PrivateKey
	p   *SSOProvider
	idp *httptest.Server
	// idToken is what the fake token endpoint returns next.
	idToken string
}

func newSCIMSSOHarness(t *testing.T, c *KeyorixCore) *scimSSOHarness {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	h := &scimSSOHarness{t: t, c: c, key: key}
	h.idp = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"access_token":"at","token_type":"Bearer","id_token":%q}`, h.idToken)
	}))
	t.Cleanup(h.idp.Close)
	h.p = &SSOProvider{
		Name: "okta", Issuer: "https://idp.test", ClientID: "client-1",
		HTTPClient: &http.Client{},
		OAuth: &oauth2.Config{
			ClientID:    "client-1",
			Endpoint:    oauth2.Endpoint{AuthURL: "https://idp.test/authorize", TokenURL: h.idp.URL},
			RedirectURL: "https://keyorix.test/auth/sso/okta/callback",
			Scopes:      []string{"openid", "email"},
		},
		CompleteURL: "https://keyorix.test/auth/sso/complete",
	}
	c.ssoJWKS = staticResolver{kid: "kid-1", key: &key.PublicKey}
	c.ssoProviders = map[string]*SSOProvider{"okta": h.p}
	return h
}

// login runs one full CompleteSSO round for an IdP identity asserting email.
func (h *scimSSOHarness) login(sub, email string) (*models.Session, *models.User, error) {
	h.t.Helper()
	ctx := context.Background()
	state := "state-" + sub
	nonce := "nonce-" + sub
	require.NoError(h.t, h.c.storage.CreateSSOLoginState(ctx, &models.SSOLoginState{
		State: state, Nonce: nonce, Provider: "okta", ReturnTo: "/",
		ExpiresAt: time.Now().Add(time.Minute), CreatedAt: time.Now(),
	}))
	h.idToken = signToken(h.t, h.key, "kid-1", jwt.MapClaims{
		"iss": "https://idp.test", "aud": "client-1", "sub": sub,
		"email": email, "email_verified": true, "nonce": nonce,
		"exp": time.Now().Add(time.Hour).Unix(),
	})
	session, user, _, err := h.c.CompleteSSO(ctx, "okta", "auth-code", state, "ua", "1.2.3.4")
	return session, user, err
}

func accountStateOf(t *testing.T, c *KeyorixCore, id uint) string {
	t.Helper()
	u, err := c.storage.GetUser(context.Background(), id)
	require.NoError(t, err)
	return NormalizeAccountState(u.AccountState)
}

func countAuditEvents(t *testing.T, c *KeyorixCore, eventType string) int {
	t.Helper()
	events, _, err := c.storage.GetAuditLogs(context.Background(), &storage.AuditFilter{Action: &eventType, Page: 1, PageSize: 100})
	require.NoError(t, err)
	return len(events)
}

// firstLoginFaults are the suite's injected faults: an audit outage for one
// event type, and a one-shot step that runs right after the login's email or SSO
// owner lookup found the account (resolveSSOUser), i.e. between the read the login
// gates judge and the
// conditional clear, committed outside any transaction like a concurrent admin
// write. casMisses counts conditional writes that matched nothing.
type firstLoginFaults struct {
	outage auditOutage

	mu             sync.Mutex
	afterEmailRead func(ctx context.Context, next storage.Storage, u *models.User)
	misses         int
}

func (f *firstLoginFaults) onEmailRead(step func(ctx context.Context, next storage.Storage, u *models.User)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.afterEmailRead = step
}

// runAfterRead runs the armed step once, after a lookup that found the account.
func (f *firstLoginFaults) runAfterRead(ctx context.Context, next storage.Storage, u *models.User, err error) {
	if err != nil {
		return
	}
	f.mu.Lock()
	step := f.afterEmailRead
	f.afterEmailRead = nil
	f.mu.Unlock()
	if step != nil {
		step(ctx, next, u)
	}
}

func (f *firstLoginFaults) casMisses() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.misses
}

func (f *firstLoginFaults) wrap(inner storage.Storage) storage.Storage {
	return hooked(inner, &storeHooks{
		WrapTx: true,
		LogAuditEvent: func(next storage.Storage, ctx context.Context, e *models.AuditEvent) error {
			if f.outage.refuse(e) {
				return fmt.Errorf("fault-injected: %s audit write failed", e.EventType)
			}
			return next.LogAuditEvent(ctx, e)
		},
		LogAuditEventWithAccessLog: func(next storage.Storage, ctx context.Context, e *models.AuditEvent, l *models.SecretAccessLog) error {
			if f.outage.refuse(e) {
				return fmt.Errorf("fault-injected: %s audit write failed", e.EventType)
			}
			return next.LogAuditEventWithAccessLog(ctx, e, l)
		},
		GetUserByEmail: func(next storage.Storage, ctx context.Context, email string) (*models.User, error) {
			u, err := next.GetUserByEmail(ctx, email)
			f.runAfterRead(ctx, next, u, err)
			return u, err
		},
		// INFOSEC-SSO-BINDING-1: a bound account is found by its SSO owner, and that
		// read is the one its login gates judge (an e-mail bind re-reads the row).
		GetUserBySSOOwner: func(next storage.Storage, ctx context.Context, provider, subject string) (*models.User, error) {
			u, err := next.GetUserBySSOOwner(ctx, provider, subject)
			f.runAfterRead(ctx, next, u, err)
			return u, err
		},
		SetAccountStateIfMatches: func(next storage.Storage, ctx context.Context, id uint, from, to string, at time.Time) (bool, error) {
			matched, err := next.SetAccountStateIfMatches(ctx, id, from, to, at)
			if err == nil && !matched {
				f.mu.Lock()
				f.misses++
				f.mu.Unlock()
			}
			return matched, err
		},
	})
}

// firstLoginRowIP is the client IP on userID's scim.first_login_completed row.
func firstLoginRowIP(t *testing.T, c *KeyorixCore, userID uint) string {
	t.Helper()
	eventType := EventSCIMFirstLoginCompleted
	events, _, err := c.storage.GetAuditLogs(context.Background(), &storage.AuditFilter{Action: &eventType, Page: 1, PageSize: 100})
	require.NoError(t, err)
	for _, e := range events {
		if e.UserID != nil && *e.UserID == userID {
			return e.IPAddress
		}
	}
	require.Failf(t, "no row", "no %s row for user %d", eventType, userID)
	return ""
}

func sessionsOf(t *testing.T, c *KeyorixCore, id uint) int {
	t.Helper()
	ss, err := c.storage.ListSessionsByUser(context.Background(), id)
	require.NoError(t, err)
	return len(ss)
}

// runSCIMSSOFirstLoginSuite is the backend-independent body, run on SQLite and
// on PostgreSQL, over inner wrapped with the suite's faults.
func runSCIMSSOFirstLoginSuite(t *testing.T, inner storage.Storage) {
	f := &firstLoginFaults{}
	c := NewKeyorixCore(f.wrap(inner))
	seedDefaultCatalog(t, c)
	ctx := context.Background()
	h := newSCIMSSOHarness(t, c)

	t.Run("scim user first SSO login clears pending_first_login", func(t *testing.T) {
		u, err := c.ProvisionSCIMUser(ctx, 0, "ada", "Ada", "ada@x.io", "ext-ada", true)
		require.NoError(t, err)
		require.Equal(t, AccountPendingFirstLogin, accountStateOf(t, c, u.ID), "premise: SCIM provisions pending_first_login")

		session, user, err := h.login("okta|ada", "ada@x.io")
		require.NoError(t, err)
		require.NotNil(t, session)
		assert.Equal(t, u.ID, user.ID)
		assert.Equal(t, AccountActive, accountStateOf(t, c, u.ID), "no reactivate workaround needed")
		assert.False(t, AccountRestricted(user.AccountState), "the returned user must not drive a restricted session")
		assert.Equal(t, 1, countAuditEvents(t, c, EventSCIMFirstLoginCompleted), "the state change is audited")
		assert.Equal(t, "1.2.3.4", firstLoginRowIP(t, c, u.ID), "the row names the login's client address (#5294)")
	})

	t.Run("second SSO login is a no-op for the state and writes no second event", func(t *testing.T) {
		_, user, err := h.login("okta|ada", "ada@x.io")
		require.NoError(t, err)
		assert.Equal(t, AccountActive, accountStateOf(t, c, user.ID))
		assert.Equal(t, 1, countAuditEvents(t, c, EventSCIMFirstLoginCompleted))
	})

	t.Run("local account claimed by SSO keeps pending_first_login", func(t *testing.T) {
		u, err := c.CreateUser(ctx, &CreateUserRequest{
			Username: "local", Email: "local@x.io", Password: "Tr1ckyHorseStaple-9!Zq", DisplayName: "Local",
		})
		require.NoError(t, err)
		require.NoError(t, c.storage.SetAccountState(ctx, u.ID, AccountPendingFirstLogin, time.Now()))

		_, user, err := h.login("okta|local", "local@x.io")
		require.NoError(t, err)
		assert.Equal(t, u.ID, user.ID)
		assert.Equal(t, AccountPendingFirstLogin, accountStateOf(t, c, u.ID),
			"an SSO login must not let a local-password account skip first login")
	})

	t.Run("suspended scim user stays blocked", func(t *testing.T) {
		u, err := c.ProvisionSCIMUser(ctx, 0, "sus", "Sus", "sus@x.io", "ext-sus", true)
		require.NoError(t, err)
		// Storage write, not SuspendUser: this test has no admin actor to clear
		// SuspendUser's rank ceiling, and only the resulting state matters here.
		require.NoError(t, c.storage.SetAccountState(ctx, u.ID, AccountSuspended, time.Now()))

		session, _, err := h.login("okta|sus", "sus@x.io")
		// SSO-SUSPENDED-LINK-1: the account was never linked, so the login is refused
		// before any bind with the unknown-identity text, not the account-state text.
		require.EqualError(t, err, SSOMsgNoAccountMatches, "an inactive never-linked account is refused as unknown")
		require.ErrorIs(t, err, ErrSSOEmailLinkInactiveRefused, "the refusal is the inactive-account gate, not a lookup or storage failure")
		assert.Nil(t, session)
		assert.Equal(t, AccountSuspended, accountStateOf(t, c, u.ID))
		after, err := c.storage.GetUser(ctx, u.ID)
		require.NoError(t, err)
		assert.Equal(t, "ext-sus", after.ExternalID, "no binding is written to an inactive account")
		assert.Empty(t, after.SSOProvider)
		assert.Empty(t, after.SSOSubject)
	})

	t.Run("deprovisioned scim user stays blocked", func(t *testing.T) {
		u, err := c.ProvisionSCIMUser(ctx, 0, "gone", "Gone", "gone@x.io", "ext-gone", false)
		require.NoError(t, err)
		require.Equal(t, AccountDeprovisioned, accountStateOf(t, c, u.ID))

		session, _, err := h.login("okta|gone", "gone@x.io")
		// SSO-SUSPENDED-LINK-1: the account was never linked, so the login is refused
		// before any bind with the unknown-identity text, not the account-state text.
		require.EqualError(t, err, SSOMsgNoAccountMatches, "an inactive never-linked account is refused as unknown")
		require.ErrorIs(t, err, ErrSSOEmailLinkInactiveRefused, "the refusal is the inactive-account gate, not a lookup or storage failure")
		assert.Nil(t, session)
		assert.Equal(t, AccountDeprovisioned, accountStateOf(t, c, u.ID))
		after, err := c.storage.GetUser(ctx, u.ID)
		require.NoError(t, err)
		assert.Equal(t, "ext-gone", after.ExternalID, "no binding is written to an inactive account")
		assert.Empty(t, after.SSOProvider)
		assert.Empty(t, after.SSOSubject)
	})

	t.Run("scim user first SAML login clears pending_first_login", func(t *testing.T) {
		u, err := c.ProvisionSCIMUser(ctx, 0, "saml-ada", "Ada", "saml-ada@x.io", "ext-saml-ada", true)
		require.NoError(t, err)
		require.Equal(t, AccountPendingFirstLogin, accountStateOf(t, c, u.ID))
		before := countAuditEvents(t, c, EventSCIMFirstLoginCompleted)

		session, user, err := h.samlLogin("corp|saml-ada", "saml-ada@x.io", "203.0.113.7")
		require.NoError(t, err)
		require.NotNil(t, session)
		assert.Equal(t, u.ID, user.ID)
		assert.Equal(t, AccountActive, accountStateOf(t, c, u.ID))
		assert.False(t, AccountRestricted(user.AccountState))
		assert.Equal(t, before+1, countAuditEvents(t, c, EventSCIMFirstLoginCompleted))
		assert.Equal(t, "203.0.113.7", firstLoginRowIP(t, c, u.ID), "the row names the ACS client address (#5294)")
	})

	t.Run("CAS miss: account suspended after the login read it is refused", func(t *testing.T) {
		u, err := c.ProvisionSCIMUser(ctx, 0, "cas-sus", "Cas", "cas-sus@x.io", "ext-cas-sus", true)
		require.NoError(t, err)
		bindSCIMAccountTo(t, c, u.ID, "ext-cas-sus", "okta|cas-sus")
		before, missesBefore := countAuditEvents(t, c, EventSCIMFirstLoginCompleted), f.casMisses()
		f.onEmailRead(func(ctx context.Context, next storage.Storage, got *models.User) {
			require.Equal(t, u.ID, got.ID)
			require.NoError(t, next.SetAccountState(ctx, got.ID, AccountSuspended, time.Now()))
		})

		session, _, err := h.login("okta|cas-sus", "cas-sus@x.io")
		require.EqualError(t, err, "account suspended", "the refusal is the account-state gate, not a lookup or storage failure")
		assert.Nil(t, session)
		assert.Equal(t, missesBefore+1, f.casMisses(), "premise: the gates passed on the stale read and the conditional clear missed")
		assert.Equal(t, AccountSuspended, accountStateOf(t, c, u.ID), "the fresh state decides; the clear must not overwrite it")
		assert.Equal(t, before, countAuditEvents(t, c, EventSCIMFirstLoginCompleted), "nothing changed, so no row")
		assert.Zero(t, sessionsOf(t, c, u.ID))
	})

	t.Run("CAS miss: account activated meanwhile logs in without a first-login row", func(t *testing.T) {
		u, err := c.ProvisionSCIMUser(ctx, 0, "cas-act", "Cas", "cas-act@x.io", "ext-cas-act", true)
		require.NoError(t, err)
		bindSCIMAccountTo(t, c, u.ID, "ext-cas-act", "okta|cas-act")
		before, missesBefore := countAuditEvents(t, c, EventSCIMFirstLoginCompleted), f.casMisses()
		f.onEmailRead(func(ctx context.Context, next storage.Storage, got *models.User) {
			require.NoError(t, next.SetAccountState(ctx, got.ID, AccountActive, time.Now()))
		})

		session, user, err := h.login("okta|cas-act", "cas-act@x.io")
		require.NoError(t, err)
		require.NotNil(t, session)
		assert.Equal(t, missesBefore+1, f.casMisses(), "premise: the conditional clear missed")
		assert.Equal(t, AccountActive, user.AccountState, "the returned user carries the fresh state")
		assert.Equal(t, AccountActive, accountStateOf(t, c, u.ID))
		assert.Equal(t, before, countAuditEvents(t, c, EventSCIMFirstLoginCompleted), "the login changed no state, so no first-login row")
	})

	t.Run("audit log unavailable: no state change without its row, retry applies it", func(t *testing.T) {
		u, err := c.ProvisionSCIMUser(ctx, 0, "outage", "Out", "outage@x.io", "ext-outage", true)
		require.NoError(t, err)
		before := countAuditEvents(t, c, EventSCIMFirstLoginCompleted)
		f.outage.arm(EventSCIMFirstLoginCompleted)

		session, _, err := h.login("okta|outage", "outage@x.io")
		require.Positive(t, f.outage.fired(), "premise: the login tried to write %s", EventSCIMFirstLoginCompleted)
		require.ErrorIs(t, err, ErrMutationAuditUnavailable, "ADR-112 Amendment 9: a grant whose row is refused is refused")
		assert.Nil(t, session)
		assert.Equal(t, AccountPendingFirstLogin, accountStateOf(t, c, u.ID), "the state change rolls back with its refused row")
		assert.Equal(t, before, countAuditEvents(t, c, EventSCIMFirstLoginCompleted))
		assert.Zero(t, sessionsOf(t, c, u.ID))

		f.outage.arm("")
		session, _, err = h.login("okta|outage", "outage@x.io")
		require.NoError(t, err, "the retry applies the change once the audit log accepts the row")
		require.NotNil(t, session)
		assert.Equal(t, AccountActive, accountStateOf(t, c, u.ID))
		assert.Equal(t, before+1, countAuditEvents(t, c, EventSCIMFirstLoginCompleted))
	})

	t.Run("locked scim user stays blocked and pending", func(t *testing.T) {
		c.SetLoginLockoutPolicy(LoginLockoutPolicy{Enabled: true, MaxAttempts: 3, Window: 15 * time.Minute, BaseCooldown: 5 * time.Minute, MaxCooldown: time.Hour})
		t.Cleanup(func() { c.SetLoginLockoutPolicy(LoginLockoutPolicy{}) })
		u, err := c.ProvisionSCIMUser(ctx, 0, "locked", "Lock", "locked@x.io", "ext-locked", true)
		require.NoError(t, err)
		for range 3 {
			_, _, lerr := c.Login(ctx, &LoginRequest{Username: u.Username, Password: "Wr0ng-Password-Guess!", UserAgent: "ua", IPAddress: "1.2.3.4"})
			require.EqualError(t, lerr, "invalid credentials", "each guess is a wrong password, not an unknown user or a storage failure")
		}
		require.True(t, c.loginLocked(mustGetUser(t, c, u.ID)), "premise: the failed local logins locked the account")
		before := countAuditEvents(t, c, EventSCIMFirstLoginCompleted)

		session, _, err := h.login("okta|locked", "locked@x.io")
		require.EqualError(t, err, "account temporarily locked due to repeated failed logins; try again later",
			"the refusal carries the lockout text, not a lookup or storage failure (the same text comes from the first lockout check and from the recheck, so this does not tell which one refused)")
		assert.Nil(t, session)
		assert.Equal(t, AccountPendingFirstLogin, accountStateOf(t, c, u.ID), "a locked account must not be cleared by an IdP login")
		assert.Equal(t, before, countAuditEvents(t, c, EventSCIMFirstLoginCompleted))
		assert.Zero(t, sessionsOf(t, c, u.ID))
	})
}

func TestSCIMUserFirstSSOLogin_ClearsPendingFirstLogin(t *testing.T) {
	runSCIMSSOFirstLoginSuite(t, newPreFixOrderingCore(t).storage)
}

func TestSCIMUserFirstSSOLogin_ClearsPendingFirstLogin_Postgres(t *testing.T) {
	base := pgTestDSN(t)
	db := pgOpen(t, pgMigratedDatabaseDSN(t, base))
	require.NoError(t, i18n.Initialize(&config.Config{
		Locale: config.LocaleConfig{Language: "en", FallbackLanguage: "en"},
	}))
	runSCIMSSOFirstLoginSuite(t, store.NewLocalStorage(db))
}

// bindSCIMAccountTo records (okta, subject) as the SSO owner of a SCIM account,
// as an earlier login's e-mail bind would, so the next login finds it by owner:
// INFOSEC-SSO-BINDING-1 made the e-mail bind re-read the row, so only a bound
// account's login still judges a read a concurrent write can make stale.
func bindSCIMAccountTo(t *testing.T, c *KeyorixCore, id uint, externalID, subject string) {
	t.Helper()
	ok, err := c.storage.SetUserSSOOwnerIfMatches(context.Background(), id,
		storage.SSOOwnerBinding{ExternalID: externalID},
		storage.SSOOwnerBinding{Provider: "okta", Subject: subject, ExternalID: externalID}, time.Now())
	require.NoError(t, err)
	require.True(t, ok)
}
