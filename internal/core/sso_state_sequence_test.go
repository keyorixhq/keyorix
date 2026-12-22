package core

// SSO-STATE-AUDIT-1 follow-up (KSSOCELLS1): the "NOT COVERED" cells of
// docs/fuzzing/sso-flow-state-coverage.md that need a SEQUENCE of steps rather than
// one message. Every case drives the real BeginSSO/BeginSAML, the real CompleteSSO/
// CompleteSAML, the real SQLite store (single-use consume, sessions, users) and, for
// SAML, the real internal/saml parser on a locally signed response. The OIDC IdP is a
// loopback httptest token endpoint (port 0) that issues single-use codes, signs the
// id_token and enforces S256(code_verifier) == the challenge it saw at authorize time.
//
// Oracle (per case): the number of rows in sessions and users after the sequence, and
// the observable errors. A case passes only when the expected count is reached AND the
// positive control of the same sequence shape did mint a session (non-vacuity).
//
// What it does NOT verify: a real IdP's behaviour; HTTP handler cookie handling (see
// FuzzFederatedLoginHandlers); Postgres row locking (sqlite with one connection
// serialises the "concurrent" callbacks, so the double-click case proves the consume
// is atomic per statement, not that two replicas cannot both win); browser binding of
// the state (candidate A in the audit); code reuse enforcement by a real IdP.

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

const (
	ssqIssuer = "https://idp.test"
	ssqClient = "client-1"
)

// ssqIdP is the smallest local OIDC token endpoint the sequences need.
type ssqIdP struct {
	srv  *httptest.Server
	key  *rsa.PrivateKey
	mu   sync.Mutex
	code map[string]ssqGrant // issued, unused codes
	hits atomic.Int64        // token requests received
	used atomic.Int64        // codes redeemed successfully
}

type ssqGrant struct {
	nonce, challenge, sub, email string
}

func newSSQIdP(t *testing.T) *ssqIdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	idp := &ssqIdP{key: key, code: map[string]ssqGrant{}}
	idp.srv = httptest.NewServer(http.HandlerFunc(idp.token)) // 127.0.0.1, port 0
	t.Cleanup(idp.srv.Close)
	return idp
}

func (i *ssqIdP) token(w http.ResponseWriter, r *http.Request) {
	i.hits.Add(1)
	_ = r.ParseForm()
	i.mu.Lock()
	g, ok := i.code[r.Form.Get("code")]
	if ok {
		delete(i.code, r.Form.Get("code")) // a code redeems once, like a real IdP
	}
	i.mu.Unlock()
	if !ok {
		http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
		return
	}
	if g.challenge != "" {
		sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
		if base64.RawURLEncoding.EncodeToString(sum[:]) != g.challenge {
			http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
			return
		}
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss": ssqIssuer, "aud": ssqClient, "sub": g.sub, "email": g.email,
		"email_verified": true, "nonce": g.nonce, "exp": time.Now().Add(time.Hour).Unix(),
	})
	tok.Header["kid"] = "kid-1"
	s, err := tok.SignedString(i.key)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	i.used.Add(1)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "at", "token_type": "Bearer", "id_token": s})
}

// grant registers a code at the IdP bound to the given material.
func (i *ssqIdP) grant(code string, g ssqGrant) {
	i.mu.Lock()
	i.code[code] = g
	i.mu.Unlock()
}

// ssqLogin is one Begin: what the browser would carry to the IdP.
type ssqLogin struct{ state, nonce, challenge string }

func ssqWorld(t *testing.T) (*srWorld, *ssqIdP) {
	t.Helper()
	w, err := srNewWorld()
	require.NoError(t, err)
	idp := newSSQIdP(t)
	w.core.ssoJWKS = staticResolver{kid: "kid-1", key: &idp.key.PublicKey}
	w.core.ssoProviders["okta"] = &SSOProvider{
		Name: "okta", Issuer: ssqIssuer, ClientID: ssqClient, HTTPClient: &http.Client{},
		OAuth: &oauth2.Config{ClientID: ssqClient, ClientSecret: "s",
			Endpoint:    oauth2.Endpoint{AuthURL: ssqIssuer + "/authorize", TokenURL: idp.srv.URL},
			RedirectURL: "https://keyorix.test/auth/sso/okta/callback", Scopes: []string{"openid", "email"}},
	}
	require.NoError(t, w.db.Create(&models.User{ID: 10, Username: "oidc", UsernameFolded: "oidc",
		Email: "oidc@x.io", EmailFolded: "oidc@x.io", ExternalID: ssoExternalID("okta", "okta|10"),
		AccountState: AccountActive, IsActive: true}).Error)
	return w, idp
}

func ssqBegin(t *testing.T, w *srWorld) ssqLogin {
	t.Helper()
	raw, err := w.core.BeginSSO(context.Background(), "okta", "/")
	require.NoError(t, err)
	u, err := url.Parse(raw)
	require.NoError(t, err)
	q := u.Query()
	l := ssqLogin{state: q.Get("state"), nonce: q.Get("nonce"), challenge: q.Get("code_challenge")}
	require.NotEmpty(t, l.state)
	require.NotEmpty(t, l.nonce)
	require.NotEmpty(t, l.challenge)
	return l
}

func ssqCount(t *testing.T, db *gorm.DB, model any) int64 {
	t.Helper()
	var n int64
	require.NoError(t, db.Unscoped().Model(model).Count(&n).Error)
	return n
}

func ssqComplete(w *srWorld, code, state string) error {
	s, _, _, err := w.core.CompleteSSO(context.Background(), "okta", code, state, "ua", "203.0.113.9")
	if err == nil && s == nil {
		return errors.New("nil session without error")
	}
	return err
}

// good issues a code for login l as the IdP would on a correct round trip.
func (i *ssqIdP) good(code string, l ssqLogin) {
	i.grant(code, ssqGrant{nonce: l.nonce, challenge: l.challenge, sub: "okta|10", email: "oidc@x.io"})
}

func TestSSOStateSequence_OIDC(t *testing.T) {
	t.Run("control_single_login_mints_one_session", func(t *testing.T) {
		w, idp := ssqWorld(t)
		l := ssqBegin(t, w)
		idp.good("c1", l)
		require.NoError(t, ssqComplete(w, "c1", l.state))
		require.EqualValues(t, 1, ssqCount(t, w.db, &models.Session{}))
	})

	// audit step 2/3/6 col 1: replay of the same callback.
	t.Run("replay_same_callback_one_session_one_exchange", func(t *testing.T) {
		w, idp := ssqWorld(t)
		l := ssqBegin(t, w)
		idp.good("c1", l)
		require.NoError(t, ssqComplete(w, "c1", l.state))
		require.Error(t, ssqComplete(w, "c1", l.state), "second callback with the same state must be refused")
		require.EqualValues(t, 1, ssqCount(t, w.db, &models.Session{}))
		require.EqualValues(t, 1, idp.hits.Load(), "the refused replay must not reach the token endpoint")
	})

	// Red leg of the replay oracle: when the consumed row is put back (a store that is
	// not single-use), the same sequence DOES mint a second session, so the count the
	// replay case asserts is a count that can move.
	t.Run("replay_red_leg_restored_row_mints_second_session", func(t *testing.T) {
		w, idp := ssqWorld(t)
		l := ssqBegin(t, w)
		var row models.SSOLoginState
		require.NoError(t, w.db.Where("state = ?", l.state).First(&row).Error)
		idp.good("c1", l)
		require.NoError(t, ssqComplete(w, "c1", l.state))
		row.ID = 0
		require.NoError(t, w.db.Create(&row).Error)
		idp.good("c2", l)
		require.NoError(t, ssqComplete(w, "c2", l.state))
		require.EqualValues(t, 2, ssqCount(t, w.db, &models.Session{}))
	})

	// audit step 2/4/6 col 5: double click, N callbacks for one state.
	t.Run("double_click_one_session", func(t *testing.T) {
		w, idp := ssqWorld(t)
		l := ssqBegin(t, w)
		idp.good("c1", l)
		const n = 8
		var ok atomic.Int64
		var wg sync.WaitGroup
		for range n {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if ssqComplete(w, "c1", l.state) == nil {
					ok.Add(1)
				}
			}()
		}
		wg.Wait()
		require.EqualValues(t, 1, ok.Load())
		require.EqualValues(t, 1, ssqCount(t, w.db, &models.Session{}))
		require.EqualValues(t, 1, idp.hits.Load())
	})

	// audit step 2/3/4 col 3: the IdP material issued for login B presented with state A.
	t.Run("cross_request_nonce_no_session", func(t *testing.T) {
		w, idp := ssqWorld(t)
		a, b := ssqBegin(t, w), ssqBegin(t, w)
		idp.grant("cB", ssqGrant{nonce: b.nonce, challenge: a.challenge, sub: "okta|10", email: "oidc@x.io"})
		require.Error(t, ssqComplete(w, "cB", a.state), "nonce of B under state A")
		require.EqualValues(t, 0, ssqCount(t, w.db, &models.Session{}))
		// non-vacuity: login B is untouched by the refusal and still completes.
		idp.good("cB2", b)
		require.NoError(t, ssqComplete(w, "cB2", b.state))
		require.EqualValues(t, 1, ssqCount(t, w.db, &models.Session{}))
	})

	// audit step 4 col 10: PKCE. The IdP enforces S256(verifier) == challenge.
	t.Run("pkce_verifier_of_another_row_no_session", func(t *testing.T) {
		w, idp := ssqWorld(t)
		a, b := ssqBegin(t, w), ssqBegin(t, w)
		// IdP bound the code to B's challenge; the callback carries state A, so the
		// verifier replayed is A's.
		idp.grant("cB", ssqGrant{nonce: a.nonce, challenge: b.challenge, sub: "okta|10", email: "oidc@x.io"})
		require.Error(t, ssqComplete(w, "cB", a.state))
		require.EqualValues(t, 0, ssqCount(t, w.db, &models.Session{}))
		// non-vacuity (red leg of the fixture): the same IdP DOES issue when the
		// challenge matches the row's own verifier, so the refusal above is the PKCE check.
		// (A's row was consumed by the refused attempt: fail closed, so use a fresh login.)
		c := ssqBegin(t, w)
		idp.good("cC", c)
		require.NoError(t, ssqComplete(w, "cC", c.state))
		require.EqualValues(t, 1, ssqCount(t, w.db, &models.Session{}))
	})

	t.Run("pkce_stored_verifier_swapped_in_db_is_refused_by_idp", func(t *testing.T) {
		w, idp := ssqWorld(t)
		a, b := ssqBegin(t, w), ssqBegin(t, w)
		var rowB models.SSOLoginState
		require.NoError(t, w.db.Where("state = ?", b.state).First(&rowB).Error)
		// Fixture sabotage: A's row now carries B's verifier. The oracle must see it.
		require.NoError(t, w.db.Model(&models.SSOLoginState{}).Where("state = ?", a.state).
			Update("code_verifier", rowB.CodeVerifier).Error)
		idp.good("cA", a)
		require.Error(t, ssqComplete(w, "cA", a.state))
		require.EqualValues(t, 0, ssqCount(t, w.db, &models.Session{}))
	})

	// audit step 2 col 4 (OIDC side, with the real store).
	t.Run("expired_row_no_session_no_exchange", func(t *testing.T) {
		w, idp := ssqWorld(t)
		l := ssqBegin(t, w)
		require.NoError(t, w.db.Model(&models.SSOLoginState{}).Where("state = ?", l.state).
			Update("expires_at", time.Now().Add(-time.Minute)).Error)
		idp.good("c1", l)
		require.Error(t, ssqComplete(w, "c1", l.state))
		require.EqualValues(t, 0, ssqCount(t, w.db, &models.Session{}))
		require.EqualValues(t, 0, idp.hits.Load())
	})

	// audit step 2 col 6 / missing parameters.
	t.Run("missing_or_wrong_parameters_no_session", func(t *testing.T) {
		w, idp := ssqWorld(t)
		l := ssqBegin(t, w)
		idp.good("c1", l)
		for _, tc := range []struct{ name, code, state string }{
			{"empty_state", "c1", ""},
			{"unknown_state", "c1", "not-a-state"},
			{"state_prefix", "c1", l.state[:len(l.state)/2]},
			{"state_with_suffix", "c1", l.state + "x"},
			{"state_uppercased", "c1", strings.ToUpper(l.state)},
		} {
			require.Error(t, ssqComplete(w, tc.code, tc.state), tc.name)
		}
		require.EqualValues(t, 0, ssqCount(t, w.db, &models.Session{}))
		require.EqualValues(t, 0, idp.hits.Load())
		// empty code with the live state: refused by the IdP, no session.
		require.Error(t, ssqComplete(w, "", l.state))
		require.EqualValues(t, 0, ssqCount(t, w.db, &models.Session{}))
		// non-vacuity: the world does log in when the parameters are right.
		l2 := ssqBegin(t, w)
		idp.good("c2", l2)
		require.NoError(t, ssqComplete(w, "c2", l2.state))
	})

	// audit step 2 col 6: callback of the OIDC route for the SAML provider and reverse.
	t.Run("cross_protocol_no_session", func(t *testing.T) {
		w, idp := ssqWorld(t)
		l := ssqBegin(t, w)
		idp.good("c1", l)
		_, _, _, err := w.core.CompleteSSO(context.Background(), "corp", "c1", l.state, "ua", "203.0.113.9")
		require.Error(t, err, "OIDC callback addressed to a SAML provider")
		req := httptest.NewRequest(http.MethodPost, srACS, strings.NewReader(""))
		_, _, _, err = w.core.CompleteSAML(context.Background(), "okta", req, l.state, "ua", "203.0.113.9")
		require.Error(t, err, "ACS addressed to an OIDC provider")
		require.EqualValues(t, 0, ssqCount(t, w.db, &models.Session{}))
		require.EqualValues(t, 0, idp.hits.Load())
	})

	// audit step 5 col 1 and col 5: a known subject logging in again, and two
	// first-time logins of one NEW subject racing, create no second user row.
	t.Run("repeat_login_creates_no_user", func(t *testing.T) {
		w, idp := ssqWorld(t)
		before := ssqCount(t, w.db, &models.User{})
		for i := range 3 {
			l := ssqBegin(t, w)
			idp.good(fmt.Sprintf("c%d", i), l)
			require.NoError(t, ssqComplete(w, fmt.Sprintf("c%d", i), l.state))
		}
		require.EqualValues(t, 3, ssqCount(t, w.db, &models.Session{}))
		require.Equal(t, before, ssqCount(t, w.db, &models.User{}))
	})

	t.Run("first_federation_race_one_user", func(t *testing.T) {
		w, idp := ssqWorld(t)
		w.core.ssoProviders["okta"].AutoProvision = true
		require.NoError(t, w.db.Create(&models.Role{ID: 1, Name: "system_viewer", NameFolded: "system_viewer"}).Error)
		before := ssqCount(t, w.db, &models.User{})
		const n = 4
		var ok atomic.Int64
		var wg sync.WaitGroup
		logins := make([]ssqLogin, n)
		for i := range logins {
			logins[i] = ssqBegin(t, w)
			idp.grant(fmt.Sprintf("c%d", i), ssqGrant{nonce: logins[i].nonce, challenge: logins[i].challenge,
				sub: "okta|new", email: "new@x.io"})
		}
		for i := range n {
			wg.Add(1)
			go func() {
				defer wg.Done()
				err := ssqComplete(w, fmt.Sprintf("c%d", i), logins[i].state)
				if err == nil {
					ok.Add(1)
				} else {
					t.Logf("login %d: %v", i, err)
				}
			}()
		}
		wg.Wait()
		var linked int64
		require.NoError(t, w.db.Unscoped().Model(&models.User{}).
			Where("external_id = ?", ssoExternalID("okta", "okta|new")).Count(&linked).Error)
		require.EqualValues(t, 1, linked, "one subject, one account")
		require.EqualValues(t, before+1, ssqCount(t, w.db, &models.User{}))
		require.Positive(t, ok.Load(), "non-vacuity: at least one of the racing logins must have succeeded")
	})
}

// --- SAML, real parser -----------------------------------------------------------

type ssqSAMLLogin struct{ relay, nonce string }

func ssqSAMLBegin(t *testing.T, w *srWorld, relay, nonce string, expires time.Time) ssqSAMLLogin {
	t.Helper()
	require.NoError(t, w.db.Create(&models.SSOLoginState{State: relay, Nonce: nonce, Provider: "corp",
		ReturnTo: "/", ExpiresAt: expires}).Error)
	return ssqSAMLLogin{relay, nonce}
}

// ssqACS posts a response signed for inResponseTo against the stored login `relay`.
func ssqACS(t *testing.T, w *srWorld, relay, inResponseTo string) error {
	t.Helper()
	resp, err := srSign(w, srIn{trust: false, nameID: "bound-sub", e1: "bound@x.io"}, inResponseTo, relay)
	if err != nil {
		return fmt.Errorf("sign: %w", err)
	}
	return ssqACSRaw(w, relay, resp)
}

func ssqACSRaw(w *srWorld, relay, resp string) error {
	body := url.Values{"SAMLResponse": {resp}, "RelayState": {relay}}.Encode()
	req := httptest.NewRequest(http.MethodPost, srACS, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := req.ParseForm(); err != nil {
		return err
	}
	_, _, _, err := w.core.CompleteSAML(context.Background(), "corp", req, relay, "ua", "203.0.113.9")
	return err
}

func TestSSOStateSequence_SAMLRealParser(t *testing.T) {
	future := func() time.Time { return time.Now().Add(5 * time.Minute) }

	t.Run("control_single_login_mints_one_session", func(t *testing.T) {
		w, err := srNewWorld()
		require.NoError(t, err)
		a := ssqSAMLBegin(t, w, "relay-a", "_req-a", future())
		require.NoError(t, ssqACS(t, w, a.relay, a.nonce))
		require.EqualValues(t, 1, ssqCount(t, w.db, &models.Session{}))
	})

	// audit step 2/3/6 col 1: replay of the same ACS post (no assertion cache exists,
	// so state single-use plus InResponseTo is the whole defence).
	t.Run("replay_same_acs_post_one_session", func(t *testing.T) {
		w, err := srNewWorld()
		require.NoError(t, err)
		a := ssqSAMLBegin(t, w, "relay-a", "_req-a", future())
		resp, err := srSign(w, srIn{nameID: "bound-sub", e1: "bound@x.io"}, a.nonce, a.relay)
		require.NoError(t, err)
		require.NoError(t, ssqACSRaw(w, a.relay, resp))
		require.Error(t, ssqACSRaw(w, a.relay, resp), "byte-identical replay")
		require.EqualValues(t, 1, ssqCount(t, w.db, &models.Session{}))
	})

	// audit step 2/3 col 3: a response issued for request B under relay A.
	t.Run("cross_request_in_response_to_no_session", func(t *testing.T) {
		w, err := srNewWorld()
		require.NoError(t, err)
		a := ssqSAMLBegin(t, w, "relay-a", "_req-a", future())
		b := ssqSAMLBegin(t, w, "relay-b", "_req-b", future())
		require.Error(t, ssqACS(t, w, a.relay, b.nonce), "response for B under A")
		require.EqualValues(t, 0, ssqCount(t, w.db, &models.Session{}))
		// non-vacuity: B is untouched and completes with its own response, and the very
		// same response bytes complete under A once A's stored request id is B's
		// (fixture swap: it is the InResponseTo binding that made the refusal).
		require.NoError(t, ssqACS(t, w, b.relay, b.nonce))
		require.EqualValues(t, 1, ssqCount(t, w.db, &models.Session{}))
	})

	t.Run("cross_request_red_leg_swapped_nonce_is_accepted", func(t *testing.T) {
		w, err := srNewWorld()
		require.NoError(t, err)
		a := ssqSAMLBegin(t, w, "relay-a", "_req-a", future())
		ssqSAMLBegin(t, w, "relay-b", "_req-b", future())
		require.NoError(t, w.db.Model(&models.SSOLoginState{}).Where("state = ?", a.relay).
			Update("nonce", "_req-b").Error)
		require.NoError(t, ssqACS(t, w, a.relay, "_req-b"),
			"with A's stored id set to B's, the same response must pass: proves the oracle can see a success")
		require.EqualValues(t, 1, ssqCount(t, w.db, &models.Session{}))
	})

	// audit step 2 col 4 (SAML).
	t.Run("expired_row_no_session", func(t *testing.T) {
		w, err := srNewWorld()
		require.NoError(t, err)
		a := ssqSAMLBegin(t, w, "relay-a", "_req-a", time.Now().Add(-time.Minute))
		require.Error(t, ssqACS(t, w, a.relay, a.nonce))
		require.EqualValues(t, 0, ssqCount(t, w.db, &models.Session{}))
		b := ssqSAMLBegin(t, w, "relay-b", "_req-b", future())
		require.NoError(t, ssqACS(t, w, b.relay, b.nonce), "non-vacuity: same shape, live row, logs in")
	})

	// audit step 2/6 col 5 (SAML, same relay, N posts).
	t.Run("double_click_one_session", func(t *testing.T) {
		w, err := srNewWorld()
		require.NoError(t, err)
		a := ssqSAMLBegin(t, w, "relay-a", "_req-a", future())
		resp, err := srSign(w, srIn{nameID: "bound-sub", e1: "bound@x.io"}, a.nonce, a.relay)
		require.NoError(t, err)
		var ok atomic.Int64
		var wg sync.WaitGroup
		for range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if ssqACSRaw(w, a.relay, resp) == nil {
					ok.Add(1)
				}
			}()
		}
		wg.Wait()
		require.EqualValues(t, 1, ok.Load())
		require.EqualValues(t, 1, ssqCount(t, w.db, &models.Session{}))
	})

	// missing / empty parameters.
	t.Run("missing_relay_or_response_no_session", func(t *testing.T) {
		w, err := srNewWorld()
		require.NoError(t, err)
		a := ssqSAMLBegin(t, w, "relay-a", "_req-a", future())
		resp, err := srSign(w, srIn{nameID: "bound-sub", e1: "bound@x.io"}, a.nonce, a.relay)
		require.NoError(t, err)
		require.Error(t, ssqACSRaw(w, "", resp), "empty relay")
		require.Error(t, ssqACSRaw(w, "relay-zzz", resp), "unknown relay")
		require.Error(t, ssqACSRaw(w, a.relay, ""), "empty SAMLResponse")
		require.EqualValues(t, 0, ssqCount(t, w.db, &models.Session{}))
	})
}
