package faultops

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// FAULTOPS-COVERAGE-2 family 4 (#5335): the seven WebAuthn routes that were still
// StatusPending. They are driven the way webauthn_finish_ops_test.go drives the two finish
// routes: the ceremony row is written straight into storage (a real Begin would mint a random
// challenge no fixed spec vector can answer) and the request carries the W3C spec vector.
// No handler is touched.
const (
	restWebAuthnDeleteCredentialKey = "REST DELETE /api/v1/auth/webauthn/credentials/{id}"
	restWebAuthnReauthBeginKey      = "REST POST /api/v1/auth/webauthn/reauth/begin"
	restWebAuthnReauthFinishKey     = "REST POST /api/v1/auth/webauthn/reauth/finish"
	restWebAuthnRegisterBeginKey    = "REST POST /api/v1/auth/webauthn/register/begin"
	restWebAuthnLoginBeginKey       = "REST POST /auth/webauthn/login/begin"
	restWebAuthnPasswordlessBegin   = "REST POST /auth/webauthn/passwordless/begin"
	restWebAuthnPasswordlessFinish  = "REST POST /auth/webauthn/passwordless/finish"
)

// webauthnAdminWithCredential seeds the spec passkey for the bootstrapped admin and returns the
// admin's id.
func webauthnAdminWithCredential(w *faultWorld) (uint, error) {
	adminID, err := fuzzAdminUserID(w)
	if err != nil {
		return 0, fmt.Errorf("setup fuzzAdminUserID: %w", err)
	}
	if err := seedFuzzSpecCredential(w, adminID); err != nil {
		return 0, fmt.Errorf("setup seedFuzzSpecCredential: %w", err)
	}
	return adminID, nil
}

// specPasswordlessAssertionBody is specLoginAssertionBody plus the userHandle a discoverable
// assertion carries (not covered by the signature, so the spec vector stays valid).
func specPasswordlessAssertionBody(userID uint) ([]byte, error) {
	raw, err := specLoginAssertionBody()
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	resp := m["response"].(map[string]any)
	resp["userHandle"] = base64.RawURLEncoding.EncodeToString(specWebAuthnUserHandle(userID))
	return json.Marshal(m)
}

func webauthnPostExec(path string, body func(state any) (any, error)) func(context.Context, *faultWorld, any) (opResult, error) {
	return func(ctx context.Context, w *faultWorld, state any) (opResult, error) {
		var b any
		if body != nil {
			var err error
			if b, err = body(state); err != nil {
				return opResult{}, err
			}
		}
		st, resp, err := httpJSON(ctx, w, http.MethodPost, path, b)
		if err != nil {
			return opResult{}, err
		}
		return httpResult(st, resp), nil
	}
}

func init() {
	loginSession := &webauthn.SessionData{Challenge: fuzzSpecLoginChallengeB64}
	registerOps("webauthn_ceremonies",
		operation{
			Key: restWebAuthnDeleteCredentialKey,
			Setup: func(ctx context.Context, w *faultWorld) (any, error) {
				adminID, err := webauthnAdminWithCredential(w)
				if err != nil {
					return nil, err
				}
				var c models.WebAuthnCredential
				if err := w.db.Where("user_id = ?", adminID).First(&c).Error; err != nil {
					return nil, fmt.Errorf("setup find credential: %w", err)
				}
				return c.ID, nil
			},
			Execute: func(ctx context.Context, w *faultWorld, state any) (opResult, error) {
				st, body, err := httpJSON(ctx, w, http.MethodDelete,
					fmt.Sprintf("/api/v1/auth/webauthn/credentials/%d", state.(uint)),
					map[string]any{"password": faultAdminPassword})
				if err != nil {
					return opResult{}, err
				}
				return httpResult(st, body), nil
			},
		},
		operation{
			Key: restWebAuthnReauthBeginKey,
			Setup: func(ctx context.Context, w *faultWorld) (any, error) {
				_, err := webauthnAdminWithCredential(w)
				return nil, err
			},
			Execute: webauthnPostExec("/api/v1/auth/webauthn/reauth/begin", nil),
		},
		operation{
			Key: restWebAuthnReauthFinishKey,
			Setup: func(ctx context.Context, w *faultWorld) (any, error) {
				adminID, err := webauthnAdminWithCredential(w)
				if err != nil {
					return nil, err
				}
				return storeFuzzWebAuthnSession(w, adminID, "reauth", &webauthn.SessionData{
					Challenge: loginSession.Challenge,
					UserID:    specWebAuthnUserHandle(adminID),
				})
			},
			Execute: webauthnPostExec("/api/v1/auth/webauthn/reauth/finish", func(state any) (any, error) {
				cred, err := specLoginAssertionBody()
				if err != nil {
					return nil, err
				}
				return map[string]any{"webauthn_session": state.(string), "credential": json.RawMessage(cred)}, nil
			}),
		},
		operation{
			Key:     restWebAuthnRegisterBeginKey,
			Setup:   func(context.Context, *faultWorld) (any, error) { return nil, nil },
			Execute: webauthnPostExec("/api/v1/auth/webauthn/register/begin", nil),
		},
		operation{
			Key: restWebAuthnLoginBeginKey,
			Setup: func(ctx context.Context, w *faultWorld) (any, error) {
				adminID, err := webauthnAdminWithCredential(w)
				if err != nil {
					return nil, err
				}
				return w.core.CreateMFAChallenge(ctx, adminID)
			},
			Execute: webauthnPostExec("/auth/webauthn/login/begin", func(state any) (any, error) {
				return map[string]any{"mfa_challenge": state.(string)}, nil
			}),
		},
		operation{
			Key:     restWebAuthnPasswordlessBegin,
			Setup:   func(context.Context, *faultWorld) (any, error) { return nil, nil },
			Execute: webauthnPostExec("/auth/webauthn/passwordless/begin", nil),
		},
		operation{
			Key: restWebAuthnPasswordlessFinish,
			Setup: func(ctx context.Context, w *faultWorld) (any, error) {
				adminID, err := webauthnAdminWithCredential(w)
				if err != nil {
					return nil, err
				}
				token, err := storeFuzzWebAuthnSession(w, 0, "passwordless", &webauthn.SessionData{Challenge: loginSession.Challenge})
				if err != nil {
					return nil, err
				}
				return [2]any{token, adminID}, nil
			},
			Execute: webauthnPostExec("/auth/webauthn/passwordless/finish", func(state any) (any, error) {
				st := state.([2]any)
				cred, err := specPasswordlessAssertionBody(st[1].(uint))
				if err != nil {
					return nil, err
				}
				return map[string]any{"webauthn_session": st[0].(string), "credential": json.RawMessage(cred)}, nil
			}),
		},
	)
	keys := []string{
		restWebAuthnDeleteCredentialKey, restWebAuthnReauthBeginKey, restWebAuthnReauthFinishKey,
		restWebAuthnRegisterBeginKey, restWebAuthnLoginBeginKey, restWebAuthnPasswordlessBegin,
		restWebAuthnPasswordlessFinish,
	}
	overrides := map[string]overrideEntry{}
	for _, k := range keys {
		overrides[k] = overrideEntry{StatusFuzzed, "opCatalog[webauthn_ceremonies] — ops_webauthn_ceremonies_test.go, swept by TestFaultopsCoverage2Sweep"}
	}
	registerOverrides("webauthn_ceremonies", overrides)
	// FuzzAuditCompleteness: a ceremony begin only issues a challenge and stores one expiring
	// WebAuthnSession row; it changes no credential, session or account. The finish routes
	// (register/finish, reauth/finish, login/finish, passwordless/finish) and the credential
	// delete are the audited steps.
	for _, k := range []string{restWebAuthnReauthBeginKey, restWebAuthnRegisterBeginKey, restWebAuthnLoginBeginKey, restWebAuthnPasswordlessBegin} {
		knownUnauditedOperations[k] = true
	}
	faultopsCoverage2SweepOps = append(faultopsCoverage2SweepOps, keys...)
}
