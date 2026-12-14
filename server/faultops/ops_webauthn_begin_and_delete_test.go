package faultops

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// WebAuthn begin, reauth, passwordless and passkey delete (FAULTOPS-COVERAGE-1, #5335,
// item 2: tests only, the handlers belong to FIX-3277 and are not touched). Every op is
// driven through the real handlers exactly as webauthn_finish_ops_test.go drives the two
// finish ceremonies: the NoneES256 spec vectors, a WebAuthnSession row seeded straight
// into storage under the fixed vector challenge, and the vector's credential seeded as
// the bootstrapped admin's passkey. Setup runs unfaulted.
//
//   - register/begin, reauth/begin, login/begin and passwordless/begin each store one
//     WebAuthnSession row (login and passwordless also hold a login-budget slot, #2936).
//   - reauth/finish writes a step-up grant with its mfa.reauth_verified row (fail closed).
//   - passwordless/finish is EXCLUDED (FIX-3277), see passwordlessFinishExcludedReason.
//   - DELETE .../credentials/{id} removes the passkey; the op seeds ONE passkey, so it is
//     the LAST one: fail closed, WebAuthn switched off, sessions purged.
const (
	restWebAuthnRegisterBeginKey     = "REST POST /api/v1/auth/webauthn/register/begin"
	restWebAuthnReauthBeginKey       = "REST POST /api/v1/auth/webauthn/reauth/begin"
	restWebAuthnReauthFinishKey      = "REST POST /api/v1/auth/webauthn/reauth/finish"
	restWebAuthnLoginBeginKey        = "REST POST /auth/webauthn/login/begin"
	restWebAuthnPasswordlessBeginKey = "REST POST /auth/webauthn/passwordless/begin"
	restWebAuthnPasswordlessFinish   = "REST POST /auth/webauthn/passwordless/finish"
	restWebAuthnCredentialDeleteKey  = "REST DELETE /api/v1/auth/webauthn/credentials/{id}"
)

// seedAdminPasskey stores the spec vector's credential as the admin's passkey and
// returns the admin's id.
func seedAdminPasskey(w *faultWorld) (uint, error) {
	adminID, err := fuzzAdminUserID(w)
	if err != nil {
		return 0, fmt.Errorf("setup fuzzAdminUserID: %w", err)
	}
	if err := seedFuzzSpecCredential(w, adminID); err != nil {
		return 0, fmt.Errorf("setup seedFuzzSpecCredential: %w", err)
	}
	return adminID, nil
}

func webauthnPost(path string, body func(state any) (map[string]any, error)) func(context.Context, *faultWorld, any) (opResult, error) {
	return func(ctx context.Context, w *faultWorld, state any) (opResult, error) {
		payload, err := body(state)
		if err != nil {
			return opResult{}, err
		}
		st, resp, err := httpJSON(ctx, w, http.MethodPost, path, payload)
		if err != nil {
			return opResult{}, err
		}
		return httpResult(st, resp), nil
	}
}

func noBody(any) (map[string]any, error) { return nil, nil }

func init() {
	registerOps("webauthn_begin_and_delete",
		operation{
			Key:     restWebAuthnRegisterBeginKey,
			Execute: webauthnPost("/api/v1/auth/webauthn/register/begin", noBody),
		},
		operation{
			Key: restWebAuthnReauthBeginKey,
			Setup: func(_ context.Context, w *faultWorld) (any, error) {
				_, err := seedAdminPasskey(w)
				return nil, err
			},
			Execute: webauthnPost("/api/v1/auth/webauthn/reauth/begin", noBody),
		},
		operation{
			Key: restWebAuthnReauthFinishKey,
			Setup: func(_ context.Context, w *faultWorld) (any, error) {
				adminID, err := seedAdminPasskey(w)
				if err != nil {
					return nil, err
				}
				return storeFuzzWebAuthnSession(w, adminID, "reauth", &webauthn.SessionData{
					Challenge: fuzzSpecLoginChallengeB64,
					UserID:    specWebAuthnUserHandle(adminID),
				})
			},
			Execute: webauthnPost("/api/v1/auth/webauthn/reauth/finish", func(state any) (map[string]any, error) {
				cred, err := specLoginAssertionBody()
				if err != nil {
					return nil, err
				}
				return map[string]any{"webauthn_session": state.(string), "credential": json.RawMessage(cred)}, nil
			}),
		},
		operation{
			Key: restWebAuthnLoginBeginKey,
			Setup: func(ctx context.Context, w *faultWorld) (any, error) {
				adminID, err := seedAdminPasskey(w)
				if err != nil {
					return nil, err
				}
				challenge, err := w.core.CreateMFAChallenge(ctx, adminID)
				if err != nil {
					return nil, fmt.Errorf("setup CreateMFAChallenge: %w", err)
				}
				return challenge, nil
			},
			Execute: webauthnPost("/auth/webauthn/login/begin", func(state any) (map[string]any, error) {
				return map[string]any{"mfa_challenge": state.(string)}, nil
			}),
		},
		operation{
			Key:     restWebAuthnPasswordlessBeginKey,
			Execute: webauthnPost("/auth/webauthn/passwordless/begin", noBody),
		},
		operation{
			Key: restWebAuthnCredentialDeleteKey,
			Setup: func(ctx context.Context, w *faultWorld) (any, error) {
				adminID, err := seedAdminPasskey(w)
				if err != nil {
					return nil, err
				}
				var cred models.WebAuthnCredential
				if err := w.db.WithContext(ctx).Where("user_id = ?", adminID).First(&cred).Error; err != nil {
					return nil, fmt.Errorf("setup: reading the seeded passkey: %w", err)
				}
				return cred.ID, nil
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
	)
	const src = "opCatalog[webauthn_begin_and_delete] — ops_webauthn_begin_and_delete_test.go"
	registerOverrides("webauthn_begin_and_delete", map[string]overrideEntry{
		restWebAuthnRegisterBeginKey:     {StatusFuzzed, src},
		restWebAuthnReauthBeginKey:       {StatusFuzzed, src},
		restWebAuthnReauthFinishKey:      {StatusFuzzed, src},
		restWebAuthnLoginBeginKey:        {StatusFuzzed, src},
		restWebAuthnPasswordlessBeginKey: {StatusFuzzed, src},
		restWebAuthnPasswordlessFinish:   {StatusExcluded, passwordlessFinishExcludedReason},
		restWebAuthnCredentialDeleteKey:  {StatusFuzzed, src},
	})
}

// passwordlessFinishExcludedReason: the op was driven (NoneES256 vector, discoverable
// session, userHandle) and its sweep is red on shapes only a change to the login handler
// or to core.FinishWebAuthnPasswordlessLoginPending can settle, which FIX-3277 owns and this
// session may not edit. Findings, all measured by this sweep on the pre-fix handler:
// (h) GetUser#1 error/effect-then-error and GetUserPermissions#1 error/panic/effect-then-error
// answer a 401/403 verdict instead of a 503 (the lookup was never judged); a LoginAttempt
// slot stays after ConsumeWebAuthnSession, CreateSession, GetUserRoles, GetUserPermissions,
// LogAuditEvent#1 and WithTransaction#1 faults and after the GetUser panic; CreateMFAStepUpGrant
// error/panic leave the login delivered without its grant row (best-effort, unregistered for
// this op). Rows for these shapes belong with the FIX-3277 fix, not ahead of it.
const passwordlessFinishExcludedReason = "FIX-3277: passwordless/finish login handler and core ceremony are being " +
	"reworked there and may not be edited here; the driven sweep shows oracle (h) 401/403-instead-of-503 on the " +
	"GetUser and GetUserPermissions lookups plus kept-slot, effect-then-error and best-effort-grant shapes that " +
	"need per-shape rows decided with that change"
