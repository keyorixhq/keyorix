package faultops

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"

	"github.com/keyorixhq/keyorix/internal/core"
	coreStorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	pb "github.com/keyorixhq/keyorix/server/proto/pb"
)

// GUARD-ENFORCE-TAILS-2 item 4 (#5335): the audit-checkpoint, anomaly-acknowledge and
// account-lifecycle (one-time-password reissue, setup-link resend) ops that
// inventory_overrides_test.go left StatusPending. Appended in their own file after
// zz_mfa_reset_ops_catalog_test.go: init()s run in file-name order and fuzz seeds
// address ops by opCatalog INDEX, so appending keeps every committed seed on the op it
// was recorded against. The partial-commit assertions are in
// partial_commit_account_lifecycle_test.go.

const (
	lifecycleFuzzUser   = "fuzz-lifecycle-target"
	lifecycleFuzzAlert  = "fuzz-lifecycle-alert"
	lifecycleFuzzSecret = "fuzz-lifecycle-secret"
)

func grpcExecResult(err error) opResult {
	if err != nil {
		return opResult{Success: false, Detail: status.Convert(err).Code().String() + ": " + err.Error()}
	}
	return opResult{Success: true, Detail: codes.OK.String()}
}

func setupLifecycleUser(ctx context.Context, w *faultWorld) (any, error) {
	return createUserForFuzz(ctx, w, lifecycleFuzzUser)
}

// setupCheckpoint turns encryption on: a signed checkpoint's key derives from the KEK.
func setupCheckpoint(_ context.Context, w *faultWorld) (any, error) {
	if err := w.ensureEncryption(); err != nil {
		return nil, fmt.Errorf("ensureEncryption: %w", err)
	}
	return nil, nil
}

func setupLifecycleAnomaly(_ context.Context, w *faultWorld) (any, error) {
	a := &models.AnomalyAlert{
		SecretName: lifecycleFuzzSecret, AlertType: "new_ip", Severity: "medium", Description: lifecycleFuzzAlert,
		AccessedBy: lifecycleFuzzUser, IPAddress: "203.0.113.7", DetectedAt: time.Now().Add(-time.Minute),
	}
	if err := w.db.Create(a).Error; err != nil {
		return nil, fmt.Errorf("seeding anomaly alert: %w", err)
	}
	return a.ID, nil
}

func setupInvitationForResend(ctx context.Context, w *faultWorld) (any, error) {
	st, body, err := httpJSON(ctx, w, http.MethodPost, "/api/v1/projects/1/invitations", map[string]any{
		"email": "fuzz-lifecycle-resend@example.com", "role": "project_viewer",
	})
	if err != nil {
		return nil, err
	}
	if st/100 != 2 {
		return nil, fmt.Errorf("setup CreateInvitation: HTTP %d: %s", st, body)
	}
	var decoded struct {
		Data struct {
			Invitation struct {
				ID uint `json:"id"`
			} `json:"invitation"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &decoded); err != nil || decoded.Data.Invitation.ID == 0 {
		return nil, fmt.Errorf("decoding CreateInvitation response: %w (body=%s)", err, body)
	}
	// The create just minted a token: step past the resend throttle (resendMinInterval, 60s).
	// Save, not Update: SetupToken.BeforeSave must run (it normalises CreatedAt to UTC).
	var tok models.SetupToken
	if err := w.db.Where("subject_email = ?", "fuzz-lifecycle-resend@example.com").First(&tok).Error; err != nil {
		return nil, fmt.Errorf("loading the invitation's setup token: %w", err)
	}
	tok.CreatedAt = time.Now().Add(-time.Hour)
	if err := w.db.Save(&tok).Error; err != nil {
		return nil, fmt.Errorf("backdating the invitation's setup token: %w", err)
	}
	return decoded.Data.Invitation.ID, nil
}

// setupSelfShare shares a secret to the bootstrapped admin (the caller of Execute).
func setupSelfShare(ctx context.Context, w *faultWorld) (any, error) {
	secretID, err := createSecretForFuzz(ctx, w)
	if err != nil {
		return nil, err
	}
	adminID, err := faultAdminUserID(w)
	if err != nil {
		return nil, err
	}
	if err := w.db.Create(&models.ShareRecord{SecretID: secretID, OwnerID: adminID + 1000, RecipientID: adminID, Permission: "read"}).Error; err != nil {
		return nil, fmt.Errorf("seeding share: %w", err)
	}
	return secretID, nil
}

type breakGlassReviewState struct{ projectID, activationID uint }

// setupBreakGlassForReview seeds an ended (revoked) activation of another user, the
// only state ReviewBreakGlass accepts from an independent reviewer.
func setupBreakGlassForReview(ctx context.Context, w *faultWorld) (any, error) {
	userID, err := createUserForFuzz(ctx, w, "fuzz-lifecycle-bg-user")
	if err != nil {
		return nil, err
	}
	roleID, err := createRoleForFuzz(ctx, w)
	if err != nil {
		return nil, err
	}
	if err := w.faulty.AssignRole(ctx, userID, roleID, coreStorage.Scope{ProjectID: 1}); err != nil {
		return nil, fmt.Errorf("setup AssignRole: %w", err)
	}
	a, err := w.faulty.CreateBreakGlassActivation(ctx, &models.BreakGlassActivation{
		ProjectID: 1, UserID: userID, RoleID: roleID, RoleName: "fuzz-role",
		Justification: "fuzz break-glass review", State: core.BreakGlassRevoked,
	})
	if err != nil {
		return nil, fmt.Errorf("setup CreateBreakGlassActivation: %w", err)
	}
	return &breakGlassReviewState{projectID: 1, activationID: a.ID}, nil
}

func init() {
	opCatalog = append(opCatalog,
		operation{
			Key:   "REST POST /api/v1/projects/{id}/invitations/{invitationId}/resend",
			Setup: setupInvitationForResend,
			Execute: func(ctx context.Context, w *faultWorld, state any) (opResult, error) {
				st, body, err := httpJSON(ctx, w, http.MethodPost, fmt.Sprintf("/api/v1/projects/1/invitations/%d/resend", state.(uint)), nil)
				if err != nil {
					return opResult{}, err
				}
				return httpResult(st, body), nil
			},
		},
		operation{
			Key:   "REST DELETE /api/v1/secrets/{id}/self-share",
			Setup: setupSelfShare,
			Execute: func(ctx context.Context, w *faultWorld, state any) (opResult, error) {
				st, body, err := httpJSON(ctx, w, http.MethodDelete, fmt.Sprintf("/api/v1/secrets/%d/self-share", state.(uint)), nil)
				if err != nil {
					return opResult{}, err
				}
				return httpResult(st, body), nil
			},
		},
		operation{
			Key:   "REST POST /api/v1/projects/{id}/break-glass/{activationId}/review",
			Setup: setupBreakGlassForReview,
			Execute: func(ctx context.Context, w *faultWorld, state any) (opResult, error) {
				s := state.(*breakGlassReviewState)
				st, body, err := httpJSON(ctx, w, http.MethodPost,
					fmt.Sprintf("/api/v1/projects/%d/break-glass/%d/review", s.projectID, s.activationID),
					map[string]any{"note": "fuzz review: access was appropriate and ended"})
				if err != nil {
					return opResult{}, err
				}
				return httpResult(st, body), nil
			},
		},
		operation{
			Key:   "REST POST /api/v1/audit/checkpoint",
			Setup: setupCheckpoint,
			Execute: func(ctx context.Context, w *faultWorld, _ any) (opResult, error) {
				st, body, err := httpJSON(ctx, w, http.MethodPost, "/api/v1/audit/checkpoint", nil)
				if err != nil {
					return opResult{}, err
				}
				return httpResult(st, body), nil
			},
		},
		operation{
			Key:   "GRPC keyorix.v1.AuditService.WriteAuditCheckpoint",
			Setup: setupCheckpoint,
			Execute: func(ctx context.Context, w *faultWorld, _ any) (opResult, error) {
				_, err := pb.NewAuditServiceClient(w.grpcConn).WriteAuditCheckpoint(w.grpcCtx, &emptypb.Empty{})
				return grpcExecResult(err), nil
			},
		},
		operation{
			Key:   "REST POST /api/v1/audit/anomalies/{id}/acknowledge",
			Setup: setupLifecycleAnomaly,
			Execute: func(ctx context.Context, w *faultWorld, state any) (opResult, error) {
				st, body, err := httpJSON(ctx, w, http.MethodPost, fmt.Sprintf("/api/v1/audit/anomalies/%d/acknowledge", state.(uint)), nil)
				if err != nil {
					return opResult{}, err
				}
				return httpResult(st, body), nil
			},
		},
		operation{
			Key:   "REST POST /api/v1/users/{id}/reissue-one-time-password",
			Setup: setupLifecycleUser,
			Execute: func(ctx context.Context, w *faultWorld, state any) (opResult, error) {
				st, body, err := httpJSON(ctx, w, http.MethodPost, fmt.Sprintf("/api/v1/users/%d/reissue-one-time-password", state.(uint)), nil)
				if err != nil {
					return opResult{}, err
				}
				return httpResult(st, body), nil
			},
		},
		operation{
			Key:   "GRPC keyorix.v1.UserService.ReissueOneTimePassword",
			Setup: setupLifecycleUser,
			Execute: func(ctx context.Context, w *faultWorld, state any) (opResult, error) {
				_, err := pb.NewUserServiceClient(w.grpcConn).ReissueOneTimePassword(w.grpcCtx, &pb.ReissueOneTimePasswordRequest{Id: uint32(state.(uint))})
				return grpcExecResult(err), nil
			},
		},
		operation{
			Key:   "REST POST /api/v1/users/{id}/resend-setup-link",
			Setup: setupLifecycleUser,
			Execute: func(ctx context.Context, w *faultWorld, state any) (opResult, error) {
				st, body, err := httpJSON(ctx, w, http.MethodPost, fmt.Sprintf("/api/v1/users/%d/resend-setup-link", state.(uint)), nil)
				if err != nil {
					return opResult{}, err
				}
				return httpResult(st, body), nil
			},
		},
	)
}
