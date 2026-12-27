package http

// list_vs_get_project_mfa_parity_test.go — MFA-LIST-REST-1: list-vs-get parity of the
// per-project MFA policy (ADR-037), through the real router and its gates. For a
// project that requires MFA, a session without a second factor is refused GET
// /secrets/{id}; every REST route that returns that secret as a row must refuse it
// too, as the gRPC ListSecrets does. For the same project without RequireMFA, the get
// and every list serve it. Before the fix the lists below answered 200 with the row
// GET /secrets/{id} refused (#G17's REST tail).

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	pb "github.com/keyorixhq/keyorix/server/proto/pb"
)

func TestProjectMFA_ListVsGetParity(t *testing.T) {
	w := buildGuardParityWorld(t)
	ctx := context.Background()

	longAgo := time.Now().Add(-200 * 24 * time.Hour)
	quota := 10
	sec := &models.SecretNode{Name: "mfa-parity-secret", IsSecret: true, ProjectID: w.projID, EnvironmentID: w.envID,
		OwnerID: w.adminID, Type: "static", Status: "active", LastRotatedAt: &longAgo, MaxReads: &quota}
	require.NoError(t, w.db.Create(sec).Error)
	require.NoError(t, w.db.Create(&models.SecretNode{Name: "mfa-parity-unread", IsSecret: true, ProjectID: w.projID,
		EnvironmentID: w.envID, OwnerID: w.adminID, Type: "static", Status: "active"}).Error)
	require.NoError(t, w.db.Create(&models.SecretNode{Name: "mfa-parity-folder", IsSecret: false, ProjectID: w.projID,
		EnvironmentID: w.envID, OwnerID: w.adminID}).Error)
	pid := w.projID
	require.NoError(t, w.db.Create(&models.RotationPolicy{Name: "mfa-parity-90d", Scope: "project", ProjectID: &pid,
		IntervalDays: 90, AlertDaysBefore: 14, IsActive: true}).Error)
	require.NoError(t, w.db.AutoMigrate(&models.SecretAccessLog{}))
	require.NoError(t, w.db.Create(&models.SecretAccessLog{SecretNodeID: sec.ID, AccessedBy: "guardadmin",
		AccessTime: time.Now().Add(-time.Hour), Action: "read"}).Error)
	group := &models.Group{Name: "mfa-parity-group"}
	require.NoError(t, w.db.Create(group).Error)
	require.NoError(t, w.db.Create(&models.ShareRecord{SecretID: sec.ID, OwnerID: w.adminID, RecipientID: group.ID,
		IsGroup: true, Permission: "read"}).Error)
	require.NoError(t, w.c.SetSecretNamePolicy(core.SecretNamePolicy{Enabled: true, Pattern: "^[A-Z][A-Z0-9_]*$"}))

	// The window is relative to the clock and only needs to span the seeded rotation
	// policy; no pass/fail decision depends on the date itself.
	from, to := time.Now().AddDate(-1, 0, 0), time.Now().AddDate(1, 0, 0)
	calendar := fmt.Sprintf("/api/v1/rotation-calendar?from=%04d-%02d-%02d&to=%04d-%02d-%02d",
		from.Year(), from.Month(), from.Day(), to.Year(), to.Month(), to.Day())
	// Every REST route that returns the secret as a row, with what the row looks like
	// in its body (a share row names only the secret id).
	lists := []struct{ path, row string }{
		{"/api/v1/secrets", sec.Name},
		{fmt.Sprintf("/api/v1/secrets?project_id=%d", w.projID), sec.Name},
		{fmt.Sprintf("/api/v1/groups/%d/shared-secrets", group.ID), sec.Name},
		{fmt.Sprintf("/api/v1/groups/%d/shares", group.ID), fmt.Sprintf(`"secret_id":%d,`, sec.ID)},
		{"/api/v1/secrets/quota-report", sec.Name},
		{"/api/v1/secrets/inventory.csv", sec.Name},
		{"/api/v1/secrets/name-conformance", sec.Name},
		{"/api/v1/secrets/usage/most-accessed", sec.Name},
		{"/api/v1/secrets/usage/unused", "mfa-parity-unread"},
		{"/api/v1/folders", "mfa-parity-folder"},
		{"/api/v1/rotation-policies/evaluate", sec.Name},
		{"/api/v1/rotation-policies/status", sec.Name},
		{calendar, sec.Name},
	}

	get := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+w.tokens["session"])
		rec := httptest.NewRecorder()
		w.router.ServeHTTP(rec, req)
		return rec
	}
	grpcList := func() codes.Code {
		md := metadata.Pairs("authorization", "Bearer "+w.tokens["session"])
		_, err := w.grpc.ListSecrets(metadata.NewOutgoingContext(ctx, md), &pb.ListSecretsRequest{})
		return status.Code(err)
	}

	for _, tc := range []struct {
		name       string
		requireMFA bool
		wantCode   int
		wantGRPC   codes.Code
	}{
		{"project requires MFA, session without a second factor", true, http.StatusForbidden, codes.PermissionDenied},
		{"project without RequireMFA", false, http.StatusOK, codes.OK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.NoError(t, w.db.Model(&models.Project{}).Where("id = ?", w.projID).Update("require_mfa", tc.requireMFA).Error)

			one := get(fmt.Sprintf("/api/v1/secrets/%d", sec.ID))
			require.Equal(t, tc.wantCode, one.Code, "GET /secrets/{id} is the reference: %s", one.Body.String())
			if tc.wantCode == http.StatusForbidden {
				require.Contains(t, one.Body.String(), "ProjectMFARequired")
			}
			assert.Equal(t, tc.wantGRPC, grpcList(), "gRPC ListSecrets agrees with the get")

			for _, l := range lists {
				rec := get(l.path)
				assert.Equal(t, tc.wantCode, rec.Code, "%s must answer as GET /secrets/{id} does: %s", l.path, rec.Body.String())
				if tc.wantCode == http.StatusForbidden {
					assert.Contains(t, rec.Body.String(), "ProjectMFARequired", l.path)
					assert.NotContains(t, rec.Body.String(), l.row, "%s: a refusal carries no row", l.path)
				} else {
					assert.True(t, strings.Contains(rec.Body.String(), l.row), "%s: the fixture puts the row in the list: %s", l.path, rec.Body.String())
				}
			}
		})
	}
}
