package http

// expired_secret_list_vs_get_test.go -- FOLDER-LIST-TAILS-1 item 3: a CHARACTERIZATION test of a
// known list-vs-get gap (internal/core/INVARIANTS.md, list family clause (e), "Known and
// tracked, not covered: expired secrets"). It pins what the code does today; it does not say
// the behaviour is right.
//
// An expired secret is still LISTED (HTTP GET /api/v1/secrets and gRPC ListSecrets filter
// nothing on Expiration, so an owner sees it with its expiry in the past) while reading it is
// refused (HTTP GET /api/v1/secrets/{id}: 409 SecretExpired; gRPC GetSecret: FailedPrecondition). The
// list therefore shows rows a GET refuses.
//
// If a later change makes the list hide expired secrets (or makes GET answer them), this test
// goes red on purpose: update it together with the INVARIANTS clause, so the gap is closed in
// both places at once instead of drifting.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	pb "github.com/keyorixhq/keyorix/server/proto/pb"
)

func TestExpiredSecret_ListedButNotReadable_HTTPAndGRPC(t *testing.T) {
	w := buildGuardParityWorld(t)
	live := &models.SecretNode{Name: "gap-live", IsSecret: true, ProjectID: w.projID, EnvironmentID: w.envID,
		OwnerID: w.adminID, Type: "static", Status: "active"}
	expired := &models.SecretNode{Name: "gap-expired", IsSecret: true, ProjectID: w.projID, EnvironmentID: w.envID,
		OwnerID: w.adminID, Type: "static", Status: "active"}
	require.NoError(t, w.db.Create(live).Error)
	require.NoError(t, w.db.Create(expired).Error)
	expireRow(t, w, expired, nil)
	token := w.tokens["session"]

	t.Run("HTTP list shows the expired secret", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/api/v1/secrets", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		w.router.ServeHTTP(rec, req)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var resp struct {
			Data struct {
				Secrets []struct {
					ID   uint   `json:"id"`
					Name string `json:"name"`
				} `json:"secrets"`
			} `json:"data"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
		var names []string
		for _, s := range resp.Data.Secrets {
			names = append(names, s.Name)
		}
		assert.Contains(t, names, "gap-live", "control: the live secret is listed")
		assert.Contains(t, names, "gap-expired", "TODAY an expired secret is listed (the known gap)")
	})

	t.Run("HTTP get refuses the expired secret", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			id   uint
			want int
		}{{"live", live.ID, http.StatusOK}, {"expired", expired.ID, http.StatusConflict}} {
			req := httptest.NewRequest("GET", fmt.Sprintf("/api/v1/secrets/%d", tc.id), nil)
			req.Header.Set("Authorization", "Bearer "+token)
			rec := httptest.NewRecorder()
			w.router.ServeHTTP(rec, req)
			assert.Equal(t, tc.want, rec.Code, "%s: %s", tc.name, rec.Body.String())
			if tc.name == "expired" {
				var env struct {
					Error string `json:"error"`
				}
				_ = json.Unmarshal(rec.Body.Bytes(), &env)
				assert.Equal(t, "SecretExpired", env.Error)
			}
		}
	})

	grpcCtx := func() (context.Context, context.CancelFunc) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		return metadata.NewOutgoingContext(ctx, metadata.Pairs("authorization", "Bearer "+token)), cancel
	}

	t.Run("gRPC list shows the expired secret", func(t *testing.T) {
		ctx, cancel := grpcCtx()
		defer cancel()
		resp, err := w.grpc.ListSecrets(ctx, &pb.ListSecretsRequest{})
		require.NoError(t, err)
		var names []string
		for _, s := range resp.GetSecrets() {
			names = append(names, s.GetName())
		}
		assert.Contains(t, names, "gap-live", "control: the live secret is listed")
		assert.Contains(t, names, "gap-expired", "TODAY an expired secret is listed (the known gap)")
	})

	t.Run("gRPC get refuses the expired secret", func(t *testing.T) {
		ctx, cancel := grpcCtx()
		defer cancel()
		_, err := w.grpc.GetSecret(ctx, &pb.GetSecretRequest{Id: uint32(live.ID)})
		require.NoError(t, err, "control: the live secret is readable")
		_, err = w.grpc.GetSecret(ctx, &pb.GetSecretRequest{Id: uint32(expired.ID)})
		require.Error(t, err)
		assert.Equal(t, codes.FailedPrecondition, status.Code(err))
	})
}
