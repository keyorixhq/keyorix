package core

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// Issue #6187: storage cuts the offboarding fetch at its cap before the permission filter,
// so a principal with more live leases than the cap was shown a short list that looked
// complete. The view now refuses it with ErrIssuedCredentialsOverCap. The leases are seeded
// through real storage, so the core cap and the storage cap cannot drift apart unnoticed.
func TestListIssuedCredentials_RefusesOverTheStorageCap(t *testing.T) {
	c, st := newBootstrappedCore(t)
	w := newIssuedWorld(t, c, st)
	ctx := context.Background()

	seed := func(n int, prefix string) {
		rows := make([]*models.DynamicSecretLease, 0, n)
		for i := range n {
			rows = append(rows, &models.DynamicSecretLease{
				ConfigID: w.cfg.ID, ProjectID: w.project.ID, EnvironmentID: w.env.ID, LeaseID: fmt.Sprintf("%s-%d", prefix, i),
				RoleName: "r", Status: "active", IssuedAt: w.now, ExpiresAt: w.now.Add(time.Hour), IssuedByUserID: &w.bob.ID,
			})
		}
		require.NoError(t, st.DB().CreateInBatches(rows, 50).Error)
	}

	seed(maxIssuedCredentialRows, "at-cap")
	v, err := c.ListIssuedCredentials(ctx, ActorTypeUser, w.adminID, IssuerPrincipal{UserID: w.bob.ID}, 0)
	require.NoError(t, err, "exactly the cap is a full list")
	assert.Len(t, v.Leases, maxIssuedCredentialRows)

	seed(1, "past-cap")
	v, err = c.ListIssuedCredentials(ctx, ActorTypeUser, w.adminID, IssuerPrincipal{UserID: w.bob.ID}, 0)
	require.ErrorIs(t, err, ErrIssuedCredentialsOverCap, "one live lease over the cap refuses the view, never a short list that looks complete")
	assert.Nil(t, v)
}
