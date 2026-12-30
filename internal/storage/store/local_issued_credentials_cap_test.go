package store

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// Issue #6187: the offboarding view reads a principal's live leases and machine tokens
// through a capped fetch and filters them by the caller's permission afterwards. A fetch
// that stops exactly at the cap cannot tell "10000 rows" from "10000 of more", so the caller
// could not refuse a cut list. Each fetch returns one row past the cap when the principal
// has more, and the whole set when it has fewer.

func TestListLiveLeasesIssuedBy_ReturnsOneRowPastTheCap(t *testing.T) {
	ctx := context.Background()
	ls := newDynamicConfigTestStore(t)
	require.NoError(t, ls.db.AutoMigrate(&models.DynamicSecretLease{}))

	user, other := uint(7), uint(8)
	now := time.Now().UTC()
	seed := func(n int, issuer *uint, prefix string) {
		rows := make([]*models.DynamicSecretLease, 0, n)
		for i := range n {
			rows = append(rows, &models.DynamicSecretLease{
				ConfigID: 1, ProjectID: 1, LeaseID: fmt.Sprintf("%s-%d", prefix, i), RoleName: "r", Status: "active",
				IssuedAt: now.Add(-time.Duration(i) * time.Second), ExpiresAt: now.Add(time.Hour), IssuedByUserID: issuer,
			})
		}
		require.NoError(t, ls.db.CreateInBatches(rows, 50).Error)
	}

	seed(maxUnboundedListRows, &user, "at-cap")
	got, err := ls.ListLiveLeasesIssuedBy(ctx, user, 0, 0)
	require.NoError(t, err)
	assert.Len(t, got, maxUnboundedListRows, "exactly the cap is a full list: nothing was cut")

	seed(5, &user, "past-cap")
	seed(3, &other, "other")
	got, err = ls.ListLiveLeasesIssuedBy(ctx, user, 0, 0)
	require.NoError(t, err)
	assert.Len(t, got, maxUnboundedListRows+1, "a principal over the cap gets one row past it, so the caller can refuse the cut list")

	got, err = ls.ListLiveLeasesIssuedBy(ctx, other, 0, 0)
	require.NoError(t, err)
	assert.Len(t, got, 3, "another principal is not affected by the first one's volume")
}

func TestListLiveMachineCredentialsIssuedByUser_ReturnsOneRowPastTheCap(t *testing.T) {
	ctx := context.Background()
	ls := newMachineCredTestStore(t)
	mi, err := ls.CreateMachineIdentity(ctx, &models.MachineIdentity{
		ProjectID: 1, Name: "ci-machine", IdentityType: "ci", State: "active", CreatedAt: time.Now(), UpdatedAt: time.Now(),
	})
	require.NoError(t, err)

	user := uint(7)
	now := time.Now().UTC()
	seed := func(n int, prefix string) {
		rows := make([]*models.MachineIdentityCredential, 0, n)
		for i := range n {
			rows = append(rows, &models.MachineIdentityCredential{
				MachineIdentityID: mi.ID, Name: "t", TokenHash: fmt.Sprintf("%s-%d", prefix, i), TokenPrefix: "kx_machine_x",
				CreatedAt: now.Add(-time.Duration(i) * time.Second), IssuedByUserID: &user,
			})
		}
		require.NoError(t, ls.db.CreateInBatches(rows, 50).Error)
	}

	seed(maxUnboundedListRows, "at-cap")
	got, err := ls.ListLiveMachineCredentialsIssuedByUser(ctx, user, 0, now)
	require.NoError(t, err)
	assert.Len(t, got, maxUnboundedListRows, "exactly the cap is a full list: nothing was cut")

	seed(5, "past-cap")
	got, err = ls.ListLiveMachineCredentialsIssuedByUser(ctx, user, 0, now)
	require.NoError(t, err)
	assert.Len(t, got, maxUnboundedListRows+1, "a principal over the cap gets one row past it, so the caller can refuse the cut list")
}
