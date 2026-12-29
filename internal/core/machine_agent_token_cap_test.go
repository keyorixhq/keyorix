package core

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// runAgentTokenCapStep runs the start-up step that lowers stored agent tokens to
// the ceiling. It goes through an interface so this file also compiles on a tree
// without the step; there nothing is lowered and the long-lived tokens keep
// authenticating, which is the defect (AGENT-TOKEN-CLAMP-1 red proof).
func runAgentTokenCapStep(t *testing.T, c *KeyorixCore) int {
	t.Helper()
	step, ok := any(c).(interface {
		CapAgentTokenLifetimes(context.Context) (int, error)
	})
	if !ok {
		return 0
	}
	n, err := step.CapAgentTokenLifetimes(context.Background())
	require.NoError(t, err)
	return n
}

// storeLegacyMachineToken stores a machine credential straight through storage,
// bypassing IssueMachineToken and its mint-time ceiling, the way a token minted
// before the ceiling sits in the database. It returns the raw token.
func storeLegacyMachineToken(t *testing.T, c *KeyorixCore, machineID uint, name string, createdAt time.Time, expiresAt *time.Time, revoked bool) (string, *models.MachineIdentityCredential) {
	t.Helper()
	raw := fmt.Sprintf("%s%s-%d", machineTokenPrefix, name, time.Now().UnixNano())
	cred, err := c.storage.CreateMachineIdentityCredential(context.Background(), &models.MachineIdentityCredential{
		MachineIdentityID: machineID, Name: name, TokenHash: sha256Hex(raw), TokenPrefix: raw[:16],
		CreatedAt: createdAt, ExpiresAt: expiresAt, Revoked: revoked,
	})
	require.NoError(t, err)
	return raw, cred
}

func storedMachineTokenExpiry(t *testing.T, c *KeyorixCore, id uint) *time.Time {
	t.Helper()
	cred, err := c.storage.GetMachineIdentityCredentialByID(context.Background(), id)
	require.NoError(t, err)
	return cred.ExpiresAt
}

func cappedEventRows(t *testing.T, st *store.LocalStorage) []models.AuditEvent {
	t.Helper()
	var rows []models.AuditEvent
	require.NoError(t, st.DB().Where("event_type = ?", "machine_identity.token_lifetime_capped").Order("id").Find(&rows).Error)
	return rows
}

// AGENT-TOKEN-CLAMP-1: an agent token stored before the 90-day ceiling with no
// expiry, or a later one, stops authenticating past created_at + 90 days once the
// start-up step has run. Each lowered token gets one audit row; a second run
// changes nothing and writes nothing. Revoked agent tokens, agent tokens already
// within the bound, service-identity tokens and personal access tokens are not
// touched. SQLite and, with KEYORIX_TEST_PG_DSN, PostgreSQL.
func TestAgentTokenLifetimeCap_StoredTokens(t *testing.T) {
	t.Parallel()
	forEachBootstrappedBackend(t, assertAgentTokenLifetimeCapStoredTokens)
}

func assertAgentTokenLifetimeCapStoredTokens(t *testing.T, c *KeyorixCore, st *store.LocalStorage) {
	ctx := context.Background()
	agent, err := c.CreateMachineIdentity(ctx, 1, "cap-agent", MachineTypeAgent, "", "", 0, 0)
	require.NoError(t, err)
	service, err := c.CreateMachineIdentity(ctx, 1, "cap-service", MachineTypeService, "", "", 0, 0)
	require.NoError(t, err)

	day := 24 * time.Hour
	now := time.Now().UTC()
	old := now.Add(-100 * day)
	recent := now.Add(-10 * day)
	in := func(d time.Duration) *time.Time { v := now.Add(d); return &v }

	neverOld, neverOldCred := storeLegacyMachineToken(t, c, agent.ID, "never-old", old, nil, false)
	yearOld, yearOldCred := storeLegacyMachineToken(t, c, agent.ID, "year-old", old, in(365*day), false)
	neverRecent, neverRecentCred := storeLegacyMachineToken(t, c, agent.ID, "never-recent", recent, nil, false)
	within, withinCred := storeLegacyMachineToken(t, c, agent.ID, "within", recent, in(30*day), false)
	_, revokedCred := storeLegacyMachineToken(t, c, agent.ID, "revoked", old, nil, true)
	svc, svcCred := storeLegacyMachineToken(t, c, service.ID, "svc-never", old, nil, false)
	pat, err := c.CreateOwnPAT(ctx, 1, "human-never", nil, nil, 0, 0, nil)
	require.NoError(t, err)

	// The hole: before the step both long-lived agent tokens authenticate.
	for _, raw := range []string{neverOld, yearOld} {
		_, _, _, _, err := c.ValidateMachineToken(ctx, raw)
		require.NoError(t, err, "precondition: a stored long-lived agent token authenticates before the step")
	}

	assert.Equal(t, 3, runAgentTokenCapStep(t, c), "never-old, year-old and never-recent are lowered")

	// Past created_at + 90 days: refused on the validate path and on the cache-hit re-check.
	for _, raw := range []string{neverOld, yearOld} {
		_, _, _, _, err := c.ValidateMachineToken(ctx, raw)
		require.ErrorIs(t, err, ErrMachineTokenExpired, "a stored agent token older than 90 days no longer authenticates")
		_, err = c.CurrentMachineTokenRestriction(ctx, raw)
		require.ErrorIs(t, err, ErrMachineTokenExpired)
	}
	for _, cred := range []*models.MachineIdentityCredential{neverOldCred, yearOldCred, neverRecentCred} {
		got := storedMachineTokenExpiry(t, c, cred.ID)
		require.NotNil(t, got, cred.Name)
		assert.WithinDuration(t, cred.CreatedAt.AddDate(0, 0, AgentMachineTokenMaxLifetimeDays), *got, time.Second, cred.Name)
	}
	// Lowered but not yet past the bound: still authenticates.
	_, _, _, _, err = c.ValidateMachineToken(ctx, neverRecent)
	require.NoError(t, err)

	// Untouched: an agent token within the bound, a revoked agent token, a service
	// identity's never-expiring token and a never-expiring personal access token.
	assert.WithinDuration(t, *withinCred.ExpiresAt, *storedMachineTokenExpiry(t, c, withinCred.ID), time.Second)
	_, _, _, _, err = c.ValidateMachineToken(ctx, within)
	require.NoError(t, err)
	assert.Nil(t, storedMachineTokenExpiry(t, c, revokedCred.ID), "a revoked agent token is left as it is")
	assert.Nil(t, storedMachineTokenExpiry(t, c, svcCred.ID), "a service identity's token is not an agent token")
	_, _, _, _, err = c.ValidateMachineToken(ctx, svc)
	require.NoError(t, err)
	pats, err := c.ListOwnPATs(ctx, 1)
	require.NoError(t, err)
	var sawPAT bool
	for _, p := range pats {
		if p.ID == pat.Token.ID {
			sawPAT = true
			assert.Nil(t, p.ExpiresAt, "a personal access token is not an agent token")
		}
	}
	require.True(t, sawPAT)

	// One system audit row per lowered token, naming it.
	rows := cappedEventRows(t, st)
	require.Len(t, rows, 3)
	byName := map[string]string{}
	for _, r := range rows {
		assert.Equal(t, ActorTypeSystem, r.ActorType)
		require.NotNil(t, r.ProjectID)
		assert.Equal(t, uint(1), *r.ProjectID)
		for _, name := range []string{"never-old", "year-old", "never-recent"} {
			if strings.Contains(r.Description, fmt.Sprintf("token %q", name)) {
				byName[name] = r.Description
			}
		}
	}
	require.Len(t, byName, 3, "one row per lowered token")
	assert.Contains(t, byName["never-old"], "was never expires")
	assert.Contains(t, byName["year-old"], "was expires "+yearOldCred.ExpiresAt.UTC().Format(time.RFC3339))

	// A second start changes nothing and writes no event.
	assert.Equal(t, 0, runAgentTokenCapStep(t, c))
	assert.Len(t, cappedEventRows(t, st), 3)
}

// AGENT-TOKEN-CLAMP-1: two replicas (two cores on independent connections to one
// PostgreSQL database) starting at the same time lower each stored agent token
// exactly once and write exactly one audit row per token between them; a later
// start of either is a no-op.
func TestAgentTokenLifetimeCap_TwoReplicasOnePostgres(t *testing.T) {
	t.Parallel()
	dsn := pgMigratedDatabaseDSN(t, pgTestDSN(t))
	st1 := store.NewLocalStorage(pgOpen(t, dsn))
	c1 := NewKeyorixCore(st1)
	c1.SetBootstrapToken("test-bootstrap-token")
	_, err := c1.BootstrapSystem(context.Background(), &BootstrapRequest{
		Username: "admin", Email: "admin@example.com", Password: "BootstrapPass123!", DisplayName: "Admin",
		Token: "test-bootstrap-token",
	})
	require.NoError(t, err)
	c2 := NewKeyorixCore(store.NewLocalStorage(pgOpen(t, dsn)))

	agent, err := c1.CreateMachineIdentity(context.Background(), 1, "replica-agent", MachineTypeAgent, "", "", 0, 0)
	require.NoError(t, err)
	old := time.Now().UTC().Add(-100 * 24 * time.Hour)
	const tokens = 6
	raws := make([]string, 0, tokens)
	for i := range tokens {
		raw, _ := storeLegacyMachineToken(t, c1, agent.ID, fmt.Sprintf("replica-%d", i), old, nil, false)
		raws = append(raws, raw)
	}

	var wg sync.WaitGroup
	start := make(chan struct{})
	counts := make([]int, 2)
	errs := make([]error, 2)
	for i, c := range []*KeyorixCore{c1, c2} {
		step, ok := any(c).(interface {
			CapAgentTokenLifetimes(context.Context) (int, error)
		})
		if !ok {
			continue // a tree without the step: nothing is lowered (red)
		}
		wg.Go(func() {
			<-start
			counts[i], errs[i] = step.CapAgentTokenLifetimes(context.Background())
		})
	}
	close(start)
	wg.Wait()
	require.NoError(t, errs[0])
	require.NoError(t, errs[1])
	t.Logf("tokens lowered per replica: %v", counts)

	assert.Equal(t, tokens, counts[0]+counts[1], "each token is lowered by exactly one replica (got %v)", counts)
	assert.Len(t, cappedEventRows(t, st1), tokens, "one audit row per token across both replicas")
	for _, raw := range raws {
		_, _, _, _, err := c2.ValidateMachineToken(context.Background(), raw)
		require.ErrorIs(t, err, ErrMachineTokenExpired)
	}

	assert.Equal(t, 0, runAgentTokenCapStep(t, c2), "a later start is a no-op")
	assert.Equal(t, 0, runAgentTokenCapStep(t, c1), "a later start is a no-op")
	assert.Len(t, cappedEventRows(t, st1), tokens, "and writes no second event")
}
