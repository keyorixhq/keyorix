package core

// concurrency_machine_issue_transition_postgres_test.go — AUTHN-LINEAGE-TAILS-1
// item 2 (F-042-1 race): a machine issuing a token for a peer, racing a suspend
// or revoke of the issuing identity, must never commit a live child. Under READ
// COMMITTED the issue reads the issuer live before its transaction, inserts the
// child, then re-reads the issuing credential (FOR SHARE) and identity (FOR
// UPDATE) on its transaction (requireLiveMachineIssuerInTx); the transition
// row-locks and updates the identity before its lineage sweep. So either:
//
//   - issueHeld: the issue holds the identity row; the transition waits for it
//     to commit, and its sweep (a fresh READ COMMITTED statement) sees and
//     revokes the child;
//   - transitionHeld: the transition holds the identity row; the issue's
//     re-read waits for it to commit, sees the identity no longer active and
//     rolls the child back.
//
// Both sides run their REAL production entry point (IssueMachineToken,
// TransitionMachineIdentity) on their own KeyorixCore and *gorm.DB, like two
// replicas. The barrier is a hook that holds one side's transaction open
// right after its lock; the other side is released only once Postgres reports
// it waiting on a row lock (pg_stat_activity), so the interleaving is forced,
// not timed.
//
// Postgres only: SQLite has no row locks and is single-writer, so the
// interleaving cannot happen there.

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/core/storage/storagetest"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

func TestConcurrency_IssueMachineToken_RacingIssuerTransition_NoLiveChild(t *testing.T) {
	base := pgTestDSN(t)
	require.NoError(t, i18n.Initialize(&config.Config{
		Locale: config.LocaleConfig{Language: "en", FallbackLanguage: "en"},
	}))
	for _, to := range []string{MachineSuspended, MachineRevoked} {
		for _, issueHeld := range []bool{true, false} {
			t.Run(fmt.Sprintf("to=%s/issueHeld=%v", to, issueHeld), func(t *testing.T) {
				raceIssueAgainstIssuerTransition(t, pgMigratedDatabaseDSN(t, base), to, issueHeld)
			})
		}
	}
}

func raceIssueAgainstIssuerTransition(t *testing.T, dsn, to string, issueHeld bool) {
	ctx := context.Background()
	setupDB := pgOpen(t, dsn)
	setupStore := store.NewLocalStorage(setupDB)
	setup := NewKeyorixCore(setupStore)
	setup.SetBootstrapToken("test-bootstrap-token")
	_, err := setup.BootstrapSystem(ctx, &BootstrapRequest{
		Username: "admin", Email: "admin@example.com", Password: "BootstrapPass123!", DisplayName: "Admin",
		Token: "test-bootstrap-token",
	})
	require.NoError(t, err)
	caller, err := setup.CreateMachineIdentity(ctx, 1, "race-caller", MachineTypeService, "", "", 0, 0)
	require.NoError(t, err)
	peer, err := setup.CreateMachineIdentity(ctx, 1, "race-peer", MachineTypeService, "", "", 0, 0)
	require.NoError(t, err)
	role := customRoleWithPermissions(t, setupStore, "race_assign_only", "roles.assign")
	require.NoError(t, setupStore.AssignMachineRole(ctx, caller.ID, role.ID, storage.Scope{ProjectID: 1}))
	callerRaw := addCallerCredential(t, setupStore, caller.ID, "race-issuer", "")
	issuer, err := setupStore.GetMachineIdentityCredentialByHash(ctx, sha256Hex(callerRaw))
	require.NoError(t, err)

	// One side holds its transaction open right after it took the identity
	// row: the issue at its in-transaction re-read of the issuing identity
	// (requireLiveMachineIssuerInTx, after the child insert), the transition at
	// its lock of the identity (transitionMachineInTx, before the update and
	// the lineage sweep).
	held, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	letGo := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(letGo) // a failed assertion must not leave a transaction open
	var armed atomic.Bool
	armed.Store(true)
	hold := func() {
		if armed.CompareAndSwap(true, false) {
			close(held)
			<-release
		}
	}
	issueHooks := &storagetest.StoreHooks{}
	transitionHooks := &storagetest.StoreHooks{}
	if issueHeld {
		issueHooks.WrapTx = true
		issueHooks.LockMachineIdentityForUpdate = func(next storage.Storage, ctx context.Context, id uint) (*models.MachineIdentity, error) {
			m, err := next.LockMachineIdentityForUpdate(ctx, id)
			if err == nil && id == caller.ID {
				hold()
			}
			return m, err
		}
	} else {
		transitionHooks.WrapTx = true
		transitionHooks.LockMachineIdentityForUpdate = func(next storage.Storage, ctx context.Context, id uint) (*models.MachineIdentity, error) {
			m, err := next.LockMachineIdentityForUpdate(ctx, id)
			if err == nil && id == caller.ID {
				hold()
			}
			return m, err
		}
	}
	issuing := NewKeyorixCore(storagetest.Hooked(store.NewLocalStorage(pgOpen(t, dsn)), issueHooks))
	transitioning := NewKeyorixCore(storagetest.Hooked(store.NewLocalStorage(pgOpen(t, dsn)), transitionHooks))

	type issueResult struct {
		res *IssueMachineTokenResult
		err error
	}
	issueDone, transitionDone := make(chan issueResult, 1), make(chan error, 1)
	startIssue := func() {
		go func() {
			res, err := issuing.IssueMachineToken(machineCallerCtx(caller.ID, callerRaw), 1, peer.ID, 0, IssueMachineTokenParams{Name: "for-peer"})
			issueDone <- issueResult{res, err}
		}()
	}
	startTransition := func() {
		go func() {
			_, err := transitioning.TransitionMachineIdentity(ctx, 1, caller.ID, to, 1)
			transitionDone <- err
		}()
	}
	waitHeld := func(what string) {
		select {
		case <-held:
		case <-time.After(30 * time.Second):
			t.Fatalf("the %s never reached its hold", what)
		}
	}

	first, second := startIssue, startTransition
	firstName, secondName := "issue", "transition"
	if !issueHeld {
		first, second = startTransition, startIssue
		firstName, secondName = "transition", "issue"
	}
	first()
	waitHeld(firstName)
	second()
	waitForRowLockWait(t, setupDB, secondName, func() bool {
		select {
		case r := <-issueDone:
			issueDone <- r
			return true
		case err := <-transitionDone:
			transitionDone <- err
			return true
		default:
			return false
		}
	})
	letGo()
	ir, terr := <-issueDone, <-transitionDone
	require.NoError(t, terr, "the %s of the issuing identity must succeed", to)

	if issueHeld {
		require.NoError(t, ir.err, "the issue held the identity row first and committed")
		got, err := setupStore.GetMachineIdentityCredentialByID(ctx, ir.res.Credential.ID)
		require.NoError(t, err)
		assert.True(t, got.Revoked, "the %s's lineage sweep must revoke the token the issue committed while it waited", to)
		_, _, _, _, err = setup.ValidateMachineToken(ctx, ir.res.PlainToken)
		assert.ErrorIs(t, err, ErrMachineTokenRevoked, "the peer token of a %s issuer must be refused", to)
	} else {
		assert.ErrorIs(t, ir.err, ErrMachinePrivilegeCeilingDenied, "the issue's re-read must wait for the %s and refuse", to)
	}
	creds, err := setupStore.ListMachineIdentityCredentials(ctx, peer.ID)
	require.NoError(t, err)
	for _, cr := range creds {
		if cr.IssuedByCredentialID != nil && *cr.IssuedByCredentialID == issuer.ID {
			assert.True(t, cr.Revoked, "credential %d is a live token of issuer %d whose identity is %s", cr.ID, issuer.ID, to)
		}
	}
}

// waitForRowLockWait returns once a backend of this database waits on a lock
// (the second side blocked on the row the first side holds). It fails if the
// second side finished instead, which means it never needed that row.
func waitForRowLockWait(t *testing.T, db *gorm.DB, what string, finished func() bool) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		var n int64
		require.NoError(t, db.Raw(`SELECT count(*) FROM pg_stat_activity
			WHERE datname = current_database() AND wait_event_type = 'Lock'`).Scan(&n).Error)
		if n > 0 {
			return
		}
		if finished() {
			t.Fatalf("the %s finished while the other side held the identity row: it does not lock that row", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("the %s never blocked on the identity row lock", what)
}
