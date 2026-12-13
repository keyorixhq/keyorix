// concurrency_token_lineage_lock_postgres_test.go — REVIEW-5444 MEDIUM-1:
// forced interleavings proving the parent/issuer re-read a token mint makes
// after its child insert (LockPersonalAccessTokenForShare,
// LockMachineIdentityCredentialForShare) serializes against the parent's
// revocation and its child sweep, on two independent Postgres connections.
//
//   - mint first: the mint holds FOR SHARE on the parent; the revocation's
//     UPDATE of the parent waits for the mint to commit, so its sweep (a fresh
//     READ COMMITTED statement) sees the child.
//   - revoke first: the revocation holds the parent row; the mint's re-read
//     waits for it to commit and returns the parent revoked, so core rolls the
//     child back.
//
// Postgres only: SQLite has no row lock and is single-writer.
package store

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// lineageLockRace runs mint (on its own connection, holding its transaction
// open after the parent re-read until released) against revoke (on another
// connection) in the given order, and returns what the mint's re-read saw as
// "revoked" and the child ids the revocation's sweep saw.
func lineageLockRace(t *testing.T, dsn string, mintFirst bool,
	mint func(tx *LocalStorage) (parentRevoked bool, err error),
	revoke func(tx storage.Storage) (swept []uint, err error),
) (parentRevoked bool, swept []uint) {
	t.Helper()
	mintDB, revokeDB := pgOpen(t, dsn), pgOpen(t, dsn)
	mintHeld, releaseMint := make(chan struct{}), make(chan struct{})
	revokeHeld, releaseRevoke := make(chan struct{}), make(chan struct{})
	type mintResult struct {
		revoked bool
		err     error
	}
	type revokeResult struct {
		swept []uint
		err   error
	}
	mintDone := make(chan mintResult, 1)
	revokeDone := make(chan revokeResult, 1)
	// A failed assertion must not leave a transaction open: the schema drop in
	// cleanup would wait on its locks forever.
	var onceMint, onceRevoke sync.Once
	letMintCommit := func() { onceMint.Do(func() { close(releaseMint) }) }
	letRevokeCommit := func() { onceRevoke.Do(func() { close(releaseRevoke) }) }
	t.Cleanup(func() { letMintCommit(); letRevokeCommit() })

	startMint := func() {
		go func() {
			var r mintResult
			r.err = mintDB.Transaction(func(tx *gorm.DB) error {
				var err error
				r.revoked, err = mint(&LocalStorage{db: tx})
				if err != nil {
					return err
				}
				close(mintHeld)
				<-releaseMint
				return nil
			})
			mintDone <- r
		}()
	}
	startRevoke := func() {
		go func() {
			var r revokeResult
			r.err = NewLocalStorage(revokeDB).WithTransaction(context.Background(), func(tx storage.Storage) error {
				var err error
				r.swept, err = revoke(tx)
				if err != nil {
					return err
				}
				close(revokeHeld)
				<-releaseRevoke
				return nil
			})
			revokeDone <- r
		}()
	}
	waitHeld := func(ch chan struct{}, what string) {
		select {
		case <-ch:
		case <-time.After(5 * time.Second):
			t.Fatalf("%s never reached its hold", what)
		}
	}
	// As in the sibling contention tests, a short sleep stands in for "now
	// blocked on the row lock"; correctness rests on the release order.
	if mintFirst {
		startMint()
		waitHeld(mintHeld, "mint")
		letRevokeCommit() // the revocation commits as soon as it gets the row
		startRevoke()
		time.Sleep(300 * time.Millisecond)
		select {
		case r := <-revokeDone:
			t.Fatalf("the revocation finished (err=%v) while the mint held FOR SHARE on the parent: the re-read does not lock", r.err)
		default:
		}
		letMintCommit()
	} else {
		startRevoke()
		waitHeld(revokeHeld, "revoke")
		letMintCommit()
		startMint()
		time.Sleep(300 * time.Millisecond)
		select {
		case r := <-mintDone:
			t.Fatalf("the mint's parent re-read returned (err=%v) while the revocation held the parent row: the re-read does not lock", r.err)
		default:
		}
		letRevokeCommit()
	}
	m, r := <-mintDone, <-revokeDone
	require.NoError(t, m.err)
	require.NoError(t, r.err)
	return m.revoked, r.swept
}

func TestConcurrency_PATMint_ParentReReadSerializesAgainstRevokeSweep(t *testing.T) {
	dsn := pgIsolatedSchemaDSN(t, pgTestDSN(t))
	setup := pgOpen(t, dsn)
	require.NoError(t, setup.AutoMigrate(&models.User{}, &models.PersonalAccessToken{}))
	ctx := context.Background()
	// CreatePersonalAccessToken re-checks its owner is a live account.
	owner := &models.User{Username: "lineage-owner", Email: "lineage-owner@example.com", IsActive: true, AccountState: loginCapableAccountStates[0]}
	require.NoError(t, setup.Create(owner).Error)

	for _, mintFirst := range []bool{true, false} {
		t.Run(fmt.Sprintf("mintFirst=%v", mintFirst), func(t *testing.T) {
			user := owner.ID
			parent := &models.PersonalAccessToken{UserID: user, Name: "parent", TokenHash: fmt.Sprintf("parent-%v", mintFirst), TokenPrefix: "kx_pat_p"}
			require.NoError(t, setup.Create(parent).Error)
			var childID uint
			revoked, swept := lineageLockRace(t, dsn, mintFirst,
				func(tx *LocalStorage) (bool, error) {
					child, err := tx.CreatePersonalAccessToken(ctx, &models.PersonalAccessToken{
						UserID: user, Name: "child", TokenHash: fmt.Sprintf("child-%v", mintFirst), TokenPrefix: "kx_pat_c", ParentPATID: &parent.ID,
					})
					if err != nil {
						return false, err
					}
					childID = child.ID
					p, err := tx.LockPersonalAccessTokenForShare(ctx, parent.ID)
					if err != nil {
						return false, err
					}
					return p.Revoked, nil
				},
				func(tx storage.Storage) ([]uint, error) {
					if err := tx.RevokePersonalAccessToken(ctx, parent.ID); err != nil {
						return nil, err
					}
					all, err := tx.ListPersonalAccessTokensByUser(ctx, user)
					if err != nil {
						return nil, err
					}
					var ids []uint
					for _, p := range all {
						if p.ParentPATID != nil && *p.ParentPATID == parent.ID {
							ids = append(ids, p.ID)
						}
					}
					return ids, nil
				})
			if mintFirst {
				assert.False(t, revoked, "the mint locked first and saw the parent live")
				assert.Contains(t, swept, childID, "the revocation's sweep must see the child the mint committed while it waited")
			} else {
				assert.True(t, revoked, "the mint's re-read must wait for the revocation and see the parent revoked")
			}
		})
	}
}

func TestConcurrency_MachineIssue_IssuerReReadSerializesAgainstRevokeSweep(t *testing.T) {
	dsn := pgIsolatedSchemaDSN(t, pgTestDSN(t))
	setup := pgOpen(t, dsn)
	require.NoError(t, setup.AutoMigrate(&models.Project{}, &models.MachineIdentity{}, &models.MachineIdentityCredential{}))
	ctx := context.Background()
	project := &models.Project{Name: "lineage"}
	require.NoError(t, setup.Create(project).Error)
	caller := &models.MachineIdentity{ProjectID: project.ID, Name: "caller", State: "active"}
	peer := &models.MachineIdentity{ProjectID: project.ID, Name: "peer", State: "active"}
	require.NoError(t, setup.Create(caller).Error)
	require.NoError(t, setup.Create(peer).Error)

	for _, mintFirst := range []bool{true, false} {
		t.Run(fmt.Sprintf("mintFirst=%v", mintFirst), func(t *testing.T) {
			issuer := &models.MachineIdentityCredential{MachineIdentityID: caller.ID, Name: "issuer", TokenHash: fmt.Sprintf("issuer-%v", mintFirst), TokenPrefix: "kx_machine_i"}
			require.NoError(t, setup.Create(issuer).Error)
			var childID uint
			revoked, swept := lineageLockRace(t, dsn, mintFirst,
				func(tx *LocalStorage) (bool, error) {
					child, err := tx.CreateMachineIdentityCredential(ctx, &models.MachineIdentityCredential{
						MachineIdentityID: peer.ID, Name: "for-peer", TokenHash: fmt.Sprintf("child-%v", mintFirst), TokenPrefix: "kx_machine_c", IssuedByCredentialID: &issuer.ID,
					})
					if err != nil {
						return false, err
					}
					childID = child.ID
					cr, err := tx.LockMachineIdentityCredentialForShare(ctx, issuer.ID)
					if err != nil {
						return false, err
					}
					return cr.Revoked, nil
				},
				func(tx storage.Storage) ([]uint, error) {
					if err := tx.RevokeMachineIdentityCredential(ctx, project.ID, issuer.ID); err != nil {
						return nil, err
					}
					rows, err := tx.RevokeMachineIdentityCredentialsIssuedBy(ctx, issuer.ID)
					if err != nil {
						return nil, err
					}
					ids := make([]uint, 0, len(rows))
					for _, r := range rows {
						ids = append(ids, r.ID)
					}
					return ids, nil
				})
			if mintFirst {
				assert.False(t, revoked, "the issue locked first and saw the issuer live")
				assert.Contains(t, swept, childID, "the revocation's sweep must revoke the token the issue committed while it waited")
			} else {
				assert.True(t, revoked, "the issue's re-read must wait for the revocation and see the issuer revoked")
			}
		})
	}
}
