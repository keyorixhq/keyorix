package core

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// The actor checks added with the authzdiff R1/R2 bindings, pinned in core itself (the differential
// pins them through TestCoreRefusesSuspendedActor and TestCoreRefusalsAreTyped):
// a suspended account is refused with the typed permission error, a machine (user ID 0) at a
// human-only operation is refused the same way, and a failed read of the acting account is a
// retry answer (ErrStorageReadUnavailable), never a refusal and never a pass.

type actorOp struct {
	name      string
	humanOnly bool // a machine at this op gets the typed refusal
	call      func(c *KeyorixCore, ctx context.Context, w *actorOpWorld, actorID uint) error
}

type actorOpWorld struct {
	secretID, requestID, projectID, ownerID, adminID uint
}

func suspendUser(t *testing.T, st *store.LocalStorage, id uint) {
	t.Helper()
	ctx := context.Background()
	ok, err := st.SetAccountStateIfMatches(ctx, id, AccountActive, AccountSuspended, time.Now())
	require.NoError(t, err)
	require.True(t, ok, "the fixture user was active")
}

var actorOps = []actorOp{
	{name: "ApproveSecretAccessRequest", call: func(c *KeyorixCore, ctx context.Context, w *actorOpWorld, id uint) error {
		_, err := c.ApproveSecretAccessRequest(ctx, w.requestID, id)
		return err
	}},
	{name: "RejectSecretAccessRequest", call: func(c *KeyorixCore, ctx context.Context, w *actorOpWorld, id uint) error {
		_, err := c.RejectSecretAccessRequest(ctx, w.requestID, id, 0, "no")
		return err
	}},
	{name: "TransferSecretOwnership", humanOnly: true, call: func(c *KeyorixCore, ctx context.Context, w *actorOpWorld, id uint) error {
		_, err := c.TransferSecretOwnership(ctx, w.secretID, w.adminID, id, ActorTypeUser)
		return err
	}},
	{name: "RenderSecretTemplate", humanOnly: true, call: func(c *KeyorixCore, ctx context.Context, w *actorOpWorld, id uint) error {
		_, err := c.RenderSecretTemplate(ctx, "${secret:production/db-password}", w.projectID, id, "u", "192.0.2.1", "ua")
		return err
	}},
}

func newActorOpWorld(t *testing.T) (*KeyorixCore, *store.LocalStorage, *actorOpWorld) {
	t.Helper()
	c, st := newBootstrappedCore(t)
	secretID, ownerID, adminID, projectID := seedClassificationGateFixture(t, st, ClassificationRestricted)
	req, err := c.RequestSecretAccess(context.Background(), secretID, ownerID, "need it")
	require.NoError(t, err)
	return c, st, &actorOpWorld{secretID: secretID, requestID: req.ID, projectID: projectID, ownerID: ownerID, adminID: adminID}
}

func TestSecretOps_SuspendedActorIsRefusedWithTypedError(t *testing.T) {
	t.Parallel()
	for _, op := range actorOps {
		t.Run(op.name, func(t *testing.T) {
			c, st, w := newActorOpWorld(t)
			actor := w.adminID
			if op.name == "TransferSecretOwnership" || op.name == "RenderSecretTemplate" {
				actor = w.ownerID
			}
			suspendUser(t, st, actor)
			err := op.call(c, context.Background(), w, actor)
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrPermissionDenied, "a suspended account is a typed permission refusal")
			assert.NotErrorIs(t, err, ErrStorageReadUnavailable)
		})
	}
}

func TestSecretOps_MachineIsRefusedAtHumanOnlyOps(t *testing.T) {
	t.Parallel()
	for _, op := range actorOps {
		if !op.humanOnly {
			continue
		}
		t.Run(op.name, func(t *testing.T) {
			c, _, w := newActorOpWorld(t)
			ctx := WithActorType(context.Background(), ActorTypeMachine)
			err := op.call(c, ctx, w, 0)
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrPermissionDenied, "a machine's user ID 0 is a typed refusal, not input validation")
		})
	}
}

func TestSecretOps_FailedReadOfActingAccountIsRetryNotVerdict(t *testing.T) {
	t.Parallel()
	for _, op := range actorOps {
		t.Run(op.name, func(t *testing.T) {
			c, st, w := newActorOpWorld(t)
			actor := w.adminID
			if op.humanOnly {
				actor = w.ownerID
			}
			faulty := faultstorage.NewFaultyStorage(st, nil)
			faulty.Arm(&faultstorage.FaultSpec{Method: "GetUser", NthCall: 1, Kind: faultstorage.KindError, Err: assert.AnError})
			c.storage = faulty
			err := op.call(c, context.Background(), w, actor)
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrStorageReadUnavailable, "a storage fault is a retry answer")
			assert.NotErrorIs(t, err, ErrPermissionDenied, "and not a refusal")
		})
	}
}

// ReadFederatedSecret lives in connect_rbac_test.go's world.
func TestReadFederatedSecret_SuspendedUserIsRefused(t *testing.T) {
	t.Parallel()
	c, db := connectRBACCore(t)
	require.NoError(t, db.Exec(`UPDATE users SET account_state = ? WHERE id = 1`, AccountSuspended).Error)
	_, err := c.ReadFederatedSecret(context.Background(), ActorTypeUser, 1, "aws", "metrics/qps")
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrPermissionDenied)
}
