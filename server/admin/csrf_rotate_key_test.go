//go:build !windows

package admin

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/serverguard"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/server/middleware"
)

func csrfRingOf(t *testing.T, dbPath string) interface {
	Verify(session, token string) (ok, current bool)
	Token(session string) string
	Len() int
} {
	t.Helper()
	st, err := createStorageClosedAtCleanup(t, probeCfg(dbPath))
	require.NoError(t, err)
	ring, err := middleware.LoadCSRFKeyring(context.Background(), st)
	require.NoError(t, err)
	return ring
}

// TestCSRFRotateKey_PreviousKeyStillVerifiesAndIsAudited: after the command the
// stored ring signs with a new key, still verifies a token minted under the
// previous one (so open browsers are not refused), and the rotation is in the
// audit chain.
func TestCSRFRotateKey_PreviousKeyStillVerifiesAndIsAudited(t *testing.T) {
	forceFlag = false
	setInContainer(t, true)
	cfg, dbPath := auditedActionTarget(t)
	before := csrfRingOf(t, dbPath)
	oldTok := before.Token("sess")

	out, err := captureStdout(t, func() error { return rotateCSRFKey(cfg) })
	require.NoError(t, err)
	require.Contains(t, out, "Restart every server replica")
	require.NotContains(t, out, oldTok)

	after := csrfRingOf(t, dbPath)
	ok, current := after.Verify("sess", oldTok)
	require.True(t, ok, "a token issued under the previous key must still verify")
	require.False(t, current, "the previous key must no longer be the current one")
	require.NotEqual(t, oldTok, after.Token("sess"))
	ok, current = after.Verify("sess", after.Token("sess"))
	require.True(t, ok)
	require.True(t, current)

	withProbeDB(t, dbPath, func(db *gorm.DB) {
		var ev models.AuditEvent
		require.NoError(t, db.Where("event_type = ?", csrfRotateKeyEventType).First(&ev).Error)
		require.Equal(t, adminActorType, ev.ActorType)
		require.NotContains(t, ev.Description, oldTok)
	})
}

// TestCSRFRotateKey_RefusesBesideALiveServer: a held database lock refuses the
// command, and neither the ring nor the audit chain changes.
func TestCSRFRotateKey_RefusesBesideALiveServer(t *testing.T) {
	forceFlag = false
	setInContainer(t, true)
	cfg, dbPath := auditedActionTarget(t)
	oldTok := csrfRingOf(t, dbPath).Token("sess")

	held, err := serverguard.AcquireExclusive(cfg)
	require.NoError(t, err)
	defer held.Release() //nolint:errcheck

	_, err = captureStdout(t, func() error { return rotateCSRFKey(cfg) })
	require.Error(t, err)
	require.True(t, strings.Contains(err.Error(), "appears to be using this database"), "got: %v", err)

	ok, current := csrfRingOf(t, dbPath).Verify("sess", oldTok)
	require.True(t, ok)
	require.True(t, current, "a refused command must leave the current key in place")
	withProbeDB(t, dbPath, func(db *gorm.DB) {
		require.Zero(t, countEventsOfType(t, db, csrfRotateKeyEventType))
	})
}

// TestCSRFRotateKey_AuditOutageRotatesNothing: the event is written before the
// ring changes, so an audit outage refuses the command with the ring intact.
func TestCSRFRotateKey_AuditOutageRotatesNothing(t *testing.T) {
	forceFlag = false
	setInContainer(t, true)
	cfg, dbPath := auditedActionTarget(t)
	oldTok := csrfRingOf(t, dbPath).Token("sess")
	withProbeDB(t, dbPath, func(db *gorm.DB) { setAuditOutage(t, db, "") })

	_, err := captureStdout(t, func() error { return rotateCSRFKey(cfg) })
	require.ErrorIs(t, err, errAuditBeforeAction)

	_, current := csrfRingOf(t, dbPath).Verify("sess", oldTok)
	require.True(t, current, "an audit outage must not rotate the key")
}

// TestCSRFRotateKey_DamagedRingIsRefusedAndKept: a stored ring that does not
// parse is never overwritten by the command; the failed attempt is recorded as
// a _failed audit event and its cause stays on the console.
func TestCSRFRotateKey_DamagedRingIsRefusedAndKept(t *testing.T) {
	forceFlag = false
	setInContainer(t, true)
	cfg, dbPath := auditedActionTarget(t)
	st, err := createStorageClosedAtCleanup(t, probeCfg(dbPath))
	require.NoError(t, err)
	const damaged = `{"keys":[`
	swapped, err := st.CompareAndSetSystemMetadata(context.Background(), "csrf_hmac_keyring", "", false, damaged)
	require.NoError(t, err)
	require.True(t, swapped)

	_, err = captureStdout(t, func() error { return rotateCSRFKey(cfg) })
	require.Error(t, err)

	raw, found, err := st.GetSystemMetadata(context.Background(), "csrf_hmac_keyring")
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, damaged, raw, "a damaged ring must not be overwritten")
	withProbeDB(t, dbPath, func(db *gorm.DB) {
		require.EqualValues(t, 1, countEventsOfType(t, db, csrfRotateKeyEventType+"_failed"))
	})
}
