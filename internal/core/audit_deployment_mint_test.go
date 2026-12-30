package core

// BindAuditDeployment (audit_deployment_mint.go) on SQLite and PostgreSQL:
// the mint binds a v2 install so that the offline verifier and the online
// walk both read it VALID and bound; a single storage failure at any call
// leaves the install fully unbound or fully bound; two replicas starting
// together mint one id; a pre-bind verification state row reads untrusted
// under a bound process until the mint re-saves it.

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	sqlitedialect "github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

var mintTestKey = []byte("deployment-mint-test-key-32bytes")

// mintWorld is one database; open returns a new, independent connection to
// it (a replica), offline the verifier's read-only handle.
type mintWorld struct {
	t       *testing.T
	open    func() *gorm.DB
	offline func() *auditverify.DB
	dsn     string // the schema-scoped DSN, postgres only
}

func (w *mintWorld) core(keyed bool) *KeyorixCore {
	c := NewKeyorixCore(store.NewLocalStorage(w.open()))
	if keyed {
		c.SetAuditCheckpointKey(mintTestKey, "v1")
	}
	return c
}

func mintBackends(t *testing.T, fn func(t *testing.T, newWorld func(t *testing.T) *mintWorld)) {
	t.Run("sqlite", func(t *testing.T) {
		fn(t, func(t *testing.T) *mintWorld {
			path := filepath.Join(t.TempDir(), "audit.db")
			w := &mintWorld{t: t}
			w.open = func() *gorm.DB {
				db, err := gorm.Open(sqlitedialect.Open("file:"+path+"?_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)"), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
				require.NoError(t, err)
				t.Cleanup(func() {
					if s, err := db.DB(); err == nil {
						_ = s.Close()
					}
				})
				return db
			}
			w.offline = func() *auditverify.DB {
				db, err := auditverify.OpenSQLiteReadOnly(path)
				require.NoError(t, err)
				t.Cleanup(func() { _ = db.Close() })
				return db
			}
			require.NoError(t, w.open().AutoMigrate(&models.AuditEvent{}, &models.AuditCheckpoint{}, &models.SystemMetadata{}, &models.LegalHold{}))
			return w
		})
	})
	t.Run("postgres", func(t *testing.T) {
		base := pgTestDSN(t)
		fn(t, func(t *testing.T) *mintWorld {
			dsn := pgIsolatedSchemaDSN(t, base)
			w := &mintWorld{t: t, dsn: dsn}
			w.open = func() *gorm.DB { return pgOpen(t, dsn) }
			w.offline = func() *auditverify.DB {
				db, err := auditverify.OpenPostgres(dsn)
				require.NoError(t, err)
				t.Cleanup(func() { _ = db.Close() })
				return db
			}
			require.NoError(t, w.open().AutoMigrate(&models.AuditEvent{}, &models.AuditCheckpoint{}, &models.SystemMetadata{}, &models.LegalHold{}))
			return w
		})
	})
}

// v2Install writes what an install has before the upgrade: events, a
// purge (a signed retention anchor), a checkpoint and high-water mark, and a
// verification state row, all unbound.
func (w *mintWorld) v2Install() {
	t := w.t
	ctx := context.Background()
	c := w.core(true)
	now := time.Now().UTC()
	for i := range 3 {
		logChainedEvent(t, c, "secret.read", now.AddDate(0, 0, -(40+i)))
	}
	for range 4 {
		logChainedEvent(t, c, "secret.read", now)
	}
	_, written, err := c.WriteAuditCheckpoint(ctx)
	require.NoError(t, err)
	require.True(t, written)
	res, err := c.PurgeAuditLogs(ctx, AuditLogRetentionConfig{RetentionDays: 30})
	require.NoError(t, err)
	require.Equal(t, int64(3), res.DeletedCount)
	_, written, err = c.WriteAuditCheckpoint(ctx)
	require.NoError(t, err)
	require.True(t, written)
	c.SetAuditIncrementalVerification(time.Hour, 1)
	_, err = c.RunAuditVerificationTick(ctx)
	require.NoError(t, err)
	_, found, err := c.storage.GetSystemMetadata(ctx, auditVerifyStateKey)
	require.NoError(t, err)
	require.True(t, found, "the install carries a pre-bind verification state row")
}

// mintState is what the database says about the binding.
type mintState struct {
	row     string
	markers int64
}

func (w *mintWorld) state() mintState {
	ctx := context.Background()
	db := w.open()
	var s mintState
	var m models.SystemMetadata
	if err := db.WithContext(ctx).Where("key = ?", auditDeploymentIDKey).Take(&m).Error; err == nil {
		s.row = m.Value
	}
	require.NoError(w.t, db.WithContext(ctx).Model(&models.AuditEvent{}).Where("event_type = ?", auditDeploymentBoundEvent).Count(&s.markers).Error)
	return s
}

// verify runs the offline verifier and the online walk and requires both to
// read the trail intact, bound exactly when wantBound.
func (w *mintWorld) verify(keyed, wantBound bool) {
	t := w.t
	t.Helper()
	ctx := context.Background()
	opts := auditverify.Options{}
	if keyed {
		opts.CheckpointKey = mintTestKey
	}
	r, err := auditverify.Verify(ctx, w.offline(), opts)
	require.NoError(t, err)
	require.Equal(t, auditverify.VerdictValid, r.Verdict, "offline: %s", r.Reason)
	require.Equal(t, wantBound, r.Deployment.Bound, "offline binding")

	c := w.core(keyed)
	_, err = c.loadAuditSeals(ctx) // adopts the stored id, as every replica does
	require.NoError(t, err)
	v, err := c.VerifyAuditChain(ctx)
	require.NoError(t, err)
	require.True(t, v.Valid, "online walk: %s", v.Reason)
	if keyed {
		st, rejected, err := c.loadAuditVerifyStateForWrite(ctx)
		require.NoError(t, err)
		require.Nil(t, rejected, "the verification state must authenticate")
		assert.Equal(t, wantBound, st.DeploymentID != "", "state row binding")
	}
}

func TestBindAuditDeployment_MintsOnceAndVerifies(t *testing.T) {
	mintBackends(t, func(t *testing.T, newWorld func(t *testing.T) *mintWorld) {
		for _, keyed := range []bool{true, false} {
			t.Run(fmt.Sprintf("keyed=%v", keyed), func(t *testing.T) {
				ctx := context.Background()
				w := newWorld(t)
				if keyed {
					w.v2Install()
				} else {
					c := w.core(false)
					for range 3 {
						logChainedEvent(t, c, "secret.read", time.Now().UTC())
					}
				}
				w.verify(keyed, false)

				c := w.core(keyed)
				b, err := c.BindAuditDeployment(ctx)
				require.NoError(t, err)
				require.Empty(t, b.Refused)
				require.True(t, b.Minted)
				s := w.state()
				require.True(t, validAuditDeploymentID(s.row))
				assert.Equal(t, auditDeploymentFingerprint(s.row), b.Fingerprint)
				assert.Equal(t, int64(1), s.markers)
				w.verify(keyed, true)

				// The next start, on any replica, adopts it.
				b2, err := w.core(keyed).BindAuditDeployment(ctx)
				require.NoError(t, err)
				assert.False(t, b2.Minted)
				assert.Equal(t, b.Fingerprint, b2.Fingerprint)
				assert.Equal(t, s, w.state())

				// The bound server keeps working: a later checkpoint is v3.
				if keyed {
					logChainedEvent(t, c, "secret.read", time.Now().UTC())
					c.SetAuditIncrementalVerification(time.Hour, 1)
					tick, err := c.RunAuditVerificationTick(ctx)
					require.NoError(t, err)
					require.True(t, tick.Written)
					w.verify(true, true)
				}
			})
		}
	})
}

// TestBindAuditDeployment_PreBindStateRowResaved: the pre-bind state row reads
// untrusted under a bound process (so the mint has to re-save it), and after
// the mint it authenticates.
func TestBindAuditDeployment_PreBindStateRowResaved(t *testing.T) {
	mintBackends(t, func(t *testing.T, newWorld func(t *testing.T) *mintWorld) {
		ctx := context.Background()
		w := newWorld(t)
		w.v2Install()
		bound := w.core(true)
		setAuditDeployment(bound, "dep-not-minted")
		_, rejected, err := bound.loadAuditVerifyStateForWrite(ctx)
		require.NoError(t, err)
		require.NotNil(t, rejected, "a pre-bind state row must not authenticate under a bound process")

		_, err = w.core(true).BindAuditDeployment(ctx)
		require.NoError(t, err)
		fresh := w.core(true)
		_, err = fresh.BindAuditDeployment(ctx)
		require.NoError(t, err)
		st, rejected, err := fresh.loadAuditVerifyStateForWrite(ctx)
		require.NoError(t, err)
		require.Nil(t, rejected)
		assert.Equal(t, w.state().row, st.DeploymentID)
	})
}

// TestBindAuditDeployment_CrashBetweenSteps fails, panics or loses the
// acknowledgement of each storage call the mint makes, one per run: the
// install is then fully unbound (no row, no marker, every artifact v2) or
// fully bound, never half, and the next start binds it.
func TestBindAuditDeployment_CrashBetweenSteps(t *testing.T) {
	mintBackends(t, func(t *testing.T, newWorld func(t *testing.T) *mintWorld) {
		ctx := context.Background()
		// The call log of a clean mint.
		w := newWorld(t)
		w.v2Install()
		probe := faultstorage.NewFaultyStorage(store.NewLocalStorage(w.open()), nil)
		pc := NewKeyorixCore(probe)
		pc.SetAuditCheckpointKey(mintTestKey, "v1")
		_, err := pc.BindAuditDeployment(ctx)
		require.NoError(t, err)
		seen := map[string]int{}
		var specs []faultstorage.FaultSpec
		for _, call := range probe.Calls() {
			seen[call.Method]++
			for _, k := range []faultstorage.FaultKind{faultstorage.KindError, faultstorage.KindPanic, faultstorage.KindEffectThenError} {
				specs = append(specs, faultstorage.FaultSpec{Method: call.Method, NthCall: seen[call.Method], Kind: k, Err: fmt.Errorf("injected")})
			}
		}
		require.Contains(t, seen, "CompareAndSetSystemMetadata")
		require.Contains(t, seen, "LogAuditEvent")
		require.Contains(t, seen, "CreateAuditCheckpoint")
		// The id row, the high-water mark, the retention anchor and the
		// verification state are each a compare-and-set.
		require.GreaterOrEqual(t, seen["CompareAndSetSystemMetadata"], 4)
		t.Logf("%d calls, %d faults", len(probe.Calls()), len(specs))

		for _, spec := range specs {
			t.Run(fmt.Sprintf("%s-%d-%s", spec.Method, spec.NthCall, spec.Kind), func(t *testing.T) {
				w := newWorld(t)
				w.v2Install()
				fs := faultstorage.NewFaultyStorage(store.NewLocalStorage(w.open()), nil)
				c := NewKeyorixCore(fs)
				c.SetAuditCheckpointKey(mintTestKey, "v1")
				fs.Arm(&spec)
				func() {
					defer func() { _ = recover() }()
					_, _ = c.BindAuditDeployment(ctx)
				}()
				require.True(t, fs.Fired())
				s := w.state()
				if s.row == "" {
					require.Zero(t, s.markers, "a marker without the row")
					w.verify(true, false)
				} else {
					require.Equal(t, int64(1), s.markers, "a row without the marker")
					w.verify(true, true)
				}
				b, err := w.core(true).BindAuditDeployment(ctx)
				require.NoError(t, err)
				require.Empty(t, b.Refused)
				w.verify(true, true)
				assert.Equal(t, int64(1), w.state().markers)
			})
		}
	})
}

// TestBindAuditDeployment_ReplicasMintOneID starts two replicas, each on its
// own connection, at once.
func TestBindAuditDeployment_ReplicasMintOneID(t *testing.T) {
	mintBackends(t, func(t *testing.T, newWorld func(t *testing.T) *mintWorld) {
		ctx := context.Background()
		for round := range 5 {
			w := newWorld(t)
			w.v2Install()
			cores := []*KeyorixCore{w.core(true), w.core(true)}
			res := make([]*AuditDeploymentBinding, len(cores))
			errs := make([]error, len(cores))
			var wg sync.WaitGroup
			start := make(chan struct{})
			for i, c := range cores {
				wg.Go(func() {
					<-start
					res[i], errs[i] = c.BindAuditDeployment(ctx)
				})
			}
			close(start)
			wg.Wait()
			minted := 0
			for i := range cores {
				require.NoError(t, errs[i], "round %d replica %d", round, i)
				require.Empty(t, res[i].Refused)
				if res[i].Minted {
					minted++
				}
				assert.Equal(t, res[0].Fingerprint, res[i].Fingerprint)
			}
			assert.Equal(t, 1, minted, "round %d", round)
			s := w.state()
			assert.Equal(t, int64(1), s.markers)
			assert.Equal(t, auditDeploymentFingerprint(s.row), res[0].Fingerprint)
			w.verify(true, true)
		}
	})
}

// TestBindAuditDeployment_RefusesTamperedArtifacts: a mint re-signs, so it
// must not run over an artifact that does not authenticate. Each case names
// the refusal it must produce where that pins the check it relies on: the
// seal record case is told apart from the same record with a genuine MAC,
// which passes the MAC check and is refused later for another reason, so the
// case goes red when the MAC check is lost even though the mint still
// refuses.
func TestBindAuditDeployment_RefusesTamperedArtifacts(t *testing.T) {
	mintBackends(t, func(t *testing.T, newWorld func(t *testing.T) *mintWorld) {
		ctx := context.Background()
		sqlTamper := func(stmt string) func(*mintWorld) {
			return func(w *mintWorld) { require.NoError(w.t, w.open().Exec(stmt).Error) }
		}
		for name, tc := range map[string]struct {
			tamper    func(*mintWorld)
			reason    string
			notReason string
		}{
			"high-water":  {tamper: sqlTamper("UPDATE system_metadata SET value = value || 'x' WHERE key = '" + auditHighWaterKey + "'")},
			"state":       {tamper: sqlTamper("UPDATE system_metadata SET value = value || 'x' WHERE key = '" + auditVerifyStateKey + "'")},
			"chain":       {tamper: sqlTamper("UPDATE audit_events SET description = 'forged' WHERE id = (SELECT MAX(id) FROM audit_events)")},
			"seal-record": {tamper: func(w *mintWorld) { w.putSealRecord(true) }, reason: "seal #1 fails its signature under the current key"},
			// Control for seal-record: the same record, authentic, passes the
			// MAC check (and is refused for another reason).
			"seal-record-authentic": {tamper: func(w *mintWorld) { w.putSealRecord(false) }, notReason: "seal #1 fails its signature"},
		} {
			t.Run(name, func(t *testing.T) {
				w := newWorld(t)
				w.v2Install()
				tc.tamper(w)
				b, err := w.core(true).BindAuditDeployment(ctx)
				require.NoError(t, err)
				assert.NotEmpty(t, b.Refused)
				assert.Contains(t, b.Refused, tc.reason)
				if tc.notReason != "" {
					assert.NotContains(t, b.Refused, tc.notReason)
				}
				assert.False(t, b.Minted)
				assert.Equal(t, mintState{}, w.state())
			})
		}
	})
}

// putSealRecord stores a well-formed one-record audit_seals row MACed under
// the test key, its MAC altered when tampered.
func (w *mintWorld) putSealRecord(tampered bool) {
	r := &auditSeal{V: 1, Seq: 1, At: time.Now().UTC(), Operator: "op", Reason: "test",
		Gaps: []AuditSealGap{{LastGoodID: 1, LastGoodHash: "a", ResumeID: 3, ResumeHash: "b"}}}
	var err error
	r.payload, err = json.Marshal(r)
	require.NoError(w.t, err)
	r.kid = "v1"
	r.mac = auditSealMAC(mintTestKey, r.kid, r.payload)
	if tampered {
		r.mac = strings.Repeat("0", len(r.mac))
	}
	require.NoError(w.t, w.open().Create(&models.SystemMetadata{Key: auditSealsKey, Value: encodeAuditSeals([]*auditSeal{r})}).Error)
}

// TestBindAuditDeployment_RowReplacedBeforeFirstAdoption: a process that has
// not adopted an id yet holds the audit_deployment_id row to the id the
// in-chain binding marker names, so a row replaced before its first adoption
// leaves the seal binding untrusted instead of binding it to the new id.
func TestBindAuditDeployment_RowReplacedBeforeFirstAdoption(t *testing.T) {
	mintBackends(t, func(t *testing.T, newWorld func(t *testing.T) *mintWorld) {
		ctx := context.Background()
		w := newWorld(t)
		w.v2Install()
		b, err := w.core(true).BindAuditDeployment(ctx)
		require.NoError(t, err)
		require.True(t, b.Minted)

		const replaced = "0123456789abcdef0123456789abcdef"
		require.NoError(t, w.open().Model(&models.SystemMetadata{}).Where("key = ?", auditDeploymentIDKey).Update("value", replaced).Error)

		c := w.core(true)
		set, err := c.loadAuditSeals(ctx)
		require.NoError(t, err)
		assert.Contains(t, set.problem, "the binding marker")
		assert.Empty(t, c.AuditDeploymentFingerprint(), "the replaced row must not be adopted")

		b2, err := w.core(true).BindAuditDeployment(ctx)
		require.NoError(t, err)
		assert.Empty(t, b2.Fingerprint)
		assert.False(t, b2.Minted)
		assert.Contains(t, b2.Refused, "the binding marker")
		assert.Equal(t, replaced, w.state().row, "a refused bind writes nothing")
	})
}

// TestBindAuditDeployment_AnchorMovedEveryAttemptRefuses: a mint that loses
// its retention anchor on every attempt stops after
// auditDeploymentMintAttempts, refuses (the server starts unbound and binds
// on the next start) and writes nothing.
func TestBindAuditDeployment_AnchorMovedEveryAttemptRefuses(t *testing.T) {
	mintBackends(t, func(t *testing.T, newWorld func(t *testing.T) *mintWorld) {
		ctx := context.Background()
		w := newWorld(t)
		w.v2Install()
		c := w.core(true)
		attempts := 0
		c.auditDeploymentMintHook = func(s string) error {
			if s != "row" {
				return nil
			}
			attempts++
			return errAuditDeploymentAnchorMoved
		}
		b, err := c.BindAuditDeployment(ctx)
		require.NoError(t, err)
		assert.Equal(t, auditDeploymentMintAttempts, attempts)
		assert.False(t, b.Minted)
		assert.Empty(t, b.Fingerprint)
		assert.Contains(t, b.Refused, "moved the retention anchor")
		assert.Equal(t, mintState{}, w.state())
		w.verify(true, false)

		b, err = w.core(true).BindAuditDeployment(ctx)
		require.NoError(t, err)
		assert.True(t, b.Minted)
		w.verify(true, true)
	})
}
