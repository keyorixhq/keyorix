package auditverify_test

// Segment restarts (ADR-134 §11, AUDIT-RESTART-FORMAT-1) on SQLite and
// Postgres. No command writes a restart yet (AUDIT-RESTART-CMD-1), so every
// fixture is written by hand, as the command will: the restart record signed
// with the checkpoint key under the seal MAC, the genesis row inserted
// directly with its derived prev_hash and version 4 entry_hash, rows after it
// through the store's own append, and checkpoints signed under the new seal
// binding. The break lists are written from what each test did to the rows,
// never from the verifier's own enumeration.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

const (
	restartPlan     = "1111111111111111111111111111111111111111111111111111111111111111"
	restartEvidence = "2222222222222222222222222222222222222222222222222222222222222222"
	genesisEvent    = "system.audit_chain_restarted"
)

// restartChain is a trail with its seal lines as written so far.
type restartChain struct {
	depEnv
	dep     string
	lines   []string
	digests []string
	db1     *auditverify.DB // the fixture's own reader, opened once
}

// newRestartChain binds a trail to dep and logs n more events: segment 1 is
// ids 1 through n+4 (marker at #4).
func newRestartChain(e depEnv, dep string, n int) *restartChain {
	e.events(3)
	e.marker(dep)
	e.events(n)
	e.setMeta(auditverify.DeploymentIDKey, dep)
	return &restartChain{depEnv: e, dep: dep}
}

// reader is one independent reader for the fixture's own lookups: a pool per
// lookup exhausts Postgres max_connections (SQLSTATE 53300) in the tests that
// read a row per listed break.
func (c *restartChain) reader() *auditverify.DB {
	if c.db1 == nil {
		c.db1 = c.open()
	}
	return c.db1
}

func (c *restartChain) rows(from, through uint64) []*auditverify.AuditEventRow {
	c.t.Helper()
	db := c.reader()
	var out []*auditverify.AuditEventRow
	after := from - 1
	for {
		batch, err := db.StreamAuditEvents(c.ctx, after, 1000)
		require.NoError(c.t, err)
		for _, r := range batch {
			if r.ID > through {
				return out
			}
			out = append(out, r)
		}
		if len(batch) < 1000 {
			return out
		}
		after = batch[len(batch)-1].ID
	}
}

func (c *restartChain) head() uint64 {
	c.t.Helper()
	_, head, _, _, _, err := c.reader().EventRange(c.ctx)
	require.NoError(c.t, err)
	return head
}

// closed commits to the rows from through tail as they stand now.
func (c *restartChain) closed(from, tail uint64, fromHash string, breaks []auditverify.SegmentBreak, count int64) *auditverify.ClosedSegment {
	c.t.Helper()
	rows := c.rows(from, tail)
	require.NotEmpty(c.t, rows)
	return &auditverify.ClosedSegment{From: auditverify.SegmentRow{ID: from, Hash: fromHash},
		Tail: auditverify.SegmentRow{ID: rows[len(rows)-1].ID, EntryHash: rows[len(rows)-1].EntryHash},
		Rows: int64(len(rows)), RowsDigest: auditverify.RowsDigest(rows), Breaks: breaks, BreakCount: count}
}

// sealLine signs payload as a seal record line under key.
func sealLine(payload []byte, key []byte) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("auditseal-v1\x00v1\x00"))
	mac.Write(payload)
	return "aseal-v1\x1f" + base64.RawURLEncoding.EncodeToString(payload) + "\x1fv1\x1f" + hex.EncodeToString(mac.Sum(nil))
}

func digestOf(payload []byte) string {
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

// restartRecord builds the next restart record (not yet stored).
func (c *restartChain) restartRecord(segment int, closed *auditverify.ClosedSegment, edit func(s *auditverify.Seal)) *auditverify.Seal {
	s := &auditverify.Seal{V: 3, Seq: len(c.lines) + 1, At: time.Date(2026, 12, 20, 10, 15, 2, 0, time.UTC),
		Operator: "ops", OSUser: "root", Reason: "row 5 changed, no original", Evidence: restartEvidence,
		Kind: auditverify.SealKindRestart, Approver: "sec"}
	if n := len(c.digests); n > 0 {
		s.Prev = c.digests[n-1]
	}
	s.DeploymentID, s.Host, s.RecoveryKeyGeneration, s.Plan = c.dep, "host1", 1, restartPlan
	s.Segment, s.Canon, s.Closed, s.RollbackCheck = segment, auditverify.CanonVersion, closed, "none"
	if edit != nil {
		edit(s)
	}
	return s
}

// store appends the record to the seal row, signed under key (the
// checkpoint key unless given), and returns its digest.
func (c *restartChain) store(rec any, key ...[]byte) string {
	c.t.Helper()
	payload, err := json.Marshal(rec)
	require.NoError(c.t, err)
	k := fixedCheckpointKey
	if len(key) > 0 {
		k = key[0]
	}
	c.lines = append(c.lines, sealLine(payload, k))
	c.digests = append(c.digests, digestOf(payload))
	c.setMeta("audit_seals", strings.Join(c.lines, "\n"))
	return digestOf(payload)
}

// genesis inserts the genesis row of segment for the record with digest
// (id 0: the next id), as the command will: directly, never through the append.
// An explicit id moves the Postgres sequence past it, as the ids a gap skipped
// would have: an insert with its own id leaves the sequence where it was.
func (c *restartChain) genesis(dep string, segment int, digest string, id uint) uint64 {
	c.t.Helper()
	tr := true
	v := int16(auditverify.HashVersionGenesis)
	prev := auditverify.GenesisPrevHash(dep, segment, digest)
	row := &models.AuditEvent{ID: id, EventType: genesisEvent, Success: &tr, ActorType: "system",
		Description: fmt.Sprintf("audit chain restarted: segment %d opened (record %s)", segment, digest),
		EventTime:   time.Date(2026, 12, 20, 10, 15, 3, 0, time.UTC), PrevHash: prev, EntryHash: "pending", HashVersion: &v}
	require.NoError(c.t, c.db.Create(row).Error)
	if id != 0 && c.db.Dialector.Name() == "postgres" {
		// An explicit id leaves the sequence behind it; on Postgres an id gap
		// is spent sequence values (F15), so spend them.
		c.exec("SELECT setval(pg_get_serial_sequence('audit_events', 'id'), ?)", id)
	}
	got := c.rows(uint64(row.ID), uint64(row.ID))
	require.Len(c.t, got, 1)
	hash := auditverify.ComputeGenesisEntryHash(got[0], prev, segment, digest)
	require.NoError(c.t, c.db.Model(&models.AuditEvent{}).Where("id = ?", row.ID).Update("entry_hash", hash).Error)
	c.freshStore()
	return uint64(row.ID)
}

// freshStore gives the trail a new store after a row was written past its
// append. The old store's cached chain head no longer names the head row, so
// its next append would roll back once and, on Postgres, spend a sequence
// value: the rows after the genesis row would not be genesis+1, +2, ...
func (c *restartChain) freshStore() {
	c.local = store.NewLocalStorage(c.db)
	c.log = c.local.LogAuditEvent
}

// restart closes ids from..tail (from segment 1's genesis hash) with breaks,
// stores the record and inserts the genesis row; it returns the genesis id.
func (c *restartChain) restart(from, tail uint64, breaks []auditverify.SegmentBreak, count int64) (uint64, *auditverify.Seal) {
	c.t.Helper()
	rec := c.restartRecord(len(c.lines)+2, c.closed(from, tail, auditverify.GenesisHash, breaks, count), nil)
	d := c.store(rec)
	return c.genesis(c.dep, rec.Segment, d, 0), rec
}

// certify signs a checkpoint and high-water mark of the head now, bound to
// the seal row as it stands and to dep, certifying chained (+ purged) events.
func (c *restartChain) certify(chained int64) {
	c.t.Helper()
	head := c.head()
	hash, _, err := c.reader().AuditEntryHashByID(c.ctx, head)
	require.NoError(c.t, err)
	cp := &auditverify.Checkpoint{ChainedEvents: chained, HeadID: head, HeadHash: hash, KeyVersion: "v1", DeploymentID: c.dep}
	if n := len(c.digests); n > 0 {
		cp.Seals, cp.SealDigest = n, c.digests[n-1]
	}
	cp.Signature = auditverify.SignCheckpoint(cp, fixedCheckpointKey)
	require.NoError(c.t, c.db.Create(&models.AuditCheckpoint{ChainedEvents: cp.ChainedEvents, HeadID: uint(head), HeadHash: hash,
		KeyVersion: "v1", Signature: cp.Signature}).Error)
	c.setMeta("audit_checkpoint_highwater", auditverify.EncodeHighWater(cp, cp.Signature))
}

// after returns the ids after id, in order. They are not contiguous on
// Postgres: the store's first append after a row written outside it (the
// genesis) finds its cached head moved, rolls back and retries, and the
// sequence value the rolled-back attempt took is not handed out again (F15).
func (c *restartChain) after(id uint64) []uint64 {
	c.t.Helper()
	var ids []uint64
	for _, r := range c.rows(id+1, c.head()) {
		ids = append(ids, r.ID)
	}
	return ids
}

func (c *restartChain) exec(sql string, args ...any) {
	c.t.Helper()
	require.NoError(c.t, c.db.Exec(sql, args...).Error)
}

func (c *restartChain) entryHash(id uint64) string {
	c.t.Helper()
	r := c.rows(id, id)
	require.Len(c.t, r, 1)
	return r[0].EntryHash
}

func requireRestarted(t *testing.T, r *auditverify.Result) {
	t.Helper()
	require.Equal(t, auditverify.VerdictRestarted, r.Verdict, r.Reason)
	assert.Equal(t, 7, r.ExitCode())
}

func requireBrokenWith(t *testing.T, r *auditverify.Result, want string) {
	t.Helper()
	require.Equal(t, auditverify.VerdictBroken, r.Verdict, r.Reason)
	assert.Contains(t, r.Reason, want)
	assert.Equal(t, 1, r.ExitCode())
}

// modifiedChain is the base case of ADR-134 §6.3: row 5 of segment 1 is
// changed after it was written and no original exists, so the segment is
// closed with that one break, two more events are logged in segment 2 and
// the head is certified. Segment 1 is #1..#9, the genesis #10, then two rows
// (c.after(g): on Postgres their ids skip one).
func modifiedChain(e depEnv) (*restartChain, uint64) {
	c := newRestartChain(e, depA, 5)
	c.exec("UPDATE audit_events SET description = ? WHERE id = 5", "forged")
	g, _ := c.restart(1, 9, []auditverify.SegmentBreak{{ID: 5, Kind: auditverify.BreakModified, EntryHash: c.entryHash(5)}}, 1)
	c.events(2)
	c.certify(9 + 3)
	return c, g
}

func TestRestart_ModifiedRow_Restarted(t *testing.T) {
	onBothBackends(t, func(t *testing.T, e depEnv) {
		c, g := modifiedChain(e)
		r := c.verify(auditverify.Options{})
		requireRestarted(t, r)
		assert.Equal(t, int64(12), r.ChainedEvents, "closed.rows plus the current segment's chained rows (F10)")
		require.Len(t, r.Segments, 2)
		five := uint64(5)
		assert.Equal(t, auditverify.SegmentReport{Number: 1, Seq: 1, FromID: 1, ThroughID: 9, Closed: true, Verdict: auditverify.VerdictBroken,
			FirstBrokenID: &five, Rows: 9, Unpinned: []auditverify.IDRange{{From: 1, Through: 4}, {From: 6, Through: 9}},
			Breaks: []auditverify.SegmentBreak{{ID: 5, Kind: auditverify.BreakModified, EntryHash: c.entryHash(5)}}, BreakCount: 1, Status: "as_recorded"}, r.Segments[0])
		assert.Equal(t, auditverify.SegmentReport{Number: 2, FromID: 10, ThroughID: c.head(), GenesisID: g, Verdict: auditverify.VerdictValid, Rows: 3, Status: "current"}, r.Segments[1])
		require.Len(t, r.Seal.Seals, 1)
		assert.Equal(t, auditverify.SealKindRestart, r.Seal.Seals[0].Kind)
		assert.Equal(t, 2, r.Seal.Seals[0].Segment)
	})
}

// The registry's "any other value" rule (F13): every hash_version but none
// and 3 (and 4 named by a record) reads BROKEN, with the version named.
func TestHashVersion_Registry_UnknownAndReservedBroken(t *testing.T) {
	for _, v := range []int{1, 2, 5, 6, 0, -1} {
		t.Run(fmt.Sprint(v), func(t *testing.T) {
			onBothBackends(t, func(t *testing.T, e depEnv) {
				c := newRestartChain(e, depA, 2)
				c.exec("UPDATE audit_events SET hash_version = ? WHERE id = 5", v)
				requireBrokenWith(t, c.verify(auditverify.Options{}), fmt.Sprintf("event #5 carries hash_version %d, which is not a known version", v))
			})
		})
	}
}

// The widened monotonic rule (F13): after a genesis row every row is versioned.
func TestHashVersion_NullAfterGenesis_Broken(t *testing.T) {
	onBothBackends(t, func(t *testing.T, e depEnv) {
		c, g := modifiedChain(e)
		next := c.after(g)[0]
		c.exec("UPDATE audit_events SET hash_version = NULL WHERE id = ?", next)
		requireBrokenWith(t, c.verify(auditverify.Options{}), fmt.Sprintf("event #%d has no hash_version after an earlier row carried one", next))
	})
}

// An older reader refuses what it does not know: this one refuses a record
// version after 3 and a canon version after 1 (BROKEN, never a skip), and a
// restart's fields on a loss or repair record. A reader before this one
// refused v 3 itself the same way (sealShapeValid).
func TestParseSeals_RestartV3_OlderParserRefuses(t *testing.T) {
	onBothBackends(t, func(t *testing.T, e depEnv) {
		c := newRestartChain(e, depA, 5)
		good := c.restartRecord(2, c.closed(1, 9, auditverify.GenesisHash, nil, 0), nil)
		payload, err := json.Marshal(good)
		require.NoError(t, err)
		_, err = auditverify.ParseSeals(sealLine(payload, fixedCheckpointKey))
		require.NoError(t, err, "the well-formed record parses")

		for name, edit := range map[string]func(s *auditverify.Seal){
			"record v 4":               func(s *auditverify.Seal) { s.V = 4 },
			"canon 2":                  func(s *auditverify.Seal) { s.Canon = 2 },
			"restart fields on a loss": func(s *auditverify.Seal) { s.V, s.Kind = 1, "" },
			"kind restart as a repair": func(s *auditverify.Seal) { s.V = 2 },
			"operator is the approver": func(s *auditverify.Seal) { s.Approver = "OPS" },
			"segment 1":                func(s *auditverify.Seal) { s.Segment = 1 },
			"unknown break kind": func(s *auditverify.Seal) {
				s.Closed.Breaks, s.Closed.BreakCount = []auditverify.SegmentBreak{{ID: 5, Kind: "erased"}}, 1
			},
			"break_count below the list": func(s *auditverify.Seal) {
				s.Closed.Breaks, s.Closed.BreakCount = []auditverify.SegmentBreak{{ID: 5, Kind: auditverify.BreakModified}}, 0
			},
			"no rollback check": func(s *auditverify.Seal) { s.RollbackCheck = "" },
		} {
			t.Run(name, func(t *testing.T) {
				cl := *good.Closed
				rec := *good
				rec.Closed = &cl
				edit(&rec)
				p, err := json.Marshal(&rec)
				require.NoError(t, err)
				_, err = auditverify.ParseSeals(sealLine(p, fixedCheckpointKey))
				require.Error(t, err)
			})
		}

		// Stored, the refused record reads BROKEN: the seal row is untrusted.
		c.store(c.restartRecord(2, c.closed(1, 9, auditverify.GenesisHash, nil, 0), func(s *auditverify.Seal) { s.Canon = 2 }))
		requireBrokenWith(t, c.verify(auditverify.Options{}), "the audit seal record cannot be trusted")
	})
}

// F5: a column outside the entry hash (request_id; machine_identity_id on a
// row whose stored value is NULL) is committed by rows_digest.
func TestRestart_UnhashedColumnEditedInClosedSegment_Broken(t *testing.T) {
	for col, val := range map[string]any{"request_id": "req-forged", "machine_identity_id": 7} {
		t.Run(col, func(t *testing.T) {
			onBothBackends(t, func(t *testing.T, e depEnv) {
				c, _ := modifiedChain(e)
				requireRestarted(t, c.verify(auditverify.Options{}))
				c.exec("UPDATE audit_events SET "+col+" = ? WHERE id = 7", val)
				requireBrokenWith(t, c.verify(auditverify.Options{}), "closed segment 1 changed after segment restart #1")
			})
		})
	}
}

// F3: a listed row recomputed and rewritten after the restart (now it would
// verify on its own) reads BROKEN: the record committed to its bytes.
func TestRestart_RowInBreakListRewrittenAfterRestart_Broken(t *testing.T) {
	onBothBackends(t, func(t *testing.T, e depEnv) {
		c, _ := modifiedChain(e)
		requireRestarted(t, c.verify(auditverify.Options{}))
		r := c.rows(5, 5)[0]
		c.exec("UPDATE audit_events SET entry_hash = ? WHERE id = 5", auditverify.ComputeEntryHash(r, r.PrevHash))
		requireBrokenWith(t, c.verify(auditverify.Options{}), "closed segment 1 changed after segment restart #1")
	})
}

// F3: past the 1,000 listed breaks nothing is unchecked: a row after entry
// 1,000 rewritten after the restart reads BROKEN.
func TestRestart_RowPastBreak1000RewrittenAfterRestart_Broken(t *testing.T) {
	onBothBackends(t, func(t *testing.T, e depEnv) {
		c := newRestartChain(e, depA, 1001)
		c.exec("UPDATE audit_events SET description = description || ' forged' WHERE id > 4")
		// One read for the 1,000 rows: c.entryHash opens a connection pool
		// per call, which exhausts Postgres's max_connections (53300).
		var breaks []auditverify.SegmentBreak
		for _, r := range c.rows(5, 5+1000-1) {
			breaks = append(breaks, auditverify.SegmentBreak{ID: r.ID, Kind: auditverify.BreakModified, EntryHash: r.EntryHash})
		}
		require.Len(t, breaks, 1000)
		c.restart(1, 1005, breaks, 1001)
		c.certify(1006)
		r := c.verify(auditverify.Options{})
		requireRestarted(t, r)
		assert.Equal(t, int64(1001), r.Segments[0].BreakCount)
		assert.Len(t, r.Segments[0].Breaks, 1000)

		c.exec("UPDATE audit_events SET description = ? WHERE id = 1005", "forged again")
		requireBrokenWith(t, c.verify(auditverify.Options{}), "closed segment 1 changed after segment restart #1")
	})
}

// F3: closed.rows and rows_digest catch a row inserted into or deleted from
// a closed segment.
func TestRestart_ClosedSegmentRowInsertedOrDeleted_Broken(t *testing.T) {
	t.Run("deleted", func(t *testing.T) {
		onBothBackends(t, func(t *testing.T, e depEnv) {
			c, _ := modifiedChain(e)
			c.exec("DELETE FROM audit_events WHERE id = 7")
			requireBrokenWith(t, c.verify(auditverify.Options{}), "it holds 8 row(s), the record 9")
		})
	})
	t.Run("deleted at the tail", func(t *testing.T) {
		onBothBackends(t, func(t *testing.T, e depEnv) {
			c, _ := modifiedChain(e)
			c.exec("DELETE FROM audit_events WHERE id = 9")
			requireBrokenWith(t, c.verify(auditverify.Options{}), "closed segment 1 changed after segment restart #1")
		})
	})
	t.Run("inserted", func(t *testing.T) {
		onBothBackends(t, func(t *testing.T, e depEnv) {
			c := newRestartChain(e, depA, 5)
			before := c.entryHash(6)
			c.exec("DELETE FROM audit_events WHERE id = 7")
			c.restart(1, 9, []auditverify.SegmentBreak{{ID: 8, Kind: auditverify.BreakMissing, EntryHash: c.entryHash(8), FromID: 7, ThroughID: 7, BeforeHash: before}}, 1)
			c.events(1)
			c.certify(8 + 2)
			requireRestarted(t, c.verify(auditverify.Options{}))

			tr := true
			require.NoError(t, c.db.Create(&models.AuditEvent{ID: 7, EventType: "secret.read", Description: "put back", Success: &tr,
				EventTime: time.Now().UTC().Truncate(time.Second), ActorType: "user", PrevHash: before, EntryHash: "x"}).Error)
			requireBrokenWith(t, c.verify(auditverify.Options{}), "it holds 9 row(s), the record 8")
		})
	})
}

// F15: on Postgres ids can skip between the tail and the genesis row; the
// genesis is the lowest id after the tail, whatever its number.
func TestRestart_GenesisIsLowestIDAfterTail_IDGap_Restarted(t *testing.T) {
	onBothBackends(t, func(t *testing.T, e depEnv) {
		c := newRestartChain(e, depA, 5)
		rec := c.restartRecord(2, c.closed(1, 9, auditverify.GenesisHash, nil, 0), nil)
		g := c.genesis(depA, 2, c.store(rec), 15)
		require.Equal(t, uint64(15), g)
		c.events(1)
		c.certify(9 + 2)
		r := c.verify(auditverify.Options{})
		requireRestarted(t, r)
		assert.Equal(t, uint64(15), r.Segments[1].GenesisID)
	})
}

// F15: a row between the tail and the genesis row was not there when the
// record was written: BROKEN.
func TestRestart_RowBetweenTailAndGenesis_Broken(t *testing.T) {
	onBothBackends(t, func(t *testing.T, e depEnv) {
		c := newRestartChain(e, depA, 5)
		rec := c.restartRecord(2, c.closed(1, 9, auditverify.GenesisHash, nil, 0), nil)
		c.genesis(depA, 2, c.store(rec), 15)
		c.events(1)
		c.certify(9 + 2)
		requireRestarted(t, c.verify(auditverify.Options{}))
		tr := true
		require.NoError(t, c.db.Create(&models.AuditEvent{ID: 12, EventType: "secret.read", Description: "slipped in", Success: &tr,
			EventTime: time.Now().UTC().Truncate(time.Second), ActorType: "user", PrevHash: c.entryHash(9), EntryHash: "x"}).Error)
		requireBrokenWith(t, c.verify(auditverify.Options{}), "audit event #12 follows #9")
	})
}

// §8, the rows a writer without the checkpoint key can produce.
func TestRestart_ForgedRecordNoKey_Broken(t *testing.T) {
	onBothBackends(t, func(t *testing.T, e depEnv) {
		c := newRestartChain(e, depA, 5)
		c.exec("UPDATE audit_events SET description = ? WHERE id = 5", "forged")
		rec := c.restartRecord(2, c.closed(1, 9, auditverify.GenesisHash,
			[]auditverify.SegmentBreak{{ID: 5, Kind: auditverify.BreakModified, EntryHash: c.entryHash(5)}}, 1), nil)
		wrong := make([]byte, len(fixedCheckpointKey))
		copy(wrong, fixedCheckpointKey)
		wrong[0] ^= 0xff
		c.genesis(depA, 2, c.store(rec, wrong), 0)
		c.events(1)
		requireBrokenWith(t, c.verify(auditverify.Options{}), "seal #1 (claiming key version \"v1\") fails its signature")
	})
}

func TestRestart_Version4RowWithoutRecord_Broken(t *testing.T) {
	onBothBackends(t, func(t *testing.T, e depEnv) {
		c := newRestartChain(e, depA, 5)
		c.exec("UPDATE audit_events SET description = ? WHERE id = 5", "forged")
		// The genesis a record would have produced, with no record stored.
		g := c.genesis(depA, 2, restartEvidence, 0)
		c.events(1)
		r := c.verify(auditverify.Options{})
		require.Equal(t, auditverify.VerdictBroken, r.Verdict, r.Reason)
		assert.Equal(t, uint64(5), *r.FirstBrokenID, "the walk breaks at the modified row first")

		// With the modified row out of the way the version 4 row is named.
		c.exec("DELETE FROM audit_events WHERE id <= 9")
		requireBrokenWith(t, c.verify(auditverify.Options{}), fmt.Sprintf("event #%d carries hash_version 4 (a segment genesis row), but no authenticated segment restart record", g))
	})
}

func TestRestart_RecordFromOtherDeployment_Broken(t *testing.T) {
	onBothBackends(t, func(t *testing.T, e depEnv) {
		c := newRestartChain(e, depA, 5)
		c.dep = depB // the record and its genesis, as deployment B wrote them with the shared key
		rec := c.restartRecord(2, c.closed(1, 9, auditverify.GenesisHash, nil, 0), nil)
		c.genesis(depB, 2, c.store(rec), 0)
		c.events(1)
		c.dep = depA
		c.certify(9 + 2)
		r := c.verify(auditverify.Options{})
		requireDepBroken(t, r, "segment restart record seal #1")
	})
}

func TestRestart_RecordAndGenesisDeleted_Broken(t *testing.T) {
	onBothBackends(t, func(t *testing.T, e depEnv) {
		c, g := modifiedChain(e)
		requireRestarted(t, c.verify(auditverify.Options{}))
		c.deleteMeta("audit_seals")
		c.exec("DELETE FROM audit_events WHERE id = ?", g)
		r := c.verify(auditverify.Options{})
		require.Equal(t, auditverify.VerdictBroken, r.Verdict, r.Reason)
		assert.Equal(t, uint64(5), *r.FirstBrokenID, "segment 1's break is a break again")
	})
}

// F16, the D3 row: without the checkpoint key a restarted chain is BROKEN,
// exit 1, never RESTARTED.
func TestRestart_VerifyWithoutCheckpointKey_BrokenExit1(t *testing.T) {
	onBothBackends(t, func(t *testing.T, e depEnv) {
		c, _ := modifiedChain(e)
		r, err := auditverify.Verify(c.ctx, c.open(), auditverify.Options{})
		require.NoError(t, err)
		requireBrokenWith(t, r, "cannot be authenticated")
	})
}

// Per-segment verdicts: a break in the current segment is BROKEN; an
// accepted loss in it reads RESTARTED and lists the loss.
func TestRestart_BreakInCurrentSegment_Broken(t *testing.T) {
	onBothBackends(t, func(t *testing.T, e depEnv) {
		c, g := modifiedChain(e)
		next := c.after(g)[0]
		c.exec("UPDATE audit_events SET description = ? WHERE id = ?", "forged", next)
		r := c.verify(auditverify.Options{})
		requireBrokenWith(t, r, fmt.Sprintf("event #%d's recorded entry_hash does not match", next))
		require.Len(t, r.Segments, 2)
		assert.Equal(t, "as_recorded", r.Segments[0].Status)
		assert.Equal(t, auditverify.VerdictBroken, r.Segments[1].Verdict)
	})
}

func TestRestart_AcceptLossInCurrentSegment_Restarted(t *testing.T) {
	onBothBackends(t, func(t *testing.T, e depEnv) {
		c, g := modifiedChain(e) // current segment: genesis, then two rows
		c.events(2)              // and two more
		ids := c.after(g)
		require.Len(t, ids, 4)
		last, resume := c.entryHash(ids[0]), c.entryHash(ids[2])
		c.exec("DELETE FROM audit_events WHERE id = ?", ids[1])
		loss := &auditverify.Seal{V: 1, Seq: 2, Prev: c.digests[0], At: time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC), Operator: "ops", OSUser: "root",
			Reason: "row lost", Evidence: restartEvidence, LostEvents: 1,
			Gaps:  []auditverify.SealGap{{LastGoodID: ids[0], LastGoodHash: last, ResumeID: ids[2], ResumeHash: resume}},
			After: auditverify.SealCount{Events: 9 + 4, HeadID: ids[3], HeadHash: c.entryHash(ids[3])}}
		d := c.store(loss)
		c.event("system.audit_loss_accepted", fmt.Sprintf("audit loss accepted (record %s)", d))
		c.certify(9 + 5)
		r := c.verify(auditverify.Options{})
		requireRestarted(t, r)
		assert.Contains(t, r.Reason, "1 accepted loss(es)")
		assert.Equal(t, int64(9+5), r.ChainedEvents)
	})
}

// F14: the walk goes past the first break and lists every one, of each kind.
func TestRestart_EveryBreakListed(t *testing.T) {
	onBothBackends(t, func(t *testing.T, e depEnv) {
		c := newRestartChain(e, depA, 8) // segment 1: #1..#12
		c.exec("UPDATE audit_events SET description = ? WHERE id = 5", "forged")
		before := c.entryHash(7)
		c.exec("DELETE FROM audit_events WHERE id = 8")
		c.exec("UPDATE audit_events SET ip_address = NULL WHERE id = 10")
		want := []auditverify.SegmentBreak{
			{ID: 5, Kind: auditverify.BreakModified, EntryHash: c.entryHash(5)},
			{ID: 9, Kind: auditverify.BreakMissing, EntryHash: c.entryHash(9), FromID: 8, ThroughID: 8, BeforeHash: before},
			{ID: 10, Kind: auditverify.BreakNullColumn, EntryHash: c.entryHash(10)},
		}
		c.restart(1, 12, want, 3)
		c.events(1)
		c.certify(11 + 2)
		r := c.verify(auditverify.Options{})
		requireRestarted(t, r)
		assert.Equal(t, want, r.Segments[0].Breaks)
		assert.Equal(t, int64(3), r.Segments[0].BreakCount)

		// A record that lists only the first break is not the segment as found.
		c2 := newRestartChain(e.other(), depA, 8)
		c2.exec("UPDATE audit_events SET description = ? WHERE id = 5", "forged")
		c2.exec("DELETE FROM audit_events WHERE id = 8")
		c2.restart(1, 12, []auditverify.SegmentBreak{{ID: 5, Kind: auditverify.BreakModified, EntryHash: c2.entryHash(5)}}, 1)
		requireBrokenWith(t, c2.verify(auditverify.Options{}), "the breaks found are not the breaks the record lists")
	})
}

// F10: after a whole closed segment is purged the count still matches, and a
// purge that does not account for the segment's rows reads BROKEN.
func TestRestart_CountAfterWholeSegmentPurge_Matches(t *testing.T) {
	purge := func(c *restartChain, g uint64, purged int64) {
		c.exec("DELETE FROM audit_events WHERE id < ?", g)
		prev := c.rows(g, g)[0].PrevHash
		c.setMeta("audit_retention_anchor", auditverify.EncodeRetentionAnchorV3(depA, g, prev, c.entryHash(g), purged, "v1",
			auditverify.SignRetentionAnchorV3(depA, g, prev, c.entryHash(g), purged, "v1", fixedCheckpointKey)))
	}
	onBothBackends(t, func(t *testing.T, e depEnv) {
		c, g := modifiedChain(e)
		purge(c, g, 9)
		r := c.verify(auditverify.Options{})
		requireRestarted(t, r)
		assert.Equal(t, int64(3), r.ChainedEvents)
		assert.Equal(t, int64(9), r.PurgedEvents)
		assert.Equal(t, "purged", r.Segments[0].Status)
		assert.Equal(t, g-1, r.Segments[0].PurgedThrough)

		c2, g2 := modifiedChain(e.other())
		purge(c2, g2, 8)
		requireBrokenWith(t, c2.verify(auditverify.Options{}), "the purge does not account for the rows of a whole closed segment")
	})
}

// F1: a purge that ends inside a closed segment reads BROKEN (anchor written
// by hand inside the segment).
func TestRestart_PurgeCutIntoClosedSegment_Broken(t *testing.T) {
	onBothBackends(t, func(t *testing.T, e depEnv) {
		c, _ := modifiedChain(e)
		c.exec("DELETE FROM audit_events WHERE id < 7")
		r7 := c.rows(7, 7)[0]
		c.setMeta("audit_retention_anchor", auditverify.EncodeRetentionAnchorV3(depA, 7, r7.PrevHash, r7.EntryHash, 6, "v1",
			auditverify.SignRetentionAnchorV3(depA, 7, r7.PrevHash, r7.EntryHash, 6, "v1", fixedCheckpointKey)))
		requireBrokenWith(t, c.verify(auditverify.Options{}), "a purge cut into closed segment 1")
	})
}

// Rule 2 of §10.1, the verifier's side: a purge that removed the genesis row
// as well is not a missing genesis.
func TestRestart_PurgedGenesis_StaysRestarted(t *testing.T) {
	onBothBackends(t, func(t *testing.T, e depEnv) {
		c, g := modifiedChain(e)
		next := c.after(g)[0]
		c.exec("DELETE FROM audit_events WHERE id <= ?", g)
		first := c.rows(next, next)[0]
		c.setMeta("audit_retention_anchor", auditverify.EncodeRetentionAnchorV3(depA, next, first.PrevHash, first.EntryHash, 10, "v1",
			auditverify.SignRetentionAnchorV3(depA, next, first.PrevHash, first.EntryHash, 10, "v1", fixedCheckpointKey)))
		r := c.verify(auditverify.Options{})
		requireRestarted(t, r)
		assert.Equal(t, int64(2), r.ChainedEvents)

		// Without the anchor the rows are deleted, not purged.
		c.deleteMeta("audit_retention_anchor")
		requireBrokenWith(t, c.verify(auditverify.Options{}), "closed segment 1 changed after segment restart #1")
	})
}

// Two records naming one segment, and a genesis that does not match its record.
func TestRestart_GenesisRules_Broken(t *testing.T) {
	t.Run("genesis mismatch", func(t *testing.T) {
		onBothBackends(t, func(t *testing.T, e depEnv) {
			c, g := modifiedChain(e)
			c.exec("UPDATE audit_events SET description = ? WHERE id = ?", "other", g)
			requireBrokenWith(t, c.verify(auditverify.Options{}), fmt.Sprintf("audit event #%d, the genesis row of segment 2, does not match", g))
		})
	})
	t.Run("genesis deleted", func(t *testing.T) {
		onBothBackends(t, func(t *testing.T, e depEnv) {
			c, g := modifiedChain(e)
			next := c.after(g)[0]
			c.exec("DELETE FROM audit_events WHERE id = ?", g)
			requireBrokenWith(t, c.verify(auditverify.Options{}), fmt.Sprintf("audit event #%d follows #9, the tail segment restart #1 (seal #1) closed, but is not the genesis row of segment 2", next))
		})
	})
	t.Run("two records one segment", func(t *testing.T) {
		onBothBackends(t, func(t *testing.T, e depEnv) {
			c, g := modifiedChain(e)
			c.store(c.restartRecord(2, c.closed(g, c.head(), auditverify.GenesisPrevHash(depA, 2, c.digests[0]), nil, 0), nil))
			requireBrokenWith(t, c.verify(auditverify.Options{}), "both name segment 2")
		})
	})
}
