// secret_metadata_cache.go — the read-path metadata cache (PERF-3,
// docs/specs/read-path-caching.md): an in-process, per-LocalStorage-instance
// cache for the three rows GetSecret/GetLatestSecretVersion/
// GetSecretAccessSchedule fetch on every secret read. A cache hit still
// issues one live, indexed generation-check query — it never trusts an
// in-memory value against a write it hasn't independently observed from the
// database. This mirrors server/middleware/auth.go's tokenCache design
// principle (see that file's own header and server/middleware/INVARIANTS.md
// INV-MW-01..11): cache the expensive, mostly-static DATA, never the
// revocation/authorization DECISION — nothing here changes what
// AuthorizeSecret/AuthorizePrincipal decide, only how cheaply the data they
// and the handler read is served.
//
// GetSecretScheduleAndLatestVersion (local_secret_schedule_and_version.go)
// reads the versions and schedule signals below in ONE statement for a
// latest-version value read, and uses the same entries under the same rules.
//
// # One rule, three signals
//
// A generation must change whenever ANY column of the cached value changes.
// A timestamp does not satisfy that, and both of its failure modes were found
// live on this PR's own CI: updated_at is advanced only by writers that go
// through GORM's auto-timestamp callback (so UpdateColumn silently does not
// move it), and two writes landing in one stored microsecond tie.
//
//   - secret_nodes: cache_epoch, a per-row counter maintained by a DATABASE
//     TRIGGER (store.EnsureSecretNodeCacheEpoch). The database bumps it on
//     every update, so Save(), Updates(), UpdateColumn() and raw SQL are all
//     covered with no Go code to forget — and the stamp is ONE int64, so the
//     check is a single indexed PK lookup. Chosen after three Go-side
//     mechanisms each turned out to have a hole; see that function's doc
//     comment. If the trigger is absent (a trigger-less restore, a
//     bare-AutoMigrate test schema) the stamp would be frozen, so the node
//     cache is disabled outright rather than trusted — see
//     SecretNodeCacheEpochTriggerPresent.
//   - secret_versions, for GetLatestSecretVersion: (id, version_number,
//     read_count, cache_epoch) of the secret's newest version row — the row
//     the entry caches, content-derived, no clock. A new version moves
//     version_number and id immediately, a purge or a deleted newest row moves
//     id (and drops to the zero generation once no row is left), and a
//     read_count increment of the cached row moves read_count. Only the newest
//     row is read because only the newest row is cached: a write to an older
//     version changes nothing this entry serves. It is one backward step on
//     uniq_secret_versions_node_version (secret_node_id, version_number) and one
//     row, so the hit costs the same at 1 version or 1,000 (PERF-READPATH-
//     VERSIONS-1: the earlier (count, max, sum, sum) aggregate visited every
//     version row on every hit). Deliberately NOT a second trigger: this table
//     has no residual tie risk that a trigger would close, except the one named
//     below, and a second column+trigger doubles the migration surface for it.
//     (An earlier attempt borrowed secret_nodes.updated_at and had
//     CreateSecretVersion bump it; that was reverted because it put a second
//     UPDATE inside rotation's transaction and made invalidation depend on
//     timestamp RESOLUTION, which storeNextSecretVersion's retry loop re-entered
//     fast enough to tie — TestConcurrency_RotateSecret_NoDuplicateVersionNumbers,
//     red in CI.)
//   - secret_access_schedules: the schedule row's own (updated_at + the whole
//     access policy), read in the SAME query as the row. Also deliberately not
//     a trigger: the row is tiny, so covering every policy column costs nothing
//     and leaves NO residual gap — a tie then means the two schedules are the
//     same policy, and serving the cached one is correct.
//
// The DEK-rotation sweep (internal/encryption/sweep.go) is the one writer that
// rewrites secret_versions.encrypted_value IN PLACE, which moves none of id,
// version_number or read_count. It therefore raises
// secret_versions.cache_epoch in the same UPDATE, and the generation reads it
// (versionsGeneration.cacheEpoch; secret_version_cache_epoch.go): a warm entry
// misses on its next hit, on this replica and on every other one, because the
// signal is read from the database like the other terms — no cross-process
// message and no extra statement, the term rides in the row read the hit
// already issues. This closes the gap named here since #2764 (DEK-SWEEP-CACHE-1):
// before it a warm entry kept serving the pre-sweep ciphertext for up to
// secretMetaCacheTTL, harmless while the process still held the old DEK (same
// plaintext) but a decrypt error once it held only the new one. A reader that
// still holds only the OLD key after a sweep now fails at the sweep instead of
// up to the TTL later; that is the same failure every non-cached post-sweep row
// already gave it, and a decrypt failure stays an error (never a fallback).
// TestSecretVersionCiphertextWriters_AreOnlyTheSweep fails if another writer of
// the ciphertext appears without raising the epoch.
//
// Deliberately a FIELD on *LocalStorage, not a package-level global: a
// package-level cache would be silently shared across every LocalStorage
// instance in one test binary, which would make a cross-replica Postgres
// test (two LocalStorage instances, two *gorm.DB pools, one shared schema —
// see postgres_contention_helpers_test.go) pass regardless of whether the
// DB-generation invalidation actually works, the same hazard that file's own
// header documents for a single shared storage.Storage. Each NewLocalStorage
// call gets its own fresh cache; WithTransaction's tx-scoped copy shares its
// parent's pointer (same as auditChainMu etc.) — reads inside a transaction
// go through the SAME *gorm.DB handle doing the generation check, so an
// uncommitted write earlier in that transaction is correctly visible
// (read-your-own-writes), and nothing here weakens that.
package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"gorm.io/gorm"
)

// nodeGeneration is the generation signal for a cached secret_nodes row: the
// row's own cache_epoch, and nothing else.
//
// cache_epoch is maintained by a DATABASE TRIGGER
// (EnsureSecretNodeCacheEpoch, secret_node_cache_epoch.go), which bumps it on
// EVERY update to the row — Save(), Updates(), UpdateColumn() and raw SQL
// alike, with no Go code to forget and nothing for a new writer to opt into.
// That is what lets this be one int64 instead of the row's whole content: the
// three earlier attempts each had a hole the trigger does not (see that
// function's doc comment for updated_at-misses-UpdateColumn, the
// SetColumn-is-a-no-op-under-Save() GORM hook, and the per-write-site bump),
// and the content-derived stamp that did work made the stamp read nearly as
// wide as the row, costing the cache most of its point.
//
// IS a field on models.SecretNode (CacheEpoch, gorm:"<-:false"), so AutoMigrate
// creates the column everywhere — but read-only to GORM, so no Go write can set
// it even by accident, and on Postgres the BEFORE trigger overwrites whatever a
// client sent regardless. Only the TRIGGER is not something AutoMigrate can
// create, which is why EnsureSecretNodeCacheEpoch exists.
//
// A monotonically-increasing per-row counter also cannot TIE the way a
// timestamp can (two writers inside one stored microsecond produced the same
// updated_at, which is why the content-derived stamp existed at all), and it
// cannot repeat after a hard delete and ID re-creation either — see
// TestCacheEpoch_HardDeletedIDIsNeverReissued for the proof rather than the
// assumption.
type nodeGeneration struct {
	cacheEpoch int64
}

// scheduleGeneration is the schedule row's own (id + updated_at + the whole
// access policy; the id makes a delete-then-recreate of an identical policy in
// one timestamp tick a different generation). Same reasoning as nodeGeneration: updated_at can tie between two
// writes in one stored tick, and an access schedule is a read gate, so the
// non-clock component here is the policy itself — a tie then means the two
// schedules ARE the same policy, and serving the cached one is correct.
// AllowedDays/StartHour/EndHour/Timezone are the complete set of policy
// columns on models.SecretAccessSchedule, machine-checked by
// TestScheduleGeneration_CoversEveryPersistedScheduleField.
type scheduleGeneration struct {
	id                uint
	updatedAtUnixNano int64
	allowedDays       string
	startHour         int
	endHour           int
	timezone          string
}

func scheduleGenerationOf(s *models.SecretAccessSchedule) scheduleGeneration {
	return scheduleGeneration{
		id:                s.ID,
		updatedAtUnixNano: s.UpdatedAt.UnixNano(),
		allowedDays:       s.AllowedDays,
		startHour:         s.StartHour,
		endHour:           s.EndHour,
		timezone:          s.Timezone,
	}
}

// versionsGeneration is the generation signal for a cached "latest version of
// secret N": derived from that version row itself, with no timestamp in it,
// because secret_versions has no updated_at column and because a timestamp's
// resolution is not a safe invalidation boundary for a table written in a
// tight retry loop (see this file's header). Plain `==` comparable by
// construction. The zero value is "no version row".
//
// Every term is a column of the newest row (highest version_number; unique per
// secret by uniq_secret_versions_node_version, so the row is the one
// readLatestSecretVersionRow returns), because the entry caches exactly that
// row: id and versionNumber move when a newer version is written or the newest
// is removed (ids are never reused: a Postgres sequence, SQLite AUTOINCREMENT),
// readCount moves with TryIncrementSecretReadCount/IncrementSecretReadCount on
// it, and cacheEpoch with the DEK sweep's in-place rewrite of its ciphertext.
type versionsGeneration struct {
	latestID      int64
	versionNumber int64
	readCount     int64
	// cacheEpoch is secret_versions.cache_epoch of the newest row: raised by the
	// DEK rotation sweep when it rewrites the row's ciphertext in place, which
	// moves none of the other three terms (secret_version_cache_epoch.go).
	cacheEpoch int64
}

// versionsGenerationSQL returns the statement that produces a versionsGeneration
// for the secret bound to its one `?`. One definition per dialect for every
// statement that reads the generation (liveVersionsGeneration,
// scheduleAndVersionsSQL, the read-path prefetch statements), so they cannot
// disagree about which terms exist. Both forms read one entry of
// uniq_secret_versions_node_version, so the cost does not grow with the number
// of versions, and both always yield exactly one row, zeros when the secret has
// no version (the zero generation; NULLs on SQLite, which the scan sites read
// as zero).
func versionsGenerationSQL(db *gorm.DB) string {
	if db.Dialector.Name() == "postgres" {
		return versionsGenerationPostgresSQL
	}
	return versionsGenerationSQLiteSQL
}

// versionsGenerationPostgresSQL: the inner LIMIT 1 is a backward step on the
// unique index; the outer aggregate over at most one row makes it one row.
const versionsGenerationPostgresSQL = "SELECT COALESCE(MAX(lv.id), 0) AS latest_id, COALESCE(MAX(lv.version_number), 0) AS max_ver, " +
	"COALESCE(MAX(lv.read_count), 0) AS latest_rc, COALESCE(MAX(lv.cache_epoch), 0) AS latest_ce " +
	"FROM (SELECT id, version_number, read_count, cache_epoch FROM secret_versions " +
	"WHERE secret_node_id = ? ORDER BY version_number DESC LIMIT 1) lv"

// versionsGenerationSQLiteSQL: in a query with exactly one max() aggregate,
// SQLite takes the bare columns from the row that holds the maximum, and finds
// that row with one step on the unique index (the min/max optimisation); with
// no row it yields one row of NULLs. Every call is planned afresh (no prepared
// statements), and the derived-table form above, or COALESCE around the
// columns, costs SQLite more to plan than the whole-history aggregate it
// replaces, so this form is bare.
const versionsGenerationSQLiteSQL = "SELECT id AS latest_id, MAX(version_number) AS max_ver, " +
	"read_count AS latest_rc, cache_epoch AS latest_ce " +
	"FROM secret_versions WHERE secret_node_id = ?"

type secretNodeCacheEntry struct {
	generation nodeGeneration
	node       *models.SecretNode
	storedAt   time.Time
}

// secretVersionCacheEntry is its own entry, in its own map, rather than two
// more fields on secretNodeCacheEntry: the two halves are validated against
// DIFFERENT generation signals now (secret_nodes columns vs the
// secret_versions aggregate), so they cannot share one stamp. That also
// retires the mergeNode/mergeVersion pair, which existed only to stop
// GetSecret and GetLatestSecretVersion from clobbering each other's half of
// one shared entry.
//
// Presence in the map is "something is cached"; latestVersion nil is the cached
// negative ("this generation has no version row").
type secretVersionCacheEntry struct {
	generation    versionsGeneration
	latestVersion *models.SecretVersion
	storedAt      time.Time
}

type secretScheduleCacheEntry struct {
	generation scheduleGeneration
	schedule   *models.SecretAccessSchedule
	storedAt   time.Time
}

// secretMetadataCache is the whole cache: three independently
// generation-checked maps, one per generation signal.
//
// EVERY method tolerates a nil receiver, and every one of them fails CLOSED
// when it is nil: readers report a miss, writers and evictors no-op. A
// transaction-derived store is built as a bare &LocalStorage{db: tx} literal in
// several places (local_rbac.go's clone among them), which leaves this field
// nil, and the evictors are reached from shared write paths regardless of
// whether the store caches. Nil-safety here is the panic backstop only — the
// POLICY that a tx-derived store must not read or write the cache is enforced
// separately and structurally by TestCacheEnabled* in
// cache_enabled_guard_test.go, because a silent no-op is not a
// substitute for a missing cacheEnabled check.
type secretMetadataCache struct {
	mu        sync.Mutex
	nodes     map[uint]secretNodeCacheEntry
	versions  map[uint]secretVersionCacheEntry
	schedules map[uint]secretScheduleCacheEntry

	// evictGen counts committed deletes that evicted entries (evictSecrets). A
	// filler takes token() BEFORE its database read and publishes with a set*At
	// method, which refuses when evictGen has moved: a read that began before a
	// delete committed cannot put the row back after the delete evicted it.
	evictGen cacheToken

	maxEntries int              // per map
	ttl        time.Duration    // per entry, measured from its store
	now        func() time.Time // injectable for tests

	// sweepEvery is the period of the expired-entry sweep. afterFunc arms it (a
	// real timer in production, captured by tests); nil disables the timer, and
	// then only reads and the cap drop entries. sweepArmed is true while a timer
	// is pending, so there is at most one, and none while the cache is empty.
	sweepEvery time.Duration
	afterFunc  func(d time.Duration, f func())
	sweepArmed bool
}

// cacheToken is an eviction generation snapshot; see secretMetadataCache.evictGen.
type cacheToken uint64

const (
	// secretMetaCacheMaxEntries caps EACH of the three maps (review of #2764,
	// modelled on server/middleware/auth.go's maxTokenCacheEntries). Keys are
	// real secret IDs, so this is not about a flood; it bounds memory — and the
	// resident ciphertext in the versions map, which must keep EncryptedValue
	// because every GetLatestSecretVersion caller consumes it — against vault size.
	secretMetaCacheMaxEntries = 10_000
	// secretMetaCacheTTL is the longest an entry (ciphertext included) is SERVED:
	// a read of an older entry is a miss and drops it. Entries nobody reads again
	// are dropped by the sweep (secretMetaCacheSweepInterval), so an entry is
	// resident for at most secretMetaCacheTTL + secretMetaCacheSweepInterval after
	// its store. A deleted secret's entries do not wait for either: every delete
	// path evicts them once the delete commits (evictSecrets). The TTL is a
	// memory/exposure bound ONLY: correctness never depends on it, every hit is
	// still validated against its live generation.
	secretMetaCacheTTL = 5 * time.Minute
	// secretMetaCacheSweepInterval is how often the sweep timer drops expired
	// entries while the cache holds any.
	secretMetaCacheSweepInterval = time.Minute
)

func newSecretMetadataCache() *secretMetadataCache {
	return &secretMetadataCache{
		nodes:      make(map[uint]secretNodeCacheEntry),
		versions:   make(map[uint]secretVersionCacheEntry),
		schedules:  make(map[uint]secretScheduleCacheEntry),
		maxEntries: secretMetaCacheMaxEntries,
		ttl:        secretMetaCacheTTL,
		now:        time.Now,
		sweepEvery: secretMetaCacheSweepInterval,
		afterFunc:  func(d time.Duration, f func()) { time.AfterFunc(d, f) },
	}
}

// token snapshots the eviction generation. Take it before the database read
// whose result will be published, and publish with the matching set*At.
func (c *secretMetadataCache) token() cacheToken {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.evictGen
}

// evictSecrets drops every entry (node, latest version, schedule) of the given
// secrets and moves the eviction generation so an in-flight fill that started
// earlier cannot republish them. Call it AFTER the delete's transaction has
// committed: before that, a reader still sees the live row and a fill after the
// eviction would be valid, and the eviction would have achieved nothing.
func (c *secretMetadataCache) evictSecrets(ids []uint) {
	if c == nil || len(ids) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.evictGen++
	for _, id := range ids {
		delete(c.nodes, id)
		delete(c.versions, id) // drops the resident ciphertext
		delete(c.schedules, id)
	}
}

// pendingEvictions collects the secret IDs a WithTransaction callback deleted, so
// they are evicted after that transaction commits (never before it, never when it
// rolls back).
type pendingEvictions struct {
	mu  sync.Mutex
	ids []uint
}

func (p *pendingEvictions) add(ids []uint) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.ids = append(p.ids, ids...)
}

func (p *pendingEvictions) take() []uint {
	p.mu.Lock()
	defer p.mu.Unlock()
	ids := p.ids
	p.ids = nil
	return ids
}

// evictDeletedSecrets is what every delete path calls once its OWN transaction
// has returned nil. On a root store that transaction is the outermost, so the
// entries go now. On the clone WithTransaction hands out, it was only a savepoint
// inside the caller's transaction, which has not committed: the IDs are queued
// and WithTransaction evicts them after the real commit. A store with no cache
// (a bare &LocalStorage{db: tx} literal) has nothing to evict.
func (ls *LocalStorage) evictDeletedSecrets(ids []uint) {
	if len(ids) == 0 {
		return
	}
	if ls.pendingEvict != nil {
		ls.pendingEvict.add(ids)
		return
	}
	ls.secretMetaCache.evictSecrets(ids)
}

// sweepExpiredLocked drops every expired entry and returns how many entries
// remain. Caller holds c.mu.
func (c *secretMetadataCache) sweepExpiredLocked() int {
	for id, e := range c.nodes {
		if c.expired(e.storedAt) {
			delete(c.nodes, id)
		}
	}
	for id, e := range c.versions {
		if c.expired(e.storedAt) {
			delete(c.versions, id)
		}
	}
	for id, e := range c.schedules {
		if c.expired(e.storedAt) {
			delete(c.schedules, id)
		}
	}
	return len(c.nodes) + len(c.versions) + len(c.schedules)
}

// armSweepLocked starts the sweep timer if none is pending. Called by every
// store, so the timer exists exactly while the cache can hold something. Caller
// holds c.mu.
func (c *secretMetadataCache) armSweepLocked() {
	if c.sweepArmed || c.afterFunc == nil || c.sweepEvery <= 0 {
		return
	}
	c.sweepArmed = true
	c.afterFunc(c.sweepEvery, c.sweepTick)
}

// sweepTick is the timer body: drop what expired, and re-arm only while entries
// remain, so an idle cache holds no timer.
func (c *secretMetadataCache) sweepTick() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sweepExpiredLocked() == 0 {
		c.sweepArmed = false
		return
	}
	c.afterFunc(c.sweepEvery, c.sweepTick)
}

func (c *secretMetadataCache) getNode(id uint) (secretNodeCacheEntry, bool) {
	if c == nil {
		return secretNodeCacheEntry{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.nodes[id]
	if ok && c.expired(e.storedAt) {
		delete(c.nodes, id)
		return secretNodeCacheEntry{}, false
	}
	return e, ok
}

// setNode, setVersion and setSchedule publish unconditionally: they exist for
// tests that seed the cache. Every production fill uses the set*At form with a
// token taken before its read (TestSecretCacheFillsAreEvictionGuarded).
func (c *secretMetadataCache) setNode(id uint, generation nodeGeneration, node *models.SecretNode) {
	c.setNodeAt(c.token(), id, generation, node)
}

// setNodeAt publishes unless a delete evicted since tok was taken.
func (c *secretMetadataCache) setNodeAt(tok cacheToken, id uint, generation nodeGeneration, node *models.SecretNode) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if tok != c.evictGen {
		return
	}
	if _, exists := c.nodes[id]; !exists {
		makeRoom(c.nodes, c.maxEntries)
	}
	c.nodes[id] = secretNodeCacheEntry{generation: generation, node: node, storedAt: c.now()}
	c.armSweepLocked()
}

// evictNode and evictSchedule tolerate a nil receiver on purpose. A
// transaction-derived store is built as a bare &LocalStorage{db: tx} literal in
// several places (local_rbac.go's WithTransaction clone among them), which
// leaves secretMetaCache nil — and those stores DO reach eviction, because
// eviction is called from the shared write paths. Returning instead of
// panicking is also the correct semantic, not just the safe one: a store with
// no cache has nothing to evict.
func (c *secretMetadataCache) evictNode(id uint) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.nodes, id)
	delete(c.versions, id)
}

func (c *secretMetadataCache) getVersion(secretNodeID uint) (secretVersionCacheEntry, bool) {
	if c == nil {
		return secretVersionCacheEntry{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.versions[secretNodeID]
	if ok && c.expired(e.storedAt) {
		delete(c.versions, secretNodeID) // drops the resident ciphertext too
		return secretVersionCacheEntry{}, false
	}
	return e, ok
}

func (c *secretMetadataCache) setVersion(secretNodeID uint, generation versionsGeneration, version *models.SecretVersion) {
	c.setVersionAt(c.token(), secretNodeID, generation, version)
}

// setVersionAt publishes unless a delete evicted since tok was taken.
func (c *secretMetadataCache) setVersionAt(tok cacheToken, secretNodeID uint, generation versionsGeneration, version *models.SecretVersion) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if tok != c.evictGen {
		return
	}
	if _, exists := c.versions[secretNodeID]; !exists {
		makeRoom(c.versions, c.maxEntries)
	}
	c.versions[secretNodeID] = secretVersionCacheEntry{generation: generation, latestVersion: version, storedAt: c.now()}
	c.armSweepLocked()
}

// cloneSecretVersion is a deep copy: a plain struct copy shares the
// EncryptedValue/EncryptionMetadata backing arrays, so a caller that decrypts or
// wipes its result in place would corrupt the cached entry. Used on both sides
// of the cache (what is stored, what a hit returns).
func cloneSecretVersion(v *models.SecretVersion) *models.SecretVersion {
	if v == nil {
		return nil
	}
	cp := *v
	cp.EncryptedValue = bytes.Clone(v.EncryptedValue)
	cp.EncryptionMetadata = bytes.Clone(v.EncryptionMetadata)
	return &cp
}

func (c *secretMetadataCache) getSchedule(secretNodeID uint) (secretScheduleCacheEntry, bool) {
	if c == nil {
		return secretScheduleCacheEntry{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.schedules[secretNodeID]
	if ok && c.expired(e.storedAt) {
		delete(c.schedules, secretNodeID)
		return secretScheduleCacheEntry{}, false
	}
	return e, ok
}

func (c *secretMetadataCache) setSchedule(secretNodeID uint, e secretScheduleCacheEntry) {
	c.setScheduleAt(c.token(), secretNodeID, e)
}

// setScheduleAt publishes unless a delete evicted since tok was taken.
func (c *secretMetadataCache) setScheduleAt(tok cacheToken, secretNodeID uint, e secretScheduleCacheEntry) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if tok != c.evictGen {
		return
	}
	if _, exists := c.schedules[secretNodeID]; !exists {
		makeRoom(c.schedules, c.maxEntries)
	}
	e.storedAt = c.now()
	c.schedules[secretNodeID] = e
	c.armSweepLocked()
}

// expired reports whether an entry stored at t is past the TTL. Caller holds
// c.mu. An expired entry is a miss and is deleted by the reader; one nobody
// reads again is deleted by the sweep (sweepTick), so the TTL bounds how long an
// entry can be SERVED, TTL + the sweep interval bounds how long it can be
// resident, and the cap bounds how much can be resident at once.
func (c *secretMetadataCache) expired(t time.Time) bool {
	return c.now().Sub(t) >= c.ttl
}

// makeRoom evicts one arbitrary entry when m is at the cap, so the insert that
// follows keeps len(m) <= max. Arbitrary (Go map iteration order) rather than
// LRU: every hit is generation-validated, so which entry is dropped affects
// only hit rate, never correctness, and O(1) eviction keeps the write path off
// a scan. Caller holds c.mu and only calls it for a key not already present.
func makeRoom[V any](m map[uint]V, max int) {
	if max <= 0 {
		max = 1
	}
	for len(m) >= max {
		for k := range m {
			delete(m, k)
			break
		}
	}
}

func (c *secretMetadataCache) evictSchedule(secretNodeID uint) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.schedules, secretNodeID)
}

// liveVersionsGeneration reads the generation of secretNodeID's newest version
// row in one indexed query (versionsGenerationSQL). Unlike the node and
// schedule signals it has no "found" notion: a secret with no versions
// legitimately reads as the zero generation, and that zero is itself a valid
// stamp — GetLatestSecretVersion caches the "no version exists" answer under
// it, and the first CreateSecretVersion moves id and version_number off zero.
// An error is still fail-closed: the caller treats it as a miss and caches
// nothing.
func liveVersionsGeneration(ctx context.Context, db *gorm.DB, secretNodeID uint) (versionsGeneration, error) {
	// NULL (SQLite, no version) reads as zero: the zero generation.
	var row struct {
		LatestID sql.NullInt64
		MaxVer   sql.NullInt64
		LatestRc sql.NullInt64
		LatestCe sql.NullInt64
	}
	res := db.WithContext(ctx).Raw(versionsGenerationSQL(db), secretNodeID).Scan(&row)
	if res.Error != nil {
		return versionsGeneration{}, res.Error
	}
	if res.RowsAffected != 1 {
		// Cannot happen for an aggregate without GROUP BY; fail closed rather
		// than read the zero generation out of nothing.
		return versionsGeneration{}, fmt.Errorf("versions generation returned %d rows", res.RowsAffected)
	}
	return versionsGeneration{latestID: row.LatestID.Int64, versionNumber: row.MaxVer.Int64, readCount: row.LatestRc.Int64, cacheEpoch: row.LatestCe.Int64}, nil
}

// liveScheduleGeneration is the schedule table's stamp-only read, used ONLY to
// validate a warm entry; the entry itself is stamped with the row's own values
// read in the same query as the row (GetSecretAccessSchedule), so there is no
// read-data-then-read-stamp window. SecretAccessSchedule has no soft-delete
// column, so "not found" here always means DeleteSecretAccessSchedule actually
// removed the row.
//
// The stamp is updated_at PLUS the whole access policy, so two schedule writes
// landing in one stored timestamp tick cannot tie unless they are the same
// policy — see scheduleGeneration.
func liveScheduleGeneration(ctx context.Context, db *gorm.DB, secretNodeID uint) (scheduleGeneration, bool, error) {
	var row models.SecretAccessSchedule
	err := db.WithContext(ctx).Model(&models.SecretAccessSchedule{}).
		Select("id", "updated_at", "allowed_days", "start_hour", "end_hour", "timezone").
		Where(sqlWhereSecretNodeID, secretNodeID).Take(&row).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return scheduleGeneration{}, false, nil
		}
		return scheduleGeneration{}, false, err
	}
	return scheduleGenerationOf(&row), true, nil
}
