//go:build e2e

// mixed_version_test.go (HA-READY-1 item 3): a rolling upgrade's middle state.
// Two replicas share one PostgreSQL database: the previous release (N-1) and
// this checkout (N). Each has its own copy of the same key set, as two pods
// with read-only copies of one Secret would. The test measures the N-1
// replica's error window right after N migrates (pgx-cached plans over
// altered tables), drives reads, writes and deletes through both (also
// concurrently), reproduces #3362 (N-1 resume + plain suspend after an N
// clear-copies suspend) and #3359 (an N-1 audit purge over N's retention
// anchor), checks that a restarted N-1 binary is refused by the schema-epoch
// floor, checks that N-1's audit appends are refused rather than stored
// (#6027) and that N's verifier reports the chain VALID, and runs a DEK rotation
// (refused while any replica runs) that N then reads back. A second test runs
// the same middle state with v0.97.0 as N-1, whose audited changes are refused
// and rolled back instead (TestMixedVersion_V097RefusesAuditedChanges_Postgres).
//
// Needs KEYORIX_TEST_PG_DSN (keyword/value form). The N-1 binary is
// KEYORIX_E2E_MIXED_OLD_BIN when set (e.g. built from the tag:
// `git archive v0.96.3 | tar -x -C old && go -C old build -o ../kx-old ./server`),
// otherwise the release asset for KEYORIX_E2E_MIXED_FROM_TAG (default
// defaultMixedVersionOldTag). docs/SELF_HOSTING.md "Running more than one
// replica" lists what this covers and the required upgrade order.
package e2e

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/keyorixhq/keyorix/scripts/e2e/harness"
)

// defaultMixedVersionOldTag is the N-1 release: a tag BELOW the schema-epoch
// floor HEAD enforces (3 from v0.97.0, 15 since #5962). It is deliberately not
// "the latest tag": the test asserts that N-1 still shows the #3362 and #3359
// defects, both fixed in v0.97.0, and that its value reads fail closed and its
// post-commit change audits are lost under #6027 (v0.97.0 refuses and rolls
// back those changes instead: defaultMixedRefuseOldTag's test). v0.97.0 is also
// below floor 15 now; moving this test to it means replacing those
// v0.96-specific assertions.
const defaultMixedVersionOldTag = "v0.96.3"

const mixedAdminPassword = "Lantern-Quartz-58-Harbor!"

type mixedReplica struct {
	name string
	srv  *harness.Server
	c    *client
}

func TestMixedVersion_RollingUpgrade_Postgres(t *testing.T) {
	p := startMixedPair(t, "KEYORIX_E2E_MIXED_OLD_BIN", "KEYORIX_E2E_MIXED_FROM_TAG", defaultMixedVersionOldTag)
	oldBin, newBin, dsn := p.oldBin, p.newBin, p.dsn
	dirOld, dirNew, portNew, env, admin := p.dirOld, p.dirNew, p.portNew, p.env, p.admin
	oldSrv, newSrv, old, nw, pg := p.oldSrv, p.newSrv, p.old, p.nw, p.pg
	proj, envID, s1 := p.proj, p.envID, p.s1
	secretOf := p.secretOf

	// From here on N-1 writes audit rows without hash_version after N's
	// version 3 rows, and the database refuses each one (#6027): N-1 fails
	// closed where it waits for the row (a value read: 500 in v0.96.x) and, in
	// v0.96.x, loses the event of a change it audits after committing (its
	// log: "SECURITY: failed to persist audit event"). No such row is ever
	// stored; checked at each step. TestMixedVersion_V097RefusesAuditedChanges_Postgres
	// covers v0.97.0, which audits in the change's transaction instead.

	// 2b. N added columns to existing tables (secret_nodes.suspend_clear_synced_copies
	// since v0.96.1). The N-1 replica's pooled connections hold pgx-cached prepared
	// statements for GORM's SELECT * over those tables, and PostgreSQL refuses each
	// one once ("cached plan must not change result type", SQLSTATE 0A000); pgx then
	// drops it from that connection's cache. Measure that window: it must close.
	probeSchemaChangeWindow(t, old, s1, proj, envID, true)
	expectNoUnversionedAuditRow(t, pg)

	// 3. Reads and writes across versions.
	expectValue(t, nw, s1, "v1-old")
	s2 := secretOf(nw, "written-by-new", "v1-new")
	expectValueReadRefused(t, old, s2, "v1-new")
	nw.c.callExpect("PUT", "PUT /api/v1/secrets/{id}", fmt.Sprintf("/api/v1/secrets/%d", s1), map[string]string{"value": "v2-new"}, 200)
	expectValueReadRefused(t, old, s1, "v2-new")
	old.c.callExpect("PUT", "PUT /api/v1/secrets/{id}", fmt.Sprintf("/api/v1/secrets/%d", s2), map[string]string{"value": "v2-old"}, 200)
	expectValue(t, nw, s2, "v2-old")
	s3 := secretOf(old, "deleted-by-new", "gone")
	nw.c.callExpect("DELETE", "DELETE /api/v1/secrets/{id}", fmt.Sprintf("/api/v1/secrets/%d", s3), nil, 200, 204)
	old.c.callExpect("GET", "GET /api/v1/secrets/{id}", fmt.Sprintf("/api/v1/secrets/%d?include_value=true", s3), nil, 404)
	for _, r := range []*mixedReplica{old, nw} {
		r.c.callExpect("GET", "GET /api/v1/secrets", "/api/v1/secrets", nil, 200)
		r.c.callExpect("GET", "GET /api/v1/audit/logs", "/api/v1/audit/logs?limit=50", nil, 200)
	}

	// Concurrent writes through both replicas: the audit chain's append lock
	// and the secret write paths of two versions interleave.
	var wg sync.WaitGroup
	written := map[uint]string{}
	var mu sync.Mutex
	for _, r := range []*mixedReplica{old, nw} {
		wg.Go(func() {
			for i := range 15 {
				v := fmt.Sprintf("%s-concurrent-%d", r.name, i)
				id := secretOf(r, fmt.Sprintf("concurrent-%s-%d", strings.ReplaceAll(r.name, "-", ""), i), v)
				mu.Lock()
				written[id] = v
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	for id, v := range written {
		expectValue(t, nw, id, v)
	}
	expectNoUnversionedAuditRow(t, pg)
	// v0.96.x audits a create after committing it, so its creates landed
	// without their secret.created rows: the gap an unreplaced old replica
	// leaves (docs/upgrading.d/audit-hash-version-3.md).
	var unaudited int
	if err := pg.QueryRow(`SELECT count(*) FROM secret_nodes s WHERE s.name LIKE 'concurrent-N1-%'
AND NOT EXISTS (SELECT 1 FROM audit_events e WHERE e.event_type = 'secret.created' AND e.secret_node_id = s.id)`).Scan(&unaudited); err != nil {
		t.Fatal(err)
	}
	t.Logf("N-1 creates committed without their audit row: %d of 15", unaudited)

	// 3b. #3362: N suspends with clear_synced_copies, the still-running N-1
	// replica (which knows nothing of the marker) resumes and then plainly
	// suspends. N's refusal must not tell the operator to clear the copies.
	sp := fmt.Sprintf("/api/v1/secrets/%d", s2)
	nw.c.callExpect("POST", "POST /api/v1/secrets/{id}/suspend", sp+"/suspend", map[string]any{"reason": "compromise", "clear_synced_copies": true}, 200)
	if raw := rawBody(t, nw.c, "GET /api/v1/secrets/{id}", sp+"?include_value=true"); !strings.Contains(string(raw), "clear_synced_copies") {
		t.Fatalf("fixture: N's suspend with clear_synced_copies is not reported: %s", raw)
	}
	old.c.callExpect("POST", "POST /api/v1/secrets/{id}/resume", sp+"/resume", nil, 200)
	old.c.callExpect("POST", "POST /api/v1/secrets/{id}/suspend", sp+"/suspend", map[string]any{"reason": "plain"}, 200)
	if raw := rawBody(t, nw.c, "GET /api/v1/secrets/{id}", sp+"?include_value=true"); strings.Contains(string(raw), "clear_synced_copies") {
		t.Fatalf("#3362: a plain suspend by the N-1 replica after its resume still tells clients to clear synced copies: %s", raw)
	}
	nw.c.callExpect("POST", "POST /api/v1/secrets/{id}/resume", sp+"/resume", nil, 200)

	// 4. Once N has migrated, an N-1 binary can no longer START (schema epoch
	// floor, 3 since #3359 and #3362, 15 since #5962): a crash-looping or
	// evicted N-1 pod is refused rather than rejoining. The N-1 replica that
	// was already running keeps serving until the rollout replaces it. The
	// floor's number is HEAD's, not this test's; any floor refusal passes.
	dirOld2 := t.TempDir()
	copyMixedDir(t, dirOld, dirOld2)
	harness.RewritePort(t, dirOld2, harness.FreeTCPPort(t))
	if out, err := runMixedServerUntilExit(oldBin, dirOld2, env(dirOld2), 60*time.Second); err == nil || !strings.Contains(out, "minimum compatible schema epoch of ") {
		t.Fatalf("an N-1 binary started against the database N migrated (want the ADR-101 floor refusal): err=%v\n%s", err, out)
	}
	expectValueReadRefused(t, old, s1, "v2-new")
	s4 := secretOf(old, "written-by-running-old", "v1-old-running")
	expectValue(t, nw, s4, "v1-old-running")

	// 5. The audit chain the two versions wrote verifies with N's verifier.
	// N-1's verifier predates hash version 3 and reports those rows BROKEN
	// (the upgrade note says to upgrade the verifier with the server), so its
	// verdict is only logged.
	expectNoUnversionedAuditRow(t, pg)
	verifyMixedAudit(t, newBin, dirNew, env(dirNew), dsn)
	if out, err := harness.RunAdminCmd(oldBin, dirOld, env(dirOld), "verify-audit", "--json", "--pg-dsn", dsn); err == nil && strings.Contains(out, `"verdict": "VALID"`) {
		t.Logf("N-1 verify-audit over version 3 rows: VALID")
	} else {
		t.Logf("N-1 verify-audit over version 3 rows (an older verifier, expected to fail): %v", err)
	}

	// 5b. #3359: N purges old audit events, writing a retention anchor (v2 or later with
	// the purged count); then the still-running N-1 replica runs a purge. Its
	// v1 anchor would drop the count for good, so the database refuses it and
	// its whole purge rolls back: nothing deleted, the anchor keeps N's
	// layout. (The rows are backdated in SQL, which breaks them, so from here
	// N's verify reports only that break, kept by the anchor: step 5 above is
	// the VALID check.)
	backdate := func(n int) {
		t.Helper()
		if _, err := pg.Exec(`UPDATE audit_events SET event_time = now() - interval '30 days'
WHERE id IN (SELECT id FROM audit_events WHERE event_time > now() - interval '1 day' ORDER BY id LIMIT $1)`, n); err != nil {
			t.Fatal(err)
		}
	}
	anchorLayout := func() string {
		t.Helper()
		var v string
		if err := pg.QueryRow("SELECT value FROM system_metadata WHERE key = 'audit_retention_anchor'").Scan(&v); err != nil {
			t.Fatalf("read retention anchor: %v", err)
		}
		return strings.SplitN(v, "\x1f", 2)[0]
	}
	purge := map[string]any{"retention_days": 7}
	backdate(5)
	nw.c.callExpect("POST", "POST /api/v1/admin/jobs/purge-audit-logs", "/api/v1/admin/jobs/purge-audit-logs", purge, 200)
	// N's layout is v2 or later (v4 since the anchor also carries more); only
	// v1, the one without the count, is wrong.
	nLayout := anchorLayout()
	if nLayout == "v1" {
		t.Fatalf("N's purge wrote a v1 anchor, which has no purged count")
	}
	expectAPIAuditFixtureBreakOnly(t, nw)
	backdate(5)
	resp := old.c.doRaw("POST", "POST /api/v1/admin/jobs/purge-audit-logs", "/api/v1/admin/jobs/purge-audit-logs", []byte(`{"retention_days":7}`), old.c.token)
	_ = resp.Body.Close()
	if resp.StatusCode < 400 {
		t.Fatalf("#3359: the N-1 replica's purge succeeded (%d) over a %s retention anchor", resp.StatusCode, nLayout)
	}
	if l := anchorLayout(); l != nLayout {
		t.Fatalf("#3359: the N-1 replica's purge replaced the %s anchor with %q, dropping the purged count", nLayout, l)
	}
	var stillOld int
	if err := pg.QueryRow("SELECT count(*) FROM audit_events WHERE event_time < now() - interval '7 days'").Scan(&stillOld); err != nil || stillOld != 5 {
		t.Fatalf("the refused N-1 purge must roll back its delete: %d backdated rows left (err %v), want 5", stillOld, err)
	}
	// The rows the refused purge left behind are backdated (a hashed field), so
	// purge them with N, which keeps the cumulative count in the v2 anchor.
	nw.c.callExpect("POST", "POST /api/v1/admin/jobs/purge-audit-logs", "/api/v1/admin/jobs/purge-audit-logs", purge, 200)
	expectAPIAuditFixtureBreakOnly(t, nw)
	// A checkpoint is refused over a chain that does not verify; the only
	// break allowed here is the fixture's.
	if ck := nw.c.callExpect("POST", "POST /api/v1/audit/checkpoint", "/api/v1/audit/checkpoint", nil, 200, 201, 409); ck.StatusCode == 409 {
		if body := string(ck.Body); !strings.Contains(body, mixedFixturePurgeBreak) {
			t.Fatalf("checkpoint refused for something other than the fixture's purged break: %s", body)
		}
	}
	if out, err := harness.RunAdminCmd(oldBin, dirOld, env(dirOld), "verify-audit", "--json", "--pg-dsn", dsn); err == nil && strings.Contains(out, `"verdict": "VALID"`) {
		t.Logf("N-1 verify-audit after N's anchor: VALID")
	} else {
		t.Logf("N-1 verify-audit after N's anchor (expected false alarm until the rollout completes, docs/SELF_HOSTING.md): %v", err)
	}

	// 6. Rotation. Refused while any replica runs (either version holds the
	// shared presence lock); run by N once the rollout is complete (the N-1
	// replica stopped), then N reads every value back under the new DEK.
	if out, err := harness.RunAdminCmd(newBin, dirNew, env(dirNew), "encryption", "rotate", "--confirm", "--config", "./keyorix.yaml"); err == nil {
		t.Fatalf("rotation ran while two replicas were live:\n%s", out)
	}
	oldSrv.Close()
	if out, err := harness.RunAdminCmd(newBin, dirNew, env(dirNew), "encryption", "rotate", "--confirm", "--config", "./keyorix.yaml"); err == nil {
		t.Fatalf("rotation ran while the N replica was live:\n%s", out)
	}
	newSrv.Close()
	admin(newBin, dirNew, "encryption", "rotate", "--confirm", "--config", "./keyorix.yaml")
	newSrv = startMixedServer(t, newBin, dirNew, env(dirNew), portNew, "new-after-rotation")
	nw = &mixedReplica{name: "N", srv: newSrv, c: newClient(t, newSrv.BaseURL)}
	nw.c.login("mixedadmin", mixedAdminPassword)
	written[s1], written[s4] = "v2-new", "v1-old-running"
	for id, v := range written {
		expectValue(t, nw, id, v)
	}
	expectAPIAuditFixtureBreakOnly(t, nw)
}

// defaultMixedRefuseOldTag is the N-1 release of the refusal leg: the first
// release that writes a secret change's and a grant's audit row inside the
// change's own transaction (AUDIT-MUTATION-TX-1, AUDIT-TX-2), so a refused
// row rolls the change back instead of losing its event (#6027).
const defaultMixedRefuseOldTag = "v0.97.0"

// TestMixedVersion_V097RefusesAuditedChanges_Postgres (AUDIT-TEST-TAILS-1 item
// 4): the rolling upgrade's middle state with v0.97.0 as N-1. Once N has
// migrated, the database refuses every audit row N-1 writes (no hash_version
// after N's version 3 rows, #6027), and v0.97.0 fails each audited change
// closed with nothing stored: a grant-shaped change (project and environment
// create) with 503 audit_unavailable and a Retry-After, a secret create,
// update or delete with a 5xx (v0.97.0 answers 500 there; its rollback is
// what is asserted), a value read with a 5xx without the value (500). N, its
// secret rows refused the same way for a moment (refuseSecretAuditRows),
// answers each of those secret changes with exactly 503 audit_unavailable and
// a Retry-After, nothing stored. N keeps working, no unversioned row is ever
// stored, and N's verifier (offline and the server's full verification)
// reports the chain VALID. The N-1 binary is
// KEYORIX_E2E_MIXED_REFUSE_OLD_BIN when set, otherwise the release asset for
// KEYORIX_E2E_MIXED_REFUSE_FROM_TAG (default defaultMixedRefuseOldTag).
func TestMixedVersion_V097RefusesAuditedChanges_Postgres(t *testing.T) {
	p := startMixedPair(t, "KEYORIX_E2E_MIXED_REFUSE_OLD_BIN", "KEYORIX_E2E_MIXED_REFUSE_FROM_TAG", defaultMixedRefuseOldTag)
	old, nw, pg := p.old, p.nw, p.pg

	// Reads and lists only: every audited create from N-1 is refused now, so
	// a create could never join the 40 successes in a row.
	probeSchemaChangeWindow(t, old, p.s1, p.proj, p.envID, false)
	expectNoUnversionedAuditRow(t, pg)

	count := func(query string, args ...any) int {
		t.Helper()
		var n int
		if err := pg.QueryRow(query, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	// Grant-shaped changes: 503 audit_unavailable with a Retry-After, and the
	// transaction rolled back.
	status, hdr, body := mixedRequest(t, old, "POST", "POST /api/v1/projects", "/api/v1/projects", map[string]string{"name": "refused-project"})
	expectAuditUnavailable(t, old, "project create", status, hdr, body)
	if n := count("SELECT count(*) FROM projects WHERE name = $1", "refused-project"); n != 0 {
		t.Fatalf("the refused project create was stored (%d rows)", n)
	}
	status, hdr, body = mixedRequest(t, old, "POST", "POST /api/v1/projects/{id}/environments",
		fmt.Sprintf("/api/v1/projects/%d/environments", p.proj), map[string]string{"name": "refused-env"})
	expectAuditUnavailable(t, old, "environment create", status, hdr, body)
	if n := count("SELECT count(*) FROM environments WHERE name = $1", "refused-env"); n != 0 {
		t.Fatalf("the refused environment create was stored (%d rows)", n)
	}

	// Secret changes: refused, nothing changed.
	status, _, body = mixedRequest(t, old, "POST", "POST /api/v1/secrets", "/api/v1/secrets", map[string]any{
		"name": "refused-create", "value": "never", "project_id": p.proj, "environment_id": p.envID, "type": "generic",
	})
	expectChangeRefused(t, old, "secret create", status, body)
	if n := count("SELECT count(*) FROM secret_nodes WHERE name = $1", "refused-create"); n != 0 {
		t.Fatalf("the refused secret create was stored (%d rows)", n)
	}
	sp := fmt.Sprintf("/api/v1/secrets/%d", p.s1)
	status, _, body = mixedRequest(t, old, "PUT", "PUT /api/v1/secrets/{id}", sp, map[string]string{"value": "v2-refused"})
	expectChangeRefused(t, old, "secret update", status, body)
	expectValue(t, nw, p.s1, "v1-old")
	status, _, body = mixedRequest(t, old, "DELETE", "DELETE /api/v1/secrets/{id}", sp, nil)
	expectChangeRefused(t, old, "secret delete", status, body)
	expectValue(t, nw, p.s1, "v1-old")
	expectValueReadRefused(t, old, p.s1, "v1-old")
	expectNoUnversionedAuditRow(t, pg)

	// N answers the same refusal of a secret change's row exactly: 503
	// audit_unavailable with a Retry-After (ErrSecretMutationAuditUnavailable
	// wraps ErrMutationAuditUnavailable), nothing changed. Only N-1 (v0.97.0)
	// answers a bare 5xx above.
	restore := refuseSecretAuditRows(t, pg)
	status, hdr, body = mixedRequest(t, nw, "POST", "POST /api/v1/secrets", "/api/v1/secrets", map[string]any{
		"name": "refused-create-new", "value": "never", "project_id": p.proj, "environment_id": p.envID, "type": "generic",
	})
	expectAuditUnavailable(t, nw, "secret create", status, hdr, body)
	if n := count("SELECT count(*) FROM secret_nodes WHERE name = $1", "refused-create-new"); n != 0 {
		t.Fatalf("N's refused secret create was stored (%d rows)", n)
	}
	status, hdr, body = mixedRequest(t, nw, "PUT", "PUT /api/v1/secrets/{id}", sp, map[string]string{"value": "v2-refused-new"})
	expectAuditUnavailable(t, nw, "secret update", status, hdr, body)
	status, hdr, body = mixedRequest(t, nw, "DELETE", "DELETE /api/v1/secrets/{id}", sp, nil)
	expectAuditUnavailable(t, nw, "secret delete", status, hdr, body)
	restore()
	expectValue(t, nw, p.s1, "v1-old")
	expectNoUnversionedAuditRow(t, pg)

	// N is unaffected: its changes commit with their rows, and the chain both
	// versions wrote verifies.
	s2 := p.secretOf(nw, "written-by-new-after-refusals", "v1-new")
	expectValue(t, nw, s2, "v1-new")
	nw.c.callExpect("PUT", "PUT /api/v1/secrets/{id}", sp, map[string]string{"value": "v2-new"}, 200)
	expectValue(t, nw, p.s1, "v2-new")
	expectNoUnversionedAuditRow(t, pg)
	verifyMixedAudit(t, p.newBin, p.dirNew, p.env(p.dirNew), p.dsn)
	expectAPIAudit(t, nw, func(status, _ string) bool { return status == "valid" })
}

// mixedPair is the rolling upgrade's middle state: N-1 provisioned the install
// on its own PostgreSQL database, created a project, an environment and secret
// s1 ("v1-old"), and is still running; N runs beside it on the same database
// (it migrated on open) with its own copy of the key set. Both are logged in
// as the bootstrap admin.
type mixedPair struct {
	oldBin, newBin, dsn     string
	dirOld, dirNew, portNew string
	env                     func(dir string) []string
	admin                   func(bin, dir string, args ...string) string
	oldSrv, newSrv          *harness.Server
	old, nw                 *mixedReplica
	pg                      *sql.DB
	proj, envID, s1         uint
	secretOf                func(r *mixedReplica, name, value string) uint
}

// startMixedPair builds the mixedPair. The N-1 binary is the file binEnv names
// when set, otherwise the release asset for the tag tagEnv names (default
// defaultTag). Skips without KEYORIX_TEST_PG_DSN (keyword/value form).
func startMixedPair(t *testing.T, binEnv, tagEnv, defaultTag string) *mixedPair {
	t.Helper()
	dsn := os.Getenv("KEYORIX_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("KEYORIX_TEST_PG_DSN not set -- the mixed-version test needs one PostgreSQL database shared by two binaries")
	}
	oldBin := os.Getenv(binEnv)
	if oldBin == "" {
		tag := os.Getenv(tagEnv)
		if tag == "" {
			tag = defaultTag
		}
		oldBin = downloadReleaseBinary(t, tag)
	}
	newBin, _ := harness.BuildBinaries(t)
	dsn = mixedIsolatedDatabase(t, dsn)

	dbPassword := parseLibpqDSN(dsn)["password"]
	storageBlock := fmt.Sprintf("storage:\n  type: postgres\n  database:\n%s\n  encryption:\n    enabled: true\n    dek_path: keys/dek.key\n    salt_path: keys/kek.salt\n", pgDatabaseYAML(dsn))

	p := &mixedPair{oldBin: oldBin, newBin: newBin, dsn: dsn, dirOld: t.TempDir(), dirNew: t.TempDir()}
	p.env = func(dir string) []string {
		return append(harness.BaseServerEnv(dir),
			"KEYORIX_MASTER_PASSWORD=e2e-mixed-version-master-password",
			"KEYORIX_DB_PASSWORD="+dbPassword)
	}
	p.admin = func(bin, dir string, args ...string) string {
		t.Helper()
		out, err := harness.RunAdminCmd(bin, dir, p.env(dir), args...)
		if err != nil {
			t.Fatalf("%s admin %v: %v\n%s", filepath.Base(bin), args, err, out)
		}
		return out
	}

	// 1. The N-1 release provisions the install, exactly as a deployment that
	// existed before the upgrade.
	p.admin(oldBin, p.dirOld, "init", "--dev", "--config", "./keyorix.yaml")
	rewriteMixedConfig(t, p.dirOld, storageBlock)
	p.admin(oldBin, p.dirOld, "encryption", "init", "--config", "./keyorix.yaml")
	p.admin(oldBin, p.dirOld, "migrate", "--config", "./keyorix.yaml")
	portOld := harness.FreeTCPPort(t)
	harness.RewritePort(t, p.dirOld, portOld)
	const bootstrapToken = "e2e-mixed-version-bootstrap-token-0123456789"
	p.oldSrv = harness.BootAndBootstrap(t, oldBin, p.dirOld, p.env(p.dirOld), "./keyorix.yaml", portOld, bootstrapToken,
		"mixedadmin", "mixedadmin@example.invalid", mixedAdminPassword)
	t.Cleanup(p.oldSrv.Close)
	dumpLogOnFailure(t, p.oldSrv)
	p.old = &mixedReplica{name: "N-1", srv: p.oldSrv, c: newClient(t, p.oldSrv.BaseURL)}
	p.old.c.login("mixedadmin", mixedAdminPassword)

	p.proj = createID(t, p.old.c, "POST /api/v1/projects", "/api/v1/projects", map[string]string{"name": "mixed-version"})
	p.envID = createID(t, p.old.c, "POST /api/v1/projects/{id}/environments", fmt.Sprintf("/api/v1/projects/%d/environments", p.proj), map[string]string{"name": "mixed-main"})
	p.secretOf = func(r *mixedReplica, name, value string) uint {
		return createID(t, r.c, "POST /api/v1/secrets", "/api/v1/secrets", map[string]any{
			"name": name, "value": value, "project_id": p.proj, "environment_id": p.envID, "type": "generic",
		})
	}
	p.s1 = p.secretOf(p.old, "written-by-old-before-upgrade", "v1-old")

	// 2. The N replica starts on the same database (it migrates on open) with
	// its own copy of the key set, while N-1 keeps running.
	copyMixedDir(t, p.dirOld, p.dirNew)
	dropMixedKeys(t, p.dirNew, mixedRemovedKeys...)
	p.portNew = harness.FreeTCPPort(t)
	harness.RewritePort(t, p.dirNew, p.portNew)
	p.newSrv = startMixedServer(t, newBin, p.dirNew, p.env(p.dirNew), p.portNew, "new")
	p.nw = &mixedReplica{name: "N", srv: p.newSrv, c: newClient(t, p.newSrv.BaseURL)}
	p.nw.c.login("mixedadmin", mixedAdminPassword)
	pg, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	p.pg = pg
	return p
}

// mixedRequest sends body (JSON, or none when nil) as r and returns the status,
// headers and response body.
func mixedRequest(t *testing.T, r *mixedReplica, method, routeKey, path string, body any) (int, http.Header, string) {
	t.Helper()
	var raw []byte
	if body != nil {
		var err error
		if raw, err = json.Marshal(body); err != nil {
			t.Fatal(err)
		}
	}
	resp := r.c.doRaw(method, routeKey, path, raw, r.c.token)
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode, resp.Header, string(b)
}

// expectAuditUnavailable: what r answered to a grant-shaped change whose audit
// row the database refused must be 503 with code audit_unavailable and a
// Retry-After (the change rolled back; a retry once the audit log takes rows
// again is the client's answer).
func expectAuditUnavailable(t *testing.T, r *mixedReplica, what string, status int, hdr http.Header, body string) {
	t.Helper()
	if status != http.StatusServiceUnavailable || !strings.Contains(body, `"audit_unavailable"`) || hdr.Get("Retry-After") == "" {
		r.srv.DumpLogAndFatal("%s replica %s after N migrated: %d Retry-After=%q %s; want 503 audit_unavailable with a Retry-After (#6027: its audit row is refused)",
			r.name, what, status, hdr.Get("Retry-After"), body)
	}
	t.Logf("%s replica %s after N migrated: %d %s", r.name, what, status, strings.TrimSpace(body))
}

// expectChangeRefused: r's secret change after N migrated must fail with a 5xx;
// the caller checks that nothing changed. Lenient for the N-1 release only
// (v0.97.0 answers 500 there); N's answer is pinned to 503 by
// expectAuditUnavailable.
func expectChangeRefused(t *testing.T, r *mixedReplica, what string, status int, body string) {
	t.Helper()
	if status < 500 {
		r.srv.DumpLogAndFatal("%s replica %s after N migrated: %d %s; want a 5xx (#6027: its audit row is refused)", r.name, what, status, body)
	}
	t.Logf("%s replica %s after N migrated: %d %s", r.name, what, status, strings.TrimSpace(body))
}

// refuseSecretAuditRows makes the database refuse every secret.* audit row, from
// either replica, the way it refuses N-1's unversioned rows (a BEFORE INSERT
// trigger, #6027), and returns the function that lifts the refusal (also run at
// cleanup). Other rows (logins, checkpoints) still commit.
func refuseSecretAuditRows(t *testing.T, pg *sql.DB) (restore func()) {
	t.Helper()
	exec := func(q string) {
		t.Helper()
		if _, err := pg.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	exec(`CREATE FUNCTION e2e_refuse_secret_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'e2e: secret audit row refused'; END $$`)
	exec(`CREATE TRIGGER e2e_refuse_secret_audit BEFORE INSERT ON audit_events FOR EACH ROW WHEN (NEW.event_type LIKE 'secret.%') EXECUTE FUNCTION e2e_refuse_secret_audit()`)
	var once sync.Once
	restore = func() {
		once.Do(func() {
			exec(`DROP TRIGGER e2e_refuse_secret_audit ON audit_events`)
			exec(`DROP FUNCTION e2e_refuse_secret_audit()`)
		})
	}
	t.Cleanup(restore)
	return restore
}

// mixedFixturePurgeBreak is what verification reports once a purge removed the
// rows 5b backdated in SQL: event_time is hashed, so the backdate is a break,
// and since the v4 retention anchor (ADR-134) a purge keeps a break it
// removes instead of erasing it.
const mixedFixturePurgeBreak = "a retention purge removed rows of a broken audit chain"

// expectAPIAuditFixtureBreakOnly runs a full audit-chain verification on r
// (GET /api/v1/audit/verify?full=true, then its job) after 5b's purges: the
// chain is valid, or broken only by the rows the fixture backdated and N
// purged. The server holds the checkpoint key, so a purged prefix is
// authenticated; the offline verifier without --checkpoint-key-file reports
// it indeterminate.
func expectAPIAuditFixtureBreakOnly(t *testing.T, r *mixedReplica) {
	t.Helper()
	expectAPIAudit(t, r, func(status, reason string) bool {
		return status == "valid" || status == "broken" && strings.HasPrefix(reason, mixedFixturePurgeBreak)
	})
}

func expectAPIAudit(t *testing.T, r *mixedReplica, accept func(status, reason string) bool) {
	t.Helper()
	c := r.c
	type result struct {
		Status string `json:"status"`
		Reason string `json:"reason"`
	}
	full := c.callExpect("GET", "GET /api/v1/audit/verify", "/api/v1/audit/verify?full=true", nil, 202, 200)
	if full.StatusCode == 200 {
		var rep result
		c.unmarshalData(full, &rep, "audit verify")
		if !accept(rep.Status, rep.Reason) {
			r.srv.DumpLogAndFatal("%s replica: audit chain %s: %s", r.name, rep.Status, rep.Reason)
		}
		return
	}
	var job struct {
		JobID  string  `json:"job_id"`
		State  string  `json:"state"`
		Result *result `json:"result"`
	}
	c.unmarshalData(full, &job, "start full audit verification")
	id := job.JobID
	for deadline := time.Now().Add(60 * time.Second); ; {
		env := c.callExpect("GET", "GET /api/v1/audit/verify/jobs/{id}", "/api/v1/audit/verify/jobs/"+id, nil, 200)
		c.unmarshalData(env, &job, "audit verification job")
		if job.State != "running" || time.Now().After(deadline) {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if job.State != "succeeded" || job.Result == nil || !accept(job.Result.Status, job.Result.Reason) {
		r.srv.DumpLogAndFatal("%s replica: full audit verification job %s: state=%q result=%+v", r.name, id, job.State, job.Result)
	}
}

// rawBody GETs path and returns the response body as sent.
func rawBody(t *testing.T, c *client, routeKey, path string) []byte {
	t.Helper()
	resp := c.doRaw("GET", routeKey, path, nil, c.token)
	defer resp.Body.Close() //nolint:errcheck
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// runMixedServerUntilExit starts bin as a server in dir and returns its output
// once it exits, or an error-free result if it is still running after wait
// (then it is killed: it started, which the caller treats as the failure).
func runMixedServerUntilExit(bin, dir string, env []string, wait time.Duration) (string, error) {
	cmd := exec.Command(bin) // #nosec G204 -- the harness's own binary // nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command -- runs the keyorix binary this e2e test built or was given, no external input
	cmd.Dir = dir
	cmd.Env = append(append([]string{}, env...), "KEYORIX_CONFIG_PATH=./keyorix.yaml")
	var out strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		return "", err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		return out.String(), err
	case <-time.After(wait):
		_ = cmd.Process.Kill()
		<-done
		return out.String(), nil
	}
}

// startMixedServer starts bin in dir (already bootstrapped) and waits for /health.
func startMixedServer(t *testing.T, bin, dir string, env []string, port, label string) *harness.Server {
	t.Helper()
	serverEnv := append(append([]string{}, env...), "KEYORIX_CONFIG_PATH=./keyorix.yaml")
	s := &harness.Server{
		T: t, Dir: dir, ConfigPath: "./keyorix.yaml", BaseURL: "http://127.0.0.1:" + port,
		Binary: bin, Env: env, LogPath: filepath.Join(dir, "e2e-mixed-"+label+".log"),
		Backend: harness.DBBackend{Name: "postgres-mixed-" + label},
	}
	harness.StartBackgroundProcess(t, s, serverEnv)
	t.Cleanup(s.Close)
	dumpLogOnFailure(t, s)
	harness.WaitHealthy(t, s)
	return s
}

// dumpLogOnFailure logs the tail of s's log when the test has failed (the
// client's 5xx check fails the test without the server's side of the story).
func dumpLogOnFailure(t *testing.T, s *harness.Server) {
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		b, _ := os.ReadFile(s.LogPath) // #nosec G304 -- test temp dir
		if len(b) > 8000 {
			b = b[len(b)-8000:]
		}
		t.Logf("--- %s log tail ---\n%s", s.LogPath, b)
	})
}

func createID(t *testing.T, c *client, routeKey, path string, body any) uint {
	t.Helper()
	env := c.callExpect("POST", routeKey, path, body, 200, 201)
	var out idOnly
	c.unmarshalData(env, &out, routeKey)
	if out.ID == 0 {
		t.Fatalf("%s: no id in response: %s", routeKey, env.Raw)
	}
	return out.ID
}

func expectValue(t *testing.T, r *mixedReplica, id uint, want string) {
	t.Helper()
	env := r.c.callExpect("GET", "GET /api/v1/secrets/{id}", fmt.Sprintf("/api/v1/secrets/%d?include_value=true", id), nil, 200)
	var got struct {
		Value string `json:"value"`
	}
	r.c.unmarshalData(env, &got, "get secret value")
	if got.Value != want {
		r.srv.DumpLogAndFatal("%s replica: secret %d = %q, want %q", r.name, id, got.Value, want)
	}
}

func verifyMixedAudit(t *testing.T, bin, dir string, env []string, dsn string) {
	t.Helper()
	out, err := harness.RunAdminCmd(bin, dir, env, "verify-audit", "--json", "--pg-dsn", dsn)
	if err != nil || !strings.Contains(out, `"verdict": "VALID"`) {
		t.Fatalf("%s admin verify-audit over the mixed-version chain: %v\n%s", filepath.Base(bin), err, out)
	}
	t.Logf("%s verify-audit: %s", filepath.Base(bin), strings.TrimSpace(out))
}

// expectValueReadRefused: r is the N-1 replica after N migrated, so its value
// read's audit row lacks hash_version and the database refuses it (#6027). The
// read fails closed, a 5xx without the value (v0.96.3 and v0.97.0 both answer
// 500 "Failed to record audit trail").
func expectValueReadRefused(t *testing.T, r *mixedReplica, id uint, value string) {
	t.Helper()
	resp := r.c.doRaw("GET", "GET /api/v1/secrets/{id}", fmt.Sprintf("/api/v1/secrets/%d?include_value=true", id), nil, r.c.token)
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode < 500 || strings.Contains(string(body), value) {
		t.Fatalf("%s replica read secret %d after N migrated: %d %s; want a 5xx without the value (#6027: its audit row is refused)", r.name, id, resp.StatusCode, body)
	}
	t.Logf("%s replica value read after N migrated: %d %s", r.name, resp.StatusCode, strings.TrimSpace(string(body)))
}

// expectNoUnversionedAuditRow fails when audit_events holds a row without
// hash_version after a versioned one: the chain break #6027 refuses.
func expectNoUnversionedAuditRow(t *testing.T, pg *sql.DB) {
	t.Helper()
	var n int
	if err := pg.QueryRow(`SELECT count(*) FROM audit_events a WHERE a.hash_version IS NULL
AND EXISTS (SELECT 1 FROM audit_events b WHERE b.id < a.id AND b.hash_version IS NOT NULL)`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("#6027: %d audit rows without hash_version after a versioned row (an N-1 replica's appends were stored)", n)
	}
}

// rewriteMixedConfig swaps admin init's SQLite storage block for PostgreSQL and
// turns require_mfa off (the driver logs in with a password only), the same
// rewrites harness.StartServer applies.
func rewriteMixedConfig(t *testing.T, dir, storageBlock string) {
	t.Helper()
	path := filepath.Join(dir, "keyorix.yaml")
	raw, err := os.ReadFile(path) // #nosec G304 -- test temp dir
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Replace(string(raw), "\n  require_mfa: true\n", "\n  require_mfa: false\n", 1)
	start := strings.Index(text, "storage:")
	end := strings.Index(text[start:], "\nsecrets:")
	if start < 0 || end < 0 {
		t.Fatalf("generated config layout changed:\n%s", text)
	}
	text = text[:start] + storageBlock + text[start+end+1:]
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil { // #nosec G703 -- test temp dir
		t.Fatal(err)
	}
}

// copyMixedDir copies the config and key set of one replica's directory to
// another (the second pod of the same deployment).
func copyMixedDir(t *testing.T, from, to string) {
	t.Helper()
	copyMixedFile(t, filepath.Join(from, "keyorix.yaml"), filepath.Join(to, "keyorix.yaml"))
	copyMixedKeys(t, from, to)
}

// mixedRemovedKeys are keys N-1's admin init writes that N refuses to start
// with (internal/config/insecure_settings_aliases.go, removed in 0.98.0). An
// operator upgrading drops them from the config; the N pod gets the edited one.
var mixedRemovedKeys = []string{"secrets.chunking", "secrets.limits.max_secrets_per_user", "server.http.keepalive"}

// dropMixedKeys removes each dotted key, with any block nested under it, from
// dir's keyorix.yaml. The file is admin init's: two-space indentation, one key
// per line.
func dropMixedKeys(t *testing.T, dir string, keys ...string) {
	t.Helper()
	path := filepath.Join(dir, "keyorix.yaml")
	raw, err := os.ReadFile(path) // #nosec G304 -- test temp dir
	if err != nil {
		t.Fatal(err)
	}
	drop := map[string]bool{}
	for _, k := range keys {
		drop[k] = true
	}
	var out, stack []string
	skipBelow := -1 // indentation of a dropped key; deeper lines go with it
	for line := range strings.SplitSeq(string(raw), "\n") {
		trimmed := strings.TrimLeft(line, " ")
		indent := len(line) - len(trimmed)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			if skipBelow < 0 {
				out = append(out, line)
			}
			continue
		}
		if skipBelow >= 0 && indent > skipBelow {
			continue
		}
		skipBelow = -1
		key, _, ok := strings.Cut(trimmed, ":")
		if !ok || strings.HasPrefix(trimmed, "- ") {
			out = append(out, line)
			continue
		}
		stack = append(stack[:min(indent/2, len(stack))], key)
		if drop[strings.Join(stack, ".")] {
			skipBelow = indent
			continue
		}
		out = append(out, line)
	}
	if err := os.WriteFile(path, []byte(strings.Join(out, "\n")), 0o600); err != nil { // #nosec G703 -- test temp dir
		t.Fatal(err)
	}
}

func copyMixedKeys(t *testing.T, from, to string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(to, "keys"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"dek.key", "kek.salt"} {
		copyMixedFile(t, filepath.Join(from, "keys", name), filepath.Join(to, "keys", name))
	}
}

func copyMixedFile(t *testing.T, from, to string) {
	t.Helper()
	b, err := os.ReadFile(from) // #nosec G304 -- test temp dir
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(to, b, 0o600); err != nil { // #nosec G703 -- test temp dir
		t.Fatal(err)
	}
}

// mixedIsolatedDatabase creates a fresh database next to base's and returns
// base with dbname replaced; the database is dropped when the test ends.
func mixedIsolatedDatabase(t *testing.T, base string) string {
	t.Helper()
	name := fmt.Sprintf("e2e_mixed_version_%d_%d", os.Getpid(), time.Now().UnixNano()%1_000_000)
	db, err := sql.Open("pgx", base)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("CREATE DATABASE " + name); err != nil {
		_ = db.Close()
		t.Fatalf("create test database: %v", err)
	}
	t.Cleanup(func() {
		_, _ = db.Exec("DROP DATABASE IF EXISTS " + name + " WITH (FORCE)")
		_ = db.Close()
	})
	fields := strings.Fields(base)
	for i, f := range fields {
		if strings.HasPrefix(f, "dbname=") {
			fields[i] = "dbname=" + name
			return strings.Join(fields, " ")
		}
	}
	return base + " dbname=" + name
}

// probeSchemaChangeWindow sends reads, lists and (with creates) creates through
// r until 40 in a row succeed, logging how many returned 5xx before that. It
// fails the test if the replica has not recovered after 600 requests.
func probeSchemaChangeWindow(t *testing.T, r *mixedReplica, secretID, proj, envID uint, creates bool) {
	t.Helper()
	kinds := 2
	if creates {
		kinds = 3
	}
	failures, streak := 0, 0
	for i := range 600 {
		var method, routeKey, path string
		var body []byte
		switch i % kinds {
		case 0:
			// Metadata only: a value read waits on its audit row, which
			// the database refuses from N-1 (#6027), not a plan-cache error.
			method, routeKey, path = "GET", "GET /api/v1/secrets/{id}", fmt.Sprintf("/api/v1/secrets/%d", secretID)
		case 1:
			method, routeKey, path = "GET", "GET /api/v1/secrets", "/api/v1/secrets"
		default:
			method, routeKey, path = "POST", "POST /api/v1/secrets", "/api/v1/secrets"
			body = []byte(fmt.Sprintf(`{"name":"schema-window-probe-%d","value":"p","project_id":%d,"environment_id":%d,"type":"generic"}`, i, proj, envID))
		}
		resp := r.c.doRaw(method, routeKey, path, body, r.c.token)
		_ = resp.Body.Close()
		if resp.StatusCode >= 500 {
			failures++
			streak = 0
			continue
		}
		streak++
		if streak == 40 {
			t.Logf("%s replica after the N migration: %d of %d requests returned 5xx before 40 in a row succeeded", r.name, failures, i+1)
			return
		}
	}
	r.srv.DumpLogAndFatal("%s replica still failing after 600 requests (%d 5xx): the schema-change window did not close", r.name, failures)
}
