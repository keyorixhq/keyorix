// Command powercut measures and crash-tests the SQLite backend's commit path
// with database.fdatasync on (the default) or off, at audit_durability strict
// (the default) or standard.
//
//	powercut bench  -db PATH [-fdatasync=false] [-n N] [-workers W]
//	powercut write  -db PATH -acks FILE [-fdatasync=false] [-n N] [-workers W] [STANDARD]
//	powercut verify -db PATH -acks FILE [-cutoff-ns UNIX_NS] [STANDARD]
//
//	STANDARD = -durability standard -event secret.read -sync-interval D [-slack S]
//
// bench times N audit-event commits (LogAuditEvent, the production audit path:
// hash chain, group commit, WAL, synchronous=FULL) and prints p50/p99/rps.
//
// write commits audit events whose Description is "pc-<i>" and, only after
// LogAuditEvent returned nil (the commit was acknowledged), appends "<i>" to
// the acks file and syncs it. PATH must live on the filesystem under test
// (the dm-flakey device); FILE must live on a different, healthy one, so the
// acknowledgement record survives the simulated power cut.
//
// verify opens the database after the device was remounted, runs
// PRAGMA integrity_check, checks the audit hash chain, and checks that every
// acknowledged index is present. It exits non-zero on any failure.
//
// At -durability standard (ADR-112 Amendments 7 and 8) write commits
// successful secret.read audits, which go to the synchronous=NORMAL read-audit
// connection and are made durable by the -wal sync task every -sync-interval;
// it needs -workers 1, so the acknowledgement order is the commit order, and it
// prints the task's state every second. verify then accepts exactly one kind
// of loss: a tail of acknowledged rows, each acknowledged no more than
// -sync-interval + -slack (default 100ms: the fsync and scheduling) before the
// cut. A missing row older than that, or a missing row followed by a present
// one (a gap), fails the run.
//
// scripts/powercut/run-dmflakey.sh drives these three around a dm-flakey device.
//
// What this does NOT show: durability on hardware with a volatile write cache
// that lies about flushes (dm-flakey drops writes after the flush barrier
// semantics are honoured, it does not model a lying disk), and nothing about
// filesystems other than the one the script was pointed at.
package main

import (
	"bufio"
	"cmp"
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/keyorixhq/keyorix/internal/config"
	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/storage/auditsync"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
	msqlite "modernc.org/sqlite"
)

func main() {
	if len(os.Args) < 2 {
		fatalf("usage: powercut bench|write|verify [flags]")
	}
	cmd, args := os.Args[1], os.Args[2:]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	db := fs.String("db", "", "SQLite database path")
	acks := fs.String("acks", "", "acknowledgement file (write, verify)")
	fdatasync := fs.Bool("fdatasync", config.DefaultFdatasync, "storage.database.fdatasync (default: the server default; -fdatasync=false commits with fsync)")
	n := fs.Int("n", 2000, "number of commits")
	workers := fs.Int("workers", 1, "concurrent committers")
	cutoff := fs.Int64("cutoff-ns", 0, "verify: only acks timestamped before this Unix ns are required (0 = all)")
	durability := fs.String("durability", "strict", "storage.database.audit_durability: strict or standard")
	eventType := fs.String("event", eventPowercut, "audit event type to commit: "+eventPowercut+" or "+eventSecretRead)
	syncInterval := fs.Duration("sync-interval", 0, "storage.database.audit_sync_interval (standard only; 0 = the default)")
	slack := fs.Duration("slack", 100*time.Millisecond, "verify at standard: allowed age beyond -sync-interval of the oldest lost row")
	_ = fs.Parse(args)
	if *db == "" {
		fatalf("-db is required")
	}
	m := mode{fdatasync: *fdatasync, durability: *durability, event: *eventType, syncInterval: *syncInterval, slack: *slack}
	m.check(cmd, *workers)
	switch cmd {
	case "bench":
		runBench(*db, m, *n, *workers)
	case "write":
		if *acks == "" {
			fatalf("-acks is required")
		}
		runWrite(*db, *acks, m, *n, *workers)
	case "verify":
		if *acks == "" {
			fatalf("-acks is required")
		}
		runVerify(*db, *acks, *cutoff, m)
	default:
		fatalf("unknown command %q", cmd)
	}
}

func fatalf(format string, a ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", a...)
	os.Exit(2)
}

const (
	eventPowercut   = "powercut.commit"
	eventSecretRead = "secret.read"
)

// mode is how the database is opened and what is committed.
type mode struct {
	fdatasync    bool
	durability   string
	event        string
	syncInterval time.Duration
	slack        time.Duration
}

func (m mode) standard() bool { return m.durability == "standard" }

// check refuses a combination whose result would not mean what it says.
func (m mode) check(cmd string, workers int) {
	switch m.durability {
	case "strict", "standard":
	default:
		fatalf("-durability must be strict or standard, not %q", m.durability)
	}
	if m.event != eventPowercut && m.event != eventSecretRead {
		fatalf("-event must be %s or %s, not %q", eventPowercut, eventSecretRead, m.event)
	}
	if !m.standard() && m.syncInterval != 0 {
		fatalf("-sync-interval applies only to -durability standard")
	}
	if m.standard() && m.event != eventSecretRead {
		fatalf("-durability standard needs -event %s: only successful read audits use the NORMAL connection, "+
			"so any other event would test strict", eventSecretRead)
	}
	if m.standard() && cmd == "write" && workers != 1 {
		fatalf("-durability standard needs -workers 1: the tail check relies on acknowledgement order being commit order")
	}
	if m.slack < 0 {
		fatalf("-slack must not be negative")
	}
}

// window is the oldest a lost acknowledged row may be at standard.
func (m mode) window() time.Duration {
	iv := m.syncInterval
	if iv == 0 {
		iv = config.DefaultAuditSyncInterval
	}
	return iv + m.slack
}

func openStorage(path string, m mode) corestorage.Storage {
	if err := i18n.InitializeForTesting(); err != nil {
		fatalf("i18n: %v", err)
	}
	cfg := &config.Config{}
	if m.standard() {
		cfg = loadStandardConfig(path, m)
	}
	cfg.Storage.Type = "local"
	cfg.Storage.Database.Path = path
	cfg.Storage.Database.Fdatasync = config.BoolPtr(m.fdatasync)
	st, err := storage.NewStorageFactory().CreateStorage(cfg)
	if err != nil {
		fatalf("open storage: %v", err)
	}
	return st
}

// loadStandardConfig writes a config file next to the database that sets
// audit_durability standard (and audit_sync_interval) and loads it with
// config.Load: ADR-112 Amendment 3 allows the durability level to come from
// the config file only, never from an assignment in code.
func loadStandardConfig(dbPath string, m mode) *config.Config {
	var b strings.Builder
	b.WriteString("storage:\n  type: local\n  database:\n    audit_durability: standard\n")
	if m.syncInterval != 0 {
		fmt.Fprintf(&b, "    audit_sync_interval: %s\n", m.syncInterval)
	}
	cfgPath, err := filepath.Abs(dbPath + ".keyorix.yaml")
	if err != nil {
		fatalf("config path: %v", err)
	}
	if err := os.WriteFile(cfgPath, []byte(b.String()), 0o600); err != nil { // #nosec G703 -- cfgPath derives from the operator's own -db flag to this hand-run power-cut tool, no remote input
		fatalf("write %s: %v", cfgPath, err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		fatalf("load %s: %v", cfgPath, err)
	}
	return cfg
}

func event(eventType string, i int) *models.AuditEvent {
	ok := true
	return &models.AuditEvent{
		EventType:   eventType,
		Success:     &ok,
		IPAddress:   "127.0.0.1",
		Description: "pc-" + strconv.Itoa(i),
		EventTime:   time.Now().UTC(),
	}
}

// commitAll runs commit(i) for i in [0,n) across workers; the callback runs
// only for acknowledged commits.
func commitAll(st corestorage.Storage, eventType string, n, workers int, acked func(i int, d time.Duration)) {
	ctx := context.Background()
	work := make(chan int)
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for i := range work {
				t0 := time.Now()
				// audit-direct-ok: SQLITE-FDATASYNC-1: scripts/powercut is the dm-flakey power-cut and
				// commit-latency tool, a standalone dev/test binary never linked into the server. It
				// writes only fixed powercut.commit or secret.read events with no ActorType, UserID or
				// MachineIdentityID, so it can never emit a machine-identity-typed event that needs the
				// emitAudit stamp; the rows only exist to be counted and hash-chain-verified after the cut.
				if err := st.LogAuditEvent(ctx, event(eventType, i)); err != nil {
					// A failed commit is not acknowledged; the power cut makes these expected.
					continue
				}
				acked(i, time.Since(t0))
			}
		})
	}
	for i := range n {
		work <- i
	}
	close(work)
	wg.Wait()
}

func runBench(path string, m mode, n, workers int) {
	log.SetOutput(os.Stderr)
	st := openStorage(path, m)
	defer closeStorage(st)
	// Warm-up: the first commits create WAL/shm and fill caches.
	commitAll(st, m.event, 200, workers, func(int, time.Duration) {})

	var mu sync.Mutex
	lat := make([]time.Duration, 0, n)
	t0 := time.Now()
	commitAll(st, m.event, n, workers, func(_ int, d time.Duration) {
		mu.Lock()
		lat = append(lat, d)
		mu.Unlock()
	})
	elapsed := time.Since(t0)
	slices.Sort(lat)
	pct := func(p float64) time.Duration { return lat[int(float64(len(lat)-1)*p)] }
	fmt.Printf("fdatasync_requested=%v fdatasync_effective=%v durability=%s event=%s workers=%d n=%d ok=%d p50=%.3fms p99=%.3fms rps=%.1f\n",
		m.fdatasync, msqlite.FdatasyncEnabled(), m.durability, m.event, workers, n, len(lat),
		ms(pct(0.50)), ms(pct(0.99)), float64(len(lat))/elapsed.Seconds())
}

func ms(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }

func runWrite(path, acksPath string, m mode, n, workers int) {
	log.SetOutput(os.Stderr)
	st := openStorage(path, m)
	defer closeStorage(st)
	fmt.Printf("fdatasync_requested=%v fdatasync_effective=%v durability=%s event=%s\n",
		m.fdatasync, msqlite.FdatasyncEnabled(), m.durability, m.event)
	if m.standard() {
		reportSyncTask(st)
	}
	f, err := os.OpenFile(filepath.Clean(acksPath), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600) // #nosec G703 -- acksPath is the operator's own flag to this hand-run power-cut tool, no remote input
	if err != nil {
		fatalf("acks: %v", err)
	}
	defer func() { _ = f.Close() }()
	var mu sync.Mutex
	commitAll(st, m.event, n, workers, func(i int, _ time.Duration) {
		mu.Lock()
		defer mu.Unlock()
		// Record the acknowledgement durably, on the healthy filesystem.
		if _, err := fmt.Fprintf(f, "%d %d\n", i, time.Now().UnixNano()); err != nil {
			fatalf("acks write: %v", err)
		}
		if err := f.Sync(); err != nil {
			fatalf("acks sync: %v", err)
		}
	})
}

// reportSyncTask refuses to run at standard unless the store has the NORMAL
// read-audit connection and its -wal sync task, then prints, every second,
// how many audit batches committed on NORMAL and how many the task made
// durable: the evidence that the run exercised the path it claims to.
func reportSyncTask(st corestorage.Storage) {
	ls, ok := st.(*store.LocalStorage)
	if !ok || ls.SQLiteWALSyncTracker() == nil || auditsync.Current() == nil {
		fatalf("-durability standard: the store has no NORMAL read-audit connection or no -wal sync task")
	}
	tr := ls.SQLiteWALSyncTracker()
	fmt.Printf("sync_task interval_ms=%d\n", auditsync.Current().IntervalMS)
	go func() {
		for range time.Tick(time.Second) {
			committed, synced := tr.Counts()
			cur := auditsync.Current()
			if cur == nil {
				return
			}
			fmt.Printf("sync_task normal_commits=%d synced=%d syncs=%d failures=%d stalls=%d failed_closed_to_strict=%v\n",
				committed, synced, cur.SyncsTotal, cur.FailuresTotal, cur.StallsTotal, cur.FailedClosedToStrict)
		}
	}()
}

// ack is one acknowledged commit: its index and when it was acknowledged.
type ack struct {
	i  int
	ts int64
}

// readAcks returns the indexes acknowledged strictly before cutoffNanos (a Unix
// nanosecond timestamp; 0 means no cutoff) and the number of lines at or after
// it. After the device starts dropping writes, a commit still "succeeds" (the
// drop is silent), so acknowledgements from then on promise nothing and are
// excluded by the caller passing the moment the cut began.
func readAcks(path string, cutoffNanos int64) (required []ack, ignored int, err error) {
	f, err := os.Open(filepath.Clean(path)) // #nosec G703 -- path is the operator's own flag to this hand-run power-cut tool, no remote input
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) != 2 {
			// A torn last line from the writer being killed mid-append: that
			// index was never fully acknowledged, so it is not required.
			continue
		}
		i, errI := strconv.Atoi(fields[0])
		ts, errT := strconv.ParseInt(fields[1], 10, 64)
		if errI != nil || errT != nil {
			continue
		}
		if cutoffNanos != 0 && ts >= cutoffNanos {
			ignored++
			continue
		}
		required = append(required, ack{i: i, ts: ts})
	}
	return required, ignored, sc.Err()
}

func runVerify(path, acksPath string, cutoffNanos int64, m mode) {
	acks, ignored, err := readAcks(acksPath, cutoffNanos)
	if err != nil {
		fatalf("acks: %v", err)
	}
	failed := false

	// Open through the production factory (the write-gate guard forbids a raw
	// open). Its start-up migration runs first, which is a no-op on a schema that
	// survived the cut; integrity_check below still covers the whole file.
	st := openStorage(path, mode{durability: "strict", event: m.event})
	defer closeStorage(st)
	ls, ok := st.(*store.LocalStorage)
	if !ok {
		fatalf("unexpected storage type %T", st)
	}
	db := ls.DB()
	var integrity string
	if err := db.Raw("PRAGMA integrity_check").Scan(&integrity).Error; err != nil {
		fatalf("integrity_check: %v", err)
	}
	fmt.Printf("integrity_check=%s\n", integrity)
	if integrity != "ok" {
		failed = true
	}
	present := map[int]bool{}
	var descs []string
	if err := db.Raw("SELECT description FROM audit_events WHERE event_type = ?", m.event).Scan(&descs).Error; err != nil {
		fatalf("select: %v", err)
	}
	for _, d := range descs {
		if i, err := strconv.Atoi(strings.TrimPrefix(d, "pc-")); err == nil {
			present[i] = true
		}
	}

	var missing int
	var bad bool
	if m.standard() {
		missing, bad = checkStandardTail(acks, present, cutoffNanos, m.window())
	} else {
		missing, bad = checkNoneMissing(acks, present)
	}
	fmt.Printf("acknowledged_before_cut=%d acknowledged_after_cut_ignored=%d present=%d missing_acknowledged=%d\n",
		len(acks), ignored, len(present), missing)
	if len(acks) == 0 {
		// A run that required nothing proves nothing.
		fmt.Println("no acknowledged commit preceded the cut; nothing was verified")
		failed = true
	}
	if bad {
		failed = true
	}

	res, err := st.VerifyAuditChain(context.Background(), nil)
	switch {
	case err != nil:
		fmt.Printf("audit_chain_verify_error=%v\n", err)
		failed = true
	case res == nil || !res.Valid:
		fmt.Printf("audit_chain_valid=false result=%+v\n", res)
		failed = true
	default:
		fmt.Printf("audit_chain_valid=true\n")
	}

	if failed {
		fmt.Println("RESULT=FAIL")
		os.Exit(1)
	}
	fmt.Println("RESULT=PASS")
}

// checkNoneMissing is the strict check: every acknowledged commit is present.
func checkNoneMissing(acks []ack, present map[int]bool) (missing int, bad bool) {
	for _, a := range acks {
		if !present[a.i] {
			missing++
			if missing <= 10 {
				fmt.Printf("MISSING acknowledged commit %d\n", a.i)
			}
		}
	}
	return missing, missing > 0
}

// checkStandardTail is the standard check. The rows missing after the cut
// must be a tail of the acknowledgement order (with one worker, the commit
// order): no present row after a missing one. And each missing row must have
// been acknowledged no more than window before the cut. Without a cutoff
// there is no cut to measure from, so every missing row fails.
func checkStandardTail(acks []ack, present map[int]bool, cutoffNanos int64, window time.Duration) (missing int, bad bool) {
	sorted := slices.Clone(acks)
	slices.SortStableFunc(sorted, func(a, b ack) int { return cmp.Compare(a.ts, b.ts) })
	firstMissing := -1
	var oldest time.Duration
	for k, a := range sorted {
		if !present[a.i] {
			missing++
			if firstMissing < 0 {
				firstMissing = k
			}
			age := time.Duration(cutoffNanos - a.ts)
			if cutoffNanos == 0 || age > window {
				bad = true
				if missing <= 10 {
					fmt.Printf("MISSING acknowledged commit %d, acknowledged %s before the cut (allowed: a tail within %s)\n", a.i, age, window)
				}
			}
			oldest = max(oldest, age)
			continue
		}
		if firstMissing >= 0 {
			bad = true
			fmt.Printf("GAP: commit %d is present after missing commit %d; the loss is not a tail\n", a.i, sorted[firstMissing].i)
		}
	}
	fmt.Printf("standard_window=%s lost_tail_rows=%d oldest_lost_age=%s\n", window, missing, oldest)
	return missing, bad
}

// closeStorage closes st when it can be closed (normal exit only; a power cut
// is the point of this tool and never reaches it).
func closeStorage(st any) {
	if c, ok := st.(io.Closer); ok {
		_ = c.Close()
	}
}
