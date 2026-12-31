package license

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	storelib "github.com/keyorixhq/keyorix/internal/storage/store"
)

// LICENSE-HARDEN-1 F7: replicas record their licence fingerprint in system_metadata and warn
// when it stays different from another replica's.

var (
	fpA = FingerprintOf("token-a", Status{State: StateActive})
	fpB = FingerprintOf("token-b", Status{State: StateActive})
)

type fpLog struct {
	mu    sync.Mutex
	lines []string
}

func (l *fpLog) logf(f string, a ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, fmt.Sprintf(f, a...))
}

func (l *fpLog) warnings() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, s := range l.lines {
		if strings.HasPrefix(s, "WARNING") {
			n++
		}
	}
	return n
}

// TestFingerprintOf: the token's SHA-256, never the token; no token is "none".
func TestFingerprintOf(t *testing.T) {
	fp := FingerprintOf("  secret-token\n", Status{State: StateExpired})
	b, _ := json.Marshal(fp)
	if strings.Contains(string(b), "secret-token") || strings.Contains(fp.String(), "secret-token") {
		t.Fatalf("the fingerprint must not carry the token: %s", b)
	}
	if fp != FingerprintOf("secret-token", Status{State: StateExpired}) || len(fp.TokenSHA256) != 64 {
		t.Fatalf("hash of the trimmed token expected, got %+v", fp)
	}
	if got := FingerprintOf("", Status{State: StateNone}).String(); got != "token sha256 none, state none" {
		t.Fatalf("no token: %q", got)
	}
}

// TestFingerprint_RealStorageReplicasDisagree is F7 on real storage with two replicas (two
// independent connection pools on one SQLite WAL file or one PostgreSQL database): replicas
// with different licences log one WARNING each after two observations, none while they
// agree, and one "agree again" line when they come back together.
func TestFingerprint_RealStorageReplicasDisagree(t *testing.T) {
	for _, backend := range []string{"sqlite", "postgres"} {
		t.Run(backend, func(t *testing.T) {
			dbs := clockMarkReplicaDBs(t, backend, 2)
			ctx := context.Background()
			la, lb := &fpLog{}, &fpLog{}
			ka := newFingerprintKeeper(storelib.NewLocalStorage(dbs[0]), la.logf)
			kb := newFingerprintKeeper(storelib.NewLocalStorage(dbs[1]), lb.logf)
			observe := func(a, b Fingerprint) {
				t.Helper()
				var wg sync.WaitGroup
				var ea, eb error
				wg.Go(func() { ea = ka.Observe(ctx, a) })
				wg.Go(func() { eb = kb.Observe(ctx, b) })
				wg.Wait()
				if ea != nil || eb != nil {
					t.Fatalf("observe: %v / %v", ea, eb)
				}
			}
			// Agreeing replicas: no warning, ever.
			for range 5 {
				observe(fpA, fpA)
			}
			if la.warnings()+lb.warnings() != 0 {
				t.Fatalf("agreeing replicas warned: %q %q", la.lines, lb.lines)
			}
			// Replica B gets another licence: whichever replica the stored value disagrees with
			// warns, once, within three observations; nobody warns twice.
			for range 6 {
				observe(fpA, fpB)
			}
			if la.warnings()+lb.warnings() == 0 {
				t.Fatalf("disagreeing replicas never warned: %q %q", la.lines, lb.lines)
			}
			if la.warnings() > 1 || lb.warnings() > 1 {
				t.Fatalf("a disagreement is warned once per replica: %q %q", la.lines, lb.lines)
			}
			all := strings.Join(append(append([]string{}, la.lines...), lb.lines...), "\n")
			for _, want := range []string{"replicas disagree", fpA.TokenSHA256[:12], fpB.TokenSHA256[:12], "license.deployment_id"} {
				if !strings.Contains(all, want) {
					t.Fatalf("warning must name %q: %s", want, all)
				}
			}
			// B gets A's licence again: the warner logs agreement once.
			for range 3 {
				observe(fpA, fpA)
			}
			all = strings.Join(append(append([]string{}, la.lines...), lb.lines...), "\n")
			if !strings.Contains(all, "agree again") {
				t.Fatalf("agreement after a warning must be logged: %s", all)
			}
		})
	}
}

// TestFingerprint_RollingRenewalLogsNothing: replicas that pick up a new licence file one
// interval apart (a rolling renewal) never warn.
func TestFingerprint_RollingRenewalLogsNothing(t *testing.T) {
	dbs := clockMarkReplicaDBs(t, "sqlite", 2)
	ctx := context.Background()
	la, lb := &fpLog{}, &fpLog{}
	ka := newFingerprintKeeper(storelib.NewLocalStorage(dbs[0]), la.logf)
	kb := newFingerprintKeeper(storelib.NewLocalStorage(dbs[1]), lb.logf)
	steps := [][2]Fingerprint{{fpA, fpA}, {fpA, fpA}, {fpB, fpA}, {fpB, fpB}, {fpB, fpB}, {fpB, fpB}}
	for _, s := range steps {
		if err := ka.Observe(ctx, s[0]); err != nil {
			t.Fatal(err)
		}
		if err := kb.Observe(ctx, s[1]); err != nil {
			t.Fatal(err)
		}
	}
	if la.warnings()+lb.warnings() != 0 {
		t.Fatalf("a rolling renewal must not warn: %q %q", la.lines, lb.lines)
	}
}

// fpFaultStore fails every call.
type fpFaultStore struct{}

func (fpFaultStore) GetSystemMetadata(context.Context, string) (string, bool, error) {
	return "", false, errors.New("database is down")
}

func (fpFaultStore) CompareAndSetSystemMetadata(context.Context, string, string, bool, string) (bool, error) {
	return false, errors.New("database is down")
}

// TestFingerprint_StorageFaultIsLoggedNotFatal: a database fault is returned and logged, and
// nothing panics; the licence itself is not the keeper's to change.
func TestFingerprint_StorageFaultIsLoggedNotFatal(t *testing.T) {
	l := &fpLog{}
	k := newFingerprintKeeper(fpFaultStore{}, l.logf)
	if err := k.Observe(context.Background(), fpA); err == nil {
		t.Fatal("a read fault must be returned")
	}
	if len(l.lines) != 1 || !strings.Contains(l.lines[0], "database is down") {
		t.Fatalf("a read fault must be logged once: %q", l.lines)
	}
}

// TestFingerprint_CorruptStoredValueIsOverwritten: a stored value that is not a fingerprint
// is replaced, never warned about.
func TestFingerprint_CorruptStoredValueIsOverwritten(t *testing.T) {
	dbs := clockMarkReplicaDBs(t, "sqlite", 1)
	ctx := context.Background()
	s := storelib.NewLocalStorage(dbs[0])
	if _, err := s.CompareAndSetSystemMetadata(ctx, FingerprintKey, "", false, "{not json"); err != nil {
		t.Fatal(err)
	}
	l := &fpLog{}
	k := newFingerprintKeeper(s, l.logf)
	for range 3 {
		if err := k.Observe(ctx, fpA); err != nil {
			t.Fatal(err)
		}
	}
	raw, _, _ := s.GetSystemMetadata(ctx, FingerprintKey)
	var got Fingerprint
	if json.Unmarshal([]byte(raw), &got) != nil || got != fpA || l.warnings() != 0 {
		t.Fatalf("stored %q, logs %q", raw, l.lines)
	}
}
