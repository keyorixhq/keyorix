package main

// admission_readiness_process_test.go — ADR-142 section 8 driven against the
// real server binary. Every replica has the admission limit on with one slot
// and is flooded with authenticated API requests until it refuses in every
// second:
//
//   - PostgreSQL, three replicas (three processes, one database, three install
//     directories as three hosts would have): exactly one reports
//     503 {"reason":"overloaded"} on /readyz, the other two stay 200, /health
//     stays 200 on all three; after the flood every replica is ready again.
//   - SQLite, one replica: never reports overloaded (single node by design).
//
// What it does not check: the 200 ms cap timeout and an unreachable database
// (internal/storage replica_presence_test.go), or a container (pending the
// e2e VM).

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const (
	readinessJourneyUser = "readyadmin"
	readinessJourneyPass = "Basalt-Heron-42-Orbit!"
	readinessJourneyBoot = "readiness-journey-bootstrap-token-0123456789"
	readinessJourneyPW   = "readiness-journey-test-passphrase"
)

var readinessListenLine = regexp.MustCompile(`HTTP server listening on http://127\.0\.0\.1:(\d+)`)

func readinessJourneyConfig(storageBlock string) string {
	return fmt.Sprintf(`storage:
%s
  encryption:
    enabled: true
    dek_path: keys/dek.key
    salt_path: keys/kek.salt
security:
  require_mfa: false
server:
  http:
    enabled: true
    port: "0"
    ratelimit:
      enabled: false
  grpc:
    enabled: false
  admission:
    enabled: true
    max_in_flight: 1
    max_wait: 1ms
`, storageBlock)
}

type readinessReplica struct {
	t      *testing.T
	dir    string
	log    string
	cmd    *exec.Cmd
	exited chan struct{}
	base   string
}

func (r *readinessReplica) logTail() string {
	b, _ := os.ReadFile(r.log) //nolint:gosec // test path
	if len(b) > 4000 {
		b = b[len(b)-4000:]
	}
	return string(b)
}

// startReadinessReplica runs bin in dir and waits for its own listener and
// /health.
func startReadinessReplica(t *testing.T, bin, dir string) *readinessReplica {
	t.Helper()
	r := &readinessReplica{t: t, dir: dir, log: filepath.Join(dir, "server.log"), exited: make(chan struct{})}
	logf, err := os.Create(r.log) //nolint:gosec // test path
	require.NoError(t, err)
	r.cmd = exec.Command(bin) //nolint:gosec // this suite's own binary
	r.cmd.Dir = dir
	r.cmd.Env = append(baseEnv(dir), "KEYORIX_MASTER_PASSWORD="+readinessJourneyPW,
		"KEYORIX_CONFIG_PATH=./keyorix.yaml", "KEYORIX_BOOTSTRAP_TOKEN="+readinessJourneyBoot)
	r.cmd.Stdout, r.cmd.Stderr = logf, logf
	require.NoError(t, r.cmd.Start())
	go func() { _ = r.cmd.Wait(); _ = logf.Close(); close(r.exited) }()
	t.Cleanup(func() {
		_ = r.cmd.Process.Kill()
		<-r.exited
	})

	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-r.exited:
			t.Fatalf("replica in %s exited during start:\n%s", dir, r.logTail())
		default:
		}
		if r.base == "" {
			b, _ := os.ReadFile(r.log) //nolint:gosec // test path
			if m := readinessListenLine.FindSubmatch(b); m != nil {
				r.base = "http://127.0.0.1:" + string(m[1])
			}
		}
		if r.base != "" {
			if code, _ := readinessGet(r.base+"/health", ""); code == http.StatusOK {
				return r
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("replica in %s not healthy after 60s:\n%s", dir, r.logTail())
	return nil
}

var readinessClient = &http.Client{Timeout: 5 * time.Second}

func readinessGet(url, token string) (int, string) {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return 0, err.Error()
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := readinessClient.Do(req)
	if err != nil {
		return 0, err.Error()
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return resp.StatusCode, string(b)
}

func readinessPost(t *testing.T, url string, body any, header map[string]string) []byte {
	t.Helper()
	raw, _ := json.Marshal(body)
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(raw))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	for k, v := range header {
		req.Header.Set(k, v)
	}
	resp, err := readinessClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	require.Equal(t, http.StatusOK, resp.StatusCode, "POST %s: %s", url, b)
	return b
}

// readinessLogin claims the first admin through r and returns a bearer token.
func readinessLogin(t *testing.T, r *readinessReplica) string {
	t.Helper()
	init := readinessPost(t, r.base+"/system/init", map[string]string{
		"username": readinessJourneyUser, "email": "readyadmin@example.invalid",
		"password": readinessJourneyPass, "display_name": readinessJourneyUser,
	}, map[string]string{"X-Keyorix-Bootstrap-Token": readinessJourneyBoot})
	require.NotContains(t, string(init), `"already_initialized":true`)
	var out struct {
		Data struct {
			Token string `json:"token"`
		} `json:"data"`
	}
	login := readinessPost(t, r.base+"/auth/login", map[string]string{"username": readinessJourneyUser, "password": readinessJourneyPass}, nil)
	require.NoError(t, json.Unmarshal(login, &out), string(login))
	require.NotEmpty(t, out.Data.Token, string(login))
	return out.Data.Token
}

// readinessInstalls prepares n install directories against one database:
// the first is initialised and migrated, the others copy its config and keys.
func readinessInstalls(t *testing.T, bin, storageBlock string, n int) []string {
	t.Helper()
	dirs := make([]string, n)
	for i := range dirs {
		dirs[i] = t.TempDir()
		require.NoError(t, os.MkdirAll(filepath.Join(dirs[i], "keys"), 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(dirs[i], "keyorix.yaml"), []byte(readinessJourneyConfig(storageBlock)), 0o600))
	}
	first := dirs[0]
	env := append(baseEnv(first), "KEYORIX_MASTER_PASSWORD="+readinessJourneyPW)
	adminEncryptionInit(t, bin, first, env)
	out, err := runAdmin(t, bin, first, env, "migrate", "--config", "./keyorix.yaml")
	require.NoError(t, err, out)
	entries, err := os.ReadDir(filepath.Join(first, "keys"))
	require.NoError(t, err)
	for _, d := range dirs[1:] {
		for _, e := range entries {
			b, err := os.ReadFile(filepath.Join(first, "keys", e.Name())) //nolint:gosec // test path
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(filepath.Join(d, "keys", e.Name()), b, 0o600))
		}
	}
	return dirs
}

// readinessFlood keeps `workers` authenticated GET /api/v1/secrets requests
// in flight against every replica until ctx ends, and counts the 503s.
func readinessFlood(ctx context.Context, replicas []*readinessReplica, token string, workers int) (wait func() int64) {
	var wg sync.WaitGroup
	var refused atomic.Int64
	for _, r := range replicas {
		for range workers {
			wg.Go(func() {
				for ctx.Err() == nil {
					if code, _ := readinessGet(r.base+"/api/v1/secrets", token); code == http.StatusServiceUnavailable {
						refused.Add(1)
					}
				}
			})
		}
	}
	return func() int64 { wg.Wait(); return refused.Load() }
}

type readyzState struct {
	code   int
	body   string
	health int
}

func readinessProbe(replicas []*readinessReplica) []readyzState {
	out := make([]readyzState, len(replicas))
	for i, r := range replicas {
		out[i].code, out[i].body = readinessGet(r.base+"/readyz", "")
		out[i].health, _ = readinessGet(r.base+"/health", "")
	}
	return out
}

func countOverloadedReadyz(states []readyzState) int {
	n := 0
	for _, s := range states {
		if s.code == http.StatusServiceUnavailable && strings.Contains(s.body, `"reason":"overloaded"`) {
			n++
		}
	}
	return n
}

// readinessJourney floods the replicas for flood, polling /readyz every
// 500 ms, then stops and waits up to calm for every replica to be ready. It
// returns the largest number of replicas seen overloaded at once.
func readinessJourney(t *testing.T, replicas []*readinessReplica, token string, flood, calm time.Duration) int {
	t.Helper()
	for i, s := range readinessProbe(replicas) {
		require.Equal(t, http.StatusOK, s.code, "replica %d /readyz before the flood: %s", i, s.body)
	}
	ctx, cancel := context.WithTimeout(context.Background(), flood)
	defer cancel()
	wait := readinessFlood(ctx, replicas, token, 12)
	start := time.Now()
	maxOver, firstOver := 0, time.Duration(0)
	for ctx.Err() == nil {
		states := readinessProbe(replicas)
		for i, s := range states {
			require.Equal(t, http.StatusOK, s.health, "replica %d /health during the flood", i)
			require.True(t, s.code == http.StatusOK || countOverloadedReadyz([]readyzState{s}) == 1,
				"replica %d /readyz during the flood: %d %s", i, s.code, s.body)
		}
		if n := countOverloadedReadyz(states); n > maxOver {
			maxOver = n
			if firstOver == 0 {
				firstOver = time.Since(start)
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	refused := wait()
	t.Logf("flood %s: %d refused (503) API requests; at most %d of %d replicas overloaded at once, first after %s",
		flood, refused, maxOver, len(replicas), firstOver.Round(100*time.Millisecond))
	require.Positive(t, refused, "the flood never made the limiter refuse; the journey proves nothing")
	if maxOver > 0 {
		require.GreaterOrEqual(t, firstOver, 9*time.Second, "overloaded before 10 s of sustained refusals")
	}

	stopped := time.Now()
	deadline := stopped.Add(calm)
	for countOverloadedReadyz(readinessProbe(replicas)) != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("a replica still reports overloaded %s after the flood stopped", calm)
		}
		time.Sleep(250 * time.Millisecond)
	}
	if maxOver > 0 {
		back := time.Since(stopped)
		t.Logf("every replica ready again %s after the flood stopped", back.Round(100*time.Millisecond))
		require.GreaterOrEqual(t, back, 13*time.Second, "ready again before 15 s of calm")
	}
	return maxOver
}

// TestReadiness_Process_PostgresThreeReplicasOneOverloaded: the cluster cap
// across three real processes — one reports overloaded, two stay ready.
func TestReadiness_Process_PostgresThreeReplicasOneOverloaded(t *testing.T) {
	dsn := adminPgIsolatedDatabaseDSN(t, adminPgTestDSN(t))
	bin := buildServerBinary(t)
	dirs := readinessInstalls(t, bin, fmt.Sprintf("  type: postgres\n  database:\n    dsn: %q", dsn), 3)
	replicas := make([]*readinessReplica, len(dirs))
	for i, d := range dirs {
		replicas[i] = startReadinessReplica(t, bin, d)
		if !strings.Contains(replicas[i].logTail(), "reports this replica overloaded after sustained refusals") {
			t.Logf("replica %d logged no readiness loop start (a binary without ADR-142 section 8)", i)
		}
	}
	token := readinessLogin(t, replicas[0])
	time.Sleep(admissionBeatSettle) // every replica has written its presence row

	maxOver := readinessJourney(t, replicas, token, 25*time.Second, 40*time.Second)
	require.Equal(t, 1, maxOver, "three flooded replicas: exactly one may report overloaded (fewer than half)")
}

// TestReadiness_Process_SQLiteNeverOverloaded: a single node never reports
// overloaded, however long it refuses.
func TestReadiness_Process_SQLiteNeverOverloaded(t *testing.T) {
	bin := buildServerBinary(t)
	dirs := readinessInstalls(t, bin, "  type: local\n  database:\n    path: ./secrets.db", 1)
	r := startReadinessReplica(t, bin, dirs[0])
	token := readinessLogin(t, r)
	require.Zero(t, readinessJourney(t, []*readinessReplica{r}, token, 15*time.Second, 5*time.Second))
}

// admissionBeatSettle is one presence beat interval plus slack.
const admissionBeatSettle = 6 * time.Second
