// Command kxbench is the load client of the pre-pilot measurement kit
// (scripts/bench/prepilot, see its README.md). It has two subcommands:
//
//	kxbench bootstrap -base URL -state FILE [-secrets N]
//	    First-admin init, admin login, N secrets, one machine identity with
//	    project_developer and one machine token. Credentials are generated or
//	    read from the environment at run time (KXB_ADMIN_PASSWORD,
//	    KXB_BOOTSTRAP_TOKEN) and written only to FILE (mode 0600) on the box
//	    that runs the benchmark; nothing secret is brought to the server.
//
//	kxbench load -base URL -state FILE -workload read|write|mixed -clients C
//	    [-read-pct P] [-warmup D] [-duration D] [-label k=v ...]
//	    Closed-loop load: C clients, each sends its next request when the last
//	    one answered. Requests completed during the warmup are not counted.
//	    Prints one JSON object: throughput, p50/p95/p99, errors by status.
//
// Workloads: read = GET /api/v1/secrets/{id}?include_value=true, uniform over
// the secret pool; write = PUT /api/v1/secrets/{id} with a new value, each
// client on its own disjoint slice of the pool (no two clients update the same
// secret, so version conflicts do not count as errors); mixed = each request
// is a read with probability read-pct, else a write.
//
// It measures; it changes no server setting. Arms (pool sizes, fdatasync) are
// server config files written by run.sh.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"math/big"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
)

type state struct {
	BaseURL      string   `json:"base_url"`
	MachineToken string   `json:"machine_token"`
	ProjectID    int64    `json:"project_id"`
	SecretIDs    []int64  `json:"secret_ids"`
	Notes        []string `json:"notes,omitempty"`
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: kxbench bootstrap|load [flags]")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "bootstrap":
		err = runBootstrap(os.Args[2:])
	case "load":
		err = runLoad(os.Args[2:])
	default:
		err = fmt.Errorf("unknown subcommand %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "kxbench:", err)
		os.Exit(1)
	}
}

// ---------------------------------------------------------------- http

type api struct {
	base   string
	token  string
	client *http.Client
}

func (a *api) do(ctx context.Context, method, path string, body any, extra map[string]string) (int, []byte, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, a.base+path, rd)
	if err != nil {
		return 0, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if a.token != "" {
		req.Header.Set("Authorization", "Bearer "+a.token)
	}
	for k, v := range extra {
		req.Header.Set(k, v)
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	return resp.StatusCode, b, err
}

// call runs one setup request and decodes the response's "data" member into out.
func (a *api) call(method, path string, body, out any, extra map[string]string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	code, b, err := a.do(ctx, method, path, body, extra)
	if err != nil {
		return fmt.Errorf("%s %s: %w", method, path, err)
	}
	if code < 200 || code >= 300 {
		return fmt.Errorf("%s %s: HTTP %d: %.300s", method, path, code, b)
	}
	if out == nil {
		return nil
	}
	var env struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(b, &env); err != nil || len(env.Data) == 0 {
		return fmt.Errorf("%s %s: no data member in %.300s", method, path, b)
	}
	return json.Unmarshal(env.Data, out)
}

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// ---------------------------------------------------------------- bootstrap

func runBootstrap(args []string) error {
	fs := flag.NewFlagSet("bootstrap", flag.ExitOnError)
	base := fs.String("base", "http://127.0.0.1:18080", "server base URL")
	statePath := fs.String("state", "", "state file to write (mode 0600)")
	nSecrets := fs.Int("secrets", 2000, "secrets to create (read pool and write pool)")
	_ = fs.Parse(args)
	if *statePath == "" {
		return errors.New("-state is required")
	}
	adminPass := os.Getenv("KXB_ADMIN_PASSWORD")
	bootTok := os.Getenv("KXB_BOOTSTRAP_TOKEN")
	if adminPass == "" || bootTok == "" {
		return errors.New("KXB_ADMIN_PASSWORD and KXB_BOOTSTRAP_TOKEN must be set (run.sh generates them per run)")
	}
	a := &api{base: strings.TrimRight(*base, "/"), client: &http.Client{Timeout: 60 * time.Second}}

	initBody := map[string]string{
		"username": "benchadmin", "email": "benchadmin@example.invalid", "password": adminPass,
		"display_name": "Bench Admin", "bootstrap_token": bootTok,
	}
	if err := a.call("POST", "/system/init", initBody, nil, map[string]string{"X-Keyorix-Bootstrap-Token": bootTok}); err != nil {
		return err
	}
	var login struct {
		Token string `json:"token"`
	}
	if err := a.call("POST", "/auth/login", map[string]string{"username": "benchadmin", "password": adminPass}, &login, nil); err != nil {
		return err
	}
	if login.Token == "" {
		return errors.New("login returned no token (is security.require_mfa false in the bench config?)")
	}
	a.token = login.Token

	var projects struct {
		Projects []struct {
			ID int64 `json:"id"`
		} `json:"projects"`
	}
	if err := a.call("GET", "/api/v1/projects", nil, &projects, nil); err != nil {
		return err
	}
	if len(projects.Projects) == 0 {
		return errors.New("no project after init")
	}
	pid := projects.Projects[0].ID
	var envs struct {
		Environments []struct {
			ID int64 `json:"id"`
		} `json:"environments"`
	}
	if err := a.call("GET", fmt.Sprintf("/api/v1/environments?project_id=%d", pid), nil, &envs, nil); err != nil {
		return err
	}
	if len(envs.Environments) == 0 {
		return errors.New("no environment in the default project")
	}
	eid := envs.Environments[0].ID

	ids, err := createSecrets(a, pid, eid, *nSecrets)
	if err != nil {
		return err
	}

	var mi struct {
		MachineIdentity struct {
			ID int64 `json:"id"`
		} `json:"machine_identity"`
	}
	if err := a.call("POST", fmt.Sprintf("/api/v1/projects/%d/machine-identities", pid),
		map[string]string{"name": "bench-runner", "identity_type": "ci"}, &mi, nil); err != nil {
		return err
	}
	var roles struct {
		Roles []struct {
			ID   int64  `json:"id"`
			Name string `json:"name"`
		} `json:"roles"`
	}
	if err := a.call("GET", "/api/v1/roles", nil, &roles, nil); err != nil {
		return err
	}
	var roleID int64
	for _, r := range roles.Roles {
		if r.Name == "project_developer" {
			roleID = r.ID
		}
	}
	if roleID == 0 {
		return errors.New("role project_developer not found")
	}
	if err := a.call("POST", fmt.Sprintf("/api/v1/projects/%d/machine-identities/%d/roles", pid, mi.MachineIdentity.ID),
		map[string]int64{"role_id": roleID}, nil, nil); err != nil {
		return err
	}
	var tok struct {
		Token string `json:"token"`
	}
	if err := a.call("POST", fmt.Sprintf("/api/v1/projects/%d/machine-identities/%d/tokens", pid, mi.MachineIdentity.ID),
		map[string]string{"name": "bench-token"}, &tok, nil); err != nil {
		return err
	}
	if tok.Token == "" {
		return errors.New("machine token issue returned no token")
	}

	// Prove the machine token can read and write before any cell runs.
	m := &api{base: a.base, token: tok.Token, client: a.client}
	if err := m.call("GET", fmt.Sprintf("/api/v1/secrets/%d?include_value=true", ids[0]), nil, nil, nil); err != nil {
		return fmt.Errorf("machine-token read check: %w", err)
	}
	if err := m.call("PUT", fmt.Sprintf("/api/v1/secrets/%d", ids[0]), map[string]string{"value": "bench-check-" + randHex(4)}, nil, nil); err != nil {
		return fmt.Errorf("machine-token write check: %w", err)
	}

	st := state{BaseURL: a.base, MachineToken: tok.Token, ProjectID: pid, SecretIDs: ids}
	b, _ := json.MarshalIndent(st, "", " ")
	tmp := *statePath + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, *statePath); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "bootstrap: project %d, %d secrets, machine token issued\n", pid, len(ids))
	return nil
}

func createSecrets(a *api, pid, eid int64, n int) ([]int64, error) {
	ids := make([]int64, n)
	errs := make(chan error, n)
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	prefix := "bench-" + randHex(3)
	for i := range n {
		sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-sem }()
			var s struct {
				ID int64 `json:"id"`
			}
			body := map[string]any{
				"name": fmt.Sprintf("%s-%05d", prefix, i), "value": "initial-" + randHex(16),
				"type": "generic", "project_id": pid, "environment_id": eid,
			}
			if err := a.call("POST", "/api/v1/secrets", body, &s, nil); err != nil {
				errs <- err
				return
			}
			ids[i] = s.ID
		})
	}
	wg.Wait()
	close(errs)
	if err := <-errs; err != nil {
		return nil, err
	}
	return ids, nil
}

// ---------------------------------------------------------------- load

type result struct {
	Labels        map[string]string `json:"labels"`
	Workload      string            `json:"workload"`
	ReadPct       int               `json:"read_pct"`
	Clients       int               `json:"clients"`
	WarmupSec     float64           `json:"warmup_sec"`
	MeasureSec    float64           `json:"measure_sec"`
	Requests      int               `json:"requests"`
	OK            int               `json:"ok"`
	Reads         int               `json:"reads"`
	Writes        int               `json:"writes"`
	Errors        int               `json:"errors"`
	ErrorsByCode  map[string]int    `json:"errors_by_code"`
	ThroughputRPS float64           `json:"throughput_rps"`
	P50Ms         float64           `json:"p50_ms"`
	P95Ms         float64           `json:"p95_ms"`
	P99Ms         float64           `json:"p99_ms"`
	MaxMs         float64           `json:"max_ms"`
	ReadP99Ms     float64           `json:"read_p99_ms"`
	WriteP99Ms    float64           `json:"write_p99_ms"`
	StartedAt     string            `json:"started_at"`
}

type labelFlags map[string]string

func (l labelFlags) String() string { return fmt.Sprint(map[string]string(l)) }
func (l labelFlags) Set(v string) error {
	k, val, ok := strings.Cut(v, "=")
	if !ok {
		return fmt.Errorf("label %q is not k=v", v)
	}
	l[k] = val
	return nil
}

type sample struct {
	ms    float64
	write bool
	code  int // 0 = transport error
}

func runLoad(args []string) error {
	fs := flag.NewFlagSet("load", flag.ExitOnError)
	base := fs.String("base", "", "server base URL (default: from the state file)")
	statePath := fs.String("state", "", "state file written by bootstrap")
	workload := fs.String("workload", "read", "read|write|mixed")
	readPct := fs.Int("read-pct", 80, "mixed only: percent of requests that are reads")
	clients := fs.Int("clients", 10, "concurrent closed-loop clients")
	warmup := fs.Duration("warmup", 10*time.Second, "warmup, not counted")
	duration := fs.Duration("duration", 30*time.Second, "measured window")
	timeout := fs.Duration("timeout", 30*time.Second, "per-request timeout (a timeout counts as an error)")
	labels := labelFlags{}
	fs.Var(labels, "label", "k=v recorded in the output (repeatable)")
	_ = fs.Parse(args)

	b, err := os.ReadFile(*statePath)
	if err != nil {
		return err
	}
	var st state
	if err := json.Unmarshal(b, &st); err != nil {
		return err
	}
	if *base == "" {
		*base = st.BaseURL
	}
	switch *workload {
	case "read":
		*readPct = 100
	case "write":
		*readPct = 0
	case "mixed":
	default:
		return fmt.Errorf("unknown workload %q", *workload)
	}
	n := len(st.SecretIDs)
	if *readPct < 100 && n < *clients {
		return fmt.Errorf("write pool of %d secrets is smaller than %d clients", n, *clients)
	}

	tr := &http.Transport{MaxIdleConns: *clients * 2, MaxIdleConnsPerHost: *clients * 2, IdleConnTimeout: 90 * time.Second}
	a := &api{base: strings.TrimRight(*base, "/"), token: st.MachineToken, client: &http.Client{Transport: tr, Timeout: *timeout}}

	start := time.Now()
	measureFrom := start.Add(*warmup)
	end := measureFrom.Add(*duration)
	ctx, cancel := context.WithDeadline(context.Background(), end.Add(*timeout))
	defer cancel()

	per := make([][]sample, *clients)
	var wg sync.WaitGroup
	for w := range *clients {
		wg.Go(func() {
			// Disjoint write slice: secrets w, w+C, w+2C, ...
			var mine []int64
			for i := w; i < n; i += *clients {
				mine = append(mine, st.SecretIDs[i])
			}
			buf := make([]sample, 0, 4096)
			seq := 0
			for {
				t0 := time.Now()
				if !t0.Before(end) {
					break
				}
				write := randIntN(100) >= *readPct
				var code int
				var err error
				if write {
					id := mine[seq%len(mine)]
					seq++
					code, _, err = a.do(ctx, "PUT", fmt.Sprintf("/api/v1/secrets/%d", id),
						map[string]string{"value": fmt.Sprintf("v-%d-%d-%d", w, seq, t0.UnixNano())}, nil)
				} else {
					id := st.SecretIDs[randIntN(n)]
					code, _, err = a.do(ctx, "GET", fmt.Sprintf("/api/v1/secrets/%d?include_value=true", id), nil, nil)
				}
				if err != nil {
					code = 0
				}
				t1 := time.Now()
				// Count a request in the window it completed in.
				if !t1.Before(measureFrom) && !t1.After(end) {
					buf = append(buf, sample{ms: float64(t1.Sub(t0).Microseconds()) / 1000, write: write, code: code})
				}
			}
			per[w] = buf
		})
	}
	wg.Wait()

	res := result{
		Labels: labels, Workload: *workload, ReadPct: *readPct, Clients: *clients,
		WarmupSec: warmup.Seconds(), MeasureSec: duration.Seconds(),
		ErrorsByCode: map[string]int{}, StartedAt: start.UTC().Format(time.RFC3339),
	}
	var all, rd, wr []float64
	for _, buf := range per {
		for _, s := range buf {
			res.Requests++
			if s.write {
				res.Writes++
			} else {
				res.Reads++
			}
			if s.code < 200 || s.code >= 300 {
				res.Errors++
				res.ErrorsByCode[fmt.Sprint(s.code)]++
				continue
			}
			res.OK++
			all = append(all, s.ms)
			if s.write {
				wr = append(wr, s.ms)
			} else {
				rd = append(rd, s.ms)
			}
		}
	}
	// Throughput counts successful requests only; errors are reported apart and
	// a cell with errors above 1 % is flagged by summarize.py.
	res.ThroughputRPS = float64(res.OK) / duration.Seconds()
	slices.Sort(all)
	slices.Sort(rd)
	slices.Sort(wr)
	res.P50Ms, res.P95Ms, res.P99Ms = pct(all, 50), pct(all, 95), pct(all, 99)
	if len(all) > 0 {
		res.MaxMs = all[len(all)-1]
	}
	res.ReadP99Ms, res.WriteP99Ms = pct(rd, 99), pct(wr, 99)
	out, _ := json.Marshal(res)
	fmt.Println(string(out))
	if res.OK == 0 {
		return errors.New("no successful request in the measured window")
	}
	return nil
}

// pct is the nearest-rank percentile of a sorted slice.
func pct(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	rank := int(math.Ceil(p / 100 * float64(len(sorted))))
	return sorted[max(rank, 1)-1]
}

// randIntN returns a uniform int in [0, n) for the load pattern (which secret to
// read, read or write). crypto/rand rather than a seeded generator: one draw per
// request costs nothing next to the HTTP round trip, and the tool then has no
// second kind of randomness to audit.
func randIntN(n int) int {
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		panic(fmt.Sprintf("crypto/rand: %v", err)) // crypto/rand.Reader does not fail on supported platforms
	}
	return int(v.Int64())
}
