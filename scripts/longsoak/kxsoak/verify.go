package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// write is one ledger entry after its intent and result lines are joined.
type write struct {
	lane, seq int
	op        string
	id        int64
	name      string // create only
	phase     string // ack, unknown, refused; "intent" = no result line (in flight or generator killed)
	hash      string
	code      int
}

// secretExpect is what a secret may hold now: the set of value hashes that
// the ledger allows (deletedMark for "gone"), and the unknown writes whose
// effect the current value decides.
type secretExpect struct {
	id       int64
	name     string
	allowed  map[string]bool
	unknowns []*write
	touched  bool
}

// parseLedger joins intent and result lines per (run, lane, seq), in ledger
// order. The run is part of the key because a generator restarted into the
// same -out directory appends to the ledger and counts seq from 1 again.
func parseLedger(r io.Reader) ([]*write, error) {
	type key struct {
		run       string
		lane, seq int
	}
	byKey := map[key]*write{}
	var order []*write
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for n := 1; sc.Scan(); n++ {
		f := strings.Split(sc.Text(), "\t")
		if len(f) != 10 {
			return nil, fmt.Errorf("ledger line %d: %d fields, want 10", n, len(f))
		}
		lane, _ := strconv.Atoi(f[1])
		seq, _ := strconv.Atoi(f[2])
		id, _ := strconv.ParseInt(f[4], 10, 64)
		code, _ := strconv.Atoi(f[8])
		k := key{run: f[9], lane: lane, seq: seq}
		w := byKey[k]
		if w == nil {
			w = &write{lane: lane, seq: seq, op: f[3], name: f[5], phase: "intent", hash: f[7]}
			byKey[k] = w
			order = append(order, w)
		}
		if f[6] != "intent" {
			w.phase, w.code = f[6], code
		}
		if id > 0 {
			w.id = id
		}
	}
	return order, sc.Err()
}

// expectations folds the writes into what each secret may hold. An ack sets
// the value, a refused write changes nothing, an unknown one (or one with no
// result line) adds its value as possible: the server either applied it whole
// or not at all, never half.
func expectations(pool []poolSecret, ws []*write) (byID map[int64]*secretExpect, byName map[string]*secretExpect) {
	byID, byName = map[int64]*secretExpect{}, map[string]*secretExpect{}
	for _, p := range pool {
		byID[p.ID] = &secretExpect{id: p.ID, allowed: map[string]bool{valueHash(p.Value): true}}
	}
	for _, w := range ws {
		var e *secretExpect
		switch {
		case w.op == "create" && w.phase == "ack" && w.id > 0:
			e = &secretExpect{id: w.id, name: w.name, allowed: map[string]bool{}}
			byID[w.id] = e
		case w.op == "create" && (w.phase == "unknown" || w.phase == "intent"):
			e = &secretExpect{name: w.name, allowed: map[string]bool{deletedMark: true}}
			byName[w.name] = e
		case w.op == "create":
			continue // refused: nothing was created
		default:
			if e = byID[w.id]; e == nil {
				continue
			}
		}
		switch w.phase {
		case "ack":
			e.allowed = map[string]bool{w.hash: true}
			e.unknowns = nil
		case "unknown", "intent":
			e.allowed[w.hash] = true
			e.unknowns = append(e.unknowns, w)
		}
	}
	return byID, byName
}

type verifyResult struct {
	checked, moving, absentOK        int
	unknownPresent, unknownAbsent    int
	failures, unexplained, auditLine []string
}

func runVerify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	statePath := fs.String("state", "", "state file from bootstrap")
	dir := fs.String("ledger", "", "the target's load output directory (ledger.tsv, load-minutes.tsv, ../breaks.tsv)")
	full := fs.Bool("full", false, "also run a full audit re-walk as a background job and wait for it")
	rate := fs.Float64("rate", 20, "verification reads per second (the server keeps serving the load meanwhile)")
	_ = fs.Parse(args)
	if *statePath == "" || *dir == "" {
		return errors.New("-state and -ledger are required")
	}
	st, err := readState(*statePath)
	if err != nil {
		return err
	}
	keep, _, err := clients(st.CAFile, st.TLSName, 60*time.Second, nil)
	if err != nil {
		return err
	}
	a := &api{base: st.BaseURL, client: keep}
	if a.token, err = a.login(st.AdminUser, st.AdminPassword); err != nil {
		return err
	}
	ledgerPath := filepath.Join(*dir, "ledger.tsv")
	ws, size, err := readLedger(ledgerPath, 0)
	if err != nil {
		return err
	}
	byID, byName := expectations(st.Pool, ws)
	res := &verifyResult{}
	ctx := context.Background()
	pace := time.NewTicker(time.Duration(float64(time.Second) / *rate))
	defer pace.Stop()
	for _, e := range byName {
		<-pace.C
		code, b, err := a.do(ctx, "GET", fmt.Sprintf("/api/v1/secrets/by-name?name=%s&project_id=%d&environment_id=%d",
			url.QueryEscape(e.name), st.ProjectID, st.EnvID), a.token, nil)
		switch {
		case err != nil:
			return fmt.Errorf("lookup %s: %w", e.name, err)
		case code == http.StatusNotFound:
			res.check(e, deletedMark)
		case code == http.StatusOK:
			var env struct {
				Data struct {
					ID int64 `json:"id"`
				} `json:"data"`
			}
			if json.Unmarshal(b, &env) != nil || env.Data.ID == 0 {
				return fmt.Errorf("lookup %s: no id in %.200s", e.name, b)
			}
			e.id = env.Data.ID
			byID[e.id] = e
		default:
			return fmt.Errorf("lookup %s: HTTP %d", e.name, code)
		}
	}
	ids := make([]int64, 0, len(byID))
	for id := range byID {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	current := map[int64]string{}
	for _, id := range ids {
		<-pace.C
		code, b, err := a.do(ctx, "GET", fmt.Sprintf("/api/v1/secrets/%d?include_value=true", id), a.token, nil)
		switch {
		case err != nil:
			return fmt.Errorf("read %d: %w", id, err)
		case code == http.StatusNotFound:
			current[id] = deletedMark
		case code == http.StatusOK:
			var env struct {
				Data struct {
					Value *string `json:"value"`
				} `json:"data"`
			}
			if json.Unmarshal(b, &env) != nil || env.Data.Value == nil {
				return fmt.Errorf("read %d: no value in the answer", id)
			}
			current[id] = valueHash(*env.Data.Value)
		default:
			return fmt.Errorf("read %d: HTTP %d", id, code)
		}
	}
	// Writes the load made while we were reading: their secrets are skipped
	// this time (the next verify sees them settled), not reported as wrong.
	later, _, err := readLedger(ledgerPath, size)
	if err != nil {
		return err
	}
	for _, w := range later {
		if e := byID[w.id]; e != nil {
			e.touched = true
		}
		if e := byName[w.name]; e != nil {
			e.touched = true
		}
	}
	for _, id := range ids {
		res.check(byID[id], current[id])
	}
	res.unexplained = unexplainedErrors(*dir)
	res.auditLine, err = auditVerdict(a, *full)
	if err != nil {
		res.failures = append(res.failures, "audit: "+err.Error())
	}
	return res.write(filepath.Join(*dir, "verify-"+time.Now().UTC().Format("20060102T150405Z")+".txt"), len(ws))
}

// readLedger parses the ledger from byte offset from; it returns the size read.
func readLedger(path string, from int64) ([]*write, int64, error) {
	f, err := os.Open(path) // #nosec G304 -- operator-chosen load output dir
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, 0, err
	}
	size := fi.Size()
	if _, err := f.Seek(from, io.SeekStart); err != nil {
		return nil, 0, err
	}
	// Only whole lines: the load may be mid-write at the end.
	b, err := io.ReadAll(io.LimitReader(f, size-from))
	if err != nil {
		return nil, 0, err
	}
	if i := strings.LastIndexByte(string(b), '\n'); i >= 0 {
		b = b[:i+1]
	} else {
		b = nil
	}
	ws, err := parseLedger(strings.NewReader(string(b)))
	return ws, from + int64(len(b)), err
}

func (r *verifyResult) check(e *secretExpect, cur string) {
	if e.touched {
		r.moving++
		return
	}
	r.checked++
	if !e.allowed[cur] {
		want := make([]string, 0, len(e.allowed))
		for h := range e.allowed {
			want = append(want, h)
		}
		slices.Sort(want)
		r.failures = append(r.failures, fmt.Sprintf("secret id=%d name=%s holds %s, ledger allows %s", e.id, e.name, cur, strings.Join(want, "|")))
		return
	}
	if cur == deletedMark && e.id == 0 {
		r.absentOK++
	}
	for _, u := range e.unknowns {
		if u.hash == cur {
			r.unknownPresent++
		} else {
			r.unknownAbsent++
		}
	}
}

// unexplainedErrors lists error outcomes of the load that no expected cause
// covers. Expected: the planned denials (counted as ok), requests the
// generator itself did not send (saturated), and network errors or timeouts
// within a minute of a generator break (breaks.tsv: every target unreachable).
func unexplainedErrors(dir string) []string {
	breaks := map[int64]bool{}
	if b, err := os.ReadFile(filepath.Join(filepath.Dir(dir), "breaks.tsv")); err == nil { // #nosec G304 -- operator-chosen load output dir
		for l := range strings.Lines(string(b)) {
			if ts, err := strconv.ParseInt(strings.SplitN(l, "\t", 2)[0], 10, 64); err == nil {
				breaks[ts/60*60] = true
			}
		}
	}
	f, err := os.Open(filepath.Join(dir, "load-minutes.tsv")) // #nosec G304 -- operator-chosen load output dir
	if err != nil {
		return []string{"load-minutes.tsv: " + err.Error()}
	}
	defer func() { _ = f.Close() }()
	counts := map[string]int{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fl := strings.Split(sc.Text(), "\t")
		if len(fl) != 7 {
			continue
		}
		minute, _ := strconv.ParseInt(fl[0], 10, 64)
		inBreak := breaks[minute] || breaks[minute-60] || breaks[minute+60]
		for c := range strings.SplitSeq(fl[6], ",") {
			k, v, _ := strings.Cut(c, "=")
			n, _ := strconv.Atoi(v)
			switch {
			case k == "ok" || k == "saturated":
			case (k == "net" || k == "timeout") && inBreak:
			default:
				counts[fl[1]+" "+k] += n
			}
		}
	}
	out := make([]string, 0, len(counts))
	for k, n := range counts {
		out = append(out, fmt.Sprintf("%s: %d", k, n))
	}
	slices.Sort(out)
	return out
}

// fullRewalkDeadline bounds the wait for the server's full re-walk job.
const fullRewalkDeadline = 2 * time.Hour

// auditVerdict asks for the incremental verdict and, with full, runs a whole
// re-walk as the server's background job and waits for its result.
func auditVerdict(a *api, full bool) ([]string, error) {
	var v struct {
		Valid   bool   `json:"valid"`
		Status  string `json:"status"`
		Mode    string `json:"mode"`
		HeadID  int64  `json:"head_id"`
		Chained int64  `json:"chained_events"`
		Reason  string `json:"reason"`
	}
	if err := a.call("GET", "/api/v1/audit/verify", nil, &v); err != nil {
		return nil, err
	}
	lines := []string{fmt.Sprintf("incremental: status=%s valid=%t head_id=%d chained_events=%d %s", v.Status, v.Valid, v.HeadID, v.Chained, v.Reason)}
	if !v.Valid {
		return lines, fmt.Errorf("incremental verdict %s: %s", v.Status, v.Reason)
	}
	if !full {
		return lines, nil
	}
	// A server without a signing key answers ?full=true with the plain report
	// and no job: that report is the full verdict.
	var job struct {
		JobID   string `json:"job_id"`
		Valid   bool   `json:"valid"`
		Status  string `json:"status"`
		Chained int64  `json:"chained_events"`
	}
	if err := a.call("GET", "/api/v1/audit/verify?full=true", nil, &job); err != nil {
		return lines, err
	}
	if job.JobID == "" {
		lines = append(lines, fmt.Sprintf("full: no job (plain report) status=%s valid=%t chained_events=%d", job.Status, job.Valid, job.Chained))
		if !job.Valid {
			return lines, fmt.Errorf("full re-walk verdict %s", job.Status)
		}
		return lines, nil
	}
	start := time.Now()
	for {
		if time.Since(start) > fullRewalkDeadline {
			return lines, fmt.Errorf("full re-walk did not finish within %s", fullRewalkDeadline)
		}
		time.Sleep(5 * time.Second)
		var j struct {
			State  string `json:"state"`
			Error  string `json:"error"`
			Result *struct {
				Valid   bool   `json:"valid"`
				Status  string `json:"status"`
				Chained int64  `json:"chained_events"`
			} `json:"result"`
		}
		if err := a.call("GET", "/api/v1/audit/verify/jobs/"+url.PathEscape(job.JobID), nil, &j); err != nil {
			return lines, err
		}
		if j.State == "running" {
			continue
		}
		if j.Result == nil {
			return lines, fmt.Errorf("full re-walk %s: %s", j.State, j.Error)
		}
		lines = append(lines, fmt.Sprintf("full: state=%s status=%s valid=%t chained_events=%d took=%s",
			j.State, j.Result.Status, j.Result.Valid, j.Result.Chained, time.Since(start).Round(time.Second)))
		if !j.Result.Valid {
			return lines, fmt.Errorf("full re-walk verdict %s", j.Result.Status)
		}
		return lines, nil
	}
}

func (r *verifyResult) write(path string, nWrites int) error {
	var b strings.Builder
	verdict := "PASS"
	if len(r.failures) > 0 || len(r.unexplained) > 0 {
		verdict = "FAIL"
	}
	fmt.Fprintf(&b, "verify %s at %s\n", verdict, time.Now().UTC().Format(time.RFC3339))
	fmt.Fprintf(&b, "ledger writes: %d\nsecrets checked: %d (skipped, written during the check: %d)\n", nWrites, r.checked, r.moving)
	fmt.Fprintf(&b, "unknown writes resolved: present %d, absent %d (never half-written: a value outside the ledger fails)\n", r.unknownPresent, r.unknownAbsent)
	fmt.Fprintf(&b, "unknown creates resolved absent: %d\n", r.absentOK)
	for _, l := range r.auditLine {
		fmt.Fprintf(&b, "audit %s\n", l)
	}
	fmt.Fprintf(&b, "unexplained errors: %d kinds\n", len(r.unexplained))
	for _, l := range r.unexplained {
		fmt.Fprintf(&b, "  %s\n", l)
	}
	for _, l := range r.failures {
		fmt.Fprintf(&b, "FAIL %s\n", l)
	}
	fmt.Print(b.String())
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		return err
	}
	if verdict == "FAIL" {
		return errors.New("verify failed: " + path)
	}
	return nil
}
