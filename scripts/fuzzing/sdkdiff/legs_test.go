package sdkdiff

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// leg is one way of executing a sequence. The raw leg has no call function: it
// sends the OpenAPI-described request itself. An SDK leg runs a stub (a tiny
// JSON-in/JSON-out program that calls the SDK) once per step it supports; the
// steps the SDK has no operation for are delegated to the raw client.
type leg struct {
	name string
	skip string // non-empty: the leg did not run, and why
	call func(req map[string]any) (stubResp, error)
}

type stubResp struct {
	Status      string `json:"status"` // ok | error | absent
	Class       string `json:"class"`
	HTTPStatus  int    `json:"http_status"`
	Native      string `json:"native"`
	ID          uint   `json:"id"`
	ValueSha    string `json:"value_sha"`
	Count       int    `json:"count"`
	DriverError string `json:"driver_error"`
}

func repoRoot() string {
	wd, err := os.Getwd()
	if err != nil {
		return ""
	}
	r, _ := filepath.Abs(filepath.Join(wd, "..", "..", ".."))
	return r
}

func stubsDir() string { return filepath.Join(repoRoot(), "scripts", "fuzzing", "sdkdiff", "stubs") }

func isFile(p string) bool { st, err := os.Stat(p); return err == nil && st.Mode().IsRegular() }

// findSDKs returns the keyorix-sdks checkout named by SDKDIFF_SDKS_DIR, "" when
// it is unset (the SDK legs are then skipped). It is opt-in: a sibling clone is
// not picked up, so a plain `go test ./...` never builds or runs foreign code.
func findSDKs() string {
	if d := os.Getenv("SDKDIFF_SDKS_DIR"); d != "" {
		if a, err := filepath.Abs(d); err == nil {
			return a
		}
	}
	return ""
}

func skipped(name, why string) *leg { return &leg{name: name, skip: why} }

// runStub sends req to the stub and decodes its last stdout line. The request
// carries a token, so nothing from it (and no token) goes into an error text.
func runStub(mk func(ctx context.Context) *exec.Cmd, req map[string]any) (stubResp, error) {
	in, err := json.Marshal(req)
	if err != nil {
		return stubResp{}, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := mk(ctx)
	var out, errb bytes.Buffer
	cmd.Stdin, cmd.Stdout, cmd.Stderr = bytes.NewReader(in), &out, &errb
	scrub := func(s string) string {
		if tok, _ := req["token"].(string); tok != "" {
			s = strings.ReplaceAll(s, tok, "<token>")
		}
		if len(s) > 300 {
			s = s[:300] + "…"
		}
		return s
	}
	if err := cmd.Run(); err != nil {
		return stubResp{}, fmt.Errorf("stub failed: %v: %s", err, scrub(errb.String()))
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	var r stubResp
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &r); err != nil {
		return stubResp{}, fmt.Errorf("stub output not JSON: %s", scrub(out.String()))
	}
	return r, nil
}

// goLeg builds the Go stub against the SDK in sdkGoDir (a checkout, or a copy
// with a planted defect) and returns the leg. The stub is built as its own
// module in a temporary directory (the repository keeps only stubs/go/main.go.txt,
// so no nested go.mod is tracked) whose replace directive names sdkGoDir.
func goLeg(tb testing.TB, sdkGoDir string) *leg {
	tb.Helper()
	const name = "go"
	if _, err := exec.LookPath("go"); err != nil {
		return skipped(name, "go toolchain not found on PATH")
	}
	if !isFile(filepath.Join(sdkGoDir, "keyorix.go")) {
		return skipped(name, "no Go SDK checkout (set SDKDIFF_SDKS_DIR to a keyorix-sdks clone)")
	}
	dir := tb.TempDir()
	src := filepath.Join(dir, "src")
	if err := os.MkdirAll(src, 0o700); err != nil {
		tb.Fatalf("create stub build dir: %v", err)
	}
	code, err := os.ReadFile(filepath.Join(stubsDir(), "go", "main.go.txt"))
	if err != nil {
		tb.Fatalf("read Go stub source: %v", err)
	}
	mod := "module sdkdiff-stub-go\n\ngo 1.26.2\n\nrequire github.com/keyorixhq/keyorix-sdks/go v0.0.0\n\n" +
		"replace github.com/keyorixhq/keyorix-sdks/go => " + sdkGoDir + "\n"
	if err := os.WriteFile(filepath.Join(src, "main.go"), code, 0o600); err != nil {
		tb.Fatalf("write stub source: %v", err)
	}
	if err := os.WriteFile(filepath.Join(src, "go.mod"), []byte(mod), 0o600); err != nil {
		tb.Fatalf("write go.mod: %v", err)
	}
	bin := filepath.Join(dir, "stub")
	cmd := exec.Command("go", "build", "-o", bin, ".")
	cmd.Dir = src
	cmd.Env = append(os.Environ(), "GOFLAGS=-mod=mod", "GOWORK=off", "GOTOOLCHAIN=local")
	if out, err := cmd.CombinedOutput(); err != nil {
		tb.Fatalf("building the Go stub against %s failed: %v\n%s", filepath.Base(sdkGoDir), err, firstLines(string(out), 15))
	}
	return &leg{name: name, call: func(req map[string]any) (stubResp, error) {
		return runStub(func(ctx context.Context) *exec.Cmd { return exec.CommandContext(ctx, bin) }, req)
	}}
}

func firstLines(s string, n int) string {
	l := strings.Split(s, "\n")
	if len(l) > n {
		l = l[:n]
	}
	return strings.Join(l, "\n")
}

// interpreterLeg is the shared shape of the Node and Python legs: probe the
// runtime, probe the SDK checkout, run `<runtime> <flags> <stub>`.
func interpreterLeg(name, bin, probeArg, sdkFile, stubFile string, flags []string, sdks string) *leg {
	path, err := exec.LookPath(bin)
	if err != nil {
		return skipped(name, bin+" not found on PATH")
	}
	if err := exec.Command(path, probeArg).Run(); err != nil {
		return skipped(name, bin+" is present but not runnable ("+probeArg+" failed)")
	}
	if sdks == "" || !isFile(filepath.Join(sdks, sdkFile)) {
		return skipped(name, "no "+name+" SDK checkout (set SDKDIFF_SDKS_DIR to a keyorix-sdks clone)")
	}
	stub := filepath.Join(stubsDir(), stubFile)
	return &leg{name: name, call: func(req map[string]any) (stubResp, error) {
		return runStub(func(ctx context.Context) *exec.Cmd {
			c := exec.CommandContext(ctx, path, append(append([]string{}, flags...), stub)...)
			c.Env = append(os.Environ(), "SDKDIFF_SDKS_DIR="+sdks)
			return c
		}, req)
	}}
}

func javaLeg(tb testing.TB, sdks string) *leg {
	const name = "java"
	java, err := exec.LookPath("java")
	if err != nil {
		return skipped(name, "java not found on PATH")
	}
	javac, err := exec.LookPath("javac")
	if err != nil {
		return skipped(name, "javac not found on PATH")
	}
	if err := exec.Command(java, "-version").Run(); err != nil {
		return skipped(name, "java is present but there is no runtime (java -version failed)")
	}
	src := filepath.Join(sdks, "java", "src", "main", "java")
	if sdks == "" || !isFile(filepath.Join(src, "com", "keyorix", "KeyorixClient.java")) {
		return skipped(name, "no java SDK checkout (set SDKDIFF_SDKS_DIR to a keyorix-sdks clone)")
	}
	out := tb.TempDir()
	// The repository keeps the stub as Stub.java.txt; javac needs the .java name.
	stubSrc := filepath.Join(out, "Stub.java")
	code, err := os.ReadFile(filepath.Join(stubsDir(), "java", "Stub.java.txt"))
	if err != nil {
		tb.Fatalf("read Java stub source: %v", err)
	}
	if err := os.WriteFile(stubSrc, code, 0o600); err != nil {
		tb.Fatalf("write Java stub source: %v", err)
	}
	cmd := exec.Command(javac, "-d", out, "-sourcepath", src, stubSrc)
	if b, err := cmd.CombinedOutput(); err != nil {
		return skipped(name, "compiling the Java stub failed: "+firstLines(string(b), 3))
	}
	return &leg{name: name, call: func(req map[string]any) (stubResp, error) {
		return runStub(func(ctx context.Context) *exec.Cmd { return exec.CommandContext(ctx, java, "-cp", out, "Stub") }, req)
	}}
}

// allLegs returns the raw leg and every SDK leg (skipped ones included, with
// the reason, so a report can list them).
func allLegs(tb testing.TB) (raw *leg, sdkLegs []*leg) {
	tb.Helper()
	sdks := findSDKs()
	sdkLegs = []*leg{
		goLeg(tb, filepath.Join(sdks, "go")),
		interpreterLeg("node", "node", "--version", filepath.Join("node", "keyorix.js"), filepath.Join("node", "stub.js"), nil, sdks),
		interpreterLeg("python", "python3", "--version", filepath.Join("python", "keyorix.py"), filepath.Join("python", "stub.py"), []string{"-I"}, sdks),
		javaLeg(tb, sdks),
	}
	return &leg{name: "raw"}, sdkLegs
}

// ---- running a sequence --------------------------------------------------

var tplParam = regexp.MustCompile(`\{[^}]*\}`)

type runState struct {
	tb       testing.TB
	w        *world
	spec     *Spec
	seq      Sequence
	leg      *leg
	name     string // secret name (set by the create step, used by SDK name-based ops)
	secretID uint
	patID    uint
	patTok   string // the token created by createPAT: kept in memory, never printed
}

// runSequence executes seq in a fresh world through l and observes it.
func runSequence(tb testing.TB, spec *Spec, seq Sequence, l *leg) Observation {
	tb.Helper()
	if l.skip != "" {
		return Observation{Leg: l.name, Skipped: l.skip}
	}
	rs := &runState{tb: tb, w: newWorld(tb), spec: spec, seq: seq, leg: l}
	obs := Observation{Leg: l.name}
	for _, st := range seq.Steps {
		obs.Steps = append(obs.Steps, rs.step(st))
	}
	obs.State, obs.Audit = rs.w.snapshot()
	return obs
}

func (rs *runState) step(st Step) StepObs {
	w, op := rs.w, rs.spec.ByID[st.Op]
	before := w.logLen()
	delegated := true
	sdkClass := ""
	var resp stubResp
	if req, ok := rs.sdkReq(st); ok && rs.leg.call != nil {
		delegated = false
		var err error
		resp, err = rs.leg.call(req)
		if err != nil {
			rs.tb.Fatalf("%s leg, %s: %v", rs.leg.name, st.Op, err)
		}
		if resp.DriverError != "" || resp.Status == "absent" {
			rs.tb.Fatalf("%s leg, %s: stub did not run the operation (%s %s)", rs.leg.name, st.Op, resp.Status, resp.DriverError)
		}
		sdkClass = resp.Class
		if resp.Status == "ok" {
			sdkClass = "ok"
		}
	} else {
		rs.raw(st)
	}
	if st.Op == "createSecret" {
		body, _ := st.Args["body"].(map[string]any)
		rs.name, _ = body["name"].(string)
		w.db.Raw("SELECT COALESCE(MAX(id),0) FROM secret_nodes WHERE name = ? AND environment_id = ?", rs.name, w.envs[rs.seq.Scope.Project+"/"+rs.seq.Scope.Env]).Scan(&rs.secretID)
	}

	so := StepObs{Op: st.Op, Delegated: delegated}
	want := tplParam.ReplaceAllString(op.Path, "{n}")
	var last, intent RawReq
	for _, r := range w.logSince(before) {
		n := Normalise(r)
		if r.Method != "GET" {
			so.Mutating = append(so.Mutating, n)
		}
		last = r
		// the intent request is the last one that targets the operation's path;
		// an SDK's name-resolution lookups before it are not part of the intent
		if r.Method == op.Method && n.Path == want {
			so.Final, so.Shape, intent = n, Shape(r.Resp), r
		}
	}
	if so.Final == (WireReq{}) && delegated {
		so.Final, so.Shape, intent = Normalise(last), Shape(last.Resp), last
	}
	so.Status = so.Final.Status
	so.Class = ClassFor(so.Status)
	if !delegated {
		so.Class = sdkClass
	}
	// What the client handed back to its caller: for the raw leg, what it read
	// from the response; for an SDK leg, what the stub reports the SDK decoded.
	switch {
	case !delegated:
		so.ValueSha, so.Count = resp.ValueSha, resp.Count
	case st.Op == "getSecret" && so.Class == "ok":
		so.ValueSha = valueOf(intent.Resp)
	case st.Op == "listSecrets" && so.Class == "ok":
		so.Count = listCount(intent.Resp)
	}
	return so
}

// sdkReq maps a step onto the stub vocabulary; ok=false for operations the
// SDKs do not have (rotate, rollback, restore, tokens, membership).
func (rs *runState) sdkReq(st Step) (map[string]any, bool) {
	req := map[string]any{
		"server": rs.w.srv.URL, "token": rs.w.admin,
		"project": rs.seq.Scope.Project, "environment": rs.seq.Scope.Env, "name": rs.name,
	}
	body, _ := st.Args["body"].(map[string]any)
	str := func(k string) string { s, _ := body[k].(string); return s }
	switch st.Op {
	case "createSecret":
		req["op"], req["name"], req["value"], req["description"] = "create_secret", str("name"), str("value"), str("description")
	case "updateSecret":
		req["op"], req["value"] = "update_secret", str("value")
	case "getSecret":
		if v, _ := st.Args["include_value"].(bool); !v {
			return nil, false
		}
		req["op"] = "get_secret"
	case "deleteSecret":
		req["op"] = "delete_secret"
	case "listSecrets":
		if v, _ := st.Args["as_token"].(bool); !v {
			return nil, false
		}
		req["op"], req["token"] = "list_secrets", rs.patTok
	default:
		return nil, false
	}
	return req, true
}

// raw sends the OpenAPI-described request for st directly.
func (rs *runState) raw(st Step) {
	w, sc := rs.w, rs.seq.Scope
	op := rs.spec.ByID[st.Op]
	tok := w.admin
	pid, eid := w.projects[sc.Project], w.envs[sc.Project+"/"+sc.Env]
	id := rs.secretID
	var body map[string]any
	if b, ok := st.Args["body"].(map[string]any); ok {
		body = make(map[string]any, len(b)+2)
		for k, v := range b {
			if s, ok := v.(string); ok {
				switch s {
				case "$member":
					v = w.memberID
				case "$env":
					v = eid
				case "$project":
					v = pid
				}
			}
			body[k] = v
		}
	}
	query := ""
	switch st.Op {
	case "getSecret":
		if v, _ := st.Args["include_value"].(bool); v {
			query = "?include_value=true"
		}
	case "listSecrets":
		query = fmt.Sprintf("?project_id=%d&environment_id=%d&page=1&page_size=100", pid, eid)
		if v, _ := st.Args["as_token"].(bool); v {
			tok = rs.patTok
		}
	case "revokePAT":
		id = rs.patID
	case "addProjectMember", "listProjectMembers", "removeProjectMember":
		id = pid
	}
	path := strings.NewReplacer("{id}", strconv.FormatUint(uint64(id), 10), "{userId}", strconv.FormatUint(uint64(w.memberID), 10)).Replace(op.Path)
	if strings.ContainsAny(path, "{}") {
		rs.tb.Fatalf("unfilled path parameter in %s %s", st.Op, op.Path)
	}
	var payload any
	if body != nil {
		payload = body
	}
	code, resp := w.call(tok, op.Method, path+query, payload)
	if st.Op == "createPAT" && code/100 == 2 {
		var r struct {
			Data struct {
				Token string `json:"token"`
				Pat   struct {
					ID uint `json:"id"`
				} `json:"pat"`
			} `json:"data"`
		}
		if json.Unmarshal(resp, &r) == nil {
			rs.patTok, rs.patID = r.Data.Token, r.Data.Pat.ID
		}
	}
}
