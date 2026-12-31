// config_posture_oracle_test.go -- KPOSTURE-1: the configuration posture oracle.
//
// For a generated (or sample) configuration: write it as a file, set the
// environment, config.Load, Config.Validate, NewRouter over a real core, then
// run checkRouterPosture. If the server "starts" (all of those succeed) and a
// posture property is violated without a registry-listed relaxing switch in
// effect, that is CONFIG-ACCEPTED-UNSAFE. If any step refuses, the outcome is
// "refused" and nothing further is asserted.
//
// What it does NOT verify: internal/startup.ValidateStartup (file permission and
// key-material checks need a real filesystem layout, so a configuration this
// oracle calls "accepted" may still be refused by the real boot), TLS on a real
// socket, and anything docs/fuzzing/config-posture.md lists as out of scope.
// "Accepted" here means Load+Validate+NewRouter, a superset of what boots.
package http

import (
	"crypto/sha256"
	"encoding/hex"
	"math/rand"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"

	yaml "go.yaml.in/yaml/v4"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/i18n"
)

type postureOutcome struct {
	Stage      string // "load", "validate", "router", "accepted"
	Err        string
	Violations []postureViolation
	Relaxed    []string // registry names in effect (informational)
	Implicit   []string // subset of Relaxed where no SourcePaths key is written: the DEFAULT is the weak state
	Routes     int
}

// routerWrap lets a test plant a defect between NewRouter and the checker. It
// receives the generated key tree so a plant can key on a key being absent.
type routerWrap func(raw map[string]any, h http.Handler) http.Handler

func hasPath(m map[string]any, path ...string) bool {
	for i, p := range path {
		v, ok := m[p]
		if !ok {
			return false
		}
		if i == len(path)-1 {
			return true
		}
		m, ok = v.(map[string]any)
		if !ok {
			return false
		}
	}
	return false
}

func sha8(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])[:16]
}

// structuralChecks are the P2/P6/P10 properties that live in the accepted
// struct, not in a request.
func structuralChecks(cfg *config.Config) []postureViolation {
	var out []postureViolation
	for _, o := range cfg.Server.HTTP.AllowedOrigins {
		if o == "*" {
			out = append(out, postureViolation{"P6", "wildcard allowed_origins accepted"})
		}
	}
	for _, inst := range []config.ServerInstanceConfig{cfg.Server.HTTP, cfg.Server.GRPC} {
		if inst.TLSMode != "" && inst.TLSMode != "strict" {
			out = append(out, postureViolation{"P2", "unknown tls_mode accepted"})
		}
		// Same scope as the product: allowed_ciphers is read only for an enabled
		// listener and each name is trimmed before the lookup (Validate,
		// ResolveCipherSuites). A name on a disabled listener is never used.
		if inst.Enabled {
			for _, c := range inst.TLS.AllowedCiphers {
				if _, ok := config.SecureCipherSuiteNames[strings.TrimSpace(c)]; !ok {
					out = append(out, postureViolation{"P2", "cipher name outside the allowlist accepted"})
				}
			}
		}
		if inst.TLS.Enabled && (inst.TLS.CertFile == "" || inst.TLS.KeyFile == "") {
			out = append(out, postureViolation{"P2", "TLS enabled without cert/key accepted"})
		}
	}
	switch cfg.Storage.Type {
	case "local", "sqlite", "postgres", "postgresql", "remote":
	default:
		out = append(out, postureViolation{"P10", "blank or unknown storage.type accepted"})
	}
	return out
}

// runPosture is the oracle for one configuration (raw tree + env).
func runPosture(t *testing.T, raw map[string]any, env map[string]string, conflict bool, wrap routerWrap) (postureOutcome, []byte) {
	t.Helper()
	data, err := yaml.Marshal(raw)
	if err != nil {
		return postureOutcome{Stage: "load", Err: "marshal: " + err.Error()}, nil
	}
	return runPostureYAML(t, data, raw, env, conflict, wrap)
}

// runPostureYAML is runPosture over configuration bytes as they would sit in a file.
func runPostureYAML(t *testing.T, data []byte, raw map[string]any, env map[string]string, conflict bool, wrap routerWrap) (postureOutcome, []byte) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "keyorix.yaml")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	for k, v := range env {
		t.Setenv(k, v)
	}
	cfg, err := config.Load(path)
	if err != nil {
		return postureOutcome{Stage: "load", Err: err.Error()}, data
	}
	if err := cfg.Validate(); err != nil {
		return postureOutcome{Stage: "validate", Err: err.Error()}, data
	}
	out := postureOutcome{Stage: "accepted"}
	if conflict {
		out.Violations = append(out.Violations, postureViolation{"E1", "secret variable and its _FILE twin both set, accepted"})
	}
	out.Violations = append(out.Violations, structuralChecks(cfg)...)

	c := newTestCore(t)
	h, err := NewRouter(cfg, c)
	if err != nil {
		return postureOutcome{Stage: "router", Err: err.Error()}, data
	}
	walk := h
	if wrap != nil {
		h = wrap(raw, h)
	}
	res := checkRouterPosture(t, cfg, h, walk)
	out.Violations = append(out.Violations, res.Violations...)
	out.Routes = res.Routes
	for _, s := range config.InsecureSettingsRegistry {
		if s.InEffect != nil && s.InEffect(cfg) {
			out.Relaxed = append(out.Relaxed, s.Name)
			explicit := false
			for _, sp := range s.SourcePaths {
				if hasPath(raw, strings.Split(sp, ".")...) {
					explicit = true
				}
			}
			if !explicit {
				out.Implicit = append(out.Implicit, s.Name)
			}
		}
	}
	return out, data
}

func postureBytes(seed int64, n int) []byte {
	b := make([]byte, n)
	rand.New(rand.NewSource(seed)).Read(b)
	return b
}

func runFromBytes(t *testing.T, data []byte, wrap routerWrap) (postureOutcome, []byte) {
	src := &byteSrc{b: data}
	var raw map[string]any
	if sel := src.next(); sel%3 == 0 && len(postureSamples()) > 0 {
		// One run in three overlays the random keys on a shipped sample.
		samples := postureSamples()
		raw = mergeMaps(cloneTree(samples[int(sel/3)%len(samples)].tree), genStruct(reflect.TypeFor[config.Config](), src, 0, 8+src.pick(20)))
	} else {
		raw = genConfigMap(src)
	}
	env, conflict := genEnv(src)
	return runPosture(t, raw, env, conflict, wrap)
}

func reportUnsafe(t *testing.T, o postureOutcome, yamlBytes []byte) {
	t.Helper()
	for _, v := range o.Violations {
		// Hashes only: the generated configuration is never written to the log.
		t.Errorf("CONFIG-ACCEPTED-UNSAFE %s (config sha256:%s)", v, sha8(yamlBytes))
	}
}

// TestConfigPostureOracle_Seeded runs a deterministic population through the oracle.
func TestConfigPostureOracle_Seeded(t *testing.T) {
	if err := i18n.InitializeForTesting(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(i18n.ResetForTesting)
	n := 150
	if v, err := strconv.Atoi(os.Getenv("KPOSTURE_SEEDS")); err == nil && v > 0 {
		n = v // wider survey; the default keeps the test fast
	}
	stages := map[string]int{}
	refusals := map[string]int{}
	implicit := map[string]int{}
	for seed := int64(1); seed <= int64(n); seed++ {
		// A subtest per seed: t.Setenv is restored when the subtest ends, so one
		// configuration's environment never leaks into the next.
		t.Run("seed"+strconv.FormatInt(seed, 10), func(t *testing.T) {
			o, data := runFromBytes(t, postureBytes(seed, 4096), nil)
			stages[o.Stage]++
			if o.Stage != "accepted" {
				refusals[o.Err]++
			}
			if o.Stage == "accepted" {
				reportUnsafe(t, o, data)
				for _, n := range o.Implicit {
					implicit[n]++
				}
			}
		})
	}
	for e, c := range refusals {
		t.Logf("refusal x%d: %.150s", c, e)
	}
	t.Logf("accepted configurations whose weak state is the DEFAULT (key not written): %v", implicit)
	t.Logf("stages over %d generated configurations: %v", n, stages)
	// Anti-vacuity: an oracle that refuses everything proves nothing.
	if stages["accepted"] < n/10 {
		t.Fatalf("only %d of %d generated configurations reached the checker; the generator is too hostile to test posture", stages["accepted"], n)
	}
}

func FuzzConfigPostureFromBytes(f *testing.F) {
	for s := int64(1); s <= 4; s++ {
		f.Add(postureBytes(s, 512))
	}
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		if err := i18n.InitializeForTesting(); err != nil {
			t.Fatal(err)
		}
		defer i18n.ResetForTesting()
		o, y := runFromBytes(t, data, nil)
		if o.Stage == "accepted" {
			reportUnsafe(t, o, y)
		}
	})
}

// plantAuthOffWhenKeyAbsent is the planted defect for the red proof: the
// "default" for a missing key switches authentication off (every /api route
// answers 200 to anyone). It is a test-side wrapper, not a production edit.
func plantAuthOffWhenKeyAbsent(raw map[string]any, h http.Handler) http.Handler {
	if hasPath(raw, "server", "http", "max_request_body_bytes") {
		return h
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.URL.Path) >= 8 && r.URL.Path[:8] == "/api/v1/" && r.URL.Path != "/api/v1/version" {
			w.WriteHeader(http.StatusOK)
			return
		}
		h.ServeHTTP(w, r)
	})
}

// TestConfigPostureOracle_PlantedDefaultCaught is the red/green proof: with the
// plant the oracle reports P1 on configurations lacking the key; without it,
// none; with the plant but the key present, none.
func TestConfigPostureOracle_PlantedDefaultCaught(t *testing.T) {
	if err := i18n.InitializeForTesting(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(i18n.ResetForTesting)
	raw := genBase()
	red, _ := runPosture(t, raw, nil, false, plantAuthOffWhenKeyAbsent)
	if red.Stage != "accepted" {
		t.Fatalf("premise: base configuration must be accepted, got %s (%s)", red.Stage, red.Err)
	}
	got := false
	for _, v := range red.Violations {
		if v.Prop == "P1" {
			got = true
		}
	}
	if !got {
		t.Fatalf("RED: planted default (auth off when key absent) not detected; violations=%v", red.Violations)
	}
	green, _ := runPosture(t, raw, nil, false, nil)
	if len(green.Violations) != 0 {
		t.Fatalf("GREEN: unplanted baseline reports violations: %v", green.Violations)
	}
	raw2 := genBase()
	raw2["server"].(map[string]any)["http"].(map[string]any)["max_request_body_bytes"] = 1048576
	keyed, _ := runPosture(t, raw2, nil, false, plantAuthOffWhenKeyAbsent)
	if len(keyed.Violations) != 0 {
		t.Fatalf("plant must be inert when the key is present; got %v", keyed.Violations)
	}
}

// TestPostureCheckerDetectsMutations watches each probed property fail.
func TestPostureCheckerDetectsMutations(t *testing.T) {
	if err := i18n.InitializeForTesting(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(i18n.ResetForTesting)
	cfg := &config.Config{}
	cfg.Server.HTTP.Enabled = true
	cfg.Server.HTTP.Port = "8080"
	cfg.Server.HTTP.MetricsToken = "posture-metrics-token"
	c := newTestCore(t)
	good, err := NewRouter(cfg, c)
	if err != nil {
		t.Fatal(err)
	}
	if r := checkRouterPosture(t, cfg, good, good); len(r.Violations) != 0 || r.Routes < 50 {
		t.Fatalf("known-good router must pass (routes=%d): %v", r.Routes, r.Violations)
	}
	mut := map[string]struct {
		prop string
		wrap func(http.Handler) http.Handler
	}{
		"strip-headers": {"P5", func(h http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				h.ServeHTTP(&headerStripper{ResponseWriter: w}, r)
			})
		}},
		"echo-origin": {"P6", func(h http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
				h.ServeHTTP(w, r)
			})
		}},
		"pprof": {"P8", func(h http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasPrefix(r.URL.Path, "/debug/pprof") || r.URL.Path == "/debug/vars" {
					w.WriteHeader(200)
					return
				}
				h.ServeHTTP(w, r)
			})
		}},
		"anon-profile": {"P1", func(h http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/api/v1/auth/profile" {
					w.WriteHeader(200)
					return
				}
				h.ServeHTTP(w, r)
			})
		}},
	}
	for name, m := range mut {
		t.Run(name, func(t *testing.T) {
			r := checkRouterPosture(t, cfg, m.wrap(good), good)
			for _, v := range r.Violations {
				if v.Prop == m.prop {
					return
				}
			}
			t.Fatalf("mutation %s not detected as %s; violations=%v", name, m.prop, r.Violations)
		})
	}
}

type headerStripper struct{ http.ResponseWriter }

func (s *headerStripper) WriteHeader(code int) {
	h := s.ResponseWriter.Header()
	for _, k := range []string{"X-Content-Type-Options", "X-Frame-Options", "Content-Security-Policy", "Referrer-Policy", "Cross-Origin-Resource-Policy", "Permissions-Policy"} {
		h.Del(k)
	}
	s.ResponseWriter.WriteHeader(code)
}
func (s *headerStripper) Write(b []byte) (int, error) {
	s.WriteHeader(200)
	return s.ResponseWriter.Write(b)
}

func TestPostureRelaxersAreRegistryNames(t *testing.T) {
	known := map[string]bool{}
	for _, s := range config.InsecureSettingsRegistry {
		known[s.Name] = true
	}
	for p, names := range postureRelaxers {
		for _, n := range names {
			if !known[n] {
				t.Errorf("%s relaxer %q is not an InsecureSettingsRegistry entry", p, n)
			}
		}
	}
}

// TestStructuralChecksWatchedFailing: each structural property is red on a
// known-bad struct and green on a known-good one.
func TestStructuralChecksWatchedFailing(t *testing.T) {
	good := &config.Config{}
	good.Storage.Type = "local"
	if v := structuralChecks(good); len(v) != 0 {
		t.Fatalf("known-good must pass: %v", v)
	}
	bad := map[string]func(*config.Config){
		"P6":  func(c *config.Config) { c.Server.HTTP.AllowedOrigins = []string{"*"} },
		"P2a": func(c *config.Config) { c.Server.HTTP.TLSMode = "lax" },
		"P2b": func(c *config.Config) {
			c.Server.GRPC.Enabled = true
			c.Server.GRPC.TLS.AllowedCiphers = []string{"TLS_RC4_128_SHA"}
		},
		"P2c": func(c *config.Config) { c.Server.HTTP.TLS.Enabled = true },
		"P10": func(c *config.Config) { c.Storage.Type = "" },
	}
	for name, mutate := range bad {
		c := &config.Config{}
		c.Storage.Type = "local"
		mutate(c)
		if len(structuralChecks(c)) == 0 {
			t.Errorf("%s: known-bad struct not flagged", name)
		}
	}
}

// ---- survey: the shipped samples as seeds (item 6) ----

type postureSample struct {
	name string
	data []byte
	tree map[string]any // nil when the file is not a plain YAML document
}

var postureSampleFiles = []string{
	"../../configs/dev.yaml",
	"../../configs/test.yaml",
	"../../configs/keyorix.yaml.tpl",
	"../config/production.yaml",
	"../config/web-enabled.yaml",
}

var (
	postureSamplesOnce sync.Once
	postureSamplesVal  []postureSample
)

// postureSamples returns the samples that parse as a YAML mapping.
func postureSamples() []postureSample {
	postureSamplesOnce.Do(func() {
		for _, f := range postureSampleFiles {
			data, err := os.ReadFile(f)
			if err != nil {
				continue
			}
			var tree map[string]any
			if yaml.Unmarshal(data, &tree) != nil || tree == nil {
				continue
			}
			postureSamplesVal = append(postureSamplesVal, postureSample{name: filepath.Base(f), data: data, tree: tree})
		}
	})
	return postureSamplesVal
}

func cloneTree(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		if sub, ok := v.(map[string]any); ok {
			out[k] = cloneTree(sub)
		} else {
			out[k] = v
		}
	}
	return out
}

// TestConfigPostureSurvey loads every shipped sample as written and reports,
// per sample, the stage it reached and any posture violation. Classification of
// a violation is a reviewer decision recorded outside the repository; this test
// only fails on CONFIG-ACCEPTED-UNSAFE for a sample the doc does not already
// expect (none today).
func TestConfigPostureSurvey(t *testing.T) {
	if err := i18n.InitializeForTesting(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(i18n.ResetForTesting)
	if len(postureSamples()) == 0 {
		t.Fatal("no sample parsed; the survey would be vacuous")
	}
	for _, s := range postureSamples() {
		t.Run(s.name, func(t *testing.T) {
			o, _ := runPostureYAML(t, s.data, s.tree, nil, false, nil)
			t.Logf("SURVEY %s: stage=%s implicit=%v relaxed=%v routes=%d violations=%v err=%.120s", s.name, o.Stage, o.Implicit, o.Relaxed, o.Routes, o.Violations, o.Err)
			if o.Stage == "accepted" {
				reportUnsafe(t, o, s.data)
			}
		})
	}
}
