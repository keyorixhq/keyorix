// Package sast2fuzz closes the loop "static-analysis alert -> in-wall harness
// skeleton with a sink-reached beacon -> dynamic annotation". It is offline
// and deterministic: SARIF in, Go source and TSV out, no network, no model
// calls, no timestamps. Generated harnesses are UNTRUSTED leads: each one
// starts with f.Skip and stays inert until a human fills the fixture and the
// oracle and deletes that line. See docs/fuzzing/sast2fuzz.md.
package sast2fuzz

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// Sink kinds. Each has its own skeleton template (seeds, fixture hint, oracle).
const (
	KindPath    = "path"
	KindSQL     = "sql"
	KindCommand = "command"
	KindSSRF    = "ssrf"
	KindDeser   = "deserialization"
	KindCrypto  = "crypto"
)

// Kinds lists every sink kind in a stable order.
var Kinds = []string{KindPath, KindSQL, KindCommand, KindSSRF, KindDeser, KindCrypto}

// Alert is one sink location, deduplicated across tools by (kind, file, line).
// It deliberately carries no alert message text: only rule ids and the place.
type Alert struct {
	ID    string   // first 12 hex of sha256(kind, file, line): stable across runs and tools
	Kind  string   // one of Kinds, or "" when Skip is set
	File  string   // module-relative, slash-separated
	Line  int      //
	Rules []string // "<tool>:<ruleId>", sorted, unique
	Skip  string   // non-empty: why no harness is emitted for this alert
}

// AlertID is the stable identity of a sink location of one kind.
func AlertID(kind, file string, line int) string {
	sum := sha256.Sum256([]byte(kind + "\x00" + file + "\x00" + strconv.Itoa(line)))
	return hex.EncodeToString(sum[:])[:12]
}

type sarifLog struct {
	Runs []struct {
		Tool struct {
			Driver struct {
				Name  string      `json:"name"`
				Rules []sarifRule `json:"rules"`
			} `json:"driver"`
		} `json:"tool"`
		Results []struct {
			RuleID    string `json:"ruleId"`
			RuleIndex *int   `json:"ruleIndex"`
			Rule      *struct {
				ID string `json:"id"`
			} `json:"rule"`
			Locations []struct {
				PhysicalLocation struct {
					ArtifactLocation struct {
						URI string `json:"uri"`
					} `json:"artifactLocation"`
					Region struct {
						StartLine int `json:"startLine"`
					} `json:"region"`
				} `json:"physicalLocation"`
			} `json:"locations"`
			Properties struct {
				Tags []string `json:"tags"`
			} `json:"properties"`
		} `json:"results"`
	} `json:"runs"`
}

type sarifRule struct {
	ID         string `json:"id"`
	Properties struct {
		Tags []string `json:"tags"`
		CWE  any      `json:"cwe"`
	} `json:"properties"`
	Relationships []struct {
		Target struct {
			ID            string `json:"id"`
			ToolComponent struct {
				Name string `json:"name"`
			} `json:"toolComponent"`
		} `json:"target"`
	} `json:"relationships"`
}

// LoadSARIF reads one or more SARIF 2.1.0 files (CodeQL, gosec, Semgrep) and
// returns the deduplicated alerts sorted by (file, line, kind). root is the
// module root used to relativise absolute or file:// URIs.
func LoadSARIF(root string, files ...string) ([]Alert, error) {
	byID := map[string]*Alert{}
	for _, f := range files {
		raw, err := os.ReadFile(f) // #nosec G304 -- operator-named SARIF file (CLI flag); parsed as JSON, never executed
		if err != nil {
			return nil, err
		}
		var lg sarifLog
		if err := json.Unmarshal(raw, &lg); err != nil {
			return nil, fmt.Errorf("%s: not SARIF JSON: %w", f, err)
		}
		for _, run := range lg.Runs {
			tool := strings.ToLower(strings.Fields(run.Tool.Driver.Name + " unknown")[0])
			rules := map[string]sarifRule{}
			for _, r := range run.Tool.Driver.Rules {
				rules[r.ID] = r
			}
			for _, res := range run.Results {
				id := res.RuleID
				if id == "" && res.Rule != nil {
					id = res.Rule.ID
				}
				if id == "" && res.RuleIndex != nil && *res.RuleIndex < len(run.Tool.Driver.Rules) {
					id = run.Tool.Driver.Rules[*res.RuleIndex].ID
				}
				if len(res.Locations) == 0 {
					continue // a result with no place cannot carry a beacon
				}
				loc := res.Locations[0].PhysicalLocation
				file, skip := normURI(root, loc.ArtifactLocation.URI)
				line := loc.Region.StartLine
				if line <= 0 && skip == "" {
					skip = "no-start-line"
				}
				r := rules[id]
				kind := ClassifyRule(tool, id, cwes(append(append([]string{}, r.Properties.Tags...), res.Properties.Tags...), r))
				if skip == "" {
					skip = skipFile(file)
				}
				if kind == "" && skip == "" {
					skip = "unknown-sink-kind"
				}
				if skip != "" {
					kind = ""
				}
				aid := AlertID(kind, file, line)
				if skip != "" {
					aid = AlertID("skip:"+skip, file, line)
				}
				a := byID[aid]
				if a == nil {
					a = &Alert{ID: aid, Kind: kind, File: file, Line: line, Skip: skip}
					byID[aid] = a
				}
				a.Rules = appendUnique(a.Rules, tool+":"+id)
			}
		}
	}
	out := make([]Alert, 0, len(byID))
	for _, a := range byID {
		sort.Strings(a.Rules)
		out = append(out, *a)
	}
	SortAlerts(out)
	return out, nil
}

// SortAlerts orders alerts by file, line, kind, id.
func SortAlerts(as []Alert) { sort.Slice(as, func(i, j int) bool { return alertLess(as[i], as[j]) }) }

func alertLess(a, b Alert) bool {
	if a.File != b.File {
		return a.File < b.File
	}
	if a.Line != b.Line {
		return a.Line < b.Line
	}
	if a.Kind != b.Kind {
		return a.Kind < b.Kind
	}
	return a.ID < b.ID
}

func appendUnique(s []string, v string) []string {
	if slices.Contains(s, v) {
		return s
	}
	return append(s, v)
}

// normURI turns a SARIF artifact URI into a module-relative slash path.
func normURI(root, uri string) (string, string) {
	orig := uri
	uri = strings.TrimPrefix(uri, "file://")
	if uri == "" {
		return "", "no-uri"
	}
	if filepath.IsAbs(uri) {
		absRoot, err := filepath.Abs(root)
		if err != nil {
			return orig, "uri-outside-root"
		}
		rel, err := filepath.Rel(absRoot, uri)
		if err != nil {
			return orig, "uri-outside-root"
		}
		uri = filepath.ToSlash(rel)
	}
	uri = path.Clean(uri)
	if uri == ".." || strings.HasPrefix(uri, "../") || strings.HasPrefix(uri, "/") {
		return orig, "uri-outside-root" // verbatim: a relativised path would depend on where root sits
	}
	return uri, ""
}

// skipFile refuses places where a harness makes no sense: tests, generated
// code (M10 found a lead inside faulty_storage_generated.go), vendored and
// testdata trees, non-Go files.
func skipFile(f string) string {
	base := path.Base(f)
	switch {
	case !strings.HasSuffix(f, ".go"):
		return "not-go-source"
	case strings.HasSuffix(f, "_test.go"):
		return "test-file"
	case strings.HasSuffix(base, "_generated.go"), strings.HasSuffix(base, ".pb.go"), strings.HasSuffix(base, "_gen.go"):
		return "generated-file"
	case strings.HasPrefix(f, "vendor/"), strings.Contains(f, "/testdata/"), strings.HasPrefix(f, "testdata/"):
		return "vendor-or-testdata"
	}
	return ""
}

var cweRe = regexp.MustCompile(`(?i)cwe[-/:_ ]?0*(\d+)`)

func cwes(tags []string, r sarifRule) []int {
	var out []int
	add := func(s string) {
		for _, m := range cweRe.FindAllStringSubmatch(s, -1) {
			if n, err := strconv.Atoi(m[1]); err == nil {
				out = append(out, n)
			}
		}
	}
	for _, t := range tags {
		add(t)
	}
	for _, rel := range r.Relationships {
		if strings.EqualFold(rel.Target.ToolComponent.Name, "cwe") {
			add("cwe-" + rel.Target.ID)
		}
	}
	if r.Properties.CWE != nil {
		add(fmt.Sprintf("cwe-%v", r.Properties.CWE))
	}
	return out
}

// ruleKinds maps well-known rule ids (gosec G-codes, CodeQL go/ queries) to a
// sink kind. Rules absent here fall through to the CWE and keyword tables.
var ruleKinds = map[string]string{
	"G304": KindPath, "G305": KindPath,
	"G201": KindSQL, "G202": KindSQL,
	"G204": KindCommand,
	"G107": KindSSRF,
	"G110": KindDeser,
	"G401": KindCrypto, "G402": KindCrypto, "G403": KindCrypto, "G404": KindCrypto, "G405": KindCrypto, "G406": KindCrypto,
	"G501": KindCrypto, "G502": KindCrypto, "G503": KindCrypto, "G504": KindCrypto, "G505": KindCrypto, "G506": KindCrypto, "G507": KindCrypto,
	"go/path-injection": KindPath, "go/zipslip": KindPath, "go/unsafe-unzip-symlink": KindPath,
	"go/sql-injection": KindSQL, "go/unsafe-quoting": KindSQL,
	"go/command-injection": KindCommand, "go/stored-command": KindCommand,
	"go/request-forgery": KindSSRF, "go/unvalidated-url-redirection": KindSSRF, "go/bad-redirect-check": KindSSRF,
	"go/weak-crypto-algorithm": KindCrypto, "go/weak-sensitive-data-hashing": KindCrypto, "go/insecure-tls": KindCrypto,
	"go/disabled-certificate-check": KindCrypto, "go/insufficient-key-size": KindCrypto, "go/insecure-randomness": KindCrypto,
}

// rules that share a mapped CWE but are not sink alerts (file modes, errors).
var notSinkRules = map[string]bool{"G301": true, "G302": true, "G303": true, "G306": true, "G307": true, "G104": true}

var cweKinds = map[int]string{
	22: KindPath, 23: KindPath, 36: KindPath, 59: KindPath, 73: KindPath,
	89: KindSQL, 943: KindSQL,
	77: KindCommand, 78: KindCommand, 88: KindCommand,
	918: KindSSRF, 601: KindSSRF,
	502: KindDeser, 409: KindDeser, 611: KindDeser, 776: KindDeser,
	208: KindCrypto, 295: KindCrypto, 321: KindCrypto, 326: KindCrypto, 327: KindCrypto, 328: KindCrypto,
	330: KindCrypto, 338: KindCrypto, 759: KindCrypto, 760: KindCrypto, 916: KindCrypto,
}

// keywordKinds is the last resort for Semgrep-style dotted rule ids; order
// matters (first match wins).
var keywordKinds = []struct {
	re   *regexp.Regexp
	kind string
}{
	{regexp.MustCompile(`sql`), KindSQL},
	{regexp.MustCompile(`path-traversal|zip-?slip|filepath|file-inclusion|path-injection`), KindPath},
	{regexp.MustCompile(`command|exec|subprocess|shell`), KindCommand},
	{regexp.MustCompile(`ssrf|request-forgery|open-redirect|url-redirect`), KindSSRF},
	{regexp.MustCompile(`deserial|unmarshal|xxe|decompression|gob|yaml`), KindDeser},
	{regexp.MustCompile(`crypto|cipher|tls|md5|sha1|\bdes\b|rc4|weak-rand|math-rand|cert`), KindCrypto},
}

// ClassifyRule returns the sink kind of a rule, or "" when it is not a sink
// alert this tool templates.
func ClassifyRule(tool, ruleID string, cweList []int) string {
	if notSinkRules[ruleID] {
		return ""
	}
	if k, ok := ruleKinds[ruleID]; ok {
		return k
	}
	for _, c := range cweList {
		if k, ok := cweKinds[c]; ok {
			return k
		}
	}
	id := strings.ToLower(ruleID)
	for _, kw := range keywordKinds {
		if kw.re.MatchString(id) {
			return kw.kind
		}
	}
	return ""
}

// ParseSinkSpec reads a SARIF-free sink entry "file:line:kind" (cluster on
// real code without a scanner run, and tests).
func ParseSinkSpec(spec string) (Alert, error) {
	parts := strings.Split(spec, ":")
	if len(parts) != 3 {
		return Alert{}, fmt.Errorf("sink %q: want file:line:kind", spec)
	}
	line, err := strconv.Atoi(parts[1])
	if err != nil || line <= 0 {
		return Alert{}, fmt.Errorf("sink %q: bad line", spec)
	}
	kind := parts[2]
	if !slices.Contains(Kinds, kind) {
		return Alert{}, fmt.Errorf("sink %q: kind must be one of %s", spec, strings.Join(Kinds, ","))
	}
	file := path.Clean(parts[0])
	if file == ".." || strings.HasPrefix(file, "../") || path.IsAbs(file) {
		return Alert{}, fmt.Errorf("sink %q: file must be module-relative", spec)
	}
	return Alert{ID: AlertID(kind, file, line), Kind: kind, File: file, Line: line, Rules: []string{"manual:sink"}}, nil
}
