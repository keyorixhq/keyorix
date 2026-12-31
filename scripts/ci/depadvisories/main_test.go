package main

import (
	"bytes"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
)

// crewjamV063Advisories are the advisories crewjam/saml published whose ranges include
// v0.6.3 (testdata/crewjam-saml-advisories.json, recorded from the API on 2026-12-31).
var crewjamV063Advisories = []string{
	"GHSA-3hh8-j5jv-348m", "GHSA-3wq2-pfc2-5j9c", "GHSA-55gh-jh4g-w99w", "GHSA-5qhr-5pqx-v3xp",
	"GHSA-67ch-gr62-pqgp", "GHSA-73gc-vpcw-frmp", "GHSA-8q3h-xwh4-f86m", "GHSA-fwrg-gcc5-4392",
	"GHSA-g2hq-pq32-8pp3", "GHSA-g2vp-grpf-wffc", "GHSA-g8fq-7m45-c4v7", "GHSA-hrm6-32rj-x77f",
	"GHSA-j89r-2jp7-4j8r", "GHSA-jm4x-xfjp-46r7", "GHSA-p2vh-9wxr-r983", "GHSA-pgvj-73fp-p79g",
	"GHSA-ppc8-3743-m2vv", "GHSA-qp33-q34q-hp47", "GHSA-xc8p-5hj6-mmcx", "GHSA-xfm3-qw8q-86fx",
	"GHSA-xph2-x5fr-vhfh",
}

// fakeUpstream serves GitHub repository advisories and module proxy answers.
type fakeUpstream struct {
	advisories map[string]string // "owner/repo" -> JSON body
	status     map[string]int    // "owner/repo" -> non-200 status
	rateLimit  bool              // every advisory request answers 403 with an exhausted limit
	proxyInfo  map[string]string // "path@version" -> .info body
	modules    map[string]bool   // module paths the proxy knows
	ghRequests atomic.Int32
}

func (f *fakeUpstream) serve(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if repo, ok := strings.CutPrefix(r.URL.Path, "/gh/repos/"); ok {
			f.ghRequests.Add(1)
			repo = strings.TrimSuffix(repo, "/security-advisories")
			if f.rateLimit {
				w.Header().Set("X-RateLimit-Remaining", "0")
				http.Error(w, `{"message":"API rate limit exceeded"}`, http.StatusForbidden)
				return
			}
			if st := f.status[repo]; st != 0 {
				http.Error(w, "nope", st)
				return
			}
			if r.URL.Query().Get("page") == "" && strings.Contains(f.advisories[repo], "\x00") {
				// "\x00" splits a body into two pages.
				w.Header().Set("Link", `<`+"http://"+r.Host+r.URL.Path+`?page=2>; rel="next"`)
				_, _ = w.Write([]byte(strings.SplitN(f.advisories[repo], "\x00", 2)[0]))
				return
			}
			body := f.advisories[repo]
			if r.URL.Query().Get("page") == "2" {
				body = strings.SplitN(body, "\x00", 2)[1]
			}
			if body == "" {
				body = "[]"
			}
			_, _ = w.Write([]byte(body))
			return
		}
		if rest, ok := strings.CutPrefix(r.URL.Path, "/proxy/"); ok {
			if path, ok := strings.CutSuffix(rest, "/@v/list"); ok {
				if f.modules[path] {
					_, _ = w.Write([]byte("v1.0.0\n"))
					return
				}
				http.Error(w, "not found", http.StatusNotFound)
				return
			}
			path, ver, _ := strings.Cut(rest, "/@v/")
			ver = strings.TrimSuffix(ver, ".info")
			if body, ok := f.proxyInfo[path+"@"+ver]; ok {
				_, _ = w.Write([]byte(body))
				return
			}
			http.Error(w, "proxy broken", http.StatusInternalServerError)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// scan writes gomod as the only module of a temporary root, plus the given exception
// files, runs the scanner against the fake upstream and returns exit status and output.
func scan(t *testing.T, f *fakeUpstream, gomod string, exceptions map[string]string) (int, string) {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte(gomod), 0o600); err != nil {
		t.Fatal(err)
	}
	exDir := filepath.Join(root, "exceptions")
	if err := os.Mkdir(exDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, body := range exceptions {
		if err := os.WriteFile(filepath.Join(exDir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	srv := f.serve(t)
	var out bytes.Buffer
	code := run(config{
		root: root, modules: []string{"go.mod"}, exceptionsDir: exDir,
		api: srv.URL + "/gh", proxy: srv.URL + "/proxy", today: "2026-12-31",
		client: srv.Client(), out: &out,
	})
	return code, out.String()
}

func crewjamUpstream(t *testing.T) *fakeUpstream {
	t.Helper()
	body, err := os.ReadFile("testdata/crewjam-saml-advisories.json")
	if err != nil {
		t.Fatal(err)
	}
	return &fakeUpstream{advisories: map[string]string{"crewjam/saml": string(body)}}
}

const gomodHead = "module example.com/m\n\ngo 1.27\n\n"

var advisoryLine = regexp.MustCompile(`(?m)^ADVISORY\t\S+\t\S+ \S+\t(GHSA-[0-9a-z-]+)\t`)

func advisoryIDs(out string) []string {
	var ids []string
	for _, m := range advisoryLine.FindAllStringSubmatch(out, -1) {
		ids = append(ids, m[1])
	}
	slices.Sort(ids)
	return ids
}

// TestCrewjamSAML: against v0.6.3 the scanner reports exactly the published advisories
// whose ranges include v0.6.3; against v0.6.5 it reports none.
func TestCrewjamSAML(t *testing.T) {
	code, out := scan(t, crewjamUpstream(t), gomodHead+"require github.com/crewjam/saml v0.6.3\n", nil)
	if code != 1 {
		t.Fatalf("v0.6.3: exit %d, want 1\n%s", code, out)
	}
	if got := advisoryIDs(out); !slices.Equal(got, crewjamV063Advisories) {
		t.Fatalf("v0.6.3 advisories:\n got %v\nwant %v\n%s", got, crewjamV063Advisories, out)
	}

	code, out = scan(t, crewjamUpstream(t), gomodHead+"require github.com/crewjam/saml v0.6.5\n", nil)
	if code != 0 || len(advisoryIDs(out)) != 0 {
		t.Fatalf("v0.6.5: exit %d, want 0 and no advisories\n%s", code, out)
	}
}

func TestIndirectAndOwnModulesAreSkipped(t *testing.T) {
	f := crewjamUpstream(t)
	code, out := scan(t, f, gomodHead+"require (\n\tgithub.com/crewjam/saml v0.6.3 // indirect\n\tgithub.com/keyorixhq/keyorix/cli v0.0.0-00010101000000-000000000000\n)\n", nil)
	if code != 0 || f.ghRequests.Load() != 0 {
		t.Fatalf("exit %d, %d GitHub requests; want 0 and 0\n%s", code, f.ghRequests.Load(), out)
	}
}

func TestReplaceDirectiveIsApplied(t *testing.T) {
	code, out := scan(t, crewjamUpstream(t), gomodHead+"require github.com/crewjam/saml v0.6.5\n\nreplace github.com/crewjam/saml => github.com/crewjam/saml v0.6.3\n", nil)
	if code != 1 || !slices.Equal(advisoryIDs(out), crewjamV063Advisories) {
		t.Fatalf("exit %d; the replacement's version v0.6.3 must be checked\n%s", code, out)
	}
	code, out = scan(t, crewjamUpstream(t), gomodHead+"require github.com/crewjam/saml v0.6.3\n\nreplace github.com/crewjam/saml => ../saml\n", nil)
	if code != 2 || !strings.Contains(out, "local directory") {
		t.Fatalf("exit %d; a local replacement must be an error\n%s", code, out)
	}
}

// TestFailsLoudly: every operational failure exits 2 and says the result is incomplete.
func TestFailsLoudly(t *testing.T) {
	const req = "require github.com/crewjam/saml v0.6.5\n"
	for _, tc := range []struct {
		name string
		f    *fakeUpstream
		want string
	}{
		{"server error", &fakeUpstream{status: map[string]int{"crewjam/saml": 500}}, "HTTP 500"},
		{"repository not found", &fakeUpstream{status: map[string]int{"crewjam/saml": 404}}, "HTTP 404"},
		{"rate limit", &fakeUpstream{rateLimit: true}, "rate limited"},
		{"not JSON", &fakeUpstream{advisories: map[string]string{"crewjam/saml": "<html>"}}, "decoding"},
		{"unparseable range", &fakeUpstream{advisories: map[string]string{"crewjam/saml": `[{"ghsa_id":"GHSA-x","vulnerabilities":[{"package":{"ecosystem":"go","name":"github.com/crewjam/saml"},"vulnerable_version_range":"~> 0.6"}]}]`}}, "unparseable range"},
		{"empty range", &fakeUpstream{advisories: map[string]string{"crewjam/saml": `[{"ghsa_id":"GHSA-x","vulnerabilities":[{"package":{"ecosystem":"go","name":"github.com/crewjam/saml"},"vulnerable_version_range":null}]}]`}}, "empty vulnerable_version_range"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, out := scan(t, tc.f, gomodHead+req, nil)
			if code != 2 || !strings.Contains(out, tc.want) || !strings.Contains(out, "incomplete, not clean") {
				t.Fatalf("exit %d, want 2 with %q\n%s", code, tc.want, out)
			}
		})
	}
}

func TestRateLimitStopsFurtherRequests(t *testing.T) {
	f := &fakeUpstream{rateLimit: true}
	code, out := scan(t, f, gomodHead+"require (\n\tgithub.com/a/one v1.0.0\n\tgithub.com/b/two v1.0.0\n\tgithub.com/c/three v1.0.0\n)\n", nil)
	if code != 2 || f.ghRequests.Load() != 1 || strings.Count(out, "rate limited") != 3 {
		t.Fatalf("exit %d after %d GitHub requests; want 2 after 1, each repository failing\n%s", code, f.ghRequests.Load(), out)
	}
}

func TestPagination(t *testing.T) {
	body, err := os.ReadFile("testdata/crewjam-saml-advisories.json")
	if err != nil {
		t.Fatal(err)
	}
	// Split the array into two pages after its first element.
	s := strings.TrimSpace(string(body))
	cut := strings.Index(s, "\n  },\n  {") + len("\n  }")
	paged := s[:cut] + "\n]\x00[" + s[cut+len(",\n"):]
	f := &fakeUpstream{advisories: map[string]string{"crewjam/saml": paged}}
	code, out := scan(t, f, gomodHead+"require github.com/crewjam/saml v0.6.3\n", nil)
	if code != 1 || f.ghRequests.Load() != 2 || !slices.Equal(advisoryIDs(out), crewjamV063Advisories) {
		t.Fatalf("exit %d after %d requests; want both pages read\n%s", code, f.ghRequests.Load(), out)
	}
}

func TestVanityPathsUseTheProxyOrigin(t *testing.T) {
	adv := `[{"ghsa_id":"GHSA-vvvv-vvvv-vvvv","vulnerabilities":[{"package":{"ecosystem":"go","name":"gorm.io/driver/postgres"},"vulnerable_version_range":"< 1.6.3"}]}]`
	f := &fakeUpstream{
		advisories: map[string]string{"go-gorm/postgres": adv},
		proxyInfo: map[string]string{
			"gorm.io/driver/postgres@v1.6.2": `{"Version":"v1.6.2","Origin":{"VCS":"git","URL":"https://github.com/go-gorm/postgres"}}`,
			"golang.org/x/crypto@v0.62.0":    `{"Version":"v0.62.0","Origin":{"VCS":"git","URL":"https://go.googlesource.com/crypto"}}`,
			"modernc.org/sqlite@v1.63.0":     `{"Version":"v1.63.0","Origin":{"VCS":"git","URL":"https://gitlab.com/cznic/sqlite"}}`,
			"example.org/old@v1.0.0":         `{"Version":"v1.0.0"}`,
		},
	}
	code, out := scan(t, f, gomodHead+"require (\n\tgorm.io/driver/postgres v1.6.2\n\tgolang.org/x/crypto v0.62.0\n\tmodernc.org/sqlite v1.63.0\n\texample.org/old v1.0.0\n)\n", nil)
	if code != 1 || !slices.Equal(advisoryIDs(out), []string{"GHSA-vvvv-vvvv-vvvv"}) {
		t.Fatalf("exit %d; want the go-gorm/postgres advisory\n%s", code, out)
	}
	for _, want := range []string{
		"NOT CHECKED\tgo.mod modernc.org/sqlite v1.63.0 (modernc.org/sqlite): repository is not on GitHub: https://gitlab.com/cznic/sqlite",
		"NOT CHECKED\tgo.mod example.org/old v1.0.0 (example.org/old): the module proxy records no VCS origin",
		"2 checked against 2 repositories, 2 not checked",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q\n%s", want, out)
		}
	}

	f = &fakeUpstream{}
	code, out = scan(t, f, gomodHead+"require example.org/broken v1.0.0\n", nil)
	if code != 2 || !strings.Contains(out, "module proxy: HTTP 500") {
		t.Fatalf("exit %d; a proxy error must fail, not become \"not checked\"\n%s", code, out)
	}
}

func TestMajorVersionAndSubmodules(t *testing.T) {
	isModule := func(m map[string]bool) func(string) (bool, error) {
		return func(p string) (bool, error) { return m[p], nil }
	}
	aws := dep{advPath: "github.com/aws/aws-sdk-go-v2", version: "v1.48.0", build: []string{"github.com/aws/aws-sdk-go-v2", "github.com/aws/aws-sdk-go-v2/service/kms"}}
	v2 := dep{advPath: "github.com/foo/bar/v2", version: "v2.1.0", build: []string{"github.com/foo/bar/v2"}}
	for _, tc := range []struct {
		name    string
		advName string
		d       dep
		modules map[string]bool
		want    bool
	}{
		{"exact module", "github.com/aws/aws-sdk-go-v2", aws, nil, true},
		{"package in the module", "github.com/aws/aws-sdk-go-v2/aws/signer", aws, nil, true},
		{"sibling module in the build list", "github.com/aws/aws-sdk-go-v2/service/kms", aws, nil, false},
		{"sibling module not in the build list", "github.com/aws/aws-sdk-go-v2/service/s3", aws, map[string]bool{"github.com/aws/aws-sdk-go-v2/service/s3": true}, false},
		{"package of a sibling module not in the build list", "github.com/aws/aws-sdk-go-v2/service/s3/types", aws, map[string]bool{"github.com/aws/aws-sdk-go-v2/service/s3": true}, false},
		{"other repository", "github.com/aws/aws-sdk-go", aws, nil, false},
		{"advisory names the /vN module", "github.com/foo/bar/v2", v2, nil, true},
		{"advisory names the path without /vN", "github.com/foo/bar", v2, nil, true},
		{"package under the path without /vN", "github.com/foo/bar/pkg", v2, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := advisoryNamesModule(tc.advName, tc.d, isModule(tc.modules))
			if err != nil || got != tc.want {
				t.Fatalf("advisoryNamesModule(%q) = %v, %v; want %v", tc.advName, got, err, tc.want)
			}
		})
	}
}

func TestInRange(t *testing.T) {
	for _, tc := range []struct {
		version, rng string
		want         bool
	}{
		{"v0.6.3", ">= 0.6.0, < 0.6.4", true},
		{"v0.6.4", ">= 0.6.0, < 0.6.4", false},
		{"v0.6.4", ">= 0.6.0, <= 0.6.4", true},
		{"v0.6.3", "= 0.6.3", true},
		{"v0.6.5", "= 0.6.4", false},
		{"v0.6.3", "< v0.6.4", true},
		{"v0.6.3", "0.6.3", true},
		{"v0.6.3", "> 0.6.3", false},
		{"v0.0.0-20260821105541-05f79448fa77", "< 0.0.0-20261207145846-7cfcfa4eef35", true},
		{"v1.2.3+incompatible", "< 1.2.4", true},
	} {
		got, err := inRange(tc.version, tc.rng)
		if err != nil || got != tc.want {
			t.Errorf("inRange(%q, %q) = %v, %v; want %v", tc.version, tc.rng, got, err, tc.want)
		}
	}
	for _, rng := range []string{"", "~> 0.6", ">= 0.6.0 < 0.6.4", "< latest"} {
		if _, err := inRange("v0.6.3", rng); err == nil {
			t.Errorf("inRange(%q) = nil error; an unparseable range must be an error", rng)
		}
	}
}

func TestExceptions(t *testing.T) {
	const req = "require github.com/crewjam/saml v0.6.3\n"
	all := map[string]string{}
	for _, id := range crewjamV063Advisories {
		all[id+".tsv"] = id + "\tgithub.com/crewjam/saml\t2027-01-31\treviewed: not applicable\n"
	}
	code, out := scan(t, crewjamUpstream(t), gomodHead+req, all)
	if code != 0 || strings.Count(out, "\nexcepted\t") != len(crewjamV063Advisories) {
		t.Fatalf("exit %d; every advisory excepted must exit 0\n%s", code, out)
	}

	all["GHSA-pgvj-73fp-p79g.tsv"] = "GHSA-pgvj-73fp-p79g\tgithub.com/crewjam/saml\t2026-12-30\treviewed\n"
	code, out = scan(t, crewjamUpstream(t), gomodHead+req, all)
	if code != 1 || !strings.Contains(out, "EXPIRED") {
		t.Fatalf("exit %d; an expired exception must exit 1\n%s", code, out)
	}

	for name, body := range map[string]string{
		"GHSA-aaaa-aaaa-aaaa.tsv": "GHSA-aaaa-aaaa-aaaa\tgithub.com/crewjam/saml\t2027-01-31\n",         // 3 fields
		"GHSA-bbbb-bbbb-bbbb.tsv": "GHSA-bbbb-bbbb-bbbb\tgithub.com/crewjam/saml\t31.01.2027\treason\n", // bad date
		"GHSA-cccc-cccc-cccc.tsv": "GHSA-dddd-dddd-dddd\tgithub.com/crewjam/saml\t2027-01-31\treason\n", // name mismatch
		"GHSA-eeee-eeee-eeee.tsv": "GHSA-eeee-eeee-eeee\tgithub.com/crewjam/saml\t2027-01-31\t \n",      // empty reason
		"notes.txt":               "anything\n",                                                         // stray file
		"GHSA-ffff-ffff-ffff.tsv": "GHSA-ffff-ffff-ffff\tgithub.com/crewjam/saml\t2027-02-30\treason\n", // impossible date
	} {
		t.Run(name, func(t *testing.T) {
			code, out := scan(t, crewjamUpstream(t), gomodHead+req, map[string]string{name: body})
			if code != 2 {
				t.Fatalf("exit %d; a malformed exception file must exit 2\n%s", code, out)
			}
		})
	}
}

// TestEveryModuleIsClassified: every go.mod in the repository is either shipped (and
// scanned) or listed as not shipped with a reason, so a new module is never skipped
// without someone deciding it.
func TestEveryModuleIsClassified(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	var found []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && path != root && (strings.HasPrefix(d.Name(), ".") || d.Name() == "node_modules" || d.Name() == "vendor") {
			return filepath.SkipDir
		}
		if !d.IsDir() && d.Name() == "go.mod" {
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			found = append(found, filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(found, "go.mod") {
		t.Fatalf("walked %s and found no root go.mod; the walk is broken", root)
	}
	for _, m := range found {
		shipped := slices.Contains(shippedModules, m)
		_, notShipped := notShippedModules[m]
		if shipped == notShipped {
			t.Errorf("%s: must be in exactly one of shippedModules and notShippedModules (shipped=%v, notShipped=%v)", m, shipped, notShipped)
		}
	}
	for _, m := range append(slices.Clone(shippedModules), mapKeys(notShippedModules)...) {
		if !slices.Contains(found, m) {
			t.Errorf("%s is classified but does not exist; remove it", m)
		}
	}
}

func mapKeys(m map[string]string) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}
