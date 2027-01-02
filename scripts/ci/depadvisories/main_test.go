package main

import (
	"bytes"
	"io/fs"
	"maps"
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
	nextLink   string            // overrides the pagination Link of a two-page body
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
				next := "http://" + r.Host + r.URL.Path + "?page=2"
				if f.nextLink != "" {
					next = f.nextLink
				}
				w.Header().Set("Link", `<`+next+`>; rel="next"`)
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

// crewjamNoPackage: GHSA-4hq8 and GHSA-rrfw in the recorded data carry an empty package
// (ecosystem "", name "") and a v0.4.x range. The scanner reports them as UNMATCHED, so
// every scan of that data needs the reviewed exceptions the repository carries too.
func crewjamNoPackage(extra map[string]string) map[string]string {
	ex := map[string]string{}
	for _, id := range []string{"GHSA-4hq8-gmxx-h6w9", "GHSA-rrfw-hg9m-j47h"} {
		ex[id+".tsv"] = id + "\tgithub.com/crewjam/saml\t2027-01-31\treviewed: no package, v0.4.x only\n"
	}
	maps.Copy(ex, extra)
	return ex
}

// TestCrewjamSAML: against v0.6.3 the scanner reports exactly the published advisories
// whose ranges include v0.6.3; against v0.6.5 it reports none.
func TestCrewjamSAML(t *testing.T) {
	code, out := scan(t, crewjamUpstream(t), gomodHead+"require github.com/crewjam/saml v0.6.3\n", crewjamNoPackage(nil))
	if code != 1 {
		t.Fatalf("v0.6.3: exit %d, want 1\n%s", code, out)
	}
	if got := advisoryIDs(out); !slices.Equal(got, crewjamV063Advisories) {
		t.Fatalf("v0.6.3 advisories:\n got %v\nwant %v\n%s", got, crewjamV063Advisories, out)
	}

	code, out = scan(t, crewjamUpstream(t), gomodHead+"require github.com/crewjam/saml v0.6.5\n", crewjamNoPackage(nil))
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
	code, out := scan(t, crewjamUpstream(t), gomodHead+"require github.com/crewjam/saml v0.6.5\n\nreplace github.com/crewjam/saml => github.com/crewjam/saml v0.6.3\n", crewjamNoPackage(nil))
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
	code, out := scan(t, f, gomodHead+"require github.com/crewjam/saml v0.6.3\n", crewjamNoPackage(nil))
	if code != 1 || f.ghRequests.Load() != 2 || !slices.Equal(advisoryIDs(out), crewjamV063Advisories) {
		t.Fatalf("exit %d after %d requests; want both pages read\n%s", code, f.ghRequests.Load(), out)
	}
}

// TestPaginationStaysOnTheAPIHost: a Link header naming another host is an error, so
// the token is never sent there.
func TestPaginationStaysOnTheAPIHost(t *testing.T) {
	f := &fakeUpstream{advisories: map[string]string{"crewjam/saml": "[]\x00[]"}, nextLink: "https://example.org/gh/repos/crewjam/saml/security-advisories?page=2"}
	code, out := scan(t, f, gomodHead+"require github.com/crewjam/saml v0.6.5\n", nil)
	if code != 2 || f.ghRequests.Load() != 1 || !strings.Contains(out, "outside the GitHub API base URL") {
		t.Fatalf("exit %d after %d requests; want 2 after 1\n%s", code, f.ghRequests.Load(), out)
	}
}

func TestExceptionExpiresOnItsLastDay(t *testing.T) {
	ex := map[string]string{"GHSA-4v5x-aaaa-aaaa.tsv": "GHSA-4v5x-aaaa-aaaa\tgithub.com/crewjam/saml\t2026-12-31\treviewed\n"}
	code, out := scan(t, &fakeUpstream{}, gomodHead+"require github.com/crewjam/saml v0.6.5\n", ex)
	if code != 1 || !strings.Contains(out, "EXPIRED") {
		t.Fatalf("exit %d; an exception whose date is today has expired\n%s", code, out)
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
			got, _, err := advisoryNamesModule(tc.advName, tc.d, isModule(tc.modules))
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
		{"v0.140.0", " >= 0.136.0 through v0.144.0", true},
		{"v0.144.0", "v0.144.0 through v0.146.0", true},
		{"v0.154.0", "v0.144.0 through v0.146.0", false},
	} {
		got, err := inRange(tc.version, tc.rng)
		if err != nil || got != tc.want {
			t.Errorf("inRange(%q, %q) = %v, %v; want %v", tc.version, tc.rng, got, err, tc.want)
		}
	}
	for _, rng := range []string{"", "~> 0.6", ">= 0.6.0 < 0.6.4", "< latest", "since 0.9.0", " `<= 1.10.1` (the leak needs `compress`, which exists from v1.9.0 onward)"} {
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
	code, out := scan(t, crewjamUpstream(t), gomodHead+req, crewjamNoPackage(all))
	if code != 0 || strings.Count(out, "\nexcepted\t") != len(crewjamV063Advisories)+2 {
		t.Fatalf("exit %d; every advisory excepted must exit 0\n%s", code, out)
	}

	all["GHSA-pgvj-73fp-p79g.tsv"] = "GHSA-pgvj-73fp-p79g\tgithub.com/crewjam/saml\t2026-12-30\treviewed\n"
	code, out = scan(t, crewjamUpstream(t), gomodHead+req, crewjamNoPackage(all))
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

// The shapes below are taken from advisories published upstream (recorded 2026-12-31).

func TestPackageNameWithTrailingSpace(t *testing.T) {
	// aws-sdk-go-v2's GHSA-xmrv-pmrh-hhx2 lists "…/service/bedrockruntime " with a
	// trailing space; untrimmed, the sub-module lookup missed it and the entry fell to
	// the root module.
	adv := `[{"ghsa_id":"GHSA-xmrv-pmrh-hhx2","vulnerabilities":[
		{"package":{"ecosystem":"go","name":"github.com/aws/aws-sdk-go-v2/aws/protocol/eventstream"},"vulnerable_version_range":"< v1.7.8","patched_versions":"v1.7.8"},
		{"package":{"ecosystem":"go","name":"github.com/aws/aws-sdk-go-v2/service/bedrockruntime "},"vulnerable_version_range":"< v1.50.4","patched_versions":"v1.50.4"}]}]`
	f := &fakeUpstream{advisories: map[string]string{"aws/aws-sdk-go-v2": adv}, modules: map[string]bool{
		"github.com/aws/aws-sdk-go-v2/aws/protocol/eventstream": true,
		"github.com/aws/aws-sdk-go-v2/service/bedrockruntime":   true,
	}}
	code, out := scan(t, f, gomodHead+"require github.com/aws/aws-sdk-go-v2 v1.48.0\n", nil)
	if code != 0 || len(advisoryIDs(out)) != 0 {
		t.Fatalf("exit %d; sub-module entries must not match the root module\n%s", code, out)
	}
}

func TestPathWithoutMajorVersion(t *testing.T) {
	// mongo-go-driver's GHSA-29qr-p9gm-xfvf: the v1 path ">= 1.0.0" (no fix) and the
	// /v2 path "<= 2.10.0" (fixed in 2.10.1). v2.11.0 is past the fix.
	mongo := `[{"ghsa_id":"GHSA-29qr-p9gm-xfvf","vulnerabilities":[
		{"package":{"ecosystem":"go","name":"go.mongodb.org/mongo-driver/mongo"},"vulnerable_version_range":">= 1.0.0","patched_versions":""},
		{"package":{"ecosystem":"go","name":"go.mongodb.org/mongo-driver/v2/mongo"},"vulnerable_version_range":">= 2.0.0, <= 2.10.0","patched_versions":"2.10.1"}]}]`
	info := map[string]string{
		"go.mongodb.org/mongo-driver/v2@v2.11.0": `{"Origin":{"URL":"https://github.com/mongodb/mongo-go-driver"}}`,
		"go.mongodb.org/mongo-driver/v2@v2.10.0": `{"Origin":{"URL":"https://github.com/mongodb/mongo-go-driver"}}`,
	}
	f := &fakeUpstream{advisories: map[string]string{"mongodb/mongo-go-driver": mongo}, proxyInfo: info}
	code, out := scan(t, f, gomodHead+"require go.mongodb.org/mongo-driver/v2 v2.11.0\n", nil)
	if code != 0 || len(advisoryIDs(out)) != 0 {
		t.Fatalf("v2.11.0: exit %d; the v1 entry is not about /v2\n%s", code, out)
	}
	f = &fakeUpstream{advisories: map[string]string{"mongodb/mongo-go-driver": mongo}, proxyInfo: info}
	code, out = scan(t, f, gomodHead+"require go.mongodb.org/mongo-driver/v2 v2.10.0\n", nil)
	if code != 1 || !slices.Equal(advisoryIDs(out), []string{"GHSA-29qr-p9gm-xfvf"}) {
		t.Fatalf("v2.10.0: exit %d; the /v2 entry covers it\n%s", code, out)
	}

	// An entry naming only the path without /v5 whose versions are of major 5 is about v5.
	chi := `[{"ghsa_id":"GHSA-cccc-cccc-cccc","vulnerabilities":[{"package":{"ecosystem":"go","name":"github.com/go-chi/chi/middleware"},"vulnerable_version_range":"< 5.3.0","patched_versions":"5.3.0"}]}]`
	f = &fakeUpstream{advisories: map[string]string{"go-chi/chi": chi}}
	code, out = scan(t, f, gomodHead+"require github.com/go-chi/chi/v5 v5.2.0\n", nil)
	if code != 1 || !slices.Equal(advisoryIDs(out), []string{"GHSA-cccc-cccc-cccc"}) {
		t.Fatalf("chi v5.2.0: exit %d; want the advisory\n%s", code, out)
	}
}

func TestOpenRangeWithPatchedVersion(t *testing.T) {
	// kin-openapi's GHSA-h4r5-mxv5-8mjc: ">=v0.145.0", patched v0.146.0.
	adv := `[{"ghsa_id":"GHSA-h4r5-mxv5-8mjc","vulnerabilities":[{"package":{"ecosystem":"go","name":"github.com/getkin/kin-openapi"},"vulnerable_version_range":">=v0.145.0","patched_versions":"v0.146.0"}]}]`
	for _, tc := range []struct {
		version string
		code    int
		note    bool
	}{{"v0.154.0", 0, true}, {"v0.146.0", 0, true}, {"v0.145.0", 1, false}} {
		f := &fakeUpstream{advisories: map[string]string{"getkin/kin-openapi": adv}}
		code, out := scan(t, f, gomodHead+"require github.com/getkin/kin-openapi "+tc.version+"\n", nil)
		if code != tc.code || strings.Contains(out, "\nNOTE\t") != tc.note {
			t.Errorf("%s: exit %d, want %d with note=%v\n%s", tc.version, code, tc.code, tc.note, out)
		}
	}
	// An open range with no patched version stays a match.
	adv = `[{"ghsa_id":"GHSA-oooo-oooo-oooo","vulnerabilities":[{"package":{"ecosystem":"go","name":"github.com/getkin/kin-openapi"},"vulnerable_version_range":">= 0.1.0","patched_versions":""}]}]`
	f := &fakeUpstream{advisories: map[string]string{"getkin/kin-openapi": adv}}
	if code, out := scan(t, f, gomodHead+"require github.com/getkin/kin-openapi v0.154.0\n", nil); code != 1 {
		t.Errorf("open range, no fix: exit %d, want 1\n%s", code, out)
	}
}

func TestProseRangeNeedsAnException(t *testing.T) {
	// go-chi/chi's GHSA-9g5q-2w5x-hmxf: range "since 0.9.0", patched 5.3.0.
	adv := `[{"ghsa_id":"GHSA-9g5q-2w5x-hmxf","vulnerabilities":[{"package":{"ecosystem":"go","name":"github.com/go-chi/chi/middleware"},"vulnerable_version_range":"since 0.9.0","patched_versions":"5.3.0"}]}]`
	const req = "require github.com/go-chi/chi/v5 v5.5.0\n"
	f := &fakeUpstream{advisories: map[string]string{"go-chi/chi": adv}}
	if code, out := scan(t, f, gomodHead+req, nil); code != 2 || !strings.Contains(out, "unparseable range") {
		t.Fatalf("exit %d; a prose range must fail without an exception\n%s", code, out)
	}
	ex := map[string]string{"GHSA-9g5q-2w5x-hmxf.tsv": "GHSA-9g5q-2w5x-hmxf\tgithub.com/go-chi/chi/v5\t2027-03-31\trange is prose; patched 5.3.0 is below v5.5.0\n"}
	f = &fakeUpstream{advisories: map[string]string{"go-chi/chi": adv}}
	if code, out := scan(t, f, gomodHead+req, ex); code != 0 || !strings.Contains(out, "excepted\t") {
		t.Fatalf("exit %d; a reviewed exception covers a prose range\n%s", code, out)
	}
}

// advJSON builds one advisory; each vuln is {ecosystem, name, range, patched}.
func advJSON(id string, vulns ...[4]string) string {
	var entries []string
	for _, v := range vulns {
		entries = append(entries, `{"package":{"ecosystem":"`+v[0]+`","name":"`+v[1]+`"},"vulnerable_version_range":"`+v[2]+`","patched_versions":"`+v[3]+`"}`)
	}
	return `{"ghsa_id":"` + id + `","summary":"s","vulnerabilities":[` + strings.Join(entries, ",") + `]}`
}

// TestUnmatchedPackageNameFailsLoudly: advisories whose package name is written loosely
// (URL, owner/repo, bare repository name, backticks, pkg.go.dev) are read as the
// repository they were published in and matched; an advisory that names no Go module
// path at all (no entries, ecosystem other) is reported as UNMATCHED and exits 2 unless
// an exception covers it. The names are the real ones of go-chi/chi, go-sql-driver/mysql,
// redis/go-redis and gorilla/websocket (recorded 2026-12-31).
func TestUnmatchedPackageNameFailsLoudly(t *testing.T) {
	const gomod = "require (\n\tgithub.com/go-chi/chi/v5 v5.3.0\n\tgithub.com/go-sql-driver/mysql v1.8.0\n\tgithub.com/redis/go-redis/v9 v9.5.0\n\tgithub.com/gorilla/websocket v1.5.0\n)\n"
	upstream := func() *fakeUpstream {
		chi := "[" + strings.Join([]string{
			advJSON("GHSA-j6qf-3m9c-vwj3", [4]string{"go", "https://github.com/go-chi/chi ", "<= 5.3.2", "5.4.0"}),
			advJSON("GHSA-3fxj-aaaa-aaaa", [4]string{"go", "https://github.com/go-chi/chi", "< 5.4.0", "5.4.0"}),
			advJSON("GHSA-mqqf-aaaa-aaaa", [4]string{"go", "go-chi/chi", ">= 5.2.2", "5.4.0"}),
			advJSON("GHSA-vrw8-aaaa-aaaa", [4]string{"go", "chi", "< 5.4.0", "5.4.0"}),
			advJSON("GHSA-nova-aaaa-aaaa"),
			advJSON("GHSA-othr-aaaa-aaaa", [4]string{"other", "github.com/go-chi/chi/v5", "< 5.4.0", "5.4.0"}),
		}, ",") + "]"
		return &fakeUpstream{advisories: map[string]string{
			"go-chi/chi":          chi,
			"go-sql-driver/mysql": "[" + advJSON("GHSA-9qjq-aaaa-aaaa", [4]string{"go", "`github.com/go-sql-driver/mysql`", "< 1.9.0", "1.9.0"}) + "]",
			"redis/go-redis":      "[" + advJSON("GHSA-92cp-aaaa-aaaa", [4]string{"go", "https://pkg.go.dev/github.com/redis/go-redis/v9", "< 9.6.0", "9.6.0"}) + "]",
			"gorilla/websocket":   "[" + advJSON("GHSA-jf24-aaaa-aaaa", [4]string{"go", "gorilla/websocket", "< 1.5.1", "1.5.1"}) + "]",
		}}
	}

	code, out := scan(t, upstream(), gomodHead+gomod, nil)
	if code != 2 {
		t.Fatalf("exit %d, want 2\n%s", code, out)
	}
	want := []string{"GHSA-3fxj-aaaa-aaaa", "GHSA-92cp-aaaa-aaaa", "GHSA-9qjq-aaaa-aaaa", "GHSA-j6qf-3m9c-vwj3", "GHSA-jf24-aaaa-aaaa", "GHSA-mqqf-aaaa-aaaa", "GHSA-vrw8-aaaa-aaaa"}
	if got := advisoryIDs(out); !slices.Equal(got, want) {
		t.Fatalf("loosely named advisories:\n got %v\nwant %v\n%s", got, want, out)
	}
	for _, id := range []string{"GHSA-nova-aaaa-aaaa", "GHSA-othr-aaaa-aaaa"} {
		if !strings.Contains(out, "UNMATCHED go-chi/chi "+id) {
			t.Errorf("no UNMATCHED line for %s\n%s", id, out)
		}
	}

	// A reviewed exception for (ghsa_id, module) covers an unmatched advisory.
	f := &fakeUpstream{advisories: map[string]string{"go-chi/chi": "[" + advJSON("GHSA-nova-aaaa-aaaa") + "," +
		advJSON("GHSA-othr-aaaa-aaaa", [4]string{"other", "x", "< 1", "1"}) + "]"}}
	ex := map[string]string{
		"GHSA-nova-aaaa-aaaa.tsv": "GHSA-nova-aaaa-aaaa\tgithub.com/go-chi/chi/v5\t2027-03-31\tno package entries; reviewed\n",
		"GHSA-othr-aaaa-aaaa.tsv": "GHSA-othr-aaaa-aaaa\tgithub.com/go-chi/chi/v5\t2027-03-31\tnot a Go advisory; reviewed\n",
	}
	code, out = scan(t, f, gomodHead+"require github.com/go-chi/chi/v5 v5.3.0\n", ex)
	if code != 0 || strings.Count(out, "excepted\tUNMATCHED") != 2 || strings.Contains(out, "ERROR") {
		t.Fatalf("exit %d; excepted unmatched advisories must exit 0\n%s", code, out)
	}

	// An entry for a sibling module path that is not ours stays quiet.
	f = &fakeUpstream{advisories: map[string]string{"go-chi/chi": "[" + advJSON("GHSA-sibl-aaaa-aaaa", [4]string{"go", "github.com/go-chi/render", "< 2", "2"}) + "]"}}
	if code, out := scan(t, f, gomodHead+"require github.com/go-chi/chi/v5 v5.3.0\n", nil); code != 0 || strings.Contains(out, "UNMATCHED") {
		t.Fatalf("exit %d; a sibling module path is not an unmatched advisory\n%s", code, out)
	}
}

// An origin whose owner or name would change the API path the token goes to is an
// error, never a repository to ask about.
func TestOriginRepoRefusesPathChangingNames(t *testing.T) {
	for _, origin := range []string{
		"https://github.com/../advisories",
		"https://github.com/owner/..",
		"https://github.com/./repo",
		"https://github.com/owner/repo?per_page=1",
		"https://github.com/owner/repo#frag",
		"https://github.com/owner/re%2Fpo",
		"https://go.googlesource.com/..",
		"https://go.googlesource.com/crypto?x=1",
	} {
		if repo, reason, err := originRepo(origin); err == nil {
			t.Errorf("originRepo(%q) = %q, %q, nil; want an error", origin, repo, reason)
		}
	}
	for origin, want := range map[string]string{
		"https://github.com/go-gorm/postgres":    "go-gorm/postgres",
		"https://github.com/owner/repo.name.git": "owner/repo.name",
		"https://go.googlesource.com/crypto":     "golang/crypto",
	} {
		if repo, _, err := originRepo(origin); err != nil || repo != want {
			t.Errorf("originRepo(%q) = %q, %v; want %q", origin, repo, err, want)
		}
	}
}
