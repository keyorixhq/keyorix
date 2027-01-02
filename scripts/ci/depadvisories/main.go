// Command depadvisories compares every direct Go dependency of every shipped module
// with the security advisories published in that dependency's own GitHub repository.
//
// govulncheck reads vuln.go.dev, and Dependabot reads the GitHub Advisory Database.
// An advisory that a maintainer publishes in their repository reaches both only after
// review, which can take days: crewjam/saml published its v0.6.3 advisories in its
// repository on 2026-12-23, before either feed listed them. This reads the repository
// advisories directly (GET /repos/{owner}/{repo}/security-advisories).
//
// For each shipped module (shippedModules) it reads go.mod, takes every require that
// is not `// indirect` and not a keyorix module, applies replace directives, maps the
// module path to a GitHub repository (repoFor), reads that repository's published
// advisories and reports each one whose vulnerable_version_range contains the go.mod
// version. An advisory names a Go package or module path; it belongs to the module in
// the build list with the longest path prefix of that name, so an advisory for one
// sub-module of a repository (aws-sdk-go-v2/service/s3) does not match a sibling.
// An entry that names a module without its /vN suffix matches the /vN module only when
// no entry of the advisory names the /vN path and its versions are of major N
// (stripMatchApplies). A range with only lower bounds whose entry names a single
// patched version at or below the go.mod version is printed as a NOTE and treated as
// fixed (patchedAtOrBelow): maintainers sometimes omit the upper bound.
//
// What it does NOT do: it does not judge reachability (govulncheck does that for the
// advisories it knows), and it does not check indirect dependencies. A module it
// cannot map to a GitHub repository is listed as "not checked", never as clean. A
// dependency replaced by a fork is checked against the fork's repository, not upstream's.
//
// Package names are read loosely (normalizePackageName). An advisory of a fetched
// repository that matches no dependency and names no Go module path (no entries,
// another ecosystem, a name that is not a path) is an error ("UNMATCHED <repo> <GHSA>")
// unless an exception row covers it.
//
// A range written in prose ("since 0.9.0") is an error unless a reviewed exception for
// that advisory and module exists; "A through B" is read as an inclusive range.
//
// Exit status: 0 nothing found; 1 an advisory matched that has no unexpired exception
// in -exceptions, or an exception expired; 2 any operational error (an API error, a rate
// limit, an unparseable range or version, an unreadable go.mod or exception file). An
// error is never reported as clean: the run still lists what it found, then exits 2.
//
//	go run ./scripts/ci/depadvisories                      # the shipped modules of this checkout
//	go run ./scripts/ci/depadvisories -root ../other -modules go.mod
//
// Token: GH_TOKEN or GITHUB_TOKEN if set (a read-only token is enough; published
// advisories of public repositories need no permission). Without a token GitHub allows
// 60 requests an hour, which fails loudly as a rate limit.
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"golang.org/x/mod/modfile"
	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"
)

// shippedModules are the go.mod files whose code ships: the server and keyorix-k8s-sync
// (root), the CLI, keyorix-migrate and the operator image. notShippedModules lists every
// other go.mod in the tree with the reason; TestEveryModuleIsClassified fails on a
// go.mod in neither list, so a new module cannot be skipped silently.
var shippedModules = []string{"go.mod", "cli/go.mod", "migrate/go.mod", "operator/go.mod"}

var notShippedModules = map[string]string{
	"cli/internal/sigverify/crosscheck/go.mod": "test-only module (sigstore-go cross-check of sigverify)",
	"devtools/asymanalyzer/go.mod":             "developer tool, not built into a release artefact",
	"devtools/familycheck/go.mod":              "developer tool, not built into a release artefact",
	"fuzzkit/go.mod":                           "fuzzing harness library, test-only",
	"fuzzkit/stdkit/go.mod":                    "fuzzing harness library, test-only",
	"scripts/e2e/sdkdiff/drivers/go/go.mod":    "e2e test driver for the external SDK repository",
	"tools/oraclehealth/testdata/toy/go.mod":   "test fixture",
}

// ownModulePrefix marks keyorix's own modules, which have no upstream advisories.
const ownModulePrefix = "github.com/keyorixhq/"

type config struct {
	root          string
	modules       []string
	exceptionsDir string
	api           string
	proxy         string
	token         string
	today         string // YYYY-MM-DD
	client        *http.Client
	out           io.Writer
}

func main() {
	var cfg config
	var modules string
	flag.StringVar(&cfg.root, "root", ".", "repository root")
	flag.StringVar(&modules, "modules", strings.Join(shippedModules, ","), "comma-separated go.mod paths relative to -root")
	flag.StringVar(&cfg.exceptionsDir, "exceptions", "docs/dep-advisory-exceptions.d", "exception directory, relative to the current directory")
	flag.StringVar(&cfg.api, "api", "https://api.github.com", "GitHub API base URL")
	flag.StringVar(&cfg.proxy, "proxy", "https://proxy.golang.org", "Go module proxy, used to find the repository of a vanity module path")
	flag.StringVar(&cfg.today, "today", time.Now().UTC().Format(time.DateOnly), "date the exception expiry is compared with")
	flag.Parse()
	cfg.modules = strings.Split(modules, ",")
	cfg.token = os.Getenv("GH_TOKEN")
	if cfg.token == "" {
		cfg.token = os.Getenv("GITHUB_TOKEN")
	}
	cfg.client = &http.Client{Timeout: 60 * time.Second}
	cfg.out = os.Stdout
	os.Exit(run(cfg))
}

// dep is one direct requirement after replace directives.
type dep struct {
	gomod   string // the go.mod it comes from
	path    string // module path as required
	advPath string // module path advisories are matched against (after replace)
	version string
	build   []string // every module path in that go.mod's build list
}

type advisory struct {
	GHSAID          string  `json:"ghsa_id"`
	Summary         string  `json:"summary"`
	WithdrawnAt     *string `json:"withdrawn_at"`
	Vulnerabilities []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		VulnerableVersionRange *string `json:"vulnerable_version_range"`
		PatchedVersions        *string `json:"patched_versions"`
	} `json:"vulnerabilities"`
}

type hit struct {
	d                       dep
	repo, id, rng, patched  string
	summary                 string
	excepted                bool
	exceptionReason, expiry string
}

type exception struct {
	id, module, expires, reason, file string
	used                              bool
}

func run(cfg config) int {
	var errs []string
	fail := func(format string, a ...any) { errs = append(errs, fmt.Sprintf(format, a...)) }

	exceptions, err := readExceptions(cfg.exceptionsDir)
	if err != nil {
		fail("%v", err)
	}

	var deps []dep
	for _, m := range cfg.modules {
		ds, err := directDeps(filepath.Join(cfg.root, m), m)
		if err != nil {
			fail("%v", err)
			continue
		}
		deps = append(deps, ds...)
	}

	originCache := map[string]string{}
	isModule := proxyIsModule(cfg, map[string]bool{})
	advCache := map[string][]advisory{}
	advErr := map[string]error{}
	var rateLimited error
	var hits []hit
	var notChecked, notes, excepted []string
	repoDeps := map[string][]dep{} // repository -> its checked dependencies
	matched := map[string]bool{}   // repo + "\x00" + GHSA: some entry named a dependency
	checked := 0
	for _, d := range deps {
		repo, why, err := repoFor(cfg, d, originCache)
		if err != nil {
			fail("%s %s %s: %v", d.gomod, d.path, d.version, err)
			continue
		}
		if repo == "" {
			notChecked = append(notChecked, fmt.Sprintf("%s %s %s (%s): %s", d.gomod, d.path, d.version, d.advPath, why))
			continue
		}
		if _, ok := advCache[repo]; !ok && advErr[repo] == nil {
			var advs []advisory
			err := rateLimited
			if err == nil {
				advs, err = fetchAdvisories(cfg, repo)
				if errors.Is(err, errRateLimited) {
					rateLimited = err // stop calling GitHub; every later repository fails with it
				}
			}
			if err != nil {
				advErr[repo] = err
				fail("%s: %v", repo, err)
			} else {
				advCache[repo] = advs
			}
		}
		if advErr[repo] != nil {
			continue
		}
		checked++
		repoDeps[repo] = append(repoDeps[repo], d)
		for _, a := range advCache[repo] {
			if a.WithdrawnAt != nil {
				continue
			}
			// The entries of this advisory that name d. An entry that names d only
			// through its path without /vN counts only when no entry names the /vN
			// path itself and its versions are of major N (see stripMatchApplies).
			type entry struct{ name, rng, patched string }
			var direct, stripped []entry
			for _, v := range a.Vulnerabilities {
				if v.Package.Ecosystem != "go" {
					continue
				}
				name := normalizePackageName(v.Package.Name, repo)
				ours, viaStrip, err := advisoryNamesModule(name, d, isModule)
				if err != nil {
					matched[repo+"\x00"+a.GHSAID] = true // already an error; not also unmatched
					fail("%s %s: %s: %v", repo, a.GHSAID, name, err)
					continue
				}
				if !ours {
					continue
				}
				matched[repo+"\x00"+a.GHSAID] = true
				e := entry{name: name}
				if v.VulnerableVersionRange != nil {
					e.rng = *v.VulnerableVersionRange
				}
				if v.PatchedVersions != nil {
					e.patched = *v.PatchedVersions
				}
				if viaStrip {
					stripped = append(stripped, e)
				} else {
					direct = append(direct, e)
				}
			}
			entries := direct
			if len(direct) == 0 {
				for _, e := range stripped {
					if stripMatchApplies(d.advPath, e.rng, e.patched) {
						entries = append(entries, e)
					}
				}
			}
			exceptionFor := func() *exception {
				for _, e := range exceptions {
					if e.id == a.GHSAID && e.module == d.advPath {
						e.used = true
						return e
					}
				}
				return nil
			}
			for _, v := range entries {
				h := hit{d: d, repo: repo, id: a.GHSAID, rng: v.rng, patched: v.patched, summary: a.Summary}
				in, err := inRange(d.version, v.rng)
				if err != nil {
					// A range only a person can read: a reviewed exception may cover it.
					if e := exceptionFor(); e != nil {
						h.excepted, h.exceptionReason, h.expiry = true, e.reason, e.expires
						hits = append(hits, h)
						break
					}
					fail("%s %s: %s %s: %v", repo, a.GHSAID, v.name, d.version, err)
					continue
				}
				if !in {
					continue
				}
				if fixed, ok := patchedAtOrBelow(d.version, v.rng, v.patched); ok && fixed {
					notes = append(notes, fmt.Sprintf("%s %s %s %s: range %q has no upper bound, but patched_versions %q is not above the go.mod version; treated as fixed",
						d.gomod, d.path, d.version, a.GHSAID, v.rng, v.patched))
					continue
				}
				if e := exceptionFor(); e != nil {
					h.excepted, h.exceptionReason, h.expiry = true, e.reason, e.expires
				}
				hits = append(hits, h)
				break // one line per advisory and dependency
			}
		}
	}

	// An advisory of a fetched repository that no entry tied to a dependency is never
	// dropped silently: if it names no Go module path (no entries, another ecosystem, a
	// name that is not a path) it is an error unless a reviewed exception covers it.
	for _, repo := range slices.Sorted(maps.Keys(advCache)) {
		for _, a := range advCache[repo] {
			if a.WithdrawnAt != nil || matched[repo+"\x00"+a.GHSAID] {
				continue
			}
			why := unresolvedReason(a, repo)
			if why == "" {
				continue // every entry names a module path that is not ours (a sibling module)
			}
			var ex *exception
			for _, d := range repoDeps[repo] {
				for _, e := range exceptions {
					if e.id == a.GHSAID && e.module == d.advPath {
						e.used, ex = true, e
					}
				}
			}
			if ex == nil {
				fail("UNMATCHED %s %s: %s; %s", repo, a.GHSAID, why, a.Summary)
				continue
			}
			excepted = append(excepted, fmt.Sprintf("excepted\tUNMATCHED %s %s\t%s\n\t  exception until %s: %s", repo, a.GHSAID, why, ex.expires, ex.reason))
		}
	}

	// A failed write to the report has nowhere better to go; the exit status still says it all.
	printf := func(format string, a ...any) { _, _ = fmt.Fprintf(cfg.out, format, a...) }
	printf("depadvisories: %d direct dependencies in %d module(s); %d checked against %d repositories, %d not checked\n",
		len(deps), len(cfg.modules), checked, len(advCache), len(notChecked))
	open := 0
	sort.Slice(hits, func(i, j int) bool {
		if hits[i].d.gomod != hits[j].d.gomod {
			return hits[i].d.gomod < hits[j].d.gomod
		}
		if hits[i].d.path != hits[j].d.path {
			return hits[i].d.path < hits[j].d.path
		}
		return hits[i].id < hits[j].id
	})
	for _, h := range hits {
		state := "ADVISORY"
		if h.excepted {
			state = "excepted"
		} else {
			open++
		}
		printf("%s\t%s\t%s %s\t%s\trange %q\tpatched %q\t%s\n", state, h.d.gomod, h.d.path, h.d.version, h.id, h.rng, h.patched, h.summary)
		if h.excepted {
			printf("\t  exception until %s: %s\n", h.expiry, h.exceptionReason)
		}
	}
	for _, l := range excepted {
		printf("%s\n", l)
	}
	expired := 0
	for _, e := range exceptions {
		if e.expires <= cfg.today { // "from that day on the advisory fails the scan again"
			expired++
			printf("EXPIRED\t%s: exception for %s %s expired on %s\n", e.file, e.id, e.module, e.expires)
		} else if !e.used {
			printf("unused\t%s: exception for %s %s matched nothing; delete it if the dependency moved on\n", e.file, e.id, e.module)
		}
	}
	for _, n := range notes {
		printf("NOTE\t%s\n", n)
	}
	for _, n := range notChecked {
		printf("NOT CHECKED\t%s\n", n)
	}
	for _, e := range errs {
		printf("ERROR\t%s\n", e)
	}
	switch {
	case len(errs) > 0:
		printf("depadvisories: FAILED with %d error(s); the result is incomplete, not clean\n", len(errs))
		return 2
	case open > 0 || expired > 0:
		printf("depadvisories: %d advisory match(es) without an exception, %d expired exception(s)\n", open, expired)
		return 1
	}
	printf("depadvisories: no published repository advisory covers a checked direct dependency's version\n")
	return 0
}

// directDeps returns the direct, non-keyorix requirements of one go.mod, with replace
// directives applied. A requirement replaced by a local directory is skipped only when
// it is a keyorix module; any other local replacement is an error (its code is ours to
// vet, but this tool would silently compare the wrong version).
func directDeps(path, label string) ([]dep, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- CI-only tool: a shipped module's go.mod under -root
	if err != nil {
		return nil, err
	}
	f, err := modfile.Parse(path, data, nil)
	if err != nil {
		return nil, err
	}
	repl := map[string]*modfile.Replace{}
	for _, r := range f.Replace {
		if r.Old.Version == "" {
			repl[r.Old.Path] = r
		}
	}
	for _, r := range f.Replace {
		if r.Old.Version != "" {
			repl[r.Old.Path+"@"+r.Old.Version] = r
		}
	}
	build := make([]string, 0, len(f.Require))
	for _, r := range f.Require {
		build = append(build, r.Mod.Path)
	}
	var out []dep
	for _, r := range f.Require {
		if r.Indirect || strings.HasPrefix(r.Mod.Path, ownModulePrefix) {
			continue
		}
		d := dep{gomod: label, path: r.Mod.Path, advPath: r.Mod.Path, version: r.Mod.Version, build: build}
		rp := repl[r.Mod.Path+"@"+r.Mod.Version]
		if rp == nil {
			rp = repl[r.Mod.Path]
		}
		if rp != nil {
			if rp.New.Version == "" {
				return nil, fmt.Errorf("%s: %s is replaced by the local directory %s; this tool cannot tell its version", label, r.Mod.Path, rp.New.Path)
			}
			d.advPath, d.version = rp.New.Path, rp.New.Version
		}
		out = append(out, d)
	}
	return out, nil
}

// normalizePackageName turns the free-form package name of a repository advisory into
// a module path. Maintainers who publish their own advisories write it loosely:
// "https://github.com/go-chi/chi ", "go-chi/chi", "chi", "`github.com/x/y`" or
// "https://pkg.go.dev/github.com/redis/go-redis/v9". A name without a host is read as
// a GitHub path; a bare name is read as the repository the advisory was fetched from.
func normalizePackageName(name, repo string) string {
	n := strings.Trim(name, " \t\r\n`'\"")
	n = strings.TrimPrefix(strings.TrimPrefix(n, "https://"), "http://")
	n = strings.TrimPrefix(n, "pkg.go.dev/")
	n = strings.TrimSuffix(strings.TrimSuffix(n, "/"), ".git")
	if n == "" {
		return ""
	}
	if first, _, _ := strings.Cut(n, "/"); !strings.Contains(first, ".") {
		if strings.Contains(n, "/") {
			return "github.com/" + n
		}
		return "github.com/" + repo
	}
	return n
}

// unresolvedReason says why an advisory that matched no dependency cannot be called
// "not ours": it has no entries, an entry of another ecosystem, or an entry whose name
// is not a module path. It returns "" when every entry names a module path (a sibling
// module of the repository that is not in the build list).
func unresolvedReason(a advisory, repo string) string {
	if len(a.Vulnerabilities) == 0 {
		return "no affected-package entries"
	}
	var why []string
	for _, v := range a.Vulnerabilities {
		switch {
		case v.Package.Ecosystem != "go":
			why = append(why, fmt.Sprintf("ecosystem %q", v.Package.Ecosystem))
		case module.CheckPath(normalizePackageName(v.Package.Name, repo)) != nil:
			why = append(why, fmt.Sprintf("package name %q is not a module path", v.Package.Name))
		}
	}
	return strings.Join(why, "; ")
}

// advisoryNamesModule reports whether an advisory's package name belongs to d. The
// name is d's module path, d's path without its /vN suffix (unless that path is itself
// a module in the build list), or a package path under d's module. For a package path,
// the longest build-list module that prefixes it must be d's, and no path between the
// name and d's module may be a module of its own (isModule asks the module proxy): an
// advisory listing aws-sdk-go-v2/service/s3 is not about the aws-sdk-go-v2 root
// module even when service/s3 is not in our build list.
func advisoryNamesModule(name string, d dep, isModule func(string) (bool, error)) (ours, viaStrip bool, err error) {
	if name == d.advPath {
		return true, false, nil
	}
	best := ""
	for _, m := range append(slices.Clone(d.build), d.advPath) {
		if (name == m || strings.HasPrefix(name, m+"/")) && len(m) > len(best) {
			best = m
		}
	}
	target := d.advPath
	if best == "" {
		prefix, _, ok := module.SplitPathVersion(d.advPath)
		if !ok || prefix == d.advPath || (name != prefix && !strings.HasPrefix(name, prefix+"/")) {
			return false, false, nil
		}
		if name == prefix {
			return true, true, nil
		}
		target, viaStrip = prefix, true
	} else if best != d.advPath {
		return false, false, nil
	}
	for p := name; p != target && strings.HasPrefix(p, target+"/"); p = p[:strings.LastIndex(p, "/")] {
		mod, err := isModule(p)
		if err != nil {
			return false, false, err
		}
		if mod {
			return false, false, nil
		}
	}
	return true, viaStrip, nil
}

// stripMatchApplies decides whether an entry that names modPath without its /vN
// suffix is about the /vN module. That shorter path is the v0/v1 module, a different
// module to Go; maintainers still write it for /vN releases. The entry counts when a
// version in its range or patched_versions has major N: "since 0.9.0, patched 5.3.0"
// is about v5, while ">= 1.0.0" with no patched version is about the v1 module (its
// advisory names the /v2 path separately when v2 is affected).
func stripMatchApplies(modPath, rng, patched string) bool {
	_, pathMajor, ok := module.SplitPathVersion(modPath)
	if !ok || pathMajor == "" {
		return false
	}
	major := strings.TrimPrefix(pathMajor, "/")
	for _, v := range versionToken.FindAllString(rng+" "+patched, -1) {
		if semver.Major("v"+strings.TrimPrefix(v, "v")) == major {
			return true
		}
	}
	return false
}

var versionToken = regexp.MustCompile(`v?[0-9]+\.[0-9]+(?:\.[0-9]+)?`)

// patchedAtOrBelow covers a range that has only lower bounds (">= 0.145.0") while the
// same entry names a single patched version: maintainers sometimes omit the upper
// bound. It reports (true, true) when that patched version is at or below version, so
// version is past the fix. Any other shape returns ok false and the range decides.
func patchedAtOrBelow(version, rng, patched string) (fixed, ok bool) {
	p := strings.TrimSpace(patched)
	if p == "" || strings.ContainsAny(p, ", ") {
		return false, false
	}
	for term := range strings.SplitSeq(rng, ",") {
		t := strings.TrimSpace(term)
		if !strings.HasPrefix(t, ">") {
			return false, false
		}
	}
	pv := "v" + strings.TrimPrefix(p, "v")
	if !semver.IsValid(pv) {
		return false, false
	}
	return semver.Compare(version, pv) >= 0, true
}

// proxyIsModule reports whether path is a module the proxy knows: GET /@v/list is 200
// for a module (even one without tagged versions) and 404 or 410 for any other path.
func proxyIsModule(cfg config, cache map[string]bool) func(string) (bool, error) {
	return func(path string) (bool, error) {
		if v, ok := cache[path]; ok {
			return v, nil
		}
		esc, err := module.EscapePath(path)
		if err != nil {
			return false, nil // not a valid module path, so not a module
		}
		url := fmt.Sprintf("%s/%s/@v/list", strings.TrimRight(cfg.proxy, "/"), esc)
		resp, err := cfg.client.Get(url)
		if err != nil {
			return false, fmt.Errorf("module proxy: %w", withoutURL(err))
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()
		switch resp.StatusCode {
		case http.StatusOK:
			cache[path] = true
		case http.StatusNotFound, http.StatusGone:
			cache[path] = false
		default:
			return false, fmt.Errorf("module proxy: HTTP %d for %s/@v/list", resp.StatusCode, path)
		}
		return cache[path], nil
	}
}

var throughRange = regexp.MustCompile(`^\s*(?:>=\s*)?(v?[0-9][0-9A-Za-z.+-]*)\s+through\s+(v?[0-9][0-9A-Za-z.+-]*)\s*$`)

var rangeTerm = regexp.MustCompile(`^(>=|<=|>|<|=)?\s*v?([0-9][0-9A-Za-z.+-]*)$`)

// inRange reports whether version lies in a GitHub vulnerable_version_range such as
// ">= 0.6.0, < 0.6.4", "= 0.6.4" or "< 0.6.4". An empty range or any term it cannot
// parse is an error, never "not affected".
func inRange(version, rng string) (bool, error) {
	if !semver.IsValid(version) {
		return false, fmt.Errorf("go.mod version %q is not semver", version)
	}
	if strings.TrimSpace(rng) == "" {
		return false, errors.New("empty vulnerable_version_range")
	}
	if m := throughRange.FindStringSubmatch(rng); m != nil {
		rng = ">= " + m[1] + ", <= " + m[2] // "0.136.0 through 0.144.0" is inclusive
	}
	for term := range strings.SplitSeq(rng, ",") {
		m := rangeTerm.FindStringSubmatch(strings.TrimSpace(term))
		if m == nil {
			return false, fmt.Errorf("unparseable range term %q in %q", term, rng)
		}
		bound := "v" + m[2]
		if !semver.IsValid(bound) {
			return false, fmt.Errorf("range version %q in %q is not semver", m[2], rng)
		}
		c := semver.Compare(version, bound)
		var ok bool
		switch m[1] {
		case ">=":
			ok = c >= 0
		case ">":
			ok = c > 0
		case "<=":
			ok = c <= 0
		case "<":
			ok = c < 0
		default:
			ok = c == 0
		}
		if !ok {
			return false, nil
		}
	}
	return true, nil
}

// googlesourcePrefix: go.googlesource.com repositories (golang.org/x/...) are
// mirrored on GitHub as golang/<name>, which is where a GitHub repository advisory for
// them would be published.
const googlesourcePrefix = "https://go.googlesource.com/"

// repoFor returns "owner/repo" for a dependency, or "" and the reason it is not
// checked. A github.com module path names its repository directly. Any other (vanity)
// path is resolved the way the go command records it: the module proxy's .info for
// the exact version carries the VCS origin URL (Origin.URL). An origin outside GitHub,
// or a proxy entry without an origin, leaves the module not checked. A proxy error is
// an error, not "not checked".
func repoFor(cfg config, d dep, cache map[string]string) (string, string, error) {
	if rest, ok := strings.CutPrefix(d.advPath, "github.com/"); ok {
		parts := strings.Split(rest, "/")
		if len(parts) < 2 {
			return "", "malformed github.com module path", nil
		}
		repo := validatedRepoTarget(parts[0], parts[1])
		if repo == "" {
			return "", "malformed github.com module path", nil
		}
		return repo, "", nil
	}
	key := d.advPath + "@" + d.version
	if origin, ok := cache[key]; ok {
		return originRepo(origin)
	}
	escPath, err := module.EscapePath(d.advPath)
	if err != nil {
		return "", "", err
	}
	escVer, err := module.EscapeVersion(d.version)
	if err != nil {
		return "", "", err
	}
	url := fmt.Sprintf("%s/%s/@v/%s.info", strings.TrimRight(cfg.proxy, "/"), escPath, escVer)
	body, _, err := get(cfg, url, false)
	if err != nil {
		return "", "", fmt.Errorf("module proxy: %w", err)
	}
	var info struct {
		Origin *struct {
			URL string `json:"URL"`
		} `json:"Origin"`
	}
	if err := json.Unmarshal(body, &info); err != nil {
		return "", "", fmt.Errorf("decoding the module proxy's .info for %s@%s: %w", d.path, d.version, err)
	}
	origin := ""
	if info.Origin != nil {
		origin = info.Origin.URL
	}
	cache[key] = origin
	return originRepo(origin)
}

func originRepo(origin string) (string, string, error) {
	if origin == "" {
		return "", "the module proxy records no VCS origin for this version", nil
	}
	if name, ok := strings.CutPrefix(origin, googlesourcePrefix); ok && name != "" && !strings.Contains(name, "/") {
		if repo := validatedRepoTarget("golang", name); repo != "" {
			return repo, "", nil
		}
		return "", "", fmt.Errorf("unexpected go.googlesource.com origin URL %q", origin)
	}
	rest, ok := strings.CutPrefix(origin, "https://github.com/")
	if !ok {
		return "", "repository is not on GitHub: " + origin, nil
	}
	rest = strings.TrimSuffix(rest, ".git")
	parts := strings.Split(rest, "/")
	if len(parts) != 2 {
		return "", "", fmt.Errorf("unexpected GitHub origin URL %q", origin)
	}
	repo := validatedRepoTarget(parts[0], parts[1])
	if repo == "" {
		return "", "", fmt.Errorf("unexpected GitHub origin URL %q", origin)
	}
	return repo, "", nil
}

// repoNamePart is the character set GitHub allows in an owner or repository name.
var repoNamePart = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// validatedRepoTarget returns "owner/name" when both parts are GitHub owner/repository
// names, else "". The result is spliced into the path of an API request that carries
// the token (fetchAdvisories), and owner and name can come from the module proxy's
// Origin.URL: a "." or ".." part, or a "?", "#", "%" or "/" in one, would point that
// request at another API path than the repository's advisories. The host stays
// cfg.api either way; this keeps the path the one the tool means to ask for.
func validatedRepoTarget(owner, name string) string {
	for _, p := range []string{owner, name} {
		if p == "." || p == ".." || !repoNamePart.MatchString(p) {
			return ""
		}
	}
	return owner + "/" + name
}

// get fetches url and returns the body and the Link header. Any status other than 200
// is an error; 403 or 429 with an exhausted rate limit says so.
func get(cfg config, url string, github bool) ([]byte, string, error) {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, "", err
	}
	if github {
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
		if cfg.token != "" {
			req.Header.Set("Authorization", "Bearer "+cfg.token)
		}
	}
	resp, err := cfg.client.Do(req)
	if err != nil {
		return nil, "", withoutURL(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return nil, "", err
	}
	if resp.StatusCode != http.StatusOK {
		msg := strings.TrimSpace(string(body))
		if len(msg) > 200 {
			msg = msg[:200]
		}
		if resp.Header.Get("X-RateLimit-Remaining") == "0" || resp.StatusCode == http.StatusTooManyRequests {
			return nil, "", fmt.Errorf("%w (HTTP %d, X-RateLimit-Reset %s): %s", errRateLimited, resp.StatusCode, resp.Header.Get("X-RateLimit-Reset"), msg)
		}
		return nil, "", fmt.Errorf("HTTP %d: %s", resp.StatusCode, msg)
	}
	return body, resp.Header.Get("Link"), nil
}

var errRateLimited = errors.New("rate limited")

// withoutURL drops the request URL from a transport error; the caller names the
// module or repository.
func withoutURL(err error) error {
	if ue, ok := errors.AsType[*url.Error](err); ok {
		return fmt.Errorf("%s: %w", ue.Op, ue.Err)
	}
	return err
}

var nextLink = regexp.MustCompile(`<([^>]+)>;\s*rel="next"`)

// fetchAdvisories reads every published advisory of one repository, following
// pagination. Any status other than 200 is an error, including 404 (a repository that
// does not exist is a wrong mapping, not a clean result) and rate limits.
func fetchAdvisories(cfg config, repo string) ([]advisory, error) {
	url := fmt.Sprintf("%s/repos/%s/security-advisories?state=published&per_page=100", strings.TrimRight(cfg.api, "/"), repo)
	var all []advisory
	for page := 0; url != ""; page++ {
		if page >= 50 {
			return nil, errors.New("more than 50 pages of advisories; refusing to guess")
		}
		body, link, err := get(cfg, url, true)
		if err != nil {
			return nil, err
		}
		var advs []advisory
		if err := json.Unmarshal(body, &advs); err != nil {
			return nil, fmt.Errorf("decoding page %d: %w", page+1, err)
		}
		all = append(all, advs...)
		url = ""
		if m := nextLink.FindStringSubmatch(link); m != nil {
			url = m[1]
			// The token goes only to the API host that was asked for.
			if !strings.HasPrefix(url, strings.TrimRight(cfg.api, "/")+"/") {
				return nil, errors.New("pagination Link points outside the GitHub API base URL")
			}
		}
	}
	return all, nil
}

var datePattern = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)

// readExceptions reads one-row <GHSA-ID>.tsv files: ghsa_id, module, expires
// (YYYY-MM-DD), reason. A malformed file is an error; README.md is skipped. A missing
// directory means no exceptions.
func readExceptions(dir string) ([]*exception, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []*exception
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || name == "README.md" {
			continue
		}
		file := filepath.Join(dir, name)
		if !strings.HasSuffix(name, ".tsv") {
			return nil, fmt.Errorf("%s: only <GHSA-ID>.tsv files and README.md belong here", file)
		}
		f, err := os.Open(file) // #nosec G304 -- CI-only tool: entry of the -exceptions directory
		if err != nil {
			return nil, err
		}
		var rows [][]string
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := sc.Text()
			if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
				continue
			}
			rows = append(rows, strings.Split(line, "\t"))
		}
		_ = f.Close() // read-only
		if err := sc.Err(); err != nil {
			return nil, err
		}
		if len(rows) != 1 || len(rows[0]) != 4 {
			return nil, fmt.Errorf("%s: want exactly one row of 4 tab-separated fields (ghsa_id, module, expires, reason)", file)
		}
		r := rows[0]
		ex := &exception{id: r[0], module: r[1], expires: r[2], reason: strings.TrimSpace(r[3]), file: file}
		switch {
		case name != ex.id+".tsv":
			return nil, fmt.Errorf("%s: file name must be %s.tsv", file, ex.id)
		case !strings.HasPrefix(ex.id, "GHSA-"):
			return nil, fmt.Errorf("%s: %q is not a GHSA id", file, ex.id)
		case ex.module == "":
			return nil, fmt.Errorf("%s: empty module", file)
		case !datePattern.MatchString(ex.expires):
			return nil, fmt.Errorf("%s: expires %q is not YYYY-MM-DD", file, ex.expires)
		case ex.reason == "":
			return nil, fmt.Errorf("%s: empty reason", file)
		}
		if _, err := time.Parse(time.DateOnly, ex.expires); err != nil {
			return nil, fmt.Errorf("%s: expires: %w", file, err)
		}
		out = append(out, ex)
	}
	return out, nil
}
