package sqltenant

import (
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
)

// EnvMode switches the oracle on in a package's TestMain: "report" (or "1") prints
// the run's counts and writes the report; "enforce" additionally fails the run on
// any hit, and on a run in which no connection went through the wrapper (an oracle
// that observed nothing must not be green). Unset or "0": off, the run is unchanged.
const EnvMode = "KEYORIX_SQLTENANT_ORACLE"

// EnvReportDir, when set, is a directory that receives one JSON report per test
// process. The report holds counts and statement shapes only.
const EnvReportDir = "KEYORIX_SQLTENANT_REPORT"

// Suffix is appended to a driver name to give the name the wrapped driver is
// registered under.
const Suffix = "+sqltenant"

var (
	active    atomic.Pointer[Oracle]
	regMu     sync.Mutex
	wrapNames = map[string]bool{}
)

// Active returns the installed oracle, or nil.
func Active() *Oracle { return active.Load() }

// Install makes o the oracle that DriverName and WrapConnector hook, and registers
// a wrapped copy of each named database/sql driver under name+Suffix. A driver name
// that is not registered is skipped and returned in skipped, so a caller can log it.
// Install is once-only per process for a given oracle: the registered wrapped
// drivers stay bound to the first oracle, so installing a different one panics
// rather than leaving DriverName connections feeding the old one.
func Install(o *Oracle, names ...string) (skipped []string) {
	regMu.Lock()
	defer regMu.Unlock()
	if prev := active.Load(); prev != nil && prev != o {
		panic("sqltenant: Install called a second time with a different oracle")
	}
	active.Store(o)
	for _, n := range names {
		if wrapNames[n] {
			continue
		}
		db, err := sql.Open(n, "")
		if err != nil {
			skipped = append(skipped, n)
			continue
		}
		inner := db.Driver()
		_ = db.Close()
		sql.Register(n+Suffix, WrapDriver(inner, o))
		wrapNames[n] = true
	}
	return skipped
}

// DriverName is the hook for code that opens a database by driver name: the wrapped
// name when an oracle is installed for that driver, name itself otherwise.
func DriverName(name string) string {
	regMu.Lock()
	defer regMu.Unlock()
	if active.Load() != nil && wrapNames[name] {
		return name + Suffix
	}
	return name
}

// WrapConnector is the hook for code that opens a database from a driver.Connector:
// c observed by the installed oracle, or c itself when none is installed.
func WrapConnector(c driver.Connector) driver.Connector {
	if o := active.Load(); o != nil {
		return WrapConnectorWith(c, o)
	}
	return c
}

// Run is the TestMain helper: it runs m (usually m.Run), and when EnvMode is set it
// installs an oracle for the models' schema around it and reports afterwards. models
// is only called when the oracle is on.
func Run(m func() int, models func() []any, drivers ...string) int {
	mode := os.Getenv(EnvMode)
	if mode == "" || mode == "0" {
		return m()
	}
	if mode != "report" && mode != "1" && mode != "enforce" {
		fmt.Fprintf(os.Stderr, "sqltenant: %s=%q is not one of report, 1, enforce, 0 or unset: refusing to run with an oracle mode that is not understood\n", EnvMode, mode)
		return 1
	}
	sc, err := DeriveSchema(models())
	if err != nil {
		fmt.Fprintf(os.Stderr, "sqltenant: cannot derive the tenant schema: %v\n", err)
		return 1
	}
	o := NewOracle(sc, DefaultAllowList()...)
	if len(drivers) == 0 {
		drivers = []string{"sqlite"}
	}
	for _, n := range Install(o, drivers...) {
		fmt.Fprintf(os.Stderr, "sqltenant: driver %q is not registered in this binary: not wrapped\n", n)
	}
	fmt.Fprintf(os.Stderr, "sqltenant: oracle on (mode=%s): %d tenant tables\n", mode, len(sc.Tenant))

	code := m()

	r := o.Report()
	fmt.Fprintln(os.Stderr, r.Summary())
	if dir := os.Getenv(EnvReportDir); dir != "" {
		if err := writeReport(dir, r); err != nil {
			fmt.Fprintf(os.Stderr, "sqltenant: cannot write the report to %s: %v\n", dir, err)
		}
	}
	if r.Connections == 0 {
		fmt.Fprintln(os.Stderr, "sqltenant: NOT HOOKED: no database connection went through the wrapper (the build overlay is missing, see docs/fuzzing/sql-tenant-oracle.md); nothing was observed")
		if mode == "enforce" && code == 0 {
			code = 1
		}
	}
	if mode == "enforce" && len(r.Hits) > 0 {
		for _, h := range r.Hits {
			fmt.Fprintf(os.Stderr, "sqltenant: HIT %s %s %s where=%v count=%d\n", h.Type, h.Kind, h.Table, h.WhereCols, h.Count)
		}
		if code == 0 {
			code = 1
		}
	}
	return code
}

func writeReport(dir string, r Report) error {
	if err := os.MkdirAll(dir, 0o750); err != nil { // #nosec G703 -- the fuzz run's own report dir, set by the operator in the environment
		return err
	}
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	name := fmt.Sprintf("%s-%d.json", filepath.Base(os.Args[0]), os.Getpid())
	return os.WriteFile(filepath.Join(dir, name), b, 0o600) // #nosec G703 -- see MkdirAll above
}

// DefaultAllowList is the allow-list the retrofit runs with. It starts empty: a
// statement shape is excused only after a reviewer has read it and written the
// reason here (see the doc's classification section).
func DefaultAllowList() []AllowRule { return nil }
