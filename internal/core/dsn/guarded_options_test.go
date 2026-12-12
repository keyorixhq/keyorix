package dsn

import (
	"errors"
	"strings"
	"testing"

	"github.com/go-sql-driver/mysql"
)

// NOV-3 P04: mysql compress=true switches to a wire format netutil's mysqlguard
// cannot inspect, so the guard refuses it; the admin_dsn check refuses it when the
// DSN is saved, naming the option and never the rest of the DSN.
func TestCheckLocalFileOptions_MySQLCompress(t *testing.T) {
	for dsn, want := range map[string]string{
		"admin:s3cret@tcp(203.0.113.10:3306)/app?compress=true":          "compress=true",
		"admin:s3cret@tcp(203.0.113.10:3306)/app?compress=1":             "compress=1",
		"admin:s3cret@tcp(203.0.113.10:3306)/app?tls=true&compress=TRUE": "compress=true",
		"admin:s3cret@tcp(203.0.113.10:3306)/app?compress=True&tls=true": "compress=true",
		"admin:s3cret@tcp(203.0.113.10:3306)/app?%63ompress=true":        "compress=true",
		"admin:s3cret@tcp(203.0.113.10:3306)/app?compress=false":         "",
		"admin:s3cret@tcp(203.0.113.10:3306)/app?compress=0":             "",
		"admin:s3cret@tcp(203.0.113.10:3306)/app?nocompress=true":        "",
		"admin:s3cret@tcp(203.0.113.10:3306)/app?tls=true":               "",
	} {
		err := CheckLocalFileOptions("mysql", dsn)
		if want == "" {
			if err != nil {
				t.Errorf("%s: refused: %v", dsn, err)
			}
			if got := RefusedLocalFileOptions("mysql", dsn); got != nil {
				t.Errorf("%s: RefusedLocalFileOptions = %q", dsn, got)
			}
			continue
		}
		var fe *ForbiddenOptionError
		if !errors.As(err, &fe) || fe.Option != want || fe.Reason == "" {
			t.Errorf("%s: err = %v, want a refusal of %q with a reason", dsn, err, want)
			continue
		}
		if strings.Contains(err.Error(), "s3cret") || strings.Contains(err.Error(), "203.0.113.10") {
			t.Errorf("%s: the refusal quotes the DSN: %v", dsn, err)
		}
		if got := RefusedLocalFileOptions("mysql", dsn); len(got) != 1 || got[0] != want {
			t.Errorf("%s: RefusedLocalFileOptions = %q, want [%q]", dsn, got, want)
		}
	}
	// Other backends have no compress rule.
	if err := CheckLocalFileOptions("postgres", "postgres://u:p@203.0.113.10/db?compress=true"); err != nil {
		t.Errorf("postgres: %v", err)
	}
}

// TestCheckLocalFileOptions_MySQLCompressMatchesDriver: every value spelling the
// driver reads as compression on is refused, and the ones it reads as off are not.
func TestCheckLocalFileOptions_MySQLCompressMatchesDriver(t *testing.T) {
	for _, v := range []string{"1", "true", "TRUE", "True", "0", "false", "FALSE", "False", "tRUE", "yes", "on", "2", "10", " true"} {
		dsn := "admin:pw@tcp(203.0.113.10:3306)/app?compress=" + v
		cfg, err := mysql.ParseDSN(dsn)
		refused := CheckLocalFileOptions("mysql", dsn) != nil
		if err != nil {
			continue // the driver refuses the DSN itself
		}
		on := strings.Contains(cfg.FormatDSN(), "compress=true")
		if on && !refused {
			t.Errorf("compress=%q: the driver turns compression on, the check accepts it", v)
		}
		if !on && refused {
			t.Errorf("compress=%q: the driver leaves compression off, the check refuses it", v)
		}
	}
}

// NOV-3 P04: a bracketed empty host is returned as written, never dropped, so
// the admin_dsn host guard sees it (internal/core TestValidateAdminDSNHost_EmptyHost).
func TestParseDSNHosts_EmptyBracketHost(t *testing.T) {
	for dsn, want := range map[string]string{
		"admin:pw@tcp([]:3306)/app":     "[]:3306",
		"admin:pw@tcp([])/app":          "[]",
		"postgres://u:pw@[]:5432/db":    "[]:5432",
		"postgres://u:pw@[]/db":         "[]",
		"mongodb://u:pw@[]:27017/admin": "[]:27017",
		"rediss://u:pw@[]:6380/0":       "[]:6380",
		"host=[] port=5432 user=u":      "[]",
	} {
		got := ParseDSNHosts(dsn)
		if len(got) != 1 || got[0] != want {
			t.Errorf("%s: ParseDSNHosts = %q, want [%q]", dsn, got, want)
		}
	}
}
