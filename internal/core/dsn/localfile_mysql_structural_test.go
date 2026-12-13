package dsn

import "testing"

// DSN-REVOKE-TARGET-1 item 2: the save-time mysql option check reads options from
// the DSN's real address/parameter part, not from the user, password or database
// name, which may contain an option's spelling.
func TestCheckLocalFileOptions_MySQLPasswordTextIsNotAnOption(t *testing.T) {
	for name, dsn := range map[string]string{
		"password":                "u:xcompress=truex@tcp(203.0.113.10:3306)/db",
		"password only text":      "u:compress=true@tcp(203.0.113.10:3306)/db",
		"password allowAllFiles":  "u:pw?allowAllFiles=true@tcp(203.0.113.10:3306)/db",
		"user":                    "compress=true:p@tcp(203.0.113.10:3306)/db",
		"database name":           "u:p@tcp(203.0.113.10:3306)/compress=true",
		"password and real param": "u:xcompress=truex@tcp(203.0.113.10:3306)/db?parseTime=true",
	} {
		if err := CheckLocalFileOptions("mysql", dsn); err != nil {
			t.Errorf("%s: refused: %v", name, err)
		}
		if got := RefusedLocalFileOptions("mysql", dsn); got != nil {
			t.Errorf("%s: RefusedLocalFileOptions = %q, want none", name, got)
		}
	}
}

func TestCheckLocalFileOptions_MySQLRealOptionStillRefusedBesidePassword(t *testing.T) {
	for dsn, want := range map[string]string{
		"u:xcompress=truex@tcp(203.0.113.10:3306)/db?compress=true":      "compress=true",
		"u:xcompress=truex@tcp(203.0.113.10:3306)/db?allowAllFiles=true": "allowallfiles",
		"u:p@tcp(203.0.113.10:3306)/db?AllowAllFiles=true":               "allowallfiles",
		"u:p@tcp(203.0.113.10:3306)/db?%61llowAllFiles=true":             "allowallfiles",
		"u:p@tcp(203.0.113.10:3306)/db?compress=1&tls=true":              "compress=1",
	} {
		got := RefusedLocalFileOptions("mysql", dsn)
		if len(got) != 1 || got[0] != want {
			t.Errorf("%q: RefusedLocalFileOptions = %q, want [%q]", dsn, got, want)
		}
		if CheckLocalFileOptions("mysql", dsn) == nil {
			t.Errorf("%q: accepted", dsn)
		}
	}
}
