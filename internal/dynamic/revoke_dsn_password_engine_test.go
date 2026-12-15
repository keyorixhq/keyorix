package dynamic

import (
	"fmt"
	"testing"
	"time"
)

// DSN-SAVE-TAILS-1 item 3: a mysql admin_dsn stored before the option checks became
// structural can carry "compress=true" as text in its password, user or database
// name. Revoke of a lease issued under it must still reach the target and drop the
// account (a refused revoke leaves a live database user: MySQL accounts have no
// native expiry), and does not hand the text to the egress guard as an option. The
// decision: revoke reads the stored DSN structurally (parseMySQLRevokeDSN); it
// neither refuses the lease nor needs a lenient text parser. Issue accepts the same
// DSN, since it reads only the address and options too.
func TestMySQLRevokeStoredLegacyDSN_OptionTextInCredentials(t *testing.T) {
	addr, rec := startRecordingMySQL(t)
	e := &MySQLEngine{allowPrivateNetwork: true, transport: plaintextFakeServer}
	for i, d := range []string{
		"admin:xcompress=truex@tcp(" + addr + ")/testdb",
		"admin:compress=true@tcp(" + addr + ")/testdb?timeout=5s",
		"compress=true:pass@tcp(" + addr + ")/testdb",
		"admin:pass@tcp(" + addr + ")/compress=true",
		"admin:xcompress=truex@tcp(" + addr + ")/testdb?compress=true",
	} {
		role := fmt.Sprintf("kx_dyn_l%d", i)
		if err := e.Revoke(revokeCtx(t), d, role); err != nil {
			t.Fatalf("%q: revoke of an existing lease failed: %v", d, err)
		}
		if !rec.contains("DROP USER IF EXISTS '" + role + "'@'%'") {
			t.Fatalf("%q: revoke returned nil but the target never saw DROP USER %s", d, role)
		}
	}
	// Issue reads the same DSN structurally: the credential text alone is no option.
	if _, _, err := e.Issue(revokeCtx(t), "admin:xcompress=truex@tcp("+addr+")/testdb", "", time.Minute); isRefused(err) {
		t.Fatalf("Issue refused a DSN whose password only contains option text: %v", err)
	}
}
