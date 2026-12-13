package dsn

import "testing"

// DSN-REVOKE-TARGET-1 item 3: a candidate has to come from the position the driver
// reads the host from, so a hostless DSN with a spurious candidate is still caught,
// and a DSN that names a host is never refused.
func TestCheckNamesHost_StructuralCandidates(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		backend, dsn string
		hostless     bool
	}{
		// libpq reads "dbname=x" as the value of the empty-looking host=.
		{"postgres", "host= dbname=x", true},
		{"postgres", "host= dbname=x user=y", true},
		{"postgres", "host='' dbname=x", true},
		{"postgres", "password=a@tcp(x) dbname=y", true},
		{"postgres", "password=a://203.0.113.5 dbname=y", true},
		{"postgres", "password='p@(x)' user=y", true},
		{"mysql", "u:a@tcp(x)b@/db", true},
		{"mysql", "u:a@tcp(x)b@tcp()/db", true},
		{"mysql", "u:a@(x)b@/db", true},
		// Valid ones stay valid.
		{"postgres", "host=db.example.com dbname=x", false},
		{"postgres", "host = db.example.com dbname=x", false},
		{"postgres", "host='db.example.com' dbname=x", false},
		{"postgres", "hostaddr=203.0.113.5 dbname=x", false},
		{"postgres", "host=a.example.com,b.example.com port=1,2", false},
		{"postgres", "host=/var/run/postgresql dbname=x", false},
		{"postgres", "host=/tmp/dir=x dbname=x", false},
		{"postgres", "host=[::1] dbname=x", false},
		{"postgres", "host=db.example.com password=a@tcp() dbname=x", false},
		{"postgres", "postgres://u:p@db.example.com/db", false},
		{"mysql", "u:p@tcp(db.example.com:3306)/db", false},
		{"mysql", "u:a@tcp(x)b@tcp(db.example.com:3306)/db", false},
		{"mysql", "u:p@tcp([::1]:3306)/db?x=a", false},
		{"mysql", "u:p@unix(/run/mysqld/mysqld.sock)/db", false},
		// Not a DSN the driver reads: left to the parse error, not this refusal.
		{"mysql", "u:p@tcp(db.example.com:3306)", false},
	} {
		err := CheckNamesHost(tc.backend, tc.dsn)
		if (err != nil) != tc.hostless {
			t.Errorf("%s %q: hostless refusal = %v, want %v", tc.backend, tc.dsn, err != nil, tc.hostless)
		}
	}
}
