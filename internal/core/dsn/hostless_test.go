package dsn

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestCheckNamesHost(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		backend, dsn string
		hostless     bool
	}{
		{"mysql", "u:p@tcp()/db", true},
		{"mysql", "u:p@/db", true},
		{"mysql", "u:p@tcp(:3306)/db", true},
		{"mysql", "u:p@tcp(db.example.com:3306)/db", false},
		{"mysql", "u:p@unix(/run/mysqld/mysqld.sock)/db", false},
		{"postgres", "postgres:///db", true},
		{"postgres", "dbname=x user=y", true},
		{"postgres", "postgres://u:p@db.example.com/db", false},
		{"postgres", "host=/var/run/postgresql dbname=x", false},
		// The other backends are not subject to the check.
		{"redis", "u:p@tcp()/db", false},
		{"mongodb", "u:p@tcp()/db", false},
		{"kubernetes", "u:p@tcp()/db", false},
	} {
		err := CheckNamesHost(tc.backend, tc.dsn)
		assert.Equal(t, tc.hostless, err != nil, "%s %q", tc.backend, tc.dsn)
		if err != nil {
			assert.ErrorIs(t, err, ErrNoHost)
			assert.NotContains(t, err.Error(), tc.dsn, "the error never carries the DSN")
		}
	}
}
