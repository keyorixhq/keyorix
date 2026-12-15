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
		// redis and mongodb URLs: no host in the authority (DSN-SAVE-TAILS-1).
		{"redis", "redis://", true},
		{"redis", "rediss://", true},
		{"redis", "redis:///0", true},
		{"redis", "redis://:s3cret@/0", true},
		{"redis", "redis://u:p@:6379/0", true},
		{"redis", "redis://u:p@redis.example.com:6379/0", false},
		{"redis", "rediss://u:p@redis.example.com/0", false},
		{"redis", "redis://u:p@127.0.0.1:6379/0", false},
		{"redis", "redis://u:p@[::1]:6379/0", false},
		// A scheme connect refuses on its own (unix) and text that is no URL keep
		// that refusal.
		{"redis", "unix:///var/run/redis.sock", false},
		{"redis", "u:p@tcp()/db", false},
		{"mongodb", "mongodb://", true},
		{"mongodb", "mongodb:///db", true},
		{"mongodb", "mongodb+srv://", true},
		{"mongodb", "mongodb://u:p@/db?tls=true", true},
		{"mongodb", "mongodb://u:p@mongo.example.com/db?tls=true", false},
		{"mongodb", "mongodb://u:p@a.example.com:27017,b.example.com:27017/db?tls=true", false},
		{"mongodb", "mongodb+srv://u:p@cluster.example.com/db", false},
		// A mongodb unix socket (percent-encoded path host) does not parse as a URL
		// host: left to the existing handling, still accepted.
		{"mongodb", "mongodb://%2Ftmp%2Fmongodb-27017.sock/?tls=true", false},
		{"mongodb", "u:p@tcp()/db", false},
		// Backends whose DSN carries no host are not subject to the check.
		{"kubernetes", "u:p@tcp()/db", false},
		{"kubernetes", "redis://", false},
		{"aws-sts", "redis://", false},
		{"gcp", "mongodb://", false},
		{"azure", "postgres:///db", false},
	} {
		err := CheckNamesHost(tc.backend, tc.dsn)
		assert.Equal(t, tc.hostless, err != nil, "%s %q", tc.backend, tc.dsn)
		if err != nil {
			assert.ErrorIs(t, err, ErrNoHost)
			assert.NotContains(t, err.Error(), tc.dsn, "the error never carries the DSN")
		}
	}
}
