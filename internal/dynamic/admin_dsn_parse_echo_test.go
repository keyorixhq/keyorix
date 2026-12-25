package dynamic

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// DSN-ECHO-DYNAMIC-1 (#6054, finding O1). The admin_dsn of a redis or mongodb
// dynamic secret is operator-typed, so a password with a raw '/' or a space reaches
// the parser. net/url quotes the whole DSN in its error, repeats the text before a
// '/' as `invalid port ":<prefix>"` outside the quotes, and go-redis repeats the
// rest of a password with a numeric prefix as `invalid URL path`; no regex over the
// text can know where the password ends. The connect errors reach the lease API,
// the audit trail and the logs, so they must not carry any part of the password.

// echoCase is one DSN shape; fragments are the parts of the password that must not
// appear in any error or log line.
type echoCase struct {
	name      string
	dsn       string
	fragments []string
}

func redisEchoCases() []echoCase {
	return []echoCase{
		{"raw slash in password", "redis://admin:Pr3fixSecret/Zq7TailSecret@127.0.0.1:1/0",
			[]string{"Pr3fixSecret/Zq7TailSecret", "Pr3fixSecret", "Zq7TailSecret"}},
		{"raw space in password", "redis://admin:S3cr et-Live@127.0.0.1:1/0",
			[]string{"S3cr et-Live", "S3cr", "et-Live"}},
		{"numeric prefix and slash", "redis://admin:1234/Zq7TailSecret@127.0.0.1:1/0",
			[]string{"1234/Zq7TailSecret", "1234", "Zq7TailSecret"}},
		{"bad percent-encoding", "redis://admin:S3cret%zzValue@127.0.0.1:1/0",
			[]string{"S3cret%zzValue", "S3cret", "Value"}},
	}
}

func mongoEchoCases() []echoCase {
	return []echoCase{
		{"raw slash in password", "mongodb://admin:Pr3fixSecret/Zq7TailSecret@127.0.0.1:1/admin",
			[]string{"Pr3fixSecret/Zq7TailSecret", "Pr3fixSecret", "Zq7TailSecret"}},
		{"raw space in password", "mongodb://admin:S3cr et-Live@127.0.0.1:1/admin",
			[]string{"S3cr et-Live", "S3cr", "et-Live"}},
		{"numeric prefix and slash", "mongodb://admin:1234/Zq7TailSecret@127.0.0.1:1/admin",
			[]string{"1234/Zq7TailSecret", "1234", "Zq7TailSecret"}},
	}
}

func requireNoFragments(t *testing.T, where, text string, fragments []string) {
	t.Helper()
	for _, f := range fragments {
		require.NotContainsf(t, text, f, "%s repeats the password fragment %q: %s", where, f, text)
	}
}

func TestConnectRedisTracked_ParseErrorDoesNotEchoPassword(t *testing.T) {
	for _, c := range redisEchoCases() {
		t.Run(c.name, func(t *testing.T) {
			logged := captureLog(t)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			_, err := connectRedisTracked(ctx, c.dsn, true, true, nil)
			require.Error(t, err)
			requireNoFragments(t, "connectRedisTracked error", err.Error(), c.fragments)
			// The class operators know stays.
			assert.Contains(t, err.Error(), "invalid redis admin URI")
			var perr *DSNParseError
			require.ErrorAs(t, err, &perr)
			assert.Equal(t, "redis", perr.Backend)

			// The same DSN through the engine, which hands the error to the lease API.
			e := &RedisEngine{allowPrivateNetwork: true, allowInsecureTransport: true}
			_, _, ierr := e.Issue(ctx, c.dsn, "", time.Minute)
			require.Error(t, ierr)
			requireNoFragments(t, "RedisEngine.Issue error", ierr.Error(), c.fragments)
			rerr := e.Revoke(ctx, c.dsn, "kx_dyn_abc")
			require.Error(t, rerr)
			requireNoFragments(t, "RedisEngine.Revoke error", rerr.Error(), c.fragments)

			requireNoFragments(t, "log output", logged.String(), c.fragments)
		})
	}
}

// The transport inspector runs when an admin_dsn is saved; it answers nil for a DSN
// that does not parse and has no text channel at all.
func TestRedisAdminDSNTransportWeakness_UnparsableDSNReportsNothing(t *testing.T) {
	e := &RedisEngine{}
	for _, c := range redisEchoCases() {
		t.Run(c.name, func(t *testing.T) {
			assert.Nil(t, e.AdminDSNTransportWeakness(c.dsn))
		})
	}
}

func TestConnectMongoTracked_ParseErrorDoesNotEchoPassword(t *testing.T) {
	for _, c := range mongoEchoCases() {
		t.Run(c.name, func(t *testing.T) {
			logged := captureLog(t)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			_, err := connectMongoTracked(ctx, c.dsn, true, true, nil)
			require.Error(t, err)
			requireNoFragments(t, "connectMongoTracked error", err.Error(), c.fragments)
			assert.Contains(t, err.Error(), "invalid mongodb admin URI")
			var perr *DSNParseError
			require.ErrorAs(t, err, &perr)
			assert.Equal(t, "mongodb", perr.Backend)

			requireNoFragments(t, "log output", logged.String(), c.fragments)
		})
	}
}

// Control: a plain password parses, so the connect fails later (nothing listens on
// port 1) and the error is not a parse error. Proves the table above fails on the
// parse step and not on something every DSN hits.
func TestConnectTracked_ControlPlainPasswordIsNotAParseError(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	_, err := connectRedisTracked(ctx, "redis://admin:Gd0odPassw0rd@127.0.0.1:1/0", true, true, nil)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "invalid redis admin URI")
	assert.NotContains(t, err.Error(), "Gd0odPassw0rd")

	_, err = connectMongoTracked(ctx, "mongodb://admin:Gd0odPassw0rd@127.0.0.1:1/admin?serverSelectionTimeoutMS=300&connectTimeoutMS=300", true, true, nil)
	require.Error(t, err)
	assert.False(t, strings.Contains(err.Error(), "invalid mongodb admin URI"), err.Error())
	assert.NotContains(t, err.Error(), "Gd0odPassw0rd")
}
