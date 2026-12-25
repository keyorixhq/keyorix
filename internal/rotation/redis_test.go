package rotation

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeRedis struct {
	gotUser, gotPass string
	called           bool
	err              error
}

func (f *fakeRedis) SetUserPassword(_ context.Context, user, pass string) error {
	f.called = true
	f.gotUser, f.gotPass = user, pass
	return f.err
}
func (f *fakeRedis) Close() error { return nil }

func redisWith(fake *fakeRedis, allowed ...string) *RedisExecutor {
	e := NewRedisExecutor("redis", "redis://default:pw@db:6379/0", allowed)
	e.newConn = func(context.Context, string) (redisConn, error) { return fake, nil }
	return e
}

func TestRedis_TypeAndName(t *testing.T) {
	e := NewRedisExecutor("prod-redis", "dsn", nil)
	assert.Equal(t, "prod-redis", e.Name())
	assert.Equal(t, "redis", e.Type())
}

func TestRedis_RotatePassesUserAndPassword(t *testing.T) {
	fake := &fakeRedis{}
	require.NoError(t, redisWith(fake, "svc-").Rotate(context.Background(), "svc-app", "n3w"))
	assert.True(t, fake.called)
	assert.Equal(t, "svc-app", fake.gotUser)
	assert.Equal(t, "n3w", fake.gotPass)
}

func TestRedis_RotateErrors(t *testing.T) {
	t.Run("fail-closed without allowed_refs", func(t *testing.T) {
		fake := &fakeRedis{}
		err := redisWith(fake).Rotate(context.Background(), "any", "v")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "no allowed_refs")
		assert.False(t, fake.called)
	})
	t.Run("guardrail", func(t *testing.T) {
		fake := &fakeRedis{}
		err := redisWith(fake, "svc-").Rotate(context.Background(), "root", "v")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "not permitted")
		assert.False(t, fake.called)
	})
	t.Run("backend error", func(t *testing.T) {
		fake := &fakeRedis{err: errors.New("NOPERM")}
		err := redisWith(fake, "svc-").Rotate(context.Background(), "svc-app", "v")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "NOPERM")
	})
	// #132 sibling gap: postgres.go/mysql.go redact a driver error that echoes a live
	// credential before wrapping it; that redaction was never applied to redis.go,
	// reopening the same leak class for a backend whose admin credential lives in the
	// DSN/URI itself rather than in a SQL statement.
	t.Run("backend error echoing a URI-shaped credential is redacted", func(t *testing.T) {
		fake := &fakeRedis{err: errors.New(`dial failed: redis://default:S3cr3t-Live-Value!@db:6379: connection refused`)}
		err := redisWith(fake, "svc-").Rotate(context.Background(), "svc-app", "v")
		require.Error(t, err)
		assert.NotContains(t, err.Error(), "S3cr3t-Live-Value!", "the live credential must never appear in the returned error")
		assert.Contains(t, err.Error(), "svc-app", "the ref is still useful diagnostic context")
		assert.Contains(t, err.Error(), "***@", "the redacted userinfo is replaced with a placeholder, not silently dropped")
	})
}

// TestRedis_ConnErrorRedactsDSNCredential exercises the REAL redis.ParseURL path (no
// newConn override): go-redis parses the admin DSN with the stdlib net/url package, and
// net/url's *url.Error stringifies as `parse %q: %s` with the ORIGINAL raw input on a
// parse failure — credentials and all (net/url only redacts userinfo when a caller
// explicitly calls URL.Redacted(), which ParseURL never does; confirmed empirically
// against github.com/redis/go-redis/v9). A malformed admin DSN — as mundane as a typo'd
// port — must not leak the live admin password into the returned error.
func TestRedis_ConnErrorRedactsDSNCredential(t *testing.T) {
	e := NewRedisExecutor("redis", "redis://admin:S3cr3t-Live-Value!@127.0.0.1:notaport/0", []string{"svc-"})
	err := e.Rotate(context.Background(), "svc-app", "newpw")
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "S3cr3t-Live-Value!", "the admin DSN credential must never appear in the returned error")
	assert.Contains(t, err.Error(), "svc-app", "the ref is still useful diagnostic context")
}

// dsnLeakPasswords are admin passwords whose characters are legal in a URL userinfo (or
// are written raw by an operator): a redaction that stops at the first "/", "@", ":" or
// space leaves part of the password in the error text. "Pr3fixSecret/tail" and
// "S3cr et-Live" are the shapes net/url reports outside the quoted URI (`invalid port
// ":Pr3fixSecret"`) or with the whole raw DSN (`invalid userinfo`); "1234/S3cretTail" has
// a numeric prefix, so the authority parses and go-redis reports the rest as the path.
var dsnLeakPasswords = []string{
	"S3cr/et-Live",
	"S3cr3t@Live-Value",
	"S3cr3t:Live-Value",
	"S3cr/et@Li:ve-Value",
	"Pr3fixSecret/tail",
	"S3cr et-Live",
	"1234/S3cretTail",
}

// assertNoPasswordSegment fails when text holds the password or any of its segments
// between "/", "@", ":" and space of three or more characters: a redaction that cut the
// password at one of those characters leaves such a segment behind.
func assertNoPasswordSegment(t *testing.T, text, pw string) {
	t.Helper()
	assert.NotContains(t, text, pw)
	for _, seg := range strings.FieldsFunc(pw, func(r rune) bool { return strings.ContainsRune("/@: ", r) }) {
		if len(seg) >= 3 {
			assert.NotContains(t, text, seg, "no segment of the password may remain")
		}
	}
}

// A password containing "/", "@", ":" or a space must not reach the error of a malformed
// admin DSN in any part: the parse error is reported as a reason class, never as the
// driver's text. The valid host:port variant matters for "/": net/url then reads the part
// of the password before the "/" as the port and quotes it outside the URI.
func TestRedis_ConnErrorRedactsDSNPasswordWithSpecialChars(t *testing.T) {
	for _, host := range []string{"127.0.0.1:notaport", "127.0.0.1:6379"} {
		for _, pw := range dsnLeakPasswords {
			if host == "127.0.0.1:6379" && !strings.ContainsAny(pw, "/ ") {
				continue // parses, so Rotate would dial a real port: not a parse-error case
			}
			t.Run(host+"/"+pw, func(t *testing.T) {
				e := NewRedisExecutor("redis", "redis://admin:"+pw+"@"+host+"/0", []string{"svc-"})
				err := e.Rotate(context.Background(), "svc-app", "newpw")
				require.Error(t, err)
				assertNoPasswordSegment(t, err.Error(), pw)
				assert.Contains(t, err.Error(), "svc-app", "the ref is still useful diagnostic context")
				assert.Contains(t, err.Error(), "invalid redis connection settings", "the parse failure is reported as a reason class")
			})
		}
	}
}
