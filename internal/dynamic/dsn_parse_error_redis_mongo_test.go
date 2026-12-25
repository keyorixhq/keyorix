package dynamic

import (
	"strings"
	"testing"

	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

// The real parsers' errors map to a specific reason, and no part of the password
// between "/", "@", ":" and space survives in the message.
func TestRedisMongoDSNParseError_ReasonWithoutPassword(t *testing.T) {
	cases := []struct {
		name, dsn, pw, reason string
		mongo                 bool
	}{
		{"redis slash in password", "redis://admin:Pr3fixSecret/tail@127.0.0.1:6379/0", "Pr3fixSecret/tail", "the port is not a number", false},
		{"redis space in password", "redis://admin:S3cr et-Live@127.0.0.1:6379/0", "S3cr et-Live", "must be percent-encoded", false},
		{"redis numeric prefix", "redis://admin:1234/S3cretTail@127.0.0.1:6379/0", "1234/S3cretTail", "the URL path is not a database number", false},
		{"redis bad scheme", "http://admin:S3cretValue@127.0.0.1:6379/0", "S3cretValue", "the URL scheme is not redis", false},
		{"redis bad escape", "redis://admin:S3cret%zzValue@127.0.0.1:6379/0", "S3cret%zzValue", "invalid percent-encoding", false},
		{"mongo slash in password", "mongodb://admin:Pr3fixSecret/tail@127.0.0.1:27017/admin", "Pr3fixSecret/tail", "must be percent-encoded", true},
		{"mongo bad port", "mongodb://admin:S3cretValue@127.0.0.1:notaport/admin", "S3cretValue", "the port is not a number", true},
		{"mongo bad option", "mongodb://admin:S3cretValue@127.0.0.1:27017/admin?maxPoolSize=S3cretValue", "S3cretValue", "a URI option", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var err error
			if c.mongo {
				perr := options.Client().ApplyURI(c.dsn).Validate()
				require.Error(t, perr)
				err = MongoDSNParseError(perr)
			} else {
				_, perr := redis.ParseURL(c.dsn)
				require.Error(t, perr)
				err = RedisDSNParseError(perr)
			}
			msg := err.Error()
			assert.Contains(t, msg, c.reason)
			assert.NotContains(t, msg, c.pw)
			for _, seg := range strings.FieldsFunc(c.pw, func(r rune) bool { return strings.ContainsRune("/@: ", r) }) {
				if len(seg) >= 3 {
					assert.NotContains(t, msg, seg)
				}
			}
		})
	}
}
