package dynamic

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	"github.com/keyorixhq/keyorix/internal/core/dsn"
)

// DSN-EGRESS-TAILS-1 (N1-T04 / C4-T05): the redis and mongodb options that turn
// certificate verification off, which connect refuses, are reported to core so a
// save is refused too (internal/core TestDynamicSecrets_CreateConfig_RefusesNoSQLSkipVerify).

func TestRedisTransportWeakness(t *testing.T) {
	t.Parallel()
	e := &RedisEngine{}
	for dsn, want := range map[string]bool{
		"rediss://u:pw@203.0.113.10:6380/0?skip_verify=true":  true,
		"rediss://u:pw@203.0.113.10:6380/0?skip_verify=1":     true,
		"rediss://u:pw@203.0.113.10:6380/0":                   false,
		"rediss://u:pw@203.0.113.10:6380/0?skip_verify=false": false,
		"redis://u:pw@203.0.113.10:6379/0?skip_verify=true":   false, // go-redis rejects the option without TLS: Issue refuses it
		"not a url%zz": false,
	} {
		w := e.AdminDSNTransportWeakness(dsn)
		require.Equal(t, want, w != nil, dsn)
		if w != nil {
			assert.Equal(t, "redis", w.Backend)
			assert.Equal(t, "skip_verify=true", w.Option)
			assert.NotContains(t, w.Refusal().Error(), "pw")
		}
	}
}

// DSN-SAVE-TAILS-2: no TLS at all is reported with the strings connect's
// netutil.Guard.RequireTLS names; rediss and mongodb+srv are not.
func TestNoSQLTransportWeakness_Plaintext(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		e interface {
			AdminDSNTransportWeakness(string) *dsn.TransportWeakness
		}
		dsn, backend, ctx, host string
	}{
		{&RedisEngine{}, "redis://u:pw@203.0.113.10:6379/0", "redis", "redis admin_dsn", "203.0.113.10:6379"},
		{&MongoEngine{}, "mongodb://u:pw@db.example.com:27017/admin", "mongodb", "mongodb admin_dsn", "db.example.com"},
		{&MongoEngine{}, "mongodb://u:pw@db.example.com/?tls=false", "mongodb", "mongodb admin_dsn", "db.example.com"},
		{&MongoEngine{}, "mongodb+srv://u:pw@cluster.example.com/?ssl=false", "mongodb", "mongodb admin_dsn", "cluster.example.com"},
	} {
		w := tc.e.AdminDSNTransportWeakness(tc.dsn)
		require.NotNil(t, w, tc.dsn)
		assert.True(t, w.NoTLS && w.Plaintext, tc.dsn)
		assert.Equal(t, tc.backend, w.Backend)
		assert.Equal(t, tc.ctx, w.Context)
		assert.Equal(t, tc.host, w.Target)
		assert.NotContains(t, w.Option+w.Context+w.Target, "pw")
	}
	for _, tc := range []struct {
		e interface {
			AdminDSNTransportWeakness(string) *dsn.TransportWeakness
		}
		dsn string
	}{
		{&RedisEngine{}, "rediss://u:pw@203.0.113.10:6380/0"},
		{&MongoEngine{}, "mongodb://u:pw@db.example.com/?tls=true"},
		{&MongoEngine{}, "mongodb://u:pw@db.example.com/?ssl=true"},
		{&MongoEngine{}, "mongodb+srv://u:pw@cluster.example.com/"},
	} {
		assert.Nil(t, tc.e.AdminDSNTransportWeakness(tc.dsn), tc.dsn)
	}
}

func TestMongoTransportWeakness(t *testing.T) {
	t.Parallel()
	e := &MongoEngine{}
	for dsn, want := range map[string]bool{
		"mongodb+srv://u:pw@cluster.example.com/?tlsInsecure=true":       true,
		"mongodb://u:pw@db.example.com/?tls=true&sslInsecure=true":       true,
		"mongodb://u:pw@db.example.com/?tls=true;TLSINSECURE=true":       true,
		"mongodb://u:pw@db.example.com/?tls=true&tls%49nsecure=true":     true, // escaped key
		"mongodb://u:pw@db.example.com/?tls=true&tlsInsecure=%74rue":     true, // escaped value
		"mongodb://u:p%3Fw@db.example.com/?a=b&tlsInsecure=true":         true,
		"mongodb+srv://u:pw@cluster.example.com/?tlsInsecure=false":      false,
		"mongodb+srv://u:pw@cluster.example.com/?tlsInsecure=TRUE":       false, // the driver refuses the value
		"mongodb+srv://u:pw@cluster.example.com/":                        false,
		"mongodb+srv://u:pw@cluster.example.com/?authSource=tlsInsecure": false,
	} {
		w := e.AdminDSNTransportWeakness(dsn)
		require.Equal(t, want, w != nil, dsn)
		if w != nil {
			assert.Equal(t, "mongodb", w.Backend)
			assert.Equal(t, "tlsInsecure=true", w.Option)
		}
	}
}

// TestMongoTransportWeakness_MatchesDriver: wherever the driver parses a
// mongodb:// URI (no DNS) and turns verification off, the text check reports it.
// The reverse direction is allowed to differ only by refusing more.
func TestMongoTransportWeakness_MatchesDriver(t *testing.T) {
	t.Parallel()
	e := &MongoEngine{}
	keys := []string{"tlsInsecure", "sslInsecure", "TLSInsecure", "tls%49nsecure", "tlsinsecure"}
	vals := []string{"true", "false", "%74rue", "1", "TRUE"}
	seps := []string{"&", ";"}
	for _, k := range keys {
		for _, v := range vals {
			for _, sep := range seps {
				for _, tlsOpt := range []string{"tls=true", "ssl=true", "tls=false"} {
					dsn := "mongodb://u:pw@db.example.com:27017/admin?" + tlsOpt + sep + k + "=" + v
					opts := options.Client().ApplyURI(dsn)
					if opts.Validate() != nil {
						continue
					}
					driverInsecure := opts.TLSConfig != nil && opts.TLSConfig.InsecureSkipVerify
					got := e.AdminDSNTransportWeakness(dsn) != nil
					if driverInsecure && !got {
						t.Errorf("driver turns verification off, check missed it: %s", dsn)
					}
				}
			}
		}
	}
}
