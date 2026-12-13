package dynamic

import (
	"net/url"
	"strings"

	"github.com/redis/go-redis/v9"

	"github.com/keyorixhq/keyorix/internal/core/dsn"
)

// The redis and mongodb engines refuse, when they connect, an admin_dsn option
// that turns certificate verification off (redis skip_verify=true, mongodb
// tlsInsecure=true / sslInsecure=true) unless the operator allowed insecure
// transport (connectRedisTracked, connectMongoTracked). Reporting the same option
// through ports.DynamicAdminDSNTransportInspector lets core refuse it when the
// admin_dsn is saved (DSN-EGRESS-TAILS-1, N1-T04 / C4-T05), instead of storing a
// config that can never issue. Neither check does any I/O. A DSN without TLS at
// all is not reported here: netutil.Guard.RequireTLS refuses it at connect.

// AdminDSNTransportWeakness implements ports.DynamicAdminDSNTransportInspector for
// redis. It parses adminDSN with redis.ParseURL as connectRedisTracked does and
// reports skip_verify=true; a DSN that does not parse answers nil (Issue refuses it).
func (e *RedisEngine) AdminDSNTransportWeakness(adminDSN string) *dsn.TransportWeakness {
	opts, err := redis.ParseURL(adminDSN)
	if err != nil || opts.TLSConfig == nil || !opts.TLSConfig.InsecureSkipVerify {
		return nil
	}
	return &dsn.TransportWeakness{Backend: "redis", Option: "skip_verify=true"}
}

// AdminDSNTransportWeakness implements ports.DynamicAdminDSNTransportInspector for
// mongodb: tlsInsecure=true or sslInsecure=true. The driver's own parser resolves
// DNS for a mongodb+srv URI, so the options are read here the way the driver reads
// them (pairs split on '&' and ';', key and value query-unescaped, key case
// ignored, value exactly "true") but over every '?', '&' and ';' separated field of
// the whole DSN: each pair the driver sees is one of these fields, so a pair is
// never missed; a false match only refuses the save.
// TestMongoTransportWeakness_MatchesDriver checks it against the driver.
func (e *MongoEngine) AdminDSNTransportWeakness(adminDSN string) *dsn.TransportWeakness {
	for _, pair := range strings.FieldsFunc(adminDSN, func(r rune) bool { return r == '?' || r == '&' || r == ';' }) {
		k, v, ok := strings.Cut(pair, "=")
		if !ok {
			continue
		}
		key, kerr := url.QueryUnescape(k)
		val, verr := url.QueryUnescape(v)
		if kerr != nil || verr != nil {
			continue
		}
		if key = strings.ToLower(key); (key == "tlsinsecure" || key == "sslinsecure") && val == "true" {
			return &dsn.TransportWeakness{Backend: "mongodb", Option: "tlsInsecure=true"}
		}
	}
	return nil
}
