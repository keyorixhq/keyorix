package dynamic

import (
	"net/url"
	"strings"

	"github.com/redis/go-redis/v9"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	"github.com/keyorixhq/keyorix/internal/core/dsn"
)

// A redis or mongodb admin_dsn that its parser refuses used to be saved (the save
// checks read no host from it and answer nothing), and every issue then failed on
// the parse; the parser's text quotes the DSN, password included (FABLE-INFOSEC-LEAK-1
// L-1, decision D-1 a). Core now asks the engine at save through
// ports.DynamicAdminDSNParseChecker and refuses such a DSN, so none is stored. The
// check runs the parse steps connectRedisTracked and connectMongoTracked run before
// they dial, and answers with the same fixed-reason *DSNParseError.

// CheckAdminDSNParses implements ports.DynamicAdminDSNParseChecker for redis:
// redis.ParseURL, as connectRedisTracked parses it.
func (e *RedisEngine) CheckAdminDSNParses(adminDSN string) error {
	if _, err := redis.ParseURL(adminDSN); err != nil {
		return RedisDSNParseError(err)
	}
	return nil
}

// CheckAdminDSNParses implements ports.DynamicAdminDSNParseChecker for mongodb:
// net/url, then the driver's connstring parse (ApplyURI + Validate), as
// connectMongoTracked parses it. For a mongodb+srv:// URI the driver's parse looks
// up SRV and TXT records, so it is left to issue time: a save does no I/O here.
// Such a URI still goes through net/url, the parser whose text repeats the
// password; the driver's own connstring errors do not quote the URI. The local-file
// options are refused first, as connect refuses them, because ApplyURI reads the
// files they name.
func (e *MongoEngine) CheckAdminDSNParses(adminDSN string) error {
	if err := dsn.CheckLocalFileOptions("mongodb", adminDSN); err != nil {
		return err
	}
	if _, err := url.Parse(adminDSN); err != nil {
		return MongoDSNParseError(err)
	}
	// The driver resolves DNS exactly when the URI starts with this prefix (it does
	// not fold case); any other text is parsed without a lookup.
	if strings.HasPrefix(adminDSN, "mongodb+srv://") {
		return nil
	}
	if err := options.Client().ApplyURI(adminDSN).Validate(); err != nil {
		return MongoDSNParseError(err)
	}
	return nil
}
