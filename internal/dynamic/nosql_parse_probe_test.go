package dynamic

import (
	"bytes"
	"context"
	"log"
	"os"
	"strings"
	"testing"
)

// FABLE-INFOSEC-LEAK-1 L-1. The two halves of a canary sit where the password goes,
// with the separator under test between them, so a hit shows which side of the
// separator a parser repeats.
const leakHalfA, leakHalfB = "CANARYa1", "CANARYb2"

// unparsableNoSQLDSNs are the admin_dsn shapes the report proved (first six, with
// the password repeated by net/url or go-redis) plus the ones it found clean (the
// driver's own connstring errors), so a regression on either side is caught.
var unparsableNoSQLDSNs = []struct{ name, backend, dsn string }{
	{"redis no at sign", "redis", "rediss://admin:" + leakHalfA + leakHalfB},
	{"redis raw slash, text prefix", "redis", "rediss://admin:" + leakHalfA + "/" + leakHalfB + "@db.example:6379/0"},
	{"redis raw slash, numeric prefix", "redis", "rediss://admin:123/" + leakHalfA + leakHalfB + "@db.example:6379/0"},
	{"redis bad query value", "redis", "rediss://admin:pw@db.example:6379/0?dial_timeout=" + leakHalfA + leakHalfB},
	{"mongo no at sign", "mongodb", "mongodb://admin:" + leakHalfA + leakHalfB + "/?tls=true"},
	{"mongo raw slash", "mongodb", "mongodb://admin:" + leakHalfA + "/" + leakHalfB + "@db.example:27017/?tls=true"},
	{"redis bad escape in password", "redis", "rediss://admin:" + leakHalfA + "%zz" + leakHalfB + "@db.example:6379/0"},
	{"redis space in password", "redis", "rediss://admin:" + leakHalfA + " " + leakHalfB + "@db.example:6379/0"},
	{"mongo bad escape", "mongodb", "mongodb://admin:" + leakHalfA + "%zz" + leakHalfB + "@db.example:27017/?tls=true"},
	{"mongo raw at", "mongodb", "mongodb://admin:" + leakHalfA + "@" + leakHalfB + "@db.example:27017/?tls=true"},
	{"mongo raw colon", "mongodb", "mongodb://admin:" + leakHalfA + ":" + leakHalfB + "@db.example:27017/?tls=true"},
	{"mongo bad option value", "mongodb", "mongodb://admin:pw@db.example:27017/?tls=true&connectTimeoutMS=" + leakHalfA + leakHalfB},
	{"mongo unknown authMechanism", "mongodb", "mongodb://admin:pw@db.example:27017/?tls=true&authMechanism=" + leakHalfA + leakHalfB},
}

func carriesLeakHalf(s string) bool {
	return strings.Contains(s, leakHalfA) || strings.Contains(s, leakHalfB)
}

// TestConnectRedisMongo_UnparsableAdminDSNNeverCarriesThePassword is the report's
// first probe made permanent: the connect functions the issue path runs refuse every
// shape with a parse error whose text, raw and after SanitizeErrorMessage (what
// server/http/handlers/dynamic_secrets.go logs), holds no half of the canary, and
// nothing is logged with it either.
func TestConnectRedisMongo_UnparsableAdminDSNNeverCarriesThePassword(t *testing.T) {
	var logs bytes.Buffer
	log.SetOutput(&logs)
	defer log.SetOutput(os.Stderr)

	for _, c := range unparsableNoSQLDSNs {
		var err error
		if c.backend == "redis" {
			_, err = connectRedisTracked(context.Background(), c.dsn, true, false, nil)
		} else {
			_, err = connectMongoTracked(context.Background(), c.dsn, true, false, nil)
		}
		if err == nil {
			t.Errorf("%s: connect accepted an unparsable admin_dsn", c.name)
			continue
		}
		if raw, logged := err.Error(), SanitizeErrorMessage(err); carriesLeakHalf(raw) || carriesLeakHalf(logged) {
			t.Errorf("%s: the error repeats the password:\n raw    %q\n logged %q", c.name, raw, logged)
		}
	}
	if carriesLeakHalf(logs.String()) {
		t.Errorf("the log repeats the password:\n%s", logs.String())
	}
}
