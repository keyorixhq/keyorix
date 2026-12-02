package dynamic

import (
	"context"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/keyorixhq/keyorix/internal/dynamic/dynamictest"
	"github.com/keyorixhq/keyorix/internal/netutil"
)

// NETGUARD-TLS-DEC-1 (#4777): TestOpenMySQLRejectsHostileColumnCount over TLS. The
// server negotiates TLS (tls=skip-verify, which an interceptor can satisfy with any
// certificate) and only then sends the hostile reply. Before the guard terminated TLS
// itself it stepped aside after the SSLRequest, and these replies reached the driver:
// an allocation sized from the announced count, or a panic.
func TestOpenMySQLRejectsHostileColumnCountOverTLS(t *testing.T) {
	okMore := []byte{0, 0, 0, 0x08, 0, 0, 0} // OK, status SERVER_MORE_RESULTS_EXISTS
	cases := []struct {
		name  string
		reply [][]byte
	}{
		{"3-byte count", [][]byte{{0xfd, 0x20, 0x4e, 0x4c}}}, // 5,000,000
		{"8-byte count", [][]byte{{0xfe, 0, 0, 0, 0, 0, 0, 0, 0x40}}},
		{"more results then 3-byte count", [][]byte{okMore, {0xfd, 0x20, 0x4e, 0x4c}}},
		{"0xfe alone", [][]byte{{0xfe}}},
		{"short 0xfe", [][]byte{{0xfe, 1, 0, 0, 0}}},
	}
	shapes := []struct {
		name, params, query string
		args                []any
	}{
		{"text", "", "SELECT 1", nil},
		{"interpolated", "&interpolateParams=true", "SELECT id FROM information_schema.processlist WHERE user = ?", []any{"app_user"}},
		{"prepared", "", "SELECT id FROM information_schema.processlist WHERE user = ?", []any{"app_user"}},
	}
	for _, tc := range cases {
		for _, sh := range shapes {
			t.Run(tc.name+"/"+sh.name, func(t *testing.T) {
				addr, handshakes := dynamictest.ServeMySQLHostileTLS(t, tc.reply...)
				cfg, err := mysql.ParseDSN("root@tcp(" + addr + ")/db?tls=skip-verify" + sh.params)
				if err != nil {
					t.Fatal(err)
				}
				log := &mysqlLogSink{}
				cfg.Logger = log
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				defer cancel()
				db, err := openMySQLConfig(ctx, cfg, true)
				if err != nil {
					t.Fatalf("connect over TLS (handshake and ping must pass the guard): %v (driver log %q)", err, log.String())
				}
				defer func() { _ = db.Close() }()

				var before, after runtime.MemStats
				runtime.GC()
				runtime.ReadMemStats(&before)
				start := time.Now()
				err = func() (err error) {
					defer func() {
						if r := recover(); r != nil {
							t.Fatalf("driver panicked on the reply inside TLS: %v", r)
						}
					}()
					rows, err := db.QueryContext(ctx, sh.query, sh.args...)
					if err == nil {
						_ = rows.Close()
					}
					return err
				}()
				elapsed := time.Since(start)
				runtime.ReadMemStats(&after)
				if handshakes.Load() == 0 {
					t.Fatal("no TLS handshake reached the server: the case does not exercise the TLS path")
				}
				if err == nil {
					t.Fatal("query against a hostile server over TLS succeeded")
				}
				if grew := after.TotalAlloc - before.TotalAlloc; grew > 64<<20 {
					t.Fatalf("allocated %d MiB for a reply of a few bytes inside TLS", grew>>20)
				}
				if elapsed > 10*time.Second {
					t.Fatalf("took %s; the guard should fail the query immediately", elapsed)
				}
				if !strings.Contains(log.String(), netutil.ErrMySQLLimit.Error()) {
					t.Fatalf("query failed (%v), but not because the guard refused the reply; driver log: %q", err, log.String())
				}
			})
		}
	}
}
