package rotation_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/dynamic"
	"github.com/keyorixhq/keyorix/internal/dynamic/dynamictest"
	"github.com/keyorixhq/keyorix/internal/rotation"
)

// DBCLIENT-PANIC-NOV-3 item 4 (#4777), rotation side: the MySQL executor opens its own
// connection (rotation/mysql.go), and netutil.MySQLGuardDialer does not cover a TLS
// connection, so the containment NewManager applies is the only defence against a
// malformed reply on it. See internal/dynamic/hostile_mysql_tls_test.go for the same
// check on the dynamic-secret engine, including why two frames are left out. Like that
// test it asserts the connection of a panicked call is released (dynamic.ConnTracker):
// the call returns well before the hostile server's 3 s deadline and the server sees the
// client close.
// releaseBudget: see internal/dynamic/hostile_mysql_tls_test.go.
const releaseBudget = 1500 * time.Millisecond

func TestHostileMySQLOverTLSNeverPanicsIntoRotationCaller(t *testing.T) {
	skip := map[string]bool{"column-count-huge": true, "prepare-ok-huge-param-count": true}
	var contained atomic.Int32
	t.Run("cases", func(t *testing.T) {
		for _, tc := range myCases {
			if tc.stage == "greeting" || skip[tc.name] {
				continue
			}
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				srv := dynamictest.ServeMySQLTLSObserved(t, tc.stage, tc.frame)
				host, port, handshakes := srv.Host, srv.Port, &srv.Handshakes
				dsn := fmt.Sprintf("admin:s3cret@tcp(%s:%s)/app?tls=skip-verify&timeout=2s&readTimeout=2s&writeTimeout=2s", host, port)
				exec, ok := rotation.NewManager([]rotation.Executor{rotation.NewMySQLExecutor("my", dsn, []string{"app_"})}).Get("my")
				if !ok {
					t.Fatal("executor not registered")
				}
				ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
				defer cancel()

				var err error
				start := time.Now()
				func() {
					defer func() {
						if r := recover(); r != nil {
							t.Fatalf("PANIC escaped mysql.Rotate over TLS on %q: %T", tc.name, r)
						}
					}()
					err = exec.Rotate(ctx, "app_user", "n3w-value")
				}()
				elapsed := time.Since(start)
				if handshakes.Load() == 0 {
					t.Fatalf("no TLS handshake reached the hostile server: the case does not exercise the TLS path (err: %v)", err)
				}
				if errors.Is(err, dynamic.ErrEngineClientPanic) {
					contained.Add(1)
					if elapsed > releaseBudget {
						t.Errorf("contained panic returned after %v: the dialed connection was held until the server deadline (want < %v)", elapsed, releaseBudget)
					}
					var pe *dynamic.EngineClientPanicError
					if !errors.As(err, &pe) || pe.Name != "my" || pe.Op != "Rotate" {
						t.Errorf("want *EngineClientPanicError{my, Rotate}, got %#v", err)
					}
					for _, leak := range []string{"s3cret", "127.0.0.1", "n3w-value"} {
						if strings.Contains(err.Error(), leak) {
							t.Errorf("contained-panic error leaks %q: %v", leak, err)
						}
					}
				}
				if tc.stage == "query" {
					if accepted, closed := srv.WaitPeerClosed(releaseBudget); closed < accepted {
						t.Errorf("server saw %d of %d connections closed by the client (the others stayed open until its deadline)", closed, accepted)
					}
				}
			})
		}
	})
	t.Logf("contained client-library panics over TLS: %d", contained.Load())
}
