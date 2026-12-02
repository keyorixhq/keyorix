package dynamic_test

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
)

// DBCLIENT-PANIC-NOV-3 item 4 (#4777): this drives the real MySQL engine against a
// hostile server that negotiates TLS first and then sends the malformed replies of
// myCases, and checks what core would see: no panic escapes and a contained panic is
// the typed error without target bytes. When it was written netutil.MySQLGuardDialer
// stepped aside once the client asked for TLS, so the containment around the engine
// (dynamic.Contain, applied by dynamic.New) was the only defence; since
// NETGUARD-TLS-DEC-1 the guard terminates TLS and refuses the frames it refuses in
// plaintext (TestOpenMySQLRejectsHostileColumnCountOverTLS), and the containment stays
// the defence for the rest.
//
// DBCLIENT-CLOSE-NOV-4: it also asserts the connection is released. A panicking driver
// never hands its connection back to database/sql, so before ConnTracker (conntrack.go)
// the dialed connection stayed open until the hostile server's own 3 s deadline. A
// contained panic must now return well before that deadline, and the server must see
// the client close every connection (stages that keep reading: "query").
//
// One frame is left out: prepare-ok-huge-param-count announces 65535 parameters, a
// count the guard accepts (a prepared statement's counts are uint16 on the wire) and
// the driver sizes an allocation from; it tests the driver's memory, not containment.

// releaseBudget is how long a contained panic may take to return, and how long the
// server may wait to see the client's close. The hostile server holds a connection for
// 3 s and the client timeouts are 2 s, so a connection held until either is a leak.
const releaseBudget = 1500 * time.Millisecond

var tlsSkippedCases = map[string]bool{
	"prepare-ok-huge-param-count": true,
}

func TestHostileMySQLOverTLSNeverPanicsIntoCaller(t *testing.T) {
	ops := []struct {
		name string
		run  func(ctx context.Context, e dynamic.CredentialEngine, dsn string) error
	}{
		{"Issue", func(ctx context.Context, e dynamic.CredentialEngine, dsn string) error {
			_, _, err := e.Issue(ctx, dsn, "", time.Hour)
			return err
		}},
		{"Revoke", func(ctx context.Context, e dynamic.CredentialEngine, dsn string) error {
			return e.Revoke(ctx, dsn, "kx_dyn_probe")
		}},
	}
	var contained atomic.Int32
	t.Run("cases", func(t *testing.T) {
		for _, tc := range myCases {
			if tc.stage == "greeting" || tlsSkippedCases[tc.name] {
				continue // greeting frames arrive before the TLS upgrade, in plaintext, where the guard applies
			}
			for _, op := range ops {
				t.Run(tc.name+"/"+op.name, func(t *testing.T) {
					t.Parallel()
					srv := dynamictest.ServeMySQLTLSObserved(t, tc.stage, tc.frame)
					host, port, handshakes := srv.Host, srv.Port, &srv.Handshakes
					eng, err := dynamic.New("mysql", true, true)
					if err != nil {
						t.Fatalf("dynamic.New: %v", err)
					}
					dsn := fmt.Sprintf("admin:s3cret@tcp(%s:%s)/app?tls=skip-verify&timeout=2s&readTimeout=2s&writeTimeout=2s", host, port)
					ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
					defer cancel()

					var opErr error
					start := time.Now()
					if panicked, val := callEngine(func() { opErr = op.run(ctx, eng, dsn) }); panicked {
						t.Fatalf("PANIC escaped mysql.%s over TLS on %q: %T", op.name, tc.name, val)
					}
					elapsed := time.Since(start)
					if handshakes.Load() == 0 {
						t.Fatalf("no TLS handshake reached the hostile server: the case does not exercise the TLS path (err: %v)", opErr)
					}
					if errors.Is(opErr, dynamic.ErrEngineClientPanic) {
						contained.Add(1)
						if elapsed > releaseBudget {
							t.Errorf("contained panic returned after %v: the dialed connection was held until the server deadline (want < %v)", elapsed, releaseBudget)
						}
						var pe *dynamic.EngineClientPanicError
						if !errors.As(opErr, &pe) || pe.Name != "mysql" || pe.Op != op.name {
							t.Errorf("want *EngineClientPanicError{mysql, %s}, got %#v", op.name, opErr)
						}
						for _, leak := range []string{"s3cret", "127.0.0.1"} {
							if strings.Contains(opErr.Error(), leak) {
								t.Errorf("contained-panic error leaks %q: %v", leak, opErr)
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
		}
	})
	t.Logf("contained client-library panics over TLS: %d", contained.Load())
}
