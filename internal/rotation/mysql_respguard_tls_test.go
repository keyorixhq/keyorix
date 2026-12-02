package rotation

import (
	"context"
	stdlog "log"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/keyorixhq/keyorix/internal/dynamic/dynamictest"
	"github.com/keyorixhq/keyorix/internal/netutil"
)

// NETGUARD-TLS-DEC-1 (#4777): TestMySQLRotateRejectsHostileColumnCount over TLS
// (tls=skip-verify). Rotation runs ExecContext, which skips the announced columns
// without allocating, so red without the guard is a stall until the server hangs up
// (or the driver misreads the stream), not an allocation; green is the guard's
// refusal, asserted on the driver log, well before the server's deadline.
func TestMySQLRotateRejectsHostileColumnCountOverTLS(t *testing.T) {
	addr, handshakes := dynamictest.ServeMySQLHostileTLS(t, []byte{0xfd, 0x20, 0x4e, 0x4c}) // 5,000,000 columns
	e := NewMySQLExecutor("m", "root@tcp("+addr+")/db?tls=skip-verify", []string{"app_"})
	log := &mysqlLogSink{}
	if err := mysql.SetLogger(log); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mysql.SetLogger(stdlog.New(os.Stderr, "[mysql] ", stdlog.Ldate|stdlog.Ltime)) })

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	start := time.Now()
	err := e.Rotate(ctx, "app_user", "new-secret-value")
	elapsed := time.Since(start)
	runtime.ReadMemStats(&after)

	if handshakes.Load() == 0 {
		t.Fatalf("no TLS handshake reached the server: the case does not exercise the TLS path (err %v)", err)
	}
	if err == nil {
		t.Fatal("Rotate succeeded against a hostile server over TLS")
	}
	if grew := after.TotalAlloc - before.TotalAlloc; grew > 64<<20 {
		t.Fatalf("allocated %d MiB for a reply of a few bytes inside TLS", grew>>20)
	}
	if elapsed > 5*time.Second {
		t.Fatalf("took %s; the guard should fail the rotation immediately", elapsed)
	}
	if !strings.Contains(log.String(), netutil.ErrMySQLLimit.Error()) {
		t.Fatalf("Rotate failed (%v), but not because the guard refused the reply inside TLS; driver log: %q", err, log.String())
	}
}
