package admin

import (
	"bytes"
	"log"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

// The audit index build logs raw "CREATE INDEX CONCURRENTLY"-looking lines
// through the std logger; an admin command must show one labelled note instead
// (PILOT-WALK-6 F12), and still show a failure line as it is.
func TestAdminExecute_AuditIndexBuildLinesBecomeOneNote(t *testing.T) {
	probe := &cobra.Command{
		Use: "audit-index-log-probe",
		RunE: func(*cobra.Command, []string) error {
			log.Printf("audit index build: creating idx_audit_events_event_time_id CONCURRENTLY (writes to audit_events continue)")
			log.Printf("audit index build: idx_audit_events_event_time_id done in 3ms")
			log.Printf("audit index build: creating idx_secret_access_logs_secret_time_action CONCURRENTLY (writes to secret_access_logs continue)")
			log.Printf("audit index build: idx_secret_access_logs_secret_time_action done in 1ms")
			log.Printf("audit index build: failed, retried at the next start: boom")
			return nil
		},
	}
	rootCmd.AddCommand(probe)
	t.Cleanup(func() { rootCmd.RemoveCommand(probe) })

	var buf bytes.Buffer
	prev, prevFlags := log.Writer(), log.Flags()
	t.Cleanup(func() { log.SetOutput(prev); log.SetFlags(prevFlags) })
	log.SetOutput(&buf)
	log.SetFlags(0)

	if code := Execute([]string{"audit-index-log-probe"}); code != 0 {
		t.Fatalf("probe exited %d:\n%s", code, buf.String())
	}

	got := buf.String()
	if strings.Contains(got, "CONCURRENTLY") {
		t.Errorf("raw CONCURRENTLY lines must not reach the operator:\n%s", got)
	}
	if n := strings.Count(got, "note: building the audit index"); n != 1 {
		t.Errorf("want exactly one note, got %d:\n%s", n, got)
	}
	if !strings.Contains(got, "does not block writes") || !strings.Contains(got, "may take time") {
		t.Errorf("note must say writes are not blocked and it may take time:\n%s", got)
	}
	if !strings.Contains(got, "audit index build: failed, retried at the next start: boom") {
		t.Errorf("a failure line must pass through unchanged:\n%s", got)
	}
}
