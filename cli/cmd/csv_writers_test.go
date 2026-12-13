package cmd

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/cli/internal/apiclient"
)

// csvTriggers are the leading characters a spreadsheet treats as the start of a
// formula (CWE-1236); every CLI CSV writer must neutralize each of them in every
// server-supplied text column, not only in the ones that look like free text.
var csvTriggers = []struct{ name, payload string }{
	{"equals", "=1+1"},
	{"plus", "+1+1"},
	{"minus", "-1+1"},
	{"at", "@SUM(A1)"},
	{"tab", "\t=1"},
	{"carriage return", "\r=1"},
	{"line feed", "\n=1"},
	{"full-width equals", "＝1+1"},
	{"full-width plus", "＋1+1"},
	{"full-width minus", "－1+1"},
	{"full-width at", "＠SUM(A1)"},
}

func parseCSV(t *testing.T, s string) [][]string {
	t.Helper()
	recs, err := csv.NewReader(strings.NewReader(s)).ReadAll()
	if err != nil {
		t.Fatalf("output is not valid CSV: %v\n%q", err, s)
	}
	return recs
}

// `audit export --csv` writes server-supplied strings; every one must be neutralized,
// including the timestamp column.
func TestAuditExportCSV_NeutralizesEveryTextColumn(t *testing.T) {
	for _, tc := range csvTriggers {
		t.Run(tc.name, func(t *testing.T) {
			ev := map[string]any{
				"id": 1, "timestamp": tc.payload, "event_type": tc.payload, "actor": tc.payload,
				"actor_type": tc.payload, "ip_address": tc.payload, "description": tc.payload,
				"request_id": tc.payload, "success": true,
			}
			raw, err := json.Marshal(ev)
			if err != nil {
				t.Fatal(err)
			}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = fmt.Fprintf(w, `{"data":{"events":[%s],"count":1}}`, raw)
			}))
			defer srv.Close()
			setAuditCreds(t, srv)
			auditExportCSV, auditExportLimit, auditExportAll, auditExportSince, auditExportAfterID = true, 100, false, "", 0
			t.Cleanup(func() { auditExportCSV = false })

			var buf bytes.Buffer
			auditExportCmd.SetOut(&buf)
			t.Cleanup(func() { auditExportCmd.SetOut(nil) })
			if err := runAuditExport(auditExportCmd, nil); err != nil {
				t.Fatalf("runAuditExport: %v", err)
			}
			recs := parseCSV(t, buf.String())
			if len(recs) != 2 {
				t.Fatalf("want header + 1 row, got %d records: %q", len(recs), buf.String())
			}
			// columns: id, event_time, event_type, actor, actor_type, user_id, project_id,
			// secret_id, ip_address, success, description, request_id
			for _, col := range []int{1, 2, 3, 4, 8, 10, 11} {
				if got := recs[1][col]; got != "'"+tc.payload {
					t.Errorf("column %q = %q, want %q", recs[0][col], got, "'"+tc.payload)
				}
			}
		})
	}
}

// `rbac export-matrix --format csv` goes through writeMatrix; every server-supplied
// text column, scope included, must be neutralized.
func TestWriteMatrixCSV_NeutralizesEveryTextColumn(t *testing.T) {
	for _, tc := range csvTriggers {
		t.Run(tc.name, func(t *testing.T) {
			p := tc.payload
			scope := apiclient.PermissionMatrixRowScope(tc.payload)
			row := apiclient.PermissionMatrixRow{
				Username: &p, Email: &p, RoleName: &p, PermissionName: &p, Resource: &p,
				Action: &p, ProjectName: &p, EnvironmentName: &p, Scope: &scope,
			}
			var buf bytes.Buffer
			if err := writeMatrix(&buf, []apiclient.PermissionMatrixRow{row}, "csv"); err != nil {
				t.Fatalf("writeMatrix: %v", err)
			}
			recs := parseCSV(t, buf.String())
			if len(recs) != 2 {
				t.Fatalf("want header + 1 row, got %d records", len(recs))
			}
			// the expires_at column (last) is a formatted time, not server text.
			for i, got := range recs[1][:len(recs[1])-1] {
				if got != "'"+tc.payload {
					t.Errorf("column %q = %q, want %q", recs[0][i], got, "'"+tc.payload)
				}
			}
		})
	}
}

// `machine hygiene audit --format csv` (printMachineAuditCSV) writes machine name and
// description straight from the server.
func TestPrintMachineAuditCSV_NeutralizesTextColumns(t *testing.T) {
	for _, tc := range csvTriggers {
		t.Run(tc.name, func(t *testing.T) {
			p := tc.payload
			rows := []apiclient.MachineAuditRow{{Name: &p, Description: &p}}
			report := apiclient.MachineAuditReport{Machines: &rows}
			var err error
			out := captureStdout(t, func() { err = printMachineAuditCSV(report) })
			if err != nil {
				t.Fatalf("printMachineAuditCSV: %v", err)
			}
			recs := parseCSV(t, out)
			if len(recs) != 2 {
				t.Fatalf("want header + 1 row, got %d records", len(recs))
			}
			for _, col := range []int{1, 2} { // name, description
				if got := recs[1][col]; got != "'"+tc.payload {
					t.Errorf("column %q = %q, want %q", recs[0][col], got, "'"+tc.payload)
				}
			}
		})
	}
}
