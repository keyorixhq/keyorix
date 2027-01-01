package cmd

// hostile_429_noretry_test.go pins the shape behind a false O8 UNBOUNDED-RETRIES:
// the CLI transport repeats any method after a 429 up to 3 times
// (cli/internal/apiclient/retry.go), so one 429 program made a command send more
// requests than the hostile targets' ceilings, which count the requests of one
// command without that repeat. The hostile targets switch the repeat off
// (apiclient.NoRetryEnv); the repeat itself is tested in cli/internal/apiclient.
//
// The programs are built by hand (status index 15 = 429 in the harness table).

import (
	"testing"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/hostile"
)

const hostileStatus429 = 15

func TestMachineTokenHostile429IsNotRepeated(t *testing.T) {
	for _, tc := range []struct {
		name  string
		cmd   int
		route int // 2 issue, 3 list, 4 revoke
		occ   int
	}{
		{"revoke first request", hostileMTCmdRevoke, 4, 0},
		{"revoke every request", hostileMTCmdRevoke, 4, 1},
		{"issue first request", hostileMTCmdIssue, 2, 0},
		{"list first request", hostileMTCmdList, 3, 0},
		{"lookup every request", hostileMTCmdRevoke, 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := hostile.Program{Route: tc.route, Occ: tc.occ, Status: hostileStatus429}
			r := runMachineTokenHostile(t, tc.cmd, p)
			defer r.h.Close()
			if r.cmdErr == nil {
				t.Fatalf("a 429 answer must fail the command when nothing repeats it")
			}
			if vs := r.h.Evaluate(); len(vs) != 0 {
				t.Fatalf("a 429 program reported violations: %v", vs)
			}
			if n := r.h.Requests(); n > 3 {
				t.Fatalf("%d requests for one command, want at most 3", n)
			}
		})
	}
}

func TestAuditExportHostile429IsNotRepeated(t *testing.T) {
	sc := aeScenario{pages: []aePage{{n: 2, cursor: 1}}}
	r := runAuditExportHostile(t, sc, hostile.Program{Occ: 1, Status: hostileStatus429}, nil)
	defer r.h.Close()
	if r.cmdErr == nil {
		t.Fatalf("a 429 answer must fail the export when nothing repeats it")
	}
	if vs := r.h.Evaluate(); len(vs) != 0 {
		t.Fatalf("a 429 program reported violations: %v", vs)
	}
}

func TestForceHostile429IsNotRepeated(t *testing.T) {
	h := runForceHostile(t, hostile.Program{Occ: 1, Status: hostileStatus429}, nil)
	defer h.Close()
	if vs := h.Evaluate(); len(vs) != 0 {
		t.Fatalf("a 429 program reported violations: %v", vs)
	}
	if n := h.Requests(); n > 2 {
		t.Fatalf("%d requests (version preamble plus one export), want at most 2", n)
	}
}
