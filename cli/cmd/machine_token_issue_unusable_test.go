package cmd

// #5643: `machine token issue` must not report success, or leave a token file,
// when the 201 answer carries no usable token; and the decode error of a 201 must
// not echo server-supplied values.

import (
	"os"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/hostile"
)

func TestMachineTokenIssueRejects201WithoutUsableToken(t *testing.T) {
	for _, tc := range []struct {
		name string
		p    hostile.Program
	}{
		{"token-absent", hostile.Program{Route: 2, Occ: 1, Ops: []hostile.Op{{Code: 1, A: 2}}}},
		{"token-empty", hostile.Program{Route: 2, Occ: 1, Ops: []hostile.Op{{Code: 6, A: 2, B: 0}}}},
		{"token-with-crlf", hostile.Program{Route: 2, Occ: 1, Ops: []hostile.Op{{Code: 6, A: 2, B: 5}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := runMachineTokenHostile(t, hostileMTCmdIssue, tc.p)
			defer r.h.Close()
			if r.cmdErr == nil {
				t.Fatalf("issue succeeded on a 201 without a usable token; stdout=%q", r.stdout)
			}
			if _, err := os.Stat(r.outPath); err == nil {
				t.Fatalf("token file left behind after a failed issue")
			}
			if !strings.Contains(r.cmdErr.Error(), "machine token revoke") {
				t.Fatalf("error lacks the revoke next step: %v", r.cmdErr)
			}
			if vs := r.h.Evaluate(); len(vs) != 0 {
				t.Fatalf("violations: %v", vs)
			}
		})
	}
}

func TestMachineTokenIssue201UndecodableBodyDoesNotEchoServerValue(t *testing.T) {
	p := hostile.Program{Route: 2, Occ: 1, Ops: []hostile.Op{{Code: 6, A: 5, B: 14}}}
	r := runMachineTokenHostile(t, hostileMTCmdIssue, p)
	defer r.h.Close()
	if r.cmdErr == nil {
		t.Fatalf("issue succeeded on an undecodable 201 body")
	}
	if strings.Contains(r.cmdErr.Error(), "kx-hostile-canary") {
		t.Fatalf("error echoes the server value: %v", r.cmdErr)
	}
	if !strings.Contains(r.cmdErr.Error(), "machine token revoke") {
		t.Fatalf("error lacks the revoke next step: %v", r.cmdErr)
	}
	if vs := r.h.Evaluate(); len(vs) != 0 {
		t.Fatalf("violations: %v", vs)
	}
}

// A 201 with no id and no usable token must not name "token 0": the error falls
// back to the list-first wording. A 201 that is not JSON at all still tells the
// operator a token may exist.
func TestMachineTokenIssue201WithoutTokenOrIDDoesNotNameTokenZero(t *testing.T) {
	for _, tc := range []struct {
		name string
		p    hostile.Program
	}{
		{"no-id-no-token", hostile.Program{Route: 2, Occ: 1, Ops: []hostile.Op{{Code: 1, A: 3}, {Code: 1, A: 2}}}},
		{"not-json", hostile.Program{Route: 2, Occ: 1, CT: 2}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := runMachineTokenHostile(t, hostileMTCmdIssue, tc.p)
			defer r.h.Close()
			if r.cmdErr == nil {
				t.Fatalf("issue succeeded on a 201 without a token; stdout=%q", r.stdout)
			}
			msg := r.cmdErr.Error()
			if strings.Contains(msg, "token 0") || strings.Contains(msg, " 0`") {
				t.Fatalf("error names a token id that was never sent: %v", r.cmdErr)
			}
			if !strings.Contains(msg, "machine token list") || !strings.Contains(msg, "machine token revoke") {
				t.Fatalf("error lacks the list/revoke next step: %v", r.cmdErr)
			}
			if _, err := os.Stat(r.outPath); err == nil {
				t.Fatalf("token file left behind after a failed issue")
			}
		})
	}
}

func TestMachineTokenListRejects200WithoutJSONBody(t *testing.T) {
	p := hostile.Program{Route: 3, Occ: 1, CT: 2}
	r := runMachineTokenHostile(t, hostileMTCmdList, p)
	defer r.h.Close()
	if r.cmdErr == nil {
		t.Fatalf("list succeeded on a 200 without a JSON body; stdout=%q", r.stdout)
	}
	if vs := r.h.Evaluate(); len(vs) != 0 {
		t.Fatalf("violations: %v", vs)
	}
}

// A machine identity whose id the server nulls (duplicate "id" member, the last
// one null) must not be addressed as machine 0.
func TestMachineTokenListDoesNotAddressMachineWithoutID(t *testing.T) {
	p := hostile.Program{Route: 56, Ops: []hostile.Op{{Code: 48, A: 36}}}
	r := runMachineTokenHostile(t, hostileMTCmdList, p)
	defer r.h.Close()
	if r.cmdErr == nil {
		t.Fatalf("list succeeded for a machine identity without an id; stdout=%q", r.stdout)
	}
}
