package faultops

// crashpoint_fuzz_test.go: FuzzCrashpoint (CRASHPOINT-1). The fuzzer picks the
// OPERATION SEQUENCE and the CUT POINT; the exhaustive runs in
// crashpoint_ops_test.go fix the operations, this explores their orderings and
// parameters (several secrets, updates interleaved with audit appends, a DEK
// rotation after or between writes, owed jobs drained at different moments).
//
// Input: byte 0 = how many owed jobs are queued before recording (0..3, queued
// in SETUP so "created" is never part of what a cut can interrupt); byte 1 = cut
// selector (the call index modulo the number of calls, plus one, so every k is reachable
// and the input stays valid when the sequence changes length); byte 2 = a second
// cut (two images of one run are judged, cheap against the cost of the run);
// bytes 3.. = operations, each byte % 5:
//
//	0 audit append            1 create a secret (new name)
//	2 update a secret         3 drain the owed jobs (BackfillPendingAuditEvents)
//	4 DEK rotation with sweep (at most once; later ones are dropped)
//
// Seeds are taken from the exhaustive runs: one sequence per enumerated operation,
// at the first call, a middle call and the last call of that operation.
//
// Oracles (a cumulative model of what the sequence committed, checked on the
// reopened cut): the audit chain verifies; every secret has contiguous versions,
// none the sequence never wrote, each opens under the key set the cut left; every
// owed job is pending xor written once; the boot (key-set reconcile, redo-marker
// recovery, DEK epoch guard) accepts the cut.
//
// What it does NOT verify: see docs/fuzzing/crashpoint.md (PostgreSQL, real power
// loss, filesystem reordering, concurrent writers). A boot REFUSAL is reported as
// a failure here; if one is ever judged documented behaviour it must be listed in
// the doc and excluded by name, not by loosening the check.

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

const cpFuzzMaxOps = 6

type cpFuzzInput struct {
	jobs     int
	cutA     int
	cutB     int
	ops      []byte
	rotateAt int // index into ops of the (single) DEK rotation, -1 none
}

func cpDecodeFuzz(data []byte) (cpFuzzInput, bool) {
	if len(data) < 4 {
		return cpFuzzInput{}, false
	}
	in := cpFuzzInput{jobs: int(data[0] % 4), cutA: int(data[1]), cutB: int(data[2]), rotateAt: -1}
	for _, b := range data[3:] {
		if len(in.ops) == cpFuzzMaxOps {
			break
		}
		op := b % 5
		if op == 4 {
			if in.rotateAt >= 0 {
				continue
			}
			in.rotateAt = len(in.ops)
		}
		in.ops = append(in.ops, op)
	}
	return in, len(in.ops) > 0
}

// cpFuzzEncode builds the input for a sequence and cut selectors.
func cpFuzzEncode(jobs, cutA, cutB int, ops ...byte) []byte {
	return append([]byte{byte(jobs), byte(cutA), byte(cutB)}, ops...)
}

type cpFuzzModel struct {
	cpSecretSetup
	markers []string
	names   []string
	baseFP  string
}

func cpFuzzRun(t *testing.T, in cpFuzzInput) (*cpWorld, *cpFuzzModel, []cpCall) {
	t.Helper()
	w := newCPWorld(t)
	ctx := context.Background()
	base := cpSecretWorldSetup(t, w, true)
	m := &cpFuzzModel{cpSecretSetup: *base}
	fp, err := base.svc.DEKFingerprint()
	if err != nil {
		t.Fatalf("DEKFingerprint: %v", err)
	}
	m.baseFP = fp
	for i := range in.jobs {
		marker := fmt.Sprintf("cp-owed-%d", i)
		ev := fmt.Sprintf(`{"EventType":"crashpoint.owed","Description":%q}`, marker)
		if err := w.ls.CreatePendingAuditEvent(ctx, &models.PendingAuditEvent{EventType: "crashpoint.owed", Event: ev}); err != nil {
			t.Fatal(err)
		}
		m.markers = append(m.markers, marker)
	}
	w.StartRecording(m.keyDir)
	for i, op := range in.ops {
		switch op {
		case 0:
			if err := w.ls.LogAuditEvent(ctx, &models.AuditEvent{EventType: "crashpoint.append", Description: fmt.Sprintf("fuzz append %d", i), EventTime: time.Now().UTC()}); err != nil {
				t.Fatalf("audit append: %v", err)
			}
		case 1:
			name := fmt.Sprintf("cpfuzz%d", len(m.names))
			cpCreateSecret(t, w, &m.cpSecretSetup, name, fmt.Sprintf("v1-%s", name))
			m.names = append(m.names, name)
		case 2:
			if len(m.names) == 0 {
				continue
			}
			name := m.names[i%len(m.names)]
			id := cpSecretID(t, w, name)
			val := fmt.Sprintf("v%d-%s", len(m.want[name])+1, name)
			if _, err := w.core.UpdateSecret(ctx, &core.UpdateSecretRequest{ID: id, Value: []byte(val), UpdatedBy: "cpadmin"}); err != nil {
				t.Fatalf("UpdateSecret: %v", err)
			}
			m.want[name] = append(m.want[name], val)
		case 3:
			if _, err := w.core.BackfillPendingAuditEvents(ctx); err != nil {
				t.Fatalf("backfill: %v", err)
			}
		case 4:
			if len(m.names) == 0 {
				// A rotation before any secret exists runs on a database with no DEK
				// epoch and no encrypted row (this world never boots the epoch guard).
				// A booted server always has the epoch, and a start that finds a staged
				// key in such a database refuses on purpose (RecoverInterruptedRotation),
				// so a cut there is not a crash the product can be in.
				continue
			}
			m.svc.Shutdown()
			rot := encryption.NewService(cpEncConfig(), m.keyDir)
			if err := rot.Initialize(cpPass); err != nil {
				t.Fatalf("rotate: Initialize: %v", err)
			}
			if _, err := rot.RotateDEKWithSweep(cpPass, w.ls.DB()); err != nil {
				rot.Shutdown()
				t.Fatalf("RotateDEKWithSweep: %v", err)
			}
			// the server comes back on the new DEK: later writes seal under it
			t.Cleanup(rot.Shutdown)
			m.svc = rot
			w.core.SetSecretValueEncryptor(rot)
		}
	}
	return w, m, w.StopRecording()
}

func cpSecretID(t *testing.T, w *cpWorld, name string) uint {
	t.Helper()
	var n models.SecretNode
	if err := w.ls.DB().Where("name = ? AND is_secret = ?", name, true).First(&n).Error; err != nil {
		t.Fatalf("secret %q: %v", name, err)
	}
	return n.ID
}

// cpFuzzCheck judges one reopened cut against the cumulative model.
func cpFuzzCheck(ctx context.Context, m *cpFuzzModel, imgKeys string, ls *store.LocalStorage) []string {
	boot, refusal := cpBootKeys(imgKeys, ls)
	if refusal != "" {
		return []string{refusal}
	}
	defer boot.Shutdown()
	_, viol := cpSecretsInvariant(ctx, &m.cpSecretSetup, boot, ls)
	if _, v := cpJobsInvariant(ctx, m.markers, ls); len(v) > 0 {
		viol = append(viol, v...)
	}
	if _, v := cpChain(ctx, ls); len(v) > 0 {
		viol = append(viol, v...)
	}
	return viol
}

func FuzzCrashpoint(f *testing.F) {
	// Seeds from the exhaustive runs. cut selectors 0, middle, last of each.
	seq := map[string][]byte{
		"audit-append":  {0, 0, 0},
		"secret-update": {1, 2, 2},
		"owed-jobs":     {3},
		"dek-rotation":  {1, 4},
	}
	jobs := map[string]int{"owed-jobs": 3}
	for name, ops := range seq {
		for _, cut := range []int{1, 4, 255} {
			f.Add(cpFuzzEncode(jobs[name], cut, cut/2, ops...))
		}
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if testing.Short() {
			t.Skip("FuzzCrashpoint builds a file-backed world per input; skipped under -short")
		}
		in, ok := cpDecodeFuzz(data)
		if !ok {
			t.Skip()
		}
		w, m, log := cpFuzzRun(t, in)
		if len(log) == 0 {
			t.Skip("the sequence made no mutating call (e.g. an update with no secret, a drain with no owed job): nothing to cut")
		}
		ctx := context.Background()
		for _, sel := range []int{in.cutA, in.cutB} {
			k := sel%len(log) + 1 // the cut after call k, 1..len(log)
			dbp, kd := w.ImagePaths(log[k-1].Image)
			ls, err := cpReopen(t, dbp)
			if err != nil {
				t.Fatalf("boot refused at cut %d of %d (ops %v): %v\ncall log:\n%s", k, len(log), in.ops, err, cpFormatLog(log))
			}
			viol := cpFuzzCheck(ctx, m, kd, ls)
			cpClose(ls)
			if len(viol) > 0 {
				t.Fatalf("crash after call %d of %d (ops %v, jobs %d): %v\ncall log:\n%s", k, len(log), in.ops, in.jobs, viol, cpFormatLog(log))
			}
		}
	})
}

func cpFormatLog(log []cpCall) string {
	s := ""
	for _, c := range log {
		s += "  " + c.String() + "\n"
	}
	return s
}
