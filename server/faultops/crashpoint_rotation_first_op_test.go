package faultops

import (
	"context"
	"testing"
)

// TestCrashpoint_RotationBeforeFirstSecret_EveryCutRecovers pins the schedule of
// the FuzzCrashpoint seed rotation-on-unserved-empty-db-cut-before-commit (ops
// [4], no secret): `init` then `admin encryption rotate` on a database no server
// has started. It guards the condition as well as the verdict: the schedule must
// make mutating calls (a skip of the rotation op in cpFuzzRun turns it into a
// no-op and the seed into a SKIP), and every cut of it must boot with the model
// intact (INV-ENCRYPTION-rotation-marks-database-before-staging).
func TestCrashpoint_RotationBeforeFirstSecret_EveryCutRecovers(t *testing.T) {
	in, ok := cpDecodeFuzz(cpFuzzEncode(0, 0, 0, 4))
	if !ok || len(in.ops) != 1 || in.ops[0] != 4 {
		t.Fatalf("decode: got ops %v, want [4]", in.ops)
	}
	w, m, log := cpFuzzRun(t, in)
	if len(log) == 0 {
		t.Fatal("a DEK rotation before the first secret made no mutating call: the rotation op is skipped, so FuzzCrashpoint no longer reaches this schedule")
	}
	ctx := context.Background()
	for k := 1; k <= len(log); k++ {
		dbp, kd := w.ImagePaths(log[k-1].Image)
		ls, err := cpReopen(t, dbp)
		if err != nil {
			t.Fatalf("boot refused at cut %d of %d: %v\ncall log:\n%s", k, len(log), err, cpFormatLog(log))
		}
		viol := cpFuzzCheck(ctx, m, kd, ls)
		cpClose(ls)
		if len(viol) > 0 {
			t.Fatalf("crash after call %d of %d: %v\ncall log:\n%s", k, len(log), viol, cpFormatLog(log))
		}
	}
	t.Logf("%d cuts, all recover", len(log))
}
