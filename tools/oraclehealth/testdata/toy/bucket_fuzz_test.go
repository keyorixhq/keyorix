package toy

import "testing"

// FuzzBucket checks Bucket against an independent restatement of its contract.
// The seeds sit far from the threshold on purpose: the seed corpus alone kills a
// mutant that flips a branch or a return value (SEED-KILLED) but not one that
// only moves the threshold (killed by fuzzing, or not at all).
func FuzzBucket(f *testing.F) {
	f.Add(0)
	f.Add(1000)
	f.Fuzz(func(t *testing.T, a int) {
		want := 1
		if a > 100 {
			want = 2
		}
		if got := Bucket(a); got != want {
			t.Fatalf("Bucket(%d)=%d want %d", a, got, want)
		}
	})
}
