package toy

// Bucket maps a to 2 above the threshold and to 1 otherwise. It is the fixture
// for hard-mutant classification: FuzzBucket's seeds (0 and 1000) pin the two
// branches but not the threshold, so a mutant that moves the threshold is not
// killed by the seeds and only fuzzing, by drawing an input between the old and
// the moved threshold, can kill it.
func Bucket(a int) int {
	if a > 100 {
		return 2
	}
	return 1
}
