// One file per entry; never append to a shared list. See registry_entries_test.go.
package guards

func init() {
	registerMFAStepUpPurposeAllow("internal/faultstorage/faulty_storage_generated.go:(*FaultyStorage).ConsumeUndeliveredMFAStepUpGrants:w.real.ConsumeUndeliveredMFAStepUpGrants#2", mfaStepUpAllowEntry{
		expectedPurpose: "",
		reason:          "the second (KindEffectThenError) call to the real ConsumeUndeliveredMFAStepUpGrants inside the same generated wrapper method, same pass-through reasoning.",
	})
}
