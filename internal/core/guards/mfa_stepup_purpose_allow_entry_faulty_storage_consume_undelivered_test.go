// One file per entry; never append to a shared list. See registry_entries_test.go.
package guards

func init() {
	registerMFAStepUpPurposeAllow("internal/faultstorage/faulty_storage_generated.go:(*FaultyStorage).ConsumeUndeliveredMFAStepUpGrants:w.real.ConsumeUndeliveredMFAStepUpGrants", mfaStepUpAllowEntry{
		expectedPurpose: "",
		reason:          "see the (*FaultyStorage).ConsumeMFAStepUpGrant entry: a generated pass-through in the fault-injection test wrapper that forwards the purpose its separately-guarded internal/core caller hardcoded.",
	})
}
