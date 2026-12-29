// One file per entry; never append to a shared list. See registry_entries_test.go.
package guards

func init() {
	registerMFAStepUpPurposeAllow("internal/core/storage/storagetest/hook_mfa.go:(*HookStore).ConsumeUndeliveredMFAStepUpGrants:hs.Storage.ConsumeUndeliveredMFAStepUpGrants", mfaStepUpAllowEntry{
		expectedPurpose: "",
		reason:          "test-double pass-through: HookStore forwards the call unmodified when no hook is set, with the purpose its separately-guarded internal/core caller hardcoded; it never chooses or inspects the purpose.",
	})
}
