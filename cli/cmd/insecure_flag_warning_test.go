package cmd

import (
	"strings"
	"testing"

	"github.com/spf13/pflag"
)

// The three call sites that used to print their own insecure-flag text (mfa activate,
// mfa stepup, user create) now go through warnInsecureFlag: one wording, and the value is
// never echoed. The test runs each real call site with the flag set and checks for the
// helper's exact text, which the old inline strings did not contain.
func TestInlineInsecureFlagWarningsUseTheSharedHelper(t *testing.T) {
	const canary = "CANARY-do-not-print-me"
	helperText := func(flag string) string {
		return "Warning: passing --" + flag + " on the command line is insecure (visible to other local users via ps/proc, and saved in shell history); "
	}
	cases := []struct {
		name  string
		fs    *pflag.FlagSet
		flags []string
		run   func()
	}{
		{"mfa activate", mfaActivateCmd.Flags(), []string{"code", "password"}, func() { _ = runMFAActivate(mfaActivateCmd, nil) }},
		{"mfa stepup", mfaStepUpCmd.Flags(), []string{"code"}, func() { _ = runMFAStepUp(mfaStepUpCmd, nil) }},
		{"user create", userCreateCmd.Flags(), []string{"password"}, func() { _, _ = resolveInitialPassword(userCreateCmd) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Isolate from any real CLI config or server so the call fails fast after the warning.
			t.Setenv("KEYORIX_SERVER", "")
			t.Setenv("KEYORIX_TOKEN", "")
			t.Setenv("HOME", t.TempDir())
			t.Setenv("XDG_CONFIG_HOME", t.TempDir())
			for _, f := range tc.flags {
				if err := tc.fs.Set(f, canary); err != nil {
					t.Fatalf("set --%s: %v", f, err)
				}
			}
			t.Cleanup(func() {
				mfaActivateCode, mfaActivatePassword, mfaStepUpCode, userCreatePassword = "", "", "", ""
				for _, f := range tc.flags {
					tc.fs.Lookup(f).Changed = false
				}
			})
			stderr := captureStderr(t, tc.run)
			if strings.Contains(stderr, canary) {
				t.Fatalf("a warning echoed the flag value: %q", stderr)
			}
			for _, f := range tc.flags {
				if !strings.Contains(stderr, helperText(f)) {
					t.Errorf("no shared-helper warning for --%s, got: %q", f, stderr)
				}
			}
		})
	}
}
