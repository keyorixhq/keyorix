package cmd

import (
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

// --by was a deprecated no-op on the account-lifecycle commands (the session behind the
// bearer token is always the acting admin) and is removed in 0.98.0 (SUBTRACT-REMOVE-1).
// The flag stays only as a hidden stub so a script that still passes it gets an explicit
// refusal with the migration line instead of cobra's "unknown flag".
func TestUserBy_RefusedWithMigrationHint(t *testing.T) {
	for name, args := range map[string][]string{
		"create":               {"user", "create", "--username", "u", "--email", "u@example.com", "--by", "admin@example.com"},
		"delete":               {"user", "delete", "--id", "9", "--force", "--by", "admin@example.com"},
		"suspend":              {"user", "suspend", "--id", "9", "--by", "admin@example.com"},
		"reactivate":           {"user", "reactivate", "--id", "9", "--by", "admin@example.com"},
		"force-password-reset": {"user", "force-password-reset", "--id", "9", "--by", "admin@example.com"},
		"revoke-sessions":      {"user", "revoke-sessions", "--id", "9", "--by", "admin@example.com"},
		"resend-setup-link":    {"user", "resend-setup-link", "--id", "9", "--by", "admin@example.com"},
	} {
		t.Run(name, func(t *testing.T) {
			// No server and no credentials: a command that got past the refusal would fail
			// with a different (auth/unreachable) message, so the text below proves the
			// refusal came first.
			isolateCredentials(t)
			// cobra keeps a flag's Changed state across in-process runs; a real invocation is
			// one process, so only the tests that share this command object need the reset.
			sub, _, err := rootCmd.Find(args[:2])
			if err != nil {
				t.Fatalf("find %v: %v", args[:2], err)
			}
			t.Cleanup(func() {
				f := sub.Flags().Lookup("by")
				_ = f.Value.Set("")
				f.Changed = false
			})
			code, stderr := runCLIForTest(t, args...)
			if code != exitUsage {
				t.Errorf("exit code = %d, want %d (usage); stderr = %q", code, exitUsage, stderr)
			}
			for _, want := range []string{"--by", "removed in 0.98.0", "bearer token"} {
				if !strings.Contains(stderr, want) {
					t.Errorf("stderr %q does not contain %q", stderr, want)
				}
			}
			if strings.Contains(stderr, "unknown flag") {
				t.Errorf("stderr %q is cobra's unknown-flag error, want the migration hint", stderr)
			}
		})
	}
}

// The stub is hidden: no --help output advertises a flag that only refuses.
func TestUserBy_StubIsHiddenAndOptional(t *testing.T) {
	for name, c := range map[string]*cobra.Command{
		"create":               userCreateCmd,
		"delete":               userDeleteCmd,
		"suspend":              userSuspendCmd,
		"reactivate":           userReactivateCmd,
		"force-password-reset": userForcePasswordResetCmd,
		"revoke-sessions":      userRevokeSessionsCmd,
		"resend-setup-link":    userResendSetupLinkCmd,
	} {
		f := c.Flags().Lookup("by")
		if f == nil {
			t.Errorf("user %s: --by stub missing (scripts would get \"unknown flag\")", name)
			continue
		}
		if !f.Hidden {
			t.Errorf("user %s: --by stub must be hidden", name)
		}
		if _, req := f.Annotations[cobra.BashCompOneRequiredFlag]; req {
			t.Errorf("user %s: --by must not be required", name)
		}
		if strings.Contains(c.UsageString(), "--by") {
			t.Errorf("user %s: usage text still mentions --by", name)
		}
	}
}
