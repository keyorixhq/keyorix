package admin

// ADMIN-OTP-DELIVERY-1 (REVIEW-5378-DEEP-1 LOW-1): recover-admin and reset-mfa
// stored the one-time password's hash and only then printed the password, with
// the write unchecked. An output that did not take it (a closed stdout, which
// the Go runtime reopens on the null device, or a pipe whose reader had gone)
// left the account locked behind a password nobody had seen. These tests run
// both commands through Execute, as the binary does, on a real SQLite install
// with such an output: nothing may change. With a working output the password
// comes before the success report and is the one stored.

import (
	"context"
	"io"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"

	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

const (
	otpDeliveryAdmin    = "otp-admin@example.com"
	otpDeliveryAdminPwd = "Correct-Horse-9"
	otpDeliveryUser     = "otpuser"
)

// otpDeliveryEnv is a SQLite install with a recovery key, an admin and an
// enrolled non-admin user, with stdin read as a pipe.
func otpDeliveryEnv(t *testing.T) *ceremonyEnv {
	t.Helper()
	env := newCeremonyEnv(t)
	stdinNotATerminal(t)
	require.NoError(t, withUsableStorage(env.cfg, func(store corestorage.Storage) error {
		ctx := context.Background()
		seedAdminUser(t, ctx, store, "otp-admin", otpDeliveryAdmin, otpDeliveryAdminPwd)
		seedEnrolledUser(t, ctx, store, otpDeliveryUser)
		return nil
	}))
	return env
}

func otpDeliveryUserRow(t *testing.T, env *ceremonyEnv, email string) *models.User {
	t.Helper()
	var u *models.User
	require.NoError(t, withUsableStorage(env.cfg, func(store corestorage.Storage) error {
		var err error
		u, err = store.GetUserByEmail(context.Background(), email)
		return err
	}))
	return u
}

// runAdminWithStdout runs the admin command args with os.Stdout set to out and
// the recovery key on stdin, and returns the exit code and stderr.
func runAdminWithStdout(t *testing.T, env *ceremonyEnv, out *os.File, args ...string) (int, string) {
	t.Helper()
	withStdin(t, env.oldKey+"\n")
	orig := os.Stdout
	os.Stdout = out
	defer func() { os.Stdout = orig }()
	var code int
	stderr := captureStderr(t, func() {
		code = Execute(append(args, "--config", configPathFlag, "--recovery-key", "-"))
	})
	return code, stderr
}

// lostOutputs are the outputs a one-time password vanishes into.
func lostOutputs(t *testing.T) map[string]func() *os.File {
	return map[string]func() *os.File{
		// A closed stdout: the Go runtime reopens descriptors 0-2 on the null device.
		"null device": func() *os.File {
			f, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
			require.NoError(t, err)
			t.Cleanup(func() { _ = f.Close() })
			return f
		},
		// A pipe whose reader has gone: every write fails with EPIPE.
		"closed pipe": func() *os.File {
			r, w, err := os.Pipe()
			require.NoError(t, err)
			require.NoError(t, r.Close())
			t.Cleanup(func() { _ = w.Close() })
			return w
		},
	}
}

func TestRecoverAdmin_OTPOutputLost_StoresNothing(t *testing.T) {
	for name, open := range lostOutputs(t) {
		t.Run(name, func(t *testing.T) {
			env := otpDeliveryEnv(t)
			before := otpDeliveryUserRow(t, env, otpDeliveryAdmin)

			code, stderr := runAdminWithStdout(t, env, open(), "recover-admin", "--user", otpDeliveryAdmin)

			assert.NotEqual(t, 0, code, "recover-admin succeeded with an output that lost the one-time password; stderr:\n%s", stderr)
			after := otpDeliveryUserRow(t, env, otpDeliveryAdmin)
			assert.Equal(t, before.PasswordHash, after.PasswordHash, "the password hash changed: the account is locked behind a password nobody saw")
			assert.NoError(t, bcrypt.CompareHashAndPassword([]byte(after.PasswordHash), []byte(otpDeliveryAdminPwd)), "the old password no longer works")
			assert.Equal(t, before.AccountState, after.AccountState, "the account state changed")
			assert.Empty(t, recoverAdminAuditRows(t, "admin.recover_admin"), "an admin.recover_admin row was written")
		})
	}
}

func TestResetMFA_OTPOutputLost_StoresNothing(t *testing.T) {
	for name, open := range lostOutputs(t) {
		t.Run(name, func(t *testing.T) {
			env := otpDeliveryEnv(t)
			email := otpDeliveryUser + "@example.com"
			before := otpDeliveryUserRow(t, env, email)

			code, stderr := runAdminWithStdout(t, env, open(), "reset-mfa", "--user", otpDeliveryUser)

			assert.NotEqual(t, 0, code, "reset-mfa succeeded with an output that lost the one-time password; stderr:\n%s", stderr)
			after := otpDeliveryUserRow(t, env, email)
			assert.Equal(t, before.PasswordHash, after.PasswordHash, "the password hash changed: the user is locked behind a password nobody saw")
			assert.True(t, after.MFAEnabled, "the second factor was removed")
			assert.Empty(t, recoverAdminAuditRows(t, eventAdminResetMFA), "an admin.reset_mfa row was written")
		})
	}
}

var deliveredOTPRe = regexp.MustCompile(`(?m)^One-time password[^\n]*\n\s+(\S+)\n`)

// With an output that takes it, the password is written before the success
// report (it was delivered before it was stored) and is the one stored.
func TestOTPCommands_DeliveredPasswordIsTheStoredOne(t *testing.T) {
	cases := []struct {
		args          []string
		email, report string
	}{
		{[]string{"recover-admin", "--user", otpDeliveryAdmin}, otpDeliveryAdmin, "Recovered admin account:"},
		{[]string{"reset-mfa", "--user", otpDeliveryUser}, otpDeliveryUser + "@example.com", "MFA reset for "},
	}
	for _, c := range cases {
		t.Run(c.args[0], func(t *testing.T) {
			env := otpDeliveryEnv(t)
			r, w, err := os.Pipe()
			require.NoError(t, err)
			code, stderr := runAdminWithStdout(t, env, w, c.args...)
			require.NoError(t, w.Close())
			b, err := io.ReadAll(r)
			require.NoError(t, err)
			_ = r.Close()
			stdout := string(b)
			require.Equal(t, 0, code, "stdout:\n%s\nstderr:\n%s", stdout, stderr)

			m := deliveredOTPRe.FindStringSubmatchIndex(stdout)
			require.NotNil(t, m, "no one-time password in:\n%s", stdout)
			report := strings.Index(stdout, c.report)
			require.GreaterOrEqual(t, report, 0, "no %q in:\n%s", c.report, stdout)
			assert.Less(t, m[0], report, "the one-time password came after the success report:\n%s", stdout)
			otp := stdout[m[2]:m[3]]
			assert.NoError(t, bcrypt.CompareHashAndPassword([]byte(otpDeliveryUserRow(t, env, c.email).PasswordHash), []byte(otp)),
				"the printed one-time password is not the stored one")
		})
	}
}
