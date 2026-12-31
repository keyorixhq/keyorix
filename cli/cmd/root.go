package cmd

import (
	"github.com/spf13/cobra"

	"github.com/keyorixhq/keyorix/cli/internal/cliversion"
)

var rootCmd = &cobra.Command{
	Use:   "keyorix",
	Short: "Command-line client for the Keyorix secrets manager",
	Long: `keyorix is the Keyorix CLI. It talks to a Keyorix server exclusively over the REST API; it has no local database mode. Host-side operations (config/keys/database setup, encryption key rotation) are "keyorix-server admin", a separate command.

` + exitCodesHelp + `

` + retryHelp,
	Version: cliversion.Version,
	// main() prints the error once ("Error: ..."); cobra must not print it a
	// second time (#2938).
	SilenceErrors: true,
	// Usage is for argument/flag mistakes, which fail before PersistentPreRun.
	// Once the command is running, a failure (403, 409, wrong password) is not a
	// usage problem and the flags block would bury the message (#2938).
	PersistentPreRunE: rootPreRun,
}

// retryHelp is the root help text for the wait-and-retry in cli/internal/apiclient/retry.go.
const retryHelp = `When the server is busy:
  The CLI waits and sends the request again when the server answers 429 (too many requests),
  or 503 with a Retry-After header, at most 3 times, at most 20 s per wait and 30 s in all.
  It honours Retry-After (seconds or a date) and adds a little jitter. Each wait is announced
  on stderr with its length; stdout is not touched. Ctrl-C ends a wait at once. A request that
  changes something is repeated after a 503 only when the server refused it before running it
  (an authorization or authentication lookup failure); a storage 503 is not repeated, because
  the change may have landed. Login, MFA and password calls are never repeated. When the
  retries run out, the last answer is reported as before and the exit code is the same. For
  scripts that must fail at once, set KEYORIX_NO_RETRY=1.`

// Execute runs the root command. Called from main().
func Execute() error {
	applySecretFlagPolicy()
	applyScopeFlagAliases()
	applyHelpExamples()
	applyErrorPolish()
	return rootCmd.Execute()
}

func init() {
	rootCmd.SetFlagErrorFunc(func(_ *cobra.Command, err error) error { return withExitCode(exitUsage, err) })
	rootCmd.PersistentFlags().StringVar(&caFileFlag, "ca-file", "",
		"PEM CA/certificate file to trust for the server's TLS certificate, instead of the system roots (or set KEYORIX_CA_FILE, or: keyorix config set ca_file <path>)")
	rootCmd.AddCommand(configCmd)
	rootCmd.AddCommand(versionCmd)
	rootCmd.AddCommand(loginCmd)
	rootCmd.AddCommand(statusCmd)
	rootCmd.AddCommand(logoutCmd)
	rootCmd.AddCommand(mfaCmd)
	rootCmd.AddCommand(auditCmd)
	rootCmd.AddCommand(anomaliesCmd)
	rootCmd.AddCommand(notificationCmd)
	rootCmd.AddCommand(accessReviewCmd)
	rootCmd.AddCommand(requestCmd)
	rootCmd.AddCommand(projectCmd)
	rootCmd.AddCommand(userCmd)
	rootCmd.AddCommand(verifyReleaseCmd)
}
