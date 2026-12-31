// secret_purge_old_versions.go — `keyorix secret purge-old-versions`, the operator
// command that removes every version of a secret except the current one
// (INFOSEC-VERSION-RETENTION-1). Its own file so the CLI-UX work on
// secret_versions.go does not collide with it.
package cmd

import (
	"context"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/keyorixhq/keyorix/cli/internal/apiclient"
)

var (
	secretPurgeOldID      int
	secretPurgeOldConfirm bool
)

var secretPurgeOldVersionsCmd = &cobra.Command{
	Use:   "purge-old-versions",
	Short: "Remove every version of a secret except the current one",
	Long: `Remove every version of a secret except the current one, for example after a
value leaked. Rotating a secret stores a new version and keeps the old one, so the
leaked value stays in the database until it is removed with this command.

The removal cannot be undone and needs --confirm. It requires the permission to
rotate the secret, and is recorded in the audit log (secret.old_versions_purged)
with the number of versions removed, never a value.

Backups and database archives taken before the command still hold the removed
versions. This command does not reach them: retire or re-encrypt those copies by
your own backup policy.`,
	Example:      `  keyorix secret purge-old-versions --id 42 --confirm`,
	SilenceUsage: true,
	RunE: func(_ *cobra.Command, _ []string) error {
		if secretPurgeOldID == 0 {
			return usageErrorf("--id is required")
		}
		if !secretPurgeOldConfirm {
			return usageErrorf("removing old versions cannot be undone; pass --confirm")
		}
		client, err := secretAPIClient()
		if err != nil {
			return err
		}
		resp, err := client.PurgeOldSecretVersionsWithResponse(context.Background(), secretPurgeOldID,
			apiclient.PurgeOldSecretVersionsJSONRequestBody{Confirm: true})
		if err != nil {
			return err
		}
		if resp.StatusCode() < 200 || resp.StatusCode() >= 300 {
			return httpStatusError("purge old versions", resp.StatusCode(), resp.Body)
		}
		if resp.JSON200 == nil || resp.JSON200.Data == nil {
			return fmt.Errorf("purge old versions: the server answered %d without a result", resp.StatusCode())
		}
		d := resp.JSON200.Data
		fmt.Printf("Removed %d old version(s) of secret %d; version %d is kept.\n", d.Removed, secretPurgeOldID, d.CurrentVersion)
		fmt.Println("Backups and archives taken earlier still hold the removed versions.")
		return nil
	},
}

func init() {
	secretPurgeOldVersionsCmd.Flags().IntVar(&secretPurgeOldID, "id", 0, "Secret ID (required)")
	secretPurgeOldVersionsCmd.Flags().BoolVar(&secretPurgeOldConfirm, "confirm", false, "Confirm the removal, which cannot be undone (required)")
	SecretCmd.AddCommand(secretPurgeOldVersionsCmd)
}
