// legalhold.go ports `keyorix legal-hold` (docs/cli-split-inventory.md §2.6, PR 8): a
// deployment-wide litigation/investigation hold (ISO 27001 A.5.34 / eDiscovery). Same
// flags, output, and exit codes as the old CLI's internal/cli/legalhold package -- a pure
// transport port, not a behavior change.
package cmd

import (
	"context"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/keyorixhq/keyorix/cli/internal/apiclient"
	"github.com/keyorixhq/keyorix/cli/internal/cliout"
)

// legalHoldBlockedJobs is the exact set of hard-delete jobs a hold stops. It is the set of
// hold-ordered deleters in internal/core (refuseUnderLegalHoldInTx: PurgeAuditLogs,
// PurgeExpiredSoftDeletes, PurgeExpiredComplianceRecords, RemoveExpiredRoleGrants,
// RemoveExpiredShares). Every help text and printed message below is built from it, and
// TestLegalHoldHelpListsExactlyTheBlockedJobs pins it, so the wording cannot drift.
var legalHoldBlockedJobs = []string{
	"audit-log retention purge",
	"soft-delete retention purge (users, projects, environments, secrets)",
	"data-retention purge (compliance records)",
	"JIT-expiry sweep (expired role grants and shares)",
}

// legalHoldRunningJobs is what a hold does NOT stop: the registered exemptions of
// internal/core/guards (legalHoldExemptDeleters), which are operational state or
// compensating deletes rather than retained records.
var legalHoldRunningJobs = []string{
	"login-attempt (rate-limit) pruning",
	"MFA step-up grant pruning",
	"password-history trimming when a user changes their password",
}

func legalHoldBullets(items []string) string {
	return "- " + strings.Join(items, "\n- ")
}

func legalHoldLongText() string {
	return `Place or lift a litigation/investigation hold. While a hold is active, these
jobs refuse to hard-delete records, so data subject to legal hold is preserved:
` + legalHoldBullets(legalHoldBlockedJobs) + `

Operational state is not held and is still cleaned up:
` + legalHoldBullets(legalHoldRunningJobs) + `

Session expiry is not affected, and expired role grants and shares stop
authorizing on expiry; the hold only keeps their rows.`
}

var legalHoldCmd = &cobra.Command{
	Use:   "legal-hold",
	Short: "Deployment-wide legal hold — block retention purges and the JIT-expiry sweep (A.5.34)",
	Long:  legalHoldLongText(),
}

func init() {
	legalHoldCmd.AddCommand(legalHoldStatusCmd, legalHoldPlaceCmd, legalHoldLiftCmd)
	rootCmd.AddCommand(legalHoldCmd)
}

type legalHoldView struct {
	ID       uint   `json:"id"`
	Reason   string `json:"reason"`
	PlacedBy uint   `json:"placed_by"`
	PlacedAt string `json:"placed_at"`
}

var legalHoldStatusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show whether a legal hold is active",
	Long: `Show whether the deployment-wide legal hold is active. While it is, these jobs
refuse to hard-delete records:
` + legalHoldBullets(legalHoldBlockedJobs),
	SilenceUsage: true,
	RunE: func(_ *cobra.Command, _ []string) error {
		ctx := context.Background()
		client, err := resolvedAPIClient(ctx)
		if err != nil {
			return err
		}
		resp, err := client.GetLegalHoldWithResponse(ctx)
		if err != nil {
			return err
		}
		if resp.StatusCode() != 200 {
			return apiError("get legal hold status", resp.StatusCode(), resp.Body)
		}
		out, err := decodeData[struct {
			Active bool          `json:"active"`
			Hold   legalHoldView `json:"hold"`
		}](resp.Body)
		if err != nil {
			return err
		}
		if !out.Active {
			fmt.Println("No legal hold is active. Retention purges and the JIT-expiry sweep run normally.")
			return nil
		}
		fmt.Printf("LEGAL HOLD ACTIVE (id=%d) since %s — blocked: %s.\n  Reason: %s\n",
			out.Hold.ID, cliout.SanitizeForTerminal(out.Hold.PlacedAt), strings.Join(legalHoldBlockedJobs, "; "),
			cliout.SanitizeForTerminal(out.Hold.Reason))
		return nil
	},
}

var legalHoldPlaceReason string

var legalHoldPlaceCmd = &cobra.Command{
	Use:   "place",
	Short: "Place a legal hold (blocks retention purges and the JIT-expiry sweep until lifted)",
	Long: `Place the deployment-wide legal hold. Until it is lifted these jobs refuse to
hard-delete records:
` + legalHoldBullets(legalHoldBlockedJobs) + `

Not held, still cleaned up:
` + legalHoldBullets(legalHoldRunningJobs),
	SilenceUsage: true,
	RunE: func(_ *cobra.Command, _ []string) error {
		if legalHoldPlaceReason == "" {
			return usageErrorf("--reason is required")
		}
		ctx := context.Background()
		client, err := resolvedAPIClient(ctx)
		if err != nil {
			return err
		}
		resp, err := client.PlaceLegalHoldWithResponse(ctx, apiclient.PlaceLegalHoldJSONRequestBody{Reason: legalHoldPlaceReason})
		if err != nil {
			return err
		}
		if resp.StatusCode() != 200 && resp.StatusCode() != 201 {
			return apiError("place legal hold", resp.StatusCode(), resp.Body)
		}
		out, err := decodeData[struct {
			Hold legalHoldView `json:"hold"`
		}](resp.Body)
		if err != nil {
			return err
		}
		fmt.Printf("Legal hold placed (id=%d). Blocked until lifted: %s.\n", out.Hold.ID, strings.Join(legalHoldBlockedJobs, "; "))
		return nil
	},
}

var legalHoldLiftYes bool
var legalHoldLiftReason string

var legalHoldLiftCmd = &cobra.Command{
	Use:   "lift",
	Short: "Lift the active legal hold (resume the held jobs)",
	Long: `Lift the active legal hold. These jobs resume on their next tick and may then
hard-delete records that were past their retention while the hold was active:
` + legalHoldBullets(legalHoldBlockedJobs),
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, _ []string) error {
		if legalHoldLiftReason == "" {
			return usageErrorf("--reason is required")
		}
		if !legalHoldLiftYes {
			fmt.Print("Lift the active legal hold? This immediately re-arms purge/retention/JIT-expiry\njobs and cannot be undone from here. Type 'yes' to confirm: ")
			var answer string
			_, _ = fmt.Fscanln(cmd.InOrStdin(), &answer)
			if answer != "yes" {
				fmt.Println("Aborted.")
				return nil
			}
		}
		ctx := context.Background()
		client, err := resolvedAPIClient(ctx)
		if err != nil {
			return err
		}
		resp, err := client.LiftLegalHoldWithResponse(ctx, apiclient.LiftLegalHoldJSONRequestBody{Reason: legalHoldLiftReason})
		if err != nil {
			return err
		}
		if resp.StatusCode() != 200 {
			return apiError("lift legal hold", resp.StatusCode(), resp.Body)
		}
		fmt.Printf("Legal hold lifted. These jobs resume on their next tick: %s.\n", strings.Join(legalHoldBlockedJobs, "; "))
		return nil
	},
}

func init() {
	legalHoldPlaceCmd.Flags().StringVar(&legalHoldPlaceReason, "reason", "", "Why the hold is placed (required, recorded for audit)")
	legalHoldLiftCmd.Flags().BoolVar(&legalHoldLiftYes, "yes", false, "Skip the confirmation prompt")
	legalHoldLiftCmd.Flags().StringVar(&legalHoldLiftReason, "reason", "", "Why the hold is lifted (required, recorded for audit)")
}
