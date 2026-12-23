// mfa_reset.go is `keyorix mfa-reset`: the two-admin reset of a local user's second
// factor (RECOVERY-MFA-RESET-1) for a user who lost the authenticator and has no
// recovery code. A thin client over GET/POST /api/v1/mfa-reset-requests and its
// /approve and /cancel; every rule (who may request, who may approve, 24 h expiry,
// self-approval refusal) lives in the server, and a refusal is shown with the server's
// own text. The operator command `keyorix-server admin reset-mfa` is separate.
//
// Both write steps (request, approve) need the caller's own fresh second factor in the
// request body. The code is never a flag (argv is visible to every local user): it comes
// from KEYORIX_MFA_CODE or KEYORIX_MFA_CODE_FILE, or from a prompt. The one-time password
// the approval returns is printed once, to stdout, exactly as the web UI shows it once.
package cmd

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/keyorixhq/keyorix/cli/internal/apiclient"
	"github.com/keyorixhq/keyorix/cli/internal/cliout"
)

var mfaResetCmd = &cobra.Command{
	Use:   "mfa-reset",
	Short: "Two-administrator reset of a user's lost second factor",
	Long: `Reset the second factor of a local, non-admin user who lost the authenticator and
has no recovery code. One global administrator requests the reset; a DIFFERENT
global administrator approves it within 24 hours. Approval is a full credential
reset, not "MFA off": the user's TOTP secret, recovery codes and passkeys are
removed, every session is revoked, and the user gets a one-time password (shown
once to the approver, to hand over out of band) and must enrol a new authenticator
at the next sign-in.

Both administrators need MFA of their own and confirm each step with a fresh code:
set KEYORIX_MFA_CODE (or KEYORIX_MFA_CODE_FILE), or leave it out to be prompted.
For an administrator's own lost device, or an install with no second administrator,
use the operator commands "keyorix-server admin recover-admin" / "admin reset-mfa".`,
	SilenceUsage: true,
}

var (
	mfaResetUser       string
	mfaResetReason     string
	mfaResetVerifiedBy string
	mfaResetEvidence   string
	mfaResetStatus     string
	mfaResetFormat     string
)

// mfaResetVerifiedByChoices are the identity checks the API accepts.
var mfaResetVerifiedByChoices = []string{"in_person", "video", "ticket", "other"}

var mfaResetRequestCmd = &cobra.Command{
	Use:          "request",
	Short:        "Request a reset for a user who lost their authenticator (a second administrator must approve)",
	SilenceUsage: true,
	RunE:         runMFAResetRequest,
}

var mfaResetListCmd = &cobra.Command{
	Use:          "list",
	Short:        "List MFA reset requests, newest first",
	SilenceUsage: true,
	RunE:         runMFAResetList,
}

var mfaResetApproveCmd = &cobra.Command{
	Use:   "approve <request-id>",
	Short: "Approve a pending reset (not your own request) and print the user's one-time password once",
	Long: `Approve a pending MFA reset request made by another administrator. The user's
credentials are reset in one step and the one-time password is printed ONCE, to
stdout: give it to the user out of band (in person, by phone), never in a ticket
or chat. It is not stored and cannot be shown again; if it is lost, request a new
reset.`,
	Args:         cobra.ExactArgs(1),
	SilenceUsage: true,
	RunE:         runMFAResetApprove,
}

var mfaResetCancelCmd = &cobra.Command{
	Use:          "cancel <request-id>",
	Short:        "Cancel a pending reset request (any global administrator; no code needed)",
	Args:         cobra.ExactArgs(1),
	SilenceUsage: true,
	RunE:         runMFAResetCancel,
}

func init() {
	mfaResetRequestCmd.Flags().StringVar(&mfaResetUser, "user", "", "Username, email address or numeric id of the user who lost the authenticator (required)")
	mfaResetRequestCmd.Flags().StringVar(&mfaResetReason, "reason", "", "Why the reset is needed (required)")
	mfaResetRequestCmd.Flags().StringVar(&mfaResetVerifiedBy, "verified-by", "", "How you confirmed the user's identity: "+strings.Join(mfaResetVerifiedByChoices, ", ")+" (required)")
	mfaResetRequestCmd.Flags().StringVar(&mfaResetEvidence, "evidence", "", "Free text: a ticket id, who was on the call")
	_ = mfaResetRequestCmd.RegisterFlagCompletionFunc("verified-by", func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
		return mfaResetVerifiedByChoices, cobra.ShellCompDirectiveNoFileComp
	})
	addOutputFlag(mfaResetRequestCmd, &mfaResetFormat)

	mfaResetListCmd.Flags().StringVar(&mfaResetStatus, "status", "", "Only requests that can still be approved: pending (default: all)")
	addOutputFlag(mfaResetListCmd, &mfaResetFormat)

	addOutputFlag(mfaResetApproveCmd, &mfaResetFormat)

	mfaResetCmd.AddCommand(mfaResetRequestCmd, mfaResetListCmd, mfaResetApproveCmd, mfaResetCancelCmd)
	rootCmd.AddCommand(mfaResetCmd)
}

// mfaResetClient resolves the stored credentials and builds the API client. All four
// subcommands act as a signed-in administrator, so no session is an error here, not a
// 401 from the server.
func mfaResetClient() (*apiclient.ClientWithResponses, error) {
	store, err := resolveCredStore()
	if err != nil {
		return nil, fmt.Errorf("resolve credential store: %w", err)
	}
	serverURL, token, err := resolveServerAndToken(store)
	if err != nil {
		return nil, err
	}
	if token == "" {
		return nil, withExitCode(exitAuth, fmt.Errorf("an MFA reset is made by a signed-in administrator -- run \"keyorix login\" first"))
	}
	return newAPIClient(serverURL, token)
}

// mfaResetCode returns the caller's fresh second-factor code: KEYORIX_MFA_CODE[_FILE],
// else a prompt. what names the step for the prompt ("request", "approval").
func mfaResetCode(what string) (string, error) {
	c, found, err := lookupSecretEnv("KEYORIX_MFA_CODE")
	if err != nil {
		return "", err
	}
	code := strings.TrimSpace(c)
	if !found {
		code, err = promptSecretLine("Enter your current authenticator (TOTP) code to confirm this " + what + ": ")
		if err != nil {
			return "", usageErrorf("code is required: set KEYORIX_MFA_CODE (or KEYORIX_MFA_CODE_FILE), or run on a terminal to be prompted")
		}
		code = strings.TrimSpace(code)
	}
	if code == "" {
		return "", usageErrorf("code is required: set KEYORIX_MFA_CODE (or KEYORIX_MFA_CODE_FILE), or leave it unset to be prompted")
	}
	return code, nil
}

// mfaResetStatusError is httpStatusError with a 403 hint that fits this flow: the generic
// "ask a project admin" does not apply to an MFA reset, which only a global administrator
// can request and only a different one can approve. The server's own text always comes first.
func mfaResetStatusError(what string, status int, body []byte) error {
	err := httpStatusError(what, status, body)
	generic := statusHint(what, status)
	// Only the generic 403 hint is replaced; a hint chosen from the server's own error code
	// (MFA enrolment required) is kept as it is.
	if status != http.StatusForbidden || generic == "" || !strings.HasSuffix(err.Error(), generic) {
		return err
	}
	return withExitCode(statusExitCode(status), errors.New(strings.TrimSuffix(err.Error(), generic)+
		" Next step: an MFA reset is made by a global administrator with MFA of their own, and approved by a different one."))
}

// mfaResetID parses the positional request id.
func mfaResetID(args []string) (int, error) {
	id, err := strconv.Atoi(args[0])
	if err != nil || id <= 0 {
		return 0, usageErrorf("request id must be a positive number (see `keyorix mfa-reset list`), got %q", args[0])
	}
	return id, nil
}

func runMFAResetRequest(_ *cobra.Command, _ []string) error {
	if err := checkOutputFormat(mfaResetFormat); err != nil {
		return usageErrorf("%v", err)
	}
	if strings.TrimSpace(mfaResetUser) == "" {
		return usageErrorf("--user is required")
	}
	if strings.TrimSpace(mfaResetReason) == "" {
		return usageErrorf("--reason is required")
	}
	if !slices.Contains(mfaResetVerifiedByChoices, mfaResetVerifiedBy) {
		return usageErrorf("--verified-by is required and must be one of: %s", strings.Join(mfaResetVerifiedByChoices, ", "))
	}
	client, err := mfaResetClient()
	if err != nil {
		return err
	}
	code, err := mfaResetCode("request")
	if err != nil {
		return err
	}
	body := apiclient.RequestMFAResetJSONRequestBody{
		User:       mfaResetUser,
		Reason:     mfaResetReason,
		VerifiedBy: apiclient.RequestMFAResetJSONBodyVerifiedBy(mfaResetVerifiedBy),
		Code:       code,
	}
	if mfaResetEvidence != "" {
		body.Evidence = &mfaResetEvidence
	}
	resp, err := client.RequestMFAResetWithResponse(context.Background(), body)
	if err != nil {
		return err
	}
	if resp.JSON201 == nil || resp.JSON201.Data == nil {
		return mfaResetStatusError("request MFA reset failed", resp.StatusCode(), resp.Body)
	}
	req := resp.JSON201.Data.Request
	if mfaResetFormat != outputTable {
		return printStructured(mfaResetFormat, req)
	}
	fmt.Printf("MFA reset requested for %s (request %d).\n", cliout.SanitizeForTerminal(mfaResetUser), req.Id)
	fmt.Printf("Nothing has changed for the user yet. A DIFFERENT global administrator must approve it before %s:\n", req.ExpiresAt.UTC().Format("2006-01-02 15:04 UTC"))
	fmt.Printf("  keyorix mfa-reset approve %d\n", req.Id)
	return nil
}

func runMFAResetList(_ *cobra.Command, _ []string) error {
	if err := checkOutputFormat(mfaResetFormat); err != nil {
		return usageErrorf("%v", err)
	}
	if mfaResetStatus != "" && mfaResetStatus != "pending" {
		return usageErrorf("--status must be pending (or omitted for all requests), got %q", mfaResetStatus)
	}
	client, err := mfaResetClient()
	if err != nil {
		return err
	}
	var params apiclient.ListMFAResetRequestsParams
	if mfaResetStatus != "" {
		s := apiclient.ListMFAResetRequestsParamsStatus(mfaResetStatus)
		params.Status = &s
	}
	resp, err := client.ListMFAResetRequestsWithResponse(context.Background(), &params)
	if err != nil {
		return err
	}
	if resp.JSON200 == nil || resp.JSON200.Data == nil {
		return mfaResetStatusError("list MFA reset requests failed", resp.StatusCode(), resp.Body)
	}
	reqs := resp.JSON200.Data.Requests
	return emitList(mfaResetFormat, reqs, func() error {
		if len(reqs) == 0 {
			if mfaResetStatus == "pending" {
				fmt.Println("No pending MFA reset requests.")
			} else {
				fmt.Println("No MFA reset requests.")
			}
			return nil
		}
		fmt.Printf("%-5s %-8s %-10s %-9s %-17s %s\n", "ID", "USER-ID", "STATUS", "BY-ADMIN", "EXPIRES (UTC)", "REASON")
		for _, r := range reqs {
			fmt.Printf("%-5d %-8d %-10s %-9d %-17s %s\n", r.Id, r.TargetUserId, string(r.EffectiveStatus), r.RequestedBy,
				r.ExpiresAt.UTC().Format("2006-01-02 15:04"), cliout.SanitizeForTerminal(r.Reason))
		}
		return nil
	})
}

func runMFAResetApprove(_ *cobra.Command, args []string) error {
	if err := checkOutputFormat(mfaResetFormat); err != nil {
		return usageErrorf("%v", err)
	}
	id, err := mfaResetID(args)
	if err != nil {
		return err
	}
	client, err := mfaResetClient()
	if err != nil {
		return err
	}
	code, err := mfaResetCode("approval")
	if err != nil {
		return err
	}
	resp, err := client.ApproveMFAResetWithResponse(context.Background(), id, apiclient.ApproveMFAResetJSONRequestBody{Code: code})
	if err != nil {
		return err
	}
	if resp.JSON200 == nil || resp.JSON200.Data == nil {
		return mfaResetStatusError("approve MFA reset failed", resp.StatusCode(), resp.Body)
	}
	a := resp.JSON200.Data
	if mfaResetFormat != outputTable {
		return printStructured(mfaResetFormat, a)
	}
	fmt.Printf("MFA reset approved for %s (user %d, request %d). Their authenticator, recovery codes, passkeys and sessions are gone.\n",
		cliout.SanitizeForTerminal(a.Username), a.UserId, a.RequestId)
	fmt.Printf("One-time password (shown once, not stored): %s\n", a.OneTimePassword) //textsafety:raw server-minted one-time password shown once, must copy byte for byte
	fmt.Printf("Give it to the user out of band; it expires %s. They sign in with it, choose a new password and enrol a new authenticator (`keyorix mfa enroll`, then `keyorix mfa activate`).\n",
		a.ExpiresAt.UTC().Format("2006-01-02 15:04 UTC"))
	return nil
}

func runMFAResetCancel(_ *cobra.Command, args []string) error {
	id, err := mfaResetID(args)
	if err != nil {
		return err
	}
	client, err := mfaResetClient()
	if err != nil {
		return err
	}
	resp, err := client.CancelMFAResetWithResponse(context.Background(), id)
	if err != nil {
		return err
	}
	if resp.StatusCode() != 200 {
		return mfaResetStatusError("cancel MFA reset request failed", resp.StatusCode(), resp.Body)
	}
	fmt.Printf("Cancelled MFA reset request %d.\n", id)
	return nil
}
