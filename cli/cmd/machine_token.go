// machine_token.go — machine identity token management commands (ADR-030).
package cmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/spf13/cobra"

	"github.com/keyorixhq/keyorix/cli/internal/apiclient"
	"github.com/keyorixhq/keyorix/cli/internal/cliout"
)

var machineTokenCmd = &cobra.Command{
	Use:   "token",
	Short: "Manage machine identity tokens",
	Long:  "Issue, list, and revoke bearer tokens for a machine identity.",
}

var (
	machineTokenProjectName      string
	machineTokenIssueName        string
	machineTokenIssueExpiryDays  int
	machineTokenIssueNeverExpiry bool
	machineTokenIssueClass       string
	machineTokenIssueOutputFile  string
	machineTokenRevokeForce      bool
)

var machineTokenIssueCmd = &cobra.Command{
	Use:   "issue <name|id>",
	Short: "Issue a new bearer token for a machine identity",
	Long: "Issue a new bearer token for a machine identity. The token expires after 90 days unless " +
		"--expires-in-days sets another lifetime; --never-expires issues a token that never expires. " +
		"A token for an agent identity must expire within at most 90 days: --never-expires is refused " +
		"for an agent identity (HTTP 400) and --expires-in-days above 90 is refused. " +
		"The expiry date is printed with the token.",
	Args:         cobra.ExactArgs(1),
	SilenceUsage: true,
	RunE:         runMachineTokenIssue,
}

var machineTokenListCmd = &cobra.Command{
	Use:          "list <name|id>",
	Short:        "List tokens for a machine identity",
	Args:         cobra.ExactArgs(1),
	SilenceUsage: true,
	RunE:         runMachineTokenList,
}

var machineTokenRevokeCmd = &cobra.Command{
	Use:          "revoke <name|id> <token-id>",
	Short:        "Revoke a machine identity token",
	Args:         machineTokenRevokeArgs,
	SilenceUsage: true,
	RunE:         runMachineTokenRevoke,
}

// machineTokenRevokeArgs replaces cobra.ExactArgs(2), whose "accepts 2 arg(s),
// received 1" left a presenter guessing which two (#2981).
func machineTokenRevokeArgs(_ *cobra.Command, args []string) error {
	if len(args) == 2 {
		return nil
	}
	return fmt.Errorf("revoke takes the machine identity AND the token id: `keyorix machine token revoke <name|id> <token-id>` "+
		"(got %d argument(s)); list a machine's token ids with `keyorix machine token list <name|id>`", len(args))
}

func init() {
	machineTokenIssueCmd.Flags().StringVar(&machineTokenProjectName, "project", "", "Project name or numeric ID")
	machineTokenIssueCmd.Flags().StringVar(&machineTokenIssueName, "name", "", "Token label (required)")
	machineTokenIssueCmd.Flags().IntVar(&machineTokenIssueExpiryDays, "expires-in-days", 0, "Token lifetime in days, 1-36500 (default: 90 days); an agent identity's token is capped at 90 days")
	machineTokenIssueCmd.Flags().BoolVar(&machineTokenIssueNeverExpiry, "never-expires", false, "Issue a token that never expires (cannot be combined with --expires-in-days; refused for an agent identity, whose token is capped at 90 days)")
	machineTokenIssueCmd.Flags().StringVar(&machineTokenIssueClass, "classification", "", "Data classification: public | internal | confidential | restricted")

	machineTokenIssueCmd.Flags().StringVar(&machineTokenIssueOutputFile, "output-file", "",
		"Write the token to this new file (mode 0600, refuses to overwrite) instead of printing it, so it never passes through terminal scrollback or shell history")

	machineTokenListCmd.Flags().StringVar(&machineTokenProjectName, "project", "", "Project name or numeric ID")

	machineTokenRevokeCmd.Flags().StringVar(&machineTokenProjectName, "project", "", "Project name or numeric ID")
	machineTokenRevokeCmd.Flags().BoolVar(&machineTokenRevokeForce, "force", false, "Skip the confirmation prompt")

	machineTokenCmd.AddCommand(machineTokenIssueCmd, machineTokenListCmd, machineTokenRevokeCmd)
	machineCmd.AddCommand(machineTokenCmd)
}

func runMachineTokenIssue(cmd *cobra.Command, args []string) error {
	if machineTokenIssueName == "" {
		return usageErrorf("--name is required")
	}
	// Refused before anything is asked of the server: the server refuses both too, but
	// a negative value is never sent (only > 0 is), so it would silently become 90 days.
	if machineTokenIssueExpiryDays < 0 {
		return usageErrorf("--expires-in-days must be between 1 and 36500 (omit it for the 90-day default, or use --never-expires); an agent identity's token is capped at 90 days and --never-expires is refused for it")
	}
	if machineTokenIssueNeverExpiry && machineTokenIssueExpiryDays > 0 {
		return usageErrorf("--never-expires cannot be combined with --expires-in-days: choose one lifetime")
	}
	client, err := machineAPIClient()
	if err != nil {
		return err
	}
	_, projectID, err := resolveMachineProjectID(client, machineTokenProjectName)
	if err != nil {
		return err
	}
	m, err := findMachineByRef(client, projectID, args[0])
	if err != nil {
		return err
	}

	body := apiclient.IssueMachineTokenJSONRequestBody{Name: machineTokenIssueName}
	if machineTokenIssueExpiryDays > 0 {
		body.ExpiresInDays = &machineTokenIssueExpiryDays
	}
	if machineTokenIssueNeverExpiry {
		body.NeverExpires = &machineTokenIssueNeverExpiry
	}
	if machineTokenIssueClass != "" {
		body.Classification = &machineTokenIssueClass
	}
	// Create the destination first: a token minted with nowhere to go is lost, and an
	// existing file is refused before anything is issued.
	var outFile *os.File
	if machineTokenIssueOutputFile != "" {
		outFile, err = secureCreateOutputFile(machineTokenIssueOutputFile)
		if err != nil {
			return fmt.Errorf("cannot create --output-file %s (it must not exist yet; no token was issued): %w",
				machineTokenIssueOutputFile, err)
		}
	}
	discardOutFile := func() {
		if outFile != nil {
			_ = outFile.Close()
			_ = os.Remove(machineTokenIssueOutputFile)
		}
	}
	resp, err := issueMachineToken(client, projectID, derefInt(m.Id), args[0], body)
	if err != nil {
		discardOutFile()
		return fmt.Errorf("failed to issue machine token: %w", err)
	}
	if resp.JSON201 == nil || resp.JSON201.Data == nil {
		discardOutFile()
		if resp.StatusCode() == http.StatusCreated {
			return errTokenMayExist("server answered 201 without a token reply", args[0])
		}
		return httpStatusError("failed to issue machine token", resp.StatusCode(), resp.Body)
	}
	data := *resp.JSON201.Data
	if !usableBearerToken(derefStr(data.Token)) {
		// A 201 means the token exists on the server; without a usable value it can
		// never be shown, so nothing may be written or printed as if it were one (#5643).
		discardOutFile()
		if data.Id == nil {
			return errTokenMayExist("server answered 201 but the reply carries no usable token", args[0])
		}
		return fmt.Errorf("server answered 201 but the reply carries no usable token (token %d exists on the server and was not saved). "+
			"Next step: revoke it with `keyorix machine token revoke %s %d` (list ids with `keyorix machine token list %s`) and issue a new one",
			*data.Id, args[0], *data.Id, args[0])
	}
	if outFile != nil {
		_, werr := outFile.WriteString(derefStr(data.Token) + "\n")
		if cerr := outFile.Close(); werr == nil {
			werr = cerr
		}
		if werr != nil {
			// The token exists on the server but was never saved or shown: say how to undo it.
			_ = os.Remove(machineTokenIssueOutputFile)
			return fmt.Errorf("token %d was issued but could not be written to %s (%w); it was not shown. "+
				"Next step: revoke it with `keyorix machine token revoke %s %d` and issue a new one",
				derefInt(data.Id), machineTokenIssueOutputFile, werr, args[0], derefInt(data.Id))
		}
		fmt.Printf("Machine token issued and written to %s (mode 0600). It will not be shown again.\n\n", machineTokenIssueOutputFile)
		printMachineTokenMeta(data.Id, data.Prefix, data.ExpiresAt)
		return nil
	}
	fmt.Println("Machine token issued. Copy it now — it will not be shown again.")
	fmt.Println()
	fmt.Printf("Token:   %s\n", derefStr(data.Token)) //textsafety:raw server-minted token shown once, must copy byte for byte
	printMachineTokenMeta(data.Id, data.Prefix, data.ExpiresAt)
	return nil
}

// issueMachineToken posts the issue request. A 201 whose body cannot be decoded is
// reported without the decoder text, which would echo server-supplied values
// (a hostile expires_at, say) into the error; the token exists on the server then,
// so the message says how to find and revoke it.
func issueMachineToken(client *apiclient.ClientWithResponses, projectID, machineID int, ref string, body apiclient.IssueMachineTokenJSONRequestBody) (*apiclient.IssueMachineTokenResponse, error) {
	raw, err := client.ClientInterface.IssueMachineToken(context.Background(), projectID, machineID, body)
	if err != nil {
		return nil, err
	}
	b, err := io.ReadAll(raw.Body)
	_ = raw.Body.Close()
	if err != nil {
		if raw.StatusCode == http.StatusCreated {
			return nil, errTokenMayExist("server answered 201 but the reply could not be read", ref)
		}
		return nil, err
	}
	raw.Body = io.NopCloser(bytes.NewReader(b))
	resp, perr := apiclient.ParseIssueMachineTokenResponse(raw)
	if perr == nil {
		return resp, nil
	}
	if raw.StatusCode == http.StatusCreated {
		return nil, errTokenMayExist("server answered 201 with an unreadable body", ref)
	}
	return &apiclient.IssueMachineTokenResponse{Body: b, HTTPResponse: raw}, nil
}

// errTokenMayExist is the error for a 201 whose reply gives no token: the token
// may exist on the server and was not shown, so say how to find and revoke it. The
// reason is fixed text; nothing server-supplied is echoed.
func errTokenMayExist(reason, ref string) error {
	return errors.New(reason + ", so a token may exist that was not shown; " +
		"list tokens with `keyorix machine token list " + ref + "` and revoke the new one with `keyorix machine token revoke " + ref + " <token-id>`")
}

// usableBearerToken reports whether s can be a bearer token: non-empty, valid UTF-8,
// no whitespace and no control characters.
func usableBearerToken(s string) bool {
	if s == "" || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// printMachineTokenMeta prints everything about an issued token except the token itself.
func printMachineTokenMeta(id *int, prefix *string, expiresAt *time.Time) {
	fmt.Printf("ID:      %d\n", derefInt(id))
	fmt.Printf("Prefix:  %s\n", cliout.SanitizeForTerminal(derefStr(prefix)))
	if expiresAt != nil && !expiresAt.IsZero() {
		fmt.Printf("Expires: %s\n", expiresAt.Format("2006-01-02"))
	} else {
		fmt.Println("Expires: never")
	}
}

func runMachineTokenList(cmd *cobra.Command, args []string) error {
	if err := checkOutputFormat(tokenListFormat); err != nil {
		return err
	}
	client, err := machineAPIClient()
	if err != nil {
		return err
	}
	_, projectID, err := resolveMachineProjectID(client, machineTokenProjectName)
	if err != nil {
		return err
	}
	m, err := findMachineByRef(client, projectID, args[0])
	if err != nil {
		return err
	}

	resp, err := client.ListMachineTokensWithResponse(context.Background(), projectID, derefInt(m.Id))
	if err != nil {
		return fmt.Errorf("failed to list machine tokens: %w", err)
	}
	if resp.StatusCode() != 200 {
		return httpStatusError("failed to list machine tokens", resp.StatusCode(), resp.Body)
	}
	if resp.JSON200 == nil {
		// A 200 that is not a JSON document (the generated client decodes only JSON)
		// must not read as an empty list.
		return fmt.Errorf("failed to list machine tokens: the server answered HTTP 200 without a JSON body")
	}
	var rows []apiclient.MachineToken
	if resp.JSON200.Data != nil && resp.JSON200.Data.Tokens != nil {
		rows = *resp.JSON200.Data.Tokens
	}
	return emitList(tokenListFormat, rows, func() error {
		if len(rows) == 0 {
			fmt.Println("No tokens found.")
			return nil
		}
		fmt.Printf("%-6s %-22s %-20s %-18s %-12s %s\n", "ID", "NAME", "PREFIX", "LAST USED", "EXPIRES", "REVOKED")
		for _, r := range rows {
			lastUsed := "-"
			if r.LastUsedAt != nil && !r.LastUsedAt.IsZero() {
				lastUsed = r.LastUsedAt.Format("2006-01-02 15:04")
			}
			expires := "never"
			if r.ExpiresAt != nil && !r.ExpiresAt.IsZero() {
				expires = r.ExpiresAt.Format("2006-01-02")
			}
			revoked := "false"
			if derefBool(r.Revoked) {
				revoked = "true"
			}
			fmt.Printf("%-6d %-22s %-20s %-18s %-12s %s\n", derefInt(r.Id), cliout.SanitizeForTerminal(derefStr(r.Name)), cliout.SanitizeForTerminal(derefStr(r.Prefix)), lastUsed, expires, revoked)
		}
		return nil
	})
}

func runMachineTokenRevoke(cmd *cobra.Command, args []string) error {
	tokenID, err := strconv.Atoi(args[1])
	if err != nil {
		return fmt.Errorf("invalid token ID %q: must be a numeric ID", args[1])
	}
	client, err := machineAPIClient()
	if err != nil {
		return err
	}
	_, projectID, err := resolveMachineProjectID(client, machineTokenProjectName)
	if err != nil {
		return err
	}
	m, err := findMachineByRef(client, projectID, args[0])
	if err != nil {
		return err
	}

	if !machineTokenRevokeForce {
		fmt.Printf("Revoke token %d? [y/N]: ", tokenID)
		input, _ := promptInput(cmd.InOrStdin()).ReadString('\n')
		if strings.ToLower(strings.TrimSpace(input)) != "y" {
			fmt.Println("Revoke aborted.")
			return nil
		}
	}

	resp, err := client.RevokeMachineTokenWithResponse(context.Background(), projectID, derefInt(m.Id), tokenID)
	if err != nil {
		return fmt.Errorf("failed to revoke machine token: %w", err)
	}
	if resp.StatusCode() < 200 || resp.StatusCode() >= 300 {
		return httpStatusError("failed to revoke machine token", resp.StatusCode(), resp.Body)
	}
	fmt.Println("Machine token revoked.")
	return nil
}
