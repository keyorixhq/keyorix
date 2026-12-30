// user.go ports `keyorix user` (docs/cli-split-inventory.md §2.2, PR 6): user account
// lifecycle management. Same flags, output, and exit codes as the old CLI's
// internal/cli/user package's remote-mode branch -- this is a pure transport port (REST
// only), not a behavior change. `--by` (the acting admin's email) was removed in 0.98.0
// (SUBTRACT-REMOVE-1) from create/delete/suspend/reactivate/force-password-reset/
// revoke-sessions/resend-setup-link: in remote mode the acting admin is always the session
// identity behind the configured bearer token, never --by (which only had meaning for the
// old CLI's now-removed local/embedded audit trail). A hidden stub keeps the spelling
// recognised so a script that still passes it gets an explicit refusal (removedByFlag).
package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	openapitypes "github.com/oapi-codegen/runtime/types"

	"github.com/keyorixhq/keyorix/cli/internal/apiclient"
	"github.com/keyorixhq/keyorix/cli/internal/cliout"
)

var userCmd = &cobra.Command{
	Use:   "user",
	Short: "Manage users",
	Long:  "Create, read, update, delete, list, and manage the account lifecycle of users.",
}

func init() {
	userCmd.AddCommand(userCreateCmd)
	userCmd.AddCommand(userGetCmd)
	userCmd.AddCommand(userUpdateCmd)
	userCmd.AddCommand(userDeleteCmd)
	userCmd.AddCommand(userListCmd)
	userCmd.AddCommand(userSuspendCmd)
	userCmd.AddCommand(userReactivateCmd)
	userCmd.AddCommand(userForcePasswordResetCmd)
	userCmd.AddCommand(userRevokeSessionsCmd)
	userCmd.AddCommand(userResendSetupLinkCmd)
	userCmd.AddCommand(userReissueOneTimePasswordCmd)
	userCmd.AddCommand(userSuspendInactiveCmd)
}

// remoteUser decodes the "data" payload of GET/POST/PUT /api/v1/users[...], matching the
// field names userToAPIResponse (server/http/handlers/users_handler.go) writes.
type remoteUser struct {
	ID          uint   `json:"id"`
	Username    string `json:"username"`
	Email       string `json:"email"`
	DisplayName string `json:"display_name"`
	Active      bool   `json:"active"`
	CreatedAt   string `json:"created_at"`
	UpdatedAt   string `json:"updated_at"`
}

func printRemoteUser(u *remoteUser) {
	fmt.Printf("ID: %d\nUsername: %s\nEmail: %s\nDisplay: %s\nActive: %t\nCreated: %s\nUpdated: %s\n",
		u.ID, cliout.SanitizeForTerminal(u.Username), cliout.SanitizeForTerminal(u.Email), cliout.SanitizeForTerminal(u.DisplayName), u.Active, cliout.SanitizeForTerminal(u.CreatedAt), cliout.SanitizeForTerminal(u.UpdatedAt))
}

// remoteUserLabel resolves "user <id> (<email>)" via GET /api/v1/users/{id}. A lookup
// failure falls back to the bare "user <id>" -- a display nicety, never a precondition for
// the mutating call that follows it (mirrors the old CLI's remote_helpers.go).
func remoteUserLabel(ctx context.Context, client *apiclient.ClientWithResponses, userID uint) string {
	resp, err := client.GetUserWithResponse(ctx, int(userID))
	if err != nil || resp.StatusCode() != 200 {
		return fmt.Sprintf("user %d", userID)
	}
	u, err := decodeData[remoteUser](resp.Body)
	if err != nil || u.Email == "" {
		return fmt.Sprintf("user %d", userID)
	}
	return fmt.Sprintf("user %d (%s)", userID, u.Email)
}

// ── user create ──────────────────────────────────────────────────────────────

var (
	userCreateUsername        string
	userCreateEmail           string
	userCreateDisplayName     string
	userCreateSetupLink       bool
	userCreateOneTimePassword bool
)

var userCreateCmd = &cobra.Command{
	Use:   "create",
	Short: "Create a new user",
	Long: "Create a new user. By default you set the initial password: it is read from a\n" +
		"hidden prompt (asked twice on a terminal), or in a script from KEYORIX_INITIAL_PASSWORD or the 0600 file named by\n" +
		"KEYORIX_INITIAL_PASSWORD_FILE (never from the command line, where ps and shell\n" +
		"history would show it).\n\n" +
		"Or use --setup-link to provision a setup link instead: the account is created\n" +
		"in pending_first_login state and the user sets their own password via the link.\n" +
		"In out-of-band mode the link is printed for you to relay.\n\n" +
		"Or use --one-time-password to have the server generate an initial password:\n" +
		"the account is created in password_reset_required state, the\n" +
		"password is printed once for you to relay, and the user must change it on first\n" +
		"login.",
	RunE: runUserCreate,
}

var userCreatePassword string

func init() {
	userCreateCmd.Flags().StringVar(&userCreateUsername, "username", "", "Username (required)")
	userCreateCmd.Flags().StringVar(&userCreateEmail, "email", "", "Email (required)")
	userCreateCmd.Flags().StringVar(&userCreatePassword, "password", "", "Initial password (INSECURE on the command line — prefer KEYORIX_INITIAL_PASSWORD or the interactive prompt; required in some form unless --setup-link or --one-time-password)")
	userCreateCmd.Flags().StringVar(&userCreateDisplayName, "display-name", "", "Display name (defaults to username)")
	userCreateCmd.Flags().BoolVar(&userCreateSetupLink, "setup-link", false, "Provision a setup link instead of an admin-set password")
	userCreateCmd.Flags().BoolVar(&userCreateOneTimePassword, "one-time-password", false, "Generate a one-time password instead of an admin-set password; must be changed on first login")
	removedByFlag(userCreateCmd)
}

// msgByRemoved is the refusal a script gets when it still passes --by (removed in 0.98.0).
const msgByRemoved = "--by was removed in 0.98.0: the acting admin is always the session behind your bearer token (run 'keyorix login' as that admin); delete --by from the command"

// removedByFlag registers a hidden --by stub on c and makes c refuse, before doing anything
// else (no prompt, no server call), when the flag is given. Without the stub a script that
// still passes --by would get cobra's bare "unknown flag" with no hint what to do.
func removedByFlag(c *cobra.Command) {
	c.Flags().String("by", "", "")
	_ = c.Flags().MarkHidden("by")
	run := c.RunE
	c.RunE = func(cmd *cobra.Command, args []string) error {
		if cmd.Flags().Changed("by") {
			return usageErrorf("%s", msgByRemoved)
		}
		return run(cmd, args)
	}
}

// --password is refused (applySecretFlagPolicy), so the message names the ways in that work.
const userPasswordRequiredMsg = "password is required: set KEYORIX_INITIAL_PASSWORD (or KEYORIX_INITIAL_PASSWORD_FILE), enter it at the prompt, or use --setup-link or --one-time-password"

func runUserCreate(cmd *cobra.Command, _ []string) error {
	if userCreateUsername == "" {
		return usageErrorf("username is required (use --username)")
	}
	if userCreateEmail == "" {
		return usageErrorf("email is required (use --email)")
	}
	if userCreateSetupLink && userCreateOneTimePassword {
		return errors.New("use either --setup-link or --one-time-password, not both")
	}
	email, err := cliEmailAddress("email", userCreateEmail, "")
	if err != nil {
		return err
	}

	var password string
	if !userCreateSetupLink && !userCreateOneTimePassword {
		pw, err := resolveInitialPassword(cmd)
		if err != nil {
			return err
		}
		if pw == "" {
			return usageErrorf("%s", userPasswordRequiredMsg)
		}
		password = pw
	}

	display := userCreateDisplayName
	if display == "" {
		display = userCreateUsername
	}

	ctx := context.Background()
	client, err := resolvedAPIClient(ctx)
	if err != nil {
		return err
	}

	body := apiclient.CreateUserJSONRequestBody{
		Username:    userCreateUsername,
		Email:       email,
		DisplayName: display,
	}
	switch {
	case userCreateSetupLink:
		t := true
		body.DeliverSetupLink = &t
	case userCreateOneTimePassword:
		t := true
		body.GenerateOneTimePassword = &t
	default:
		body.Password = &password
	}

	resp, err := client.CreateUserWithResponse(ctx, body)
	if err != nil {
		return err
	}
	if resp.StatusCode() != 200 && resp.StatusCode() != 201 {
		if userCreateSetupLink {
			if err := userCreateSetupLinkBaseURLError(resp.StatusCode(), resp.Body); err != nil {
				return err
			}
		}
		return apiError("create user", resp.StatusCode(), resp.Body)
	}

	// The response shape varies by mode: password mode sends the user object
	// directly as `data`; setup-link/OTP modes nest it under `data.user`.
	payload, err := decodeData[struct {
		remoteUser
		User      *remoteUser `json:"user"`
		SetupLink *struct {
			Email        string `json:"email"`
			Channel      string `json:"channel"`
			Delivered    bool   `json:"delivered"`
			LinkForAdmin string `json:"link_for_admin,omitempty"`
		} `json:"setup_link"`
		OneTimePassword *struct {
			Email     string    `json:"email"`
			OTPValue  string    `json:"one_time_password"`
			ExpiresAt time.Time `json:"expires_at"`
		} `json:"one_time_password"`
	}](resp.Body)
	if err != nil {
		return err
	}

	u := payload.remoteUser
	if payload.User != nil {
		u = *payload.User
	}
	fmt.Printf("User created: id=%d username=%s email=%s\n", u.ID, cliout.SanitizeForTerminal(u.Username), cliout.SanitizeForTerminal(u.Email))

	if payload.SetupLink != nil {
		sl := payload.SetupLink
		if sl.Delivered {
			fmt.Printf("Setup link delivered to %s via %s.\n", cliout.SanitizeForTerminal(sl.Email), cliout.SanitizeForTerminal(sl.Channel))
		} else {
			fmt.Printf("Setup link (relay this to %s securely — it is single-use and expires):\n  %s\n", cliout.SanitizeForTerminal(sl.Email), cliout.SanitizeForTerminal(sl.LinkForAdmin))
		}
	}
	if payload.OneTimePassword != nil {
		otp := payload.OneTimePassword
		// Intentional one-time display to the admin who ran this command --
		// the only channel by which a freshly issued OTP can reach them. The
		// codeql[...] tag must be the single comment line directly above the
		// sink (AlertSuppression.qll requires the comment's own end line ==
		// alert line - 1; see internal/connect/vault.go for the same
		// constraint documented at its own suppression site).
		// codeql[go/clear-text-logging]
		fmt.Printf("One-time password for %s (relay securely — it must be changed on first login):\n  %s\n", cliout.SanitizeForTerminal(otp.Email), otp.OTPValue) //textsafety:raw server-minted one-time password shown once, must copy byte for byte
		if !otp.ExpiresAt.IsZero() {
			fmt.Printf("Expires: %s (UTC). After that, login with it is refused like a wrong password; send a setup link (user resend-setup-link) or re-create the user.\n",
				otp.ExpiresAt.UTC().Format(time.RFC3339))
		}
	}
	return nil
}

// userCreatePasswordAdvice is the advice half of the shared warnInsecureFlag warning for --password.
const userCreatePasswordAdvice = "set KEYORIX_INITIAL_PASSWORD (or KEYORIX_INITIAL_PASSWORD_FILE), or omit it to be prompted instead." // #nosec G101 -- advice text naming env vars, not a credential

// errInitialPasswordEmpty stops promptConfirmed before it asks to confirm an empty answer.
var errInitialPasswordEmpty = errors.New("initial password is empty")

// resolveInitialPassword returns the new user's initial password without ever requiring it
// on argv: the (insecure, warned) --password flag if set, else KEYORIX_INITIAL_PASSWORD
// or KEYORIX_INITIAL_PASSWORD_FILE, else an interactive no-echo prompt. Mirrors the old CLI's identical helper
// (internal/cli/user/create.go).
func resolveInitialPassword(cmd *cobra.Command) (string, error) {
	if userCreatePassword != "" {
		warnInsecureFlag(cmd, "password", userCreatePasswordAdvice)
		return userCreatePassword, nil
	}
	// KEYORIX_INITIAL_PASSWORD_FILE too, as the refusal of --password promises
	// (secretflags.go); both set, or an unusable file, is an error, never a prompt.
	pw, found, err := lookupSecretEnv("KEYORIX_INITIAL_PASSWORD")
	if err != nil {
		return "", err
	}
	if found {
		return pw, nil
	}
	// A typo here would set a password nobody knows for the new account: ask twice on a
	// terminal. An empty answer is not confirmed: it is left to runUserCreate, which names
	// every way out.
	pw, err = promptConfirmed("Initial password: ", "Confirm initial password: ", errInitialPasswordEmpty)
	switch {
	case errors.Is(err, errInitialPasswordEmpty):
		return "", nil
	case errors.Is(err, errPromptMismatch):
		return "", fmt.Errorf("initial password: %w", err)
	case err != nil:
		return "", fmt.Errorf("failed to read password: %w", err)
	}
	return pw, nil
}

// ── user get ─────────────────────────────────────────────────────────────────

var (
	userGetID    uint
	userGetEmail string
)

var userGetCmd = &cobra.Command{
	Use:   "get",
	Short: "Get a user by id or email",
	RunE:  runUserGet,
}

func init() {
	userGetCmd.Flags().UintVar(&userGetID, "id", 0, "User ID")
	userGetCmd.Flags().StringVar(&userGetEmail, "email", "", "User email")
}

func runUserGet(_ *cobra.Command, _ []string) error {
	if userGetID == 0 && userGetEmail == "" {
		return errors.New("specify --id or --email")
	}
	if userGetID != 0 && userGetEmail != "" {
		return errors.New("use only one of --id or --email")
	}
	ctx := context.Background()
	client, err := resolvedAPIClient(ctx)
	if err != nil {
		return err
	}

	var body []byte
	var status int
	if userGetID != 0 {
		resp, err := client.GetUserWithResponse(ctx, int(userGetID))
		if err != nil {
			return err
		}
		body, status = resp.Body, resp.StatusCode()
	} else {
		resp, err := client.GetUserByEmailWithResponse(ctx, &apiclient.GetUserByEmailParams{Email: userGetEmail})
		if err != nil {
			return err
		}
		body, status = resp.Body, resp.StatusCode()
	}
	if status != 200 {
		return apiError("get user", status, body)
	}
	u, err := decodeData[remoteUser](body)
	if err != nil {
		return err
	}
	printRemoteUser(&u)
	return nil
}

// ── user update ──────────────────────────────────────────────────────────────

var (
	userUpdateID          uint
	userUpdateUsername    string
	userUpdateEmail       string
	userUpdateDisplayName string
	userUpdateActiveStr   string
)

var userUpdateCmd = &cobra.Command{
	Use:   "update",
	Short: "Update a user",
	RunE:  runUserUpdate,
}

func init() {
	userUpdateCmd.Flags().UintVar(&userUpdateID, "id", 0, "User ID (required)")
	userUpdateCmd.Flags().StringVar(&userUpdateUsername, "username", "", "New username")
	userUpdateCmd.Flags().StringVar(&userUpdateEmail, "email", "", "New email")
	userUpdateCmd.Flags().StringVar(&userUpdateDisplayName, "display-name", "", "New display name")
	userUpdateCmd.Flags().StringVar(&userUpdateActiveStr, "active", "", "Active status: true or false")
}

func runUserUpdate(_ *cobra.Command, _ []string) error {
	if userUpdateID == 0 {
		return usageErrorf("user id is required (use --id)")
	}
	if userUpdateUsername == "" && userUpdateEmail == "" && userUpdateDisplayName == "" && userUpdateActiveStr == "" {
		return errors.New("provide at least one of --username, --email, --display-name, --active")
	}
	var active *bool
	if userUpdateActiveStr != "" {
		v, err := strconv.ParseBool(strings.ToLower(strings.TrimSpace(userUpdateActiveStr)))
		if err != nil {
			return fmt.Errorf("invalid --active value (use true or false): %w", err)
		}
		active = &v
	}
	var updateEmail *openapitypes.Email
	if userUpdateEmail != "" {
		e, err := cliEmailAddress("email", userUpdateEmail, "")
		if err != nil {
			return err
		}
		updateEmail = &e
	}

	ctx := context.Background()
	client, err := resolvedAPIClient(ctx)
	if err != nil {
		return err
	}

	body := apiclient.UpdateUserJSONRequestBody{}
	if userUpdateUsername != "" {
		body.Username = &userUpdateUsername
	}
	body.Email = updateEmail
	if userUpdateDisplayName != "" {
		body.DisplayName = &userUpdateDisplayName
	}
	if active != nil {
		body.Active = active
	}

	resp, err := client.UpdateUserWithResponse(ctx, int(userUpdateID), body)
	if err != nil {
		return err
	}
	if resp.StatusCode() != 200 {
		// Surfaces the admin-rank-ceiling refusal (403) and the last-install-
		// administrator refusal (409, server/http/handlers/users_crud.go's
		// UpdateUser) readably -- both now map to a real error body, not a bare
		// generic 500 (see this PR's server-side fix).
		return apiError("update user", resp.StatusCode(), resp.Body)
	}
	u, err := decodeData[remoteUser](resp.Body)
	if err != nil {
		return err
	}
	fmt.Printf("User updated: id=%d username=%s email=%s\n", u.ID, cliout.SanitizeForTerminal(u.Username), cliout.SanitizeForTerminal(u.Email))
	return nil
}

// ── user delete ──────────────────────────────────────────────────────────────

var (
	userDeleteID    uint
	userDeleteForce bool
)

var userDeleteCmd = &cobra.Command{
	Use:   "delete",
	Short: "Delete a user",
	RunE:  runUserDelete,
}

func init() {
	userDeleteCmd.Flags().UintVar(&userDeleteID, "id", 0, "User ID (required)")
	userDeleteCmd.Flags().BoolVar(&userDeleteForce, "force", false, "Skip the confirmation prompt")
	_ = userDeleteCmd.MarkFlagRequired("id")
	removedByFlag(userDeleteCmd)
}

func runUserDelete(_ *cobra.Command, _ []string) error {
	if userDeleteID == 0 {
		return usageErrorf("user id is required (use --id)")
	}
	ctx := context.Background()
	client, err := resolvedAPIClient(ctx)
	if err != nil {
		return err
	}
	label := remoteUserLabel(ctx, client, userDeleteID)

	if !userDeleteForce {
		if !confirmYesNo(fmt.Sprintf("Delete %s? This cannot be undone.", label)) {
			fmt.Println("❌ Deletion cancelled")
			return nil
		}
	}

	fmt.Printf("Deleting %s...\n", label)
	resp, err := client.DeleteUserWithResponse(ctx, int(userDeleteID))
	if err != nil {
		return err
	}
	if resp.StatusCode() != 204 && resp.StatusCode() != 200 {
		return apiError(fmt.Sprintf("delete %s", label), resp.StatusCode(), resp.Body)
	}
	fmt.Printf("%s deleted.\n", label)
	return nil
}

// ── user list ────────────────────────────────────────────────────────────────

var (
	userListPage     int
	userListPageSize int
)

var userListCmd = &cobra.Command{
	Use:   "list",
	Short: "List users",
	RunE:  runUserList,
}

func init() {
	userListCmd.Flags().IntVar(&userListPage, "page", 1, "Page number")
	userListCmd.Flags().IntVar(&userListPageSize, "page-size", 20, "Page size (max 100)")
}

func runUserList(_ *cobra.Command, _ []string) error {
	if err := checkOutputFormat(userListFormat); err != nil {
		return err
	}
	ctx := context.Background()
	client, err := resolvedAPIClient(ctx)
	if err != nil {
		return err
	}
	page, pageSize := userListPage, userListPageSize
	resp, err := client.ListUsersWithResponse(ctx, &apiclient.ListUsersParams{Page: &page, PageSize: &pageSize})
	if err != nil {
		return err
	}
	if resp.StatusCode() != 200 {
		return apiError("list users", resp.StatusCode(), resp.Body)
	}
	data, err := decodeData[struct {
		Users []remoteUser `json:"users"`
		Total int64        `json:"total"`
	}](resp.Body)
	if err != nil {
		return err
	}

	if userListFormat != outputTable {
		// The server pages this list, so the object carries the total next to the page.
		if data.Users == nil {
			data.Users = []remoteUser{}
		}
		return printStructured(userListFormat, struct {
			Total int64        `json:"total"`
			Users []remoteUser `json:"users"`
		}{data.Total, data.Users})
	}
	fmt.Printf("Total: %d\n", data.Total)
	fmt.Printf("%-6s %-20s %-30s %-10s\n", "ID", "USERNAME", "EMAIL", "ACTIVE")
	for _, u := range data.Users {
		fmt.Printf("%-6d %-20s %-30s %-10t\n", u.ID, cliout.SanitizeForTerminal(u.Username), cliout.SanitizeForTerminal(u.Email), u.Active)
	}
	return nil
}

// ── account-lifecycle commands: suspend / reactivate / force-password-reset ──

const descTargetUserID = "Target user ID (required)"

var (
	userSuspendID            uint
	userReactivateID         uint
	userForcePasswordResetID uint
)

var userSuspendCmd = &cobra.Command{
	Use:   "suspend",
	Short: "Suspend a user (blocks login)",
	Long:  "Suspend a user account. A suspended user is refused login entirely until reactivated.",
	RunE: func(_ *cobra.Command, _ []string) error {
		if userSuspendID == 0 {
			return usageErrorf("user id is required (use --id)")
		}
		return runAccountStateChange(userSuspendID, "suspend", "Suspending", "suspended")
	},
}

var userReactivateCmd = &cobra.Command{
	Use:   "reactivate",
	Short: "Reactivate a user (restores login)",
	Long:  "Return a suspended (or otherwise non-active) user to the active state.",
	RunE: func(_ *cobra.Command, _ []string) error {
		if userReactivateID == 0 {
			return usageErrorf("user id is required (use --id)")
		}
		return runAccountStateChange(userReactivateID, "reactivate", "Reactivating", "reactivated")
	},
}

var userForcePasswordResetCmd = &cobra.Command{
	Use:   "force-password-reset",
	Short: "Require a user to change their password at next login",
	Long: "Force a user into a restricted session until they change their password.\n" +
		"They can authenticate but every endpoint except change-password (and reading their own profile) is blocked until then.",
	RunE: func(_ *cobra.Command, _ []string) error {
		if userForcePasswordResetID == 0 {
			return usageErrorf("user id is required (use --id)")
		}
		return runAccountStateChange(userForcePasswordResetID, "require-password-reset", "Requiring a password reset for", "required to reset their password")
	},
}

var userRevokeSessionsID uint

var userRevokeSessionsCmd = &cobra.Command{
	Use:   "revoke-sessions",
	Short: "Force-logout a user (revoke all active sessions)",
	Long: "Terminate every active session of a user immediately, without changing their\n" +
		"account state — for suspected session/token theft. The user can log back in after\n" +
		"re-authenticating. To block login entirely, use 'suspend' instead.",
	RunE: func(_ *cobra.Command, _ []string) error {
		if userRevokeSessionsID == 0 {
			return usageErrorf("user id is required (use --id)")
		}
		ctx := context.Background()
		client, err := resolvedAPIClient(ctx)
		if err != nil {
			return err
		}
		label := remoteUserLabel(ctx, client, userRevokeSessionsID)
		fmt.Printf("Revoking active sessions for %s...\n", label)

		resp, err := client.RevokeUserSessionsWithResponse(ctx, int(userRevokeSessionsID))
		if err != nil {
			return err
		}
		if resp.StatusCode() != 200 {
			return apiError(fmt.Sprintf("revoke sessions for %s", label), resp.StatusCode(), resp.Body)
		}
		result, err := decodeData[struct {
			Revoked int `json:"revoked"`
		}](resp.Body)
		if err != nil {
			return err
		}
		if result.Revoked == 0 {
			fmt.Printf("0 sessions revoked for %s -- none were active.\n", label)
			return nil
		}
		fmt.Printf("Revoked %d active session(s) for %s.\n", result.Revoked, label)
		return nil
	},
}

func init() {
	userSuspendCmd.Flags().UintVar(&userSuspendID, "id", 0, descTargetUserID)
	_ = userSuspendCmd.MarkFlagRequired("id")
	removedByFlag(userSuspendCmd)

	userReactivateCmd.Flags().UintVar(&userReactivateID, "id", 0, descTargetUserID)
	_ = userReactivateCmd.MarkFlagRequired("id")
	removedByFlag(userReactivateCmd)

	userForcePasswordResetCmd.Flags().UintVar(&userForcePasswordResetID, "id", 0, descTargetUserID)
	_ = userForcePasswordResetCmd.MarkFlagRequired("id")
	removedByFlag(userForcePasswordResetCmd)

	userRevokeSessionsCmd.Flags().UintVar(&userRevokeSessionsID, "id", 0, descTargetUserID)
	_ = userRevokeSessionsCmd.MarkFlagRequired("id")
	removedByFlag(userRevokeSessionsCmd)
}

// runAccountStateChange performs the suspend/reactivate/require-password-reset transition
// against the connected server (POST /api/v1/users/{id}/<action>). The acting admin is the
// session identity behind the configured bearer token (see this file's doc comment on --by).
func runAccountStateChange(userID uint, action, verbing, pastTense string) error {
	ctx := context.Background()
	client, err := resolvedAPIClient(ctx)
	if err != nil {
		return err
	}
	label := remoteUserLabel(ctx, client, userID)
	fmt.Printf("%s %s...\n", verbing, label)

	var resp interface {
		StatusCode() int
	}
	var body []byte
	switch action {
	case "suspend":
		r, err := client.SuspendUserWithResponse(ctx, int(userID))
		if err != nil {
			return err
		}
		resp, body = r, r.Body
	case "reactivate":
		r, err := client.ReactivateUserWithResponse(ctx, int(userID))
		if err != nil {
			return err
		}
		resp, body = r, r.Body
	case "require-password-reset":
		r, err := client.RequirePasswordResetWithResponse(ctx, int(userID))
		if err != nil {
			return err
		}
		resp, body = r, r.Body
	default:
		return fmt.Errorf("unknown account-state action %q", action)
	}
	if resp.StatusCode() != 200 {
		return apiError(fmt.Sprintf("change account state for %s", label), resp.StatusCode(), body)
	}
	fmt.Printf("%s has been %s.\n", label, pastTense)
	return nil
}

// userCreateSetupLinkBaseURLError turns the server's bare 400 for a default install (no
// credential_delivery.base_url, core.ErrSetupBaseURLRequired) into the explanation and next
// step `invite send` prints for the same condition. The server checks it before creating the
// account, so nothing was created and the same command can simply be run again. Returns nil
// for any other failure, which keeps the generic apiError text.
func userCreateSetupLinkBaseURLError(status int, body []byte) error {
	if status != http.StatusBadRequest {
		return nil
	}
	var eb apiErrorBody
	if err := json.Unmarshal(body, &eb); err != nil || !strings.Contains(eb.Message, "credential_delivery.base_url") {
		return nil
	}
	return apiErrorWithHint("create user", status, body, "\n"+setupBaseURLMissingLead+
		"\nNo account was created. Next step: set it, restart the server, then run this command again"+
		" (see docs/CONFIGURATION.md#credential_delivery);"+
		" or create the account without a link: keyorix user create --one-time-password.")
}

// ── user resend-setup-link ──────────────────────────────────────────────────

var userResendSetupLinkID uint

var userResendSetupLinkCmd = &cobra.Command{
	Use:   "resend-setup-link",
	Short: "Reissue and redeliver a user's setup link",
	Long: "Reissue an account's setup link, invalidating any prior link, and deliver it\n" +
		"again. In out-of-band mode the link is printed for you to relay. Resends are\n" +
		"rate-limited.",
	RunE: func(_ *cobra.Command, _ []string) error {
		if userResendSetupLinkID == 0 {
			return usageErrorf("user id is required (use --id)")
		}
		ctx := context.Background()
		client, err := resolvedAPIClient(ctx)
		if err != nil {
			return err
		}
		label := remoteUserLabel(ctx, client, userResendSetupLinkID)
		fmt.Printf("Reissuing setup link for %s...\n", label)

		resp, err := client.ResendSetupLinkWithResponse(ctx, int(userResendSetupLinkID))
		if err != nil {
			return err
		}
		if resp.StatusCode() != 200 {
			return apiError(fmt.Sprintf("resend setup link for %s", label), resp.StatusCode(), resp.Body)
		}
		prov, err := decodeData[struct {
			Email        string `json:"email"`
			Channel      string `json:"channel"`
			Delivered    bool   `json:"delivered"`
			LinkForAdmin string `json:"link_for_admin,omitempty"`
		}](resp.Body)
		if err != nil {
			return err
		}
		fmt.Printf("Setup link reissued for %s.\n", label)
		if prov.Delivered {
			fmt.Printf("Setup link delivered to %s via %s.\n", cliout.SanitizeForTerminal(prov.Email), cliout.SanitizeForTerminal(prov.Channel))
		} else {
			fmt.Printf("Setup link (relay this to %s securely — it is single-use and expires):\n  %s\n", cliout.SanitizeForTerminal(prov.Email), cliout.SanitizeForTerminal(prov.LinkForAdmin))
		}
		return nil
	},
}

func init() {
	userResendSetupLinkCmd.Flags().UintVar(&userResendSetupLinkID, "id", 0, "Target user ID (required)")
	_ = userResendSetupLinkCmd.MarkFlagRequired("id")
	removedByFlag(userResendSetupLinkCmd)
}

// ── user reissue-one-time-password ───────────────────────────────────────────

var userReissueOneTimePasswordCmd = &cobra.Command{
	Use:   "reissue-one-time-password <user>",
	Short: "Issue a new one-time password for an existing user",
	Long: "Issue a new server-generated one-time password for an existing user, for when\n" +
		"the first one expired (see user create --one-time-password) or was lost.\n" +
		"<user> is a numeric user ID or an email address.\n\n" +
		"The password is printed once for you to relay out of band; it is never shown\n" +
		"again. It expires after security.one_time_password_ttl (default 72h). The\n" +
		"account is restricted to changing its password at the next login (and to MFA\n" +
		"enrolment where the deployment requires MFA), and all of the user's existing\n" +
		"sessions end. Needs the same permission as creating a user (users.write).\n\n" +
		"Refused for your own account (use `keyorix-server admin recover-admin`), for\n" +
		"users managed by an external identity provider (SSO), and for suspended users.",
	Args: cobra.ExactArgs(1),
	RunE: runUserReissueOneTimePassword,
}

// resolveUserArg turns the <user> argument (a numeric user ID or an email address)
// into a user ID, resolving an email through GET /api/v1/users/by-email.
func resolveUserArg(ctx context.Context, client *apiclient.ClientWithResponses, arg string) (uint, error) {
	if id, err := strconv.ParseUint(arg, 10, 32); err == nil && id > 0 {
		return uint(id), nil
	}
	if strings.Contains(arg, "@") {
		resp, err := client.GetUserByEmailWithResponse(ctx, &apiclient.GetUserByEmailParams{Email: arg})
		if err != nil {
			return 0, err
		}
		if resp.StatusCode() != 200 {
			return 0, apiError("look up user by email", resp.StatusCode(), resp.Body)
		}
		u, err := decodeData[remoteUser](resp.Body)
		if err != nil {
			return 0, err
		}
		if u.ID == 0 {
			return 0, fmt.Errorf("no user with email %q", arg)
		}
		return u.ID, nil
	}
	return 0, fmt.Errorf("<user> must be a numeric user ID or an email address, got %q", arg)
}

func runUserReissueOneTimePassword(_ *cobra.Command, args []string) error {
	ctx := context.Background()
	client, err := resolvedAPIClient(ctx)
	if err != nil {
		return err
	}
	id, err := resolveUserArg(ctx, client, args[0])
	if err != nil {
		return err
	}
	label := remoteUserLabel(ctx, client, id)
	fmt.Printf("Reissuing one-time password for %s...\n", label)

	resp, err := client.ReissueOneTimePasswordWithResponse(ctx, int(id))
	if err != nil {
		return err
	}
	if resp.StatusCode() != 200 {
		return apiError(fmt.Sprintf("reissue one-time password for %s", label), resp.StatusCode(), resp.Body)
	}
	payload, err := decodeData[struct {
		OneTimePassword struct {
			Email     string    `json:"email"`
			OTPValue  string    `json:"one_time_password"`
			ExpiresAt time.Time `json:"expires_at"`
		} `json:"one_time_password"`
	}](resp.Body)
	if err != nil {
		return err
	}
	otp := payload.OneTimePassword
	if otp.OTPValue == "" {
		return errors.New("the server accepted the reissue but returned no password; reissue again")
	}
	// Intentional one-time display to the admin who ran this command -- the only
	// channel by which a freshly issued OTP can reach them (same as user create).
	// codeql[go/clear-text-logging]
	fmt.Printf("One-time password for %s (relay securely — it is shown only once and must be changed on first login; the user's existing sessions have ended):\n  %s\n", cliout.SanitizeForTerminal(otp.Email), otp.OTPValue) //textsafety:raw server-minted one-time password shown once, must copy byte for byte
	if !otp.ExpiresAt.IsZero() {
		fmt.Printf("Expires: %s (UTC). After that, login with it is refused like a wrong password; reissue another with `keyorix user reissue-one-time-password`.\n",
			otp.ExpiresAt.UTC().Format(time.RFC3339))
	}
	return nil
}

// ── user suspend-inactive ────────────────────────────────────────────────────

var (
	userSuspendInactiveDays   int
	userSuspendInactiveDryRun bool
)

var userSuspendInactiveCmd = &cobra.Command{
	Use:   "suspend-inactive",
	Short: "Suspend users who have been inactive beyond a threshold",
	Long: `Suspend all non-admin users whose last login (or account creation, if they
have never logged in) is older than --days days. Triggers the server-side job via
POST /api/v1/admin/jobs/suspend-inactive-users (requires system.write).

With --dry-run the command evaluates all users against the threshold but makes
no changes — it prints what would be suspended.`,
	SilenceUsage: true,
	RunE:         runUserSuspendInactive,
}

func init() {
	userSuspendInactiveCmd.Flags().IntVar(&userSuspendInactiveDays, "days", 0, "Inactivity threshold in days (required, must be > 0)")
	userSuspendInactiveCmd.Flags().BoolVar(&userSuspendInactiveDryRun, "dry-run", false, "Preview which users would be suspended without making changes")
	_ = userSuspendInactiveCmd.MarkFlagRequired("days")
}

func runUserSuspendInactive(_ *cobra.Command, _ []string) error {
	if userSuspendInactiveDays <= 0 {
		return fmt.Errorf("--days must be greater than 0")
	}
	ctx := context.Background()
	client, err := resolvedAPIClient(ctx)
	if err != nil {
		return err
	}
	body := apiclient.SuspendInactiveUsersJSONRequestBody{
		InactiveDays: userSuspendInactiveDays,
		DryRun:       &userSuspendInactiveDryRun,
	}
	resp, err := client.SuspendInactiveUsersWithResponse(ctx, body)
	if err != nil {
		return err
	}
	if resp.StatusCode() != 200 {
		return apiError("suspend inactive users", resp.StatusCode(), resp.Body)
	}
	result, err := decodeData[struct {
		Suspended []uint `json:"suspended"`
		Skipped   int    `json:"skipped"`
		Total     int    `json:"total"`
	}](resp.Body)
	if err != nil {
		return err
	}

	prefix := ""
	if userSuspendInactiveDryRun {
		prefix = "[dry-run] "
	}
	fmt.Printf("%sInactive users examined: %d\n", prefix, result.Total)
	fmt.Printf("%sSkipped (already suspended or admin): %d\n", prefix, result.Skipped)
	if userSuspendInactiveDryRun {
		fmt.Printf("%sWould suspend: %d\n", prefix, len(result.Suspended))
	} else {
		fmt.Printf("%sSuspended: %d\n", prefix, len(result.Suspended))
	}
	if len(result.Suspended) > 0 {
		ids := make([]string, len(result.Suspended))
		for i, id := range result.Suspended {
			ids[i] = fmt.Sprintf("%d", id)
		}
		action := "Suspended"
		if userSuspendInactiveDryRun {
			action = "Would suspend"
		}
		fmt.Printf("%s%s user IDs: %s\n", prefix, action, strings.Join(ids, ", "))
	}
	return nil
}
