// project_membership.go — keyorix project membership list / advance: the
// onboarding state machine of a project membership (ADR-022), over
// GET /projects/{id}/memberships and PUT /projects/{id}/memberships/{membershipId}.
//
// Under membership.validation_mode: allowlist an accepted invitee stays `invited`
// with no project role until a project admin advances the membership
// invited -> identity_verified -> provisioned -> active. The web UI did this; these
// commands let a script do it. The server owns the state machine: the CLI sends one
// action per request and never decides whether a transition is legal.
package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"time"

	"github.com/spf13/cobra"

	"github.com/keyorixhq/keyorix/cli/internal/apiclient"
	"github.com/keyorixhq/keyorix/cli/internal/cliout"
)

// Membership states and the action that leaves each one (ADR-022). The server's
// `revoke` action is deliberately not offered here.
const (
	membershipInvited          = "invited"
	membershipIdentityVerified = "identity_verified"
	membershipProvisioned      = "provisioned"
	membershipActive           = "active"
	membershipRevoked          = "revoked"
)

// membershipPath is the ordered chain of states a membership walks to become active.
var membershipPath = []string{membershipInvited, membershipIdentityVerified, membershipProvisioned, membershipActive}

// membershipActionForState is the action that moves a membership out of the given state.
var membershipActionForState = map[string]string{
	membershipInvited:          "verify",
	membershipIdentityVerified: "provision",
	membershipProvisioned:      "activate",
}

// membershipActionTarget is the state each action leads to.
var membershipActionTarget = map[string]string{
	"verify":    membershipIdentityVerified,
	"provision": membershipProvisioned,
	"activate":  membershipActive,
}

// projectMembership is one row of GET /projects/{id}/memberships. The server
// serialises its model without json tags, so the keys are Go field names.
type projectMembership struct {
	ID          uint       `json:"ID"`
	ProjectID   uint       `json:"ProjectID"`
	UserID      uint       `json:"UserID"`
	Role        string     `json:"Role"`
	State       string     `json:"State"`
	InvitedBy   uint       `json:"InvitedBy,omitempty"`
	InvitedAt   *time.Time `json:"InvitedAt,omitempty"`
	ActivatedAt *time.Time `json:"ActivatedAt,omitempty"`
	RevokedAt   *time.Time `json:"RevokedAt,omitempty"`
	// MembershipState repeats State and UserEmail is the member's email; both are
	// additive snake_case fields (MEMBERSHIP-API-FIELDS-1). UserEmail is omitted by the
	// server without users.read at the project's scope and for a user with no live
	// account; an older server sends neither.
	MembershipState string `json:"membership_state,omitempty"`
	UserEmail       string `json:"user_email,omitempty"`
}

// UnmarshalJSON reads membership_state into State when the server sends it, so every
// reader of State (filter, table, advance) works from the field the server names for it
// and still works against a server that sends only State.
func (m *projectMembership) UnmarshalJSON(b []byte) error {
	type plain projectMembership
	var p plain
	if err := json.Unmarshal(b, &p); err != nil {
		return err
	}
	if p.MembershipState != "" {
		p.State = p.MembershipState
	}
	*m = projectMembership(p)
	return nil
}

var projectMembershipCmd = &cobra.Command{
	Use:   "membership",
	Short: "List and advance project memberships (onboarding)",
	Long: `Inspect and advance the onboarding of project members.

A membership walks invited -> identity_verified -> provisioned -> active; the
project role is granted when it becomes active. With membership.validation_mode:
allowlist an invitee who has accepted stays "invited" until a project admin
advances it. Needs roles.assign on the project (project_admin has it).`,
}

func init() {
	projectCmd.AddCommand(projectMembershipCmd)
}

// ── list ────────────────────────────────────────────────────────────────────────

var (
	projectMembershipListState  string
	projectMembershipListStale  bool
	projectMembershipListFormat string
)

var projectMembershipListCmd = &cobra.Command{
	Use:   "list <project>",
	Short: "List a project's memberships",
	Long: `List a project's memberships: membership id, user id, state, role.

<project> is a project name or numeric ID. --state keeps one state (invited,
identity_verified, provisioned, active, revoked). --stale keeps only memberships
that have been invited for more than 7 days without being activated (the server's
stale-invite view).`,
	Example: `  keyorix project membership list payments
  keyorix project membership list payments --state invited -o json`,
	Args:         cobra.ExactArgs(1),
	SilenceUsage: true,
	RunE:         runProjectMembershipList,
}

func init() {
	projectMembershipListCmd.Flags().StringVar(&projectMembershipListState, "state", "", "Only memberships in this state: invited, identity_verified, provisioned, active or revoked")
	projectMembershipListCmd.Flags().BoolVar(&projectMembershipListStale, "stale", false, "Only memberships invited more than 7 days ago and not yet activated")
	addOutputFlag(projectMembershipListCmd, &projectMembershipListFormat)
	projectMembershipCmd.AddCommand(projectMembershipListCmd)
}

func validMembershipState(s string) bool {
	switch s {
	case membershipInvited, membershipIdentityVerified, membershipProvisioned, membershipActive, membershipRevoked:
		return true
	}
	return false
}

func runProjectMembershipList(_ *cobra.Command, args []string) error {
	if err := checkOutputFormat(projectMembershipListFormat); err != nil {
		return err
	}
	if projectMembershipListState != "" && !validMembershipState(projectMembershipListState) {
		return usageErrorf("--state must be one of invited, identity_verified, provisioned, active, revoked (got %q)", projectMembershipListState)
	}
	ctx := context.Background()
	client, err := resolvedAPIClient(ctx)
	if err != nil {
		return err
	}
	project, err := resolveProjectItem(ctx, client, args[0])
	if err != nil {
		return err
	}
	ms, err := fetchProjectMemberships(ctx, client, int(project.ID), projectMembershipListStale)
	if err != nil {
		return err
	}
	if projectMembershipListState != "" {
		kept := ms[:0]
		for _, m := range ms {
			if m.State == projectMembershipListState {
				kept = append(kept, m)
			}
		}
		ms = kept
	}
	return emitList(projectMembershipListFormat, ms, func() error {
		printProjectMemberships(project.Name, ms)
		return nil
	})
}

func printProjectMemberships(project string, ms []projectMembership) {
	if len(ms) == 0 {
		fmt.Printf("No memberships found in project %q.\n", cliout.SanitizeForTerminal(project))
		return
	}
	fmt.Printf("%-6s %-8s %-30s %-18s %s\n", "ID", "USER", "EMAIL", "STATE", "ROLE")
	for _, m := range ms {
		// No email (older server, no users.read, deleted user) is a dash: the USER id
		// column still names the member, and an empty cell would shift the columns.
		email := "-"
		if m.UserEmail != "" {
			email = cliout.SanitizeForTerminal(m.UserEmail)
		}
		fmt.Printf("%-6d %-8d %-30s %-18s %s\n", m.ID, m.UserID, email, cliout.SanitizeForTerminal(m.State), cliout.SanitizeForTerminal(m.Role))
	}
}

// ── advance ─────────────────────────────────────────────────────────────────────

var (
	projectMembershipAdvanceTo      string
	projectMembershipAdvanceUser    string
	projectMembershipAdvanceThrough bool
	projectMembershipAdvanceFormat  string
)

var projectMembershipAdvanceCmd = &cobra.Command{
	Use:   "advance <project> [membership-id]",
	Short: "Advance a membership to its next onboarding state",
	Long: `Advance a project membership: verify (invited -> identity_verified), provision
(-> provisioned) or activate (-> active, which grants the project role).

Name the membership by its id (the positional argument, see "project membership
list") or by --user (an email address or user id). --to names the action; by
default exactly one transition is made, and the server refuses a skipped step
(for example activate on an "invited" membership). With --through, --to activate
also performs the earlier steps that are still missing, one request each.`,
	Example: `  keyorix project membership advance payments 7 --to verify
  keyorix project membership advance payments --user bob@example.com --to activate --through`,
	Args:         cobra.RangeArgs(1, 2),
	SilenceUsage: true,
	RunE:         runProjectMembershipAdvance,
}

func init() {
	f := projectMembershipAdvanceCmd.Flags()
	f.StringVar(&projectMembershipAdvanceTo, "to", "", "Action to perform: verify, provision or activate (required)")
	f.StringVar(&projectMembershipAdvanceUser, "user", "", "Select the membership by user email or id instead of a membership id")
	f.BoolVar(&projectMembershipAdvanceThrough, "through", false, "Also run the earlier steps that are still missing, up to --to")
	addOutputFlag(projectMembershipAdvanceCmd, &projectMembershipAdvanceFormat)
	projectMembershipCmd.AddCommand(projectMembershipAdvanceCmd)
}

func runProjectMembershipAdvance(_ *cobra.Command, args []string) error {
	if err := checkOutputFormat(projectMembershipAdvanceFormat); err != nil {
		return err
	}
	to := projectMembershipAdvanceTo
	if _, ok := membershipActionTarget[to]; !ok {
		return usageErrorf("--to is required and must be verify, provision or activate (got %q)", to)
	}
	if projectMembershipAdvanceThrough && to != "activate" {
		return usageErrorf("--through only applies to --to activate")
	}
	if (len(args) == 2) == (projectMembershipAdvanceUser != "") {
		return usageErrorf("name the membership by id (second argument) or by --user, not both and not neither")
	}
	var membershipID uint
	if len(args) == 2 {
		n, err := strconv.ParseUint(args[1], 10, 32)
		if err != nil || n == 0 {
			return usageErrorf("membership id must be a positive number (got %q); see `keyorix project membership list`", args[1])
		}
		membershipID = uint(n)
	}

	ctx := context.Background()
	client, err := resolvedAPIClient(ctx)
	if err != nil {
		return err
	}
	project, err := resolveProjectItem(ctx, client, args[0])
	if err != nil {
		return err
	}
	projectID := int(project.ID)

	// The current state is needed to find a membership by user, and to walk --through.
	// A plain advance by id makes no lookup: it sends the one PUT and lets the server judge.
	var current *projectMembership
	if projectMembershipAdvanceUser != "" || projectMembershipAdvanceThrough {
		userID := uint(0)
		if projectMembershipAdvanceUser != "" {
			id, err := resolveUserArg(ctx, client, projectMembershipAdvanceUser)
			if err != nil {
				return err
			}
			userID = id
		}
		ms, err := fetchProjectMemberships(ctx, client, projectID, false)
		if err != nil {
			return err
		}
		current = pickMembership(ms, membershipID, userID)
		if current == nil {
			if userID != 0 {
				return fmt.Errorf("user %s has no open membership in project %q: invite them first (`keyorix invite send`) or check `keyorix project membership list %s`",
					cliout.SanitizeForTerminal(projectMembershipAdvanceUser), cliout.SanitizeForTerminal(project.Name), args[0])
			}
			return fmt.Errorf("membership %d not found in project %q: see `keyorix project membership list %s`", membershipID, cliout.SanitizeForTerminal(project.Name), args[0])
		}
		membershipID = current.ID
	}

	actions := []string{to}
	if projectMembershipAdvanceThrough {
		var err error
		if actions, err = membershipActionsThrough(current.State); err != nil {
			return err
		}
	}

	var last *projectMembership
	for _, action := range actions {
		m, err := putMembershipAction(ctx, client, projectID, membershipID, action)
		if err != nil {
			if last != nil {
				return fmt.Errorf("%w\n(membership %d had already reached %s)", err, membershipID, last.State)
			}
			return err
		}
		if projectMembershipAdvanceFormat == outputTable {
			fmt.Printf("Membership %d (user %d, project %q): %s\n", m.ID, m.UserID, cliout.SanitizeForTerminal(project.Name), cliout.SanitizeForTerminal(describeMembershipStep(action, m)))
		}
		last = m
	}
	if projectMembershipAdvanceFormat != outputTable {
		return printStructured(projectMembershipAdvanceFormat, last)
	}
	return nil
}

// describeMembershipStep is the one-line result of a transition.
func describeMembershipStep(action string, m *projectMembership) string {
	s := fmt.Sprintf("%s -> now %s", action, cliout.SanitizeForTerminal(m.State))
	if m.State == membershipActive {
		s += fmt.Sprintf(" (role %s granted)", cliout.SanitizeForTerminal(m.Role))
	} else if next, ok := membershipActionForState[m.State]; ok {
		s += fmt.Sprintf("; next: --to %s", next)
	}
	return s
}

// pickMembership finds the membership to advance: by id, or the user's one
// non-revoked membership (the server allows at most one per project and user).
func pickMembership(ms []projectMembership, id, userID uint) *projectMembership {
	for i := range ms {
		m := &ms[i]
		if id != 0 && m.ID == id {
			return m
		}
		if id == 0 && userID != 0 && m.UserID == userID && m.State != membershipRevoked {
			return m
		}
	}
	return nil
}

// membershipActionsThrough lists the actions that take a membership from state to active.
func membershipActionsThrough(state string) ([]string, error) {
	from := -1
	for i, s := range membershipPath {
		if s == state {
			from = i
		}
	}
	if from < 0 {
		return nil, fmt.Errorf("membership is %s and cannot be advanced to active; only invited, identity_verified and provisioned memberships can", cliout.SanitizeForTerminal(state))
	}
	var actions []string
	for _, s := range membershipPath[from:] {
		if a, ok := membershipActionForState[s]; ok {
			actions = append(actions, a)
		}
	}
	if len(actions) == 0 {
		return nil, fmt.Errorf("membership is already %s; nothing to do", cliout.SanitizeForTerminal(state))
	}
	return actions, nil
}

// ── transport ───────────────────────────────────────────────────────────────────

// membershipRequest sends one request to the membership routes. The generated client
// has no membership operations (the routes are not in the OpenAPI client), so this
// reuses its server URL, HTTP client and auth editors: the same hardened TLS, CA pin
// and API-version signalling every other command gets.
func membershipRequest(ctx context.Context, client *apiclient.ClientWithResponses, method, path string, body any) (int, []byte, error) {
	c, ok := client.ClientInterface.(*apiclient.Client)
	if !ok {
		return 0, nil, fmt.Errorf("internal error: unexpected API client type %T", client.ClientInterface)
	}
	var raw []byte
	if body != nil {
		var err error
		if raw, err = json.Marshal(body); err != nil {
			return 0, nil, err
		}
	}
	return c.DoRaw(ctx, method, path, raw)
}

func fetchProjectMemberships(ctx context.Context, client *apiclient.ClientWithResponses, projectID int, stale bool) ([]projectMembership, error) {
	path := fmt.Sprintf("/api/v1/projects/%d/memberships", projectID)
	if stale {
		path += "?stale=true"
	}
	status, body, err := membershipRequest(ctx, client, http.MethodGet, path, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to list memberships: %w", err)
	}
	if status != http.StatusOK {
		return nil, httpStatusError("failed to list memberships", status, body)
	}
	data, err := decodeData[struct {
		Memberships []projectMembership `json:"memberships"`
	}](body)
	if err != nil {
		return nil, err
	}
	return data.Memberships, nil
}

// cannotTransitionRe picks the current state out of the server's 409 text
// "cannot transition membership from <state> to <state>".
var cannotTransitionRe = regexp.MustCompile(`cannot transition membership from (\w+) to (\w+)`)

func putMembershipAction(ctx context.Context, client *apiclient.ClientWithResponses, projectID int, membershipID uint, action string) (*projectMembership, error) {
	path := fmt.Sprintf("/api/v1/projects/%d/memberships/%d", projectID, membershipID)
	status, body, err := membershipRequest(ctx, client, http.MethodPut, path, map[string]string{"action": action})
	if err != nil {
		return nil, fmt.Errorf("failed to %s membership %d: %w", action, membershipID, err)
	}
	if status != http.StatusOK {
		what := fmt.Sprintf("%s membership %d", action, membershipID) // apiError appends " failed: ..."
		if status == http.StatusConflict {
			if hint := membershipConflictHint(body, action); hint != "" {
				return nil, apiErrorWithHint(what, status, body, hint)
			}
		}
		return nil, apiError(what, status, body)
	}
	data, err := decodeData[struct {
		Membership projectMembership `json:"membership"`
	}](body)
	if err != nil {
		return nil, err
	}
	return &data.Membership, nil
}

// membershipConflictHint turns the server's 409 for a skipped or repeated step into
// the next valid action, from the current state the server names in its message.
func membershipConflictHint(body []byte, attempted string) string {
	var eb apiErrorBody
	if json.Unmarshal(body, &eb) != nil {
		return ""
	}
	m := cannotTransitionRe.FindStringSubmatch(eb.Message)
	if m == nil {
		return ""
	}
	state := m[1]
	if next, ok := membershipActionForState[state]; ok {
		hint := fmt.Sprintf(" Next step: the membership is %s, so the next valid action is `--to %s`", state, next)
		if attempted == "activate" {
			hint += ", or pass --through to run the missing steps in one command"
		}
		return hint + "."
	}
	if state == membershipActive {
		return " Next step: the membership is already active; nothing to do."
	}
	if state == membershipRevoked {
		return " Next step: the membership is revoked; invite the user again (`keyorix invite send`)."
	}
	return ""
}
