// secret_listing_query.go — ListSecretsWithSharingInfo and helpers.
//
// For sharing status and UI indicators see secret_listing_sharing.go.
package core

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log"
	"maps"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// ListSecretsInScope lists every secret in the filter's project/environment
// scope, with no per-user ownership or sharing resolution. It backs machine
// principals (ADR-030), which have no user identity and whose authorization to
// the scope is already enforced by the route's scoped-permission gate. The
// response shape matches ListSecretsWithSharingInfo so the handler is uniform;
// the sharing fields are owner-agnostic (a machine does not "own" or have
// secrets "shared with" it).
func (c *KeyorixCore) ListSecretsInScope(ctx context.Context, filter *models.SecretListFilter) (*models.SecretListResponse, error) {
	if filter == nil {
		filter = &models.SecretListFilter{}
	}
	rows, clamped, err := c.listSecretsInScopeRows(ctx, filter)
	if err != nil {
		return nil, err
	}
	// No sharing metadata on this path, so the sharing-dependent filters cannot be
	// evaluated and are deliberately not applied here -- see
	// secretPassesSharingFilters. The one external caller is the machine-identity
	// branch (secrets_list.go), where ownership and shares do not apply to the
	// principal at all; ListSecretsInScopeWithSharingInfo is the path that has the
	// metadata and does apply them.
	resp := c.pageScopedSecrets(ctx, rows, filter, clamped)
	d := machineNamesListedDetail{Action: machineNamesListedSecrets, NamesReturned: len(resp.Secrets), Truncated: resp.Truncated}
	if filter.ProjectID != nil {
		d.ProjectID = *filter.ProjectID
	}
	if filter.EnvironmentID != nil {
		d.EnvironmentID = *filter.EnvironmentID
	}
	c.auditMachineNameListing(ctx, d) // D-C: one row per machine listing call
	return resp, nil
}

// listSecretsInScopeRows is the shared, UNPAGINATED body of ListSecretsInScope and
// ListSecretsInScopeWithSharingInfo: the storage fetch plus every filter that can
// be decided from the secret row alone.
//
// Split out so the sharing-info variant can attach its metadata and apply the
// sharing-dependent filters BEFORE pagination. Doing it after would reproduce
// #251 one layer up -- Total and TotalPages would describe the pre-filter set
// while Secrets carried the post-filter one, which is exactly what this file's
// own convertToStorageFilter comment exists to prevent.
//
// clamped reports that the storage bound (secretListingMaxRows) cut the row set
// short, so the eventual Total is a floor rather than a count.
func (c *KeyorixCore) listSecretsInScopeRows(ctx context.Context, filter *models.SecretListFilter) (rows []*models.SecretWithSharingInfo, clamped bool, err error) {
	storageFilter := c.convertToStorageFilter(filter)
	// storageTotal is the PRE-LIMIT COUNT(*) from the storage layer, and it is the
	// only place the secretListingMaxRows clamp is observable. It used to be
	// discarded into `_`, and that single character was what made every truncation
	// signal in this package inert: Total is derived from the length of the
	// ALREADY-CLAMPED set, so len(resp.Secrets) == resp.Total always held and
	// nothing downstream could ever detect a short count. A scope holding more than
	// secretListingMaxRows secrets returned exactly that many with Truncated=false
	// -- a confidently-wrong floor presented as a count, which is the defect class
	// #2780 exists to remove. Found by the coordinator's review of #2874 (F1).
	secrets, storageTotal, err := c.storage.ListSecrets(ctx, storageFilter)
	if err != nil {
		return nil, false, fmt.Errorf("%s: %w", i18n.T("ErrorRetrievalFailed", nil), err)
	}
	// Compared against the ROW COUNT, not against the post-filter total: the
	// in-memory filters below legitimately shrink the set further, so a smaller
	// total is normal and is not truncation. Only the storage clamp is, and it
	// shows up as storage having more matching rows than it handed back.
	clamped = storageTotal > int64(len(secrets))

	all := make([]*models.SecretWithSharingInfo, 0, len(secrets))
	for _, secret := range secrets {
		all = append(all, &models.SecretWithSharingInfo{SecretNode: secret})
	}
	return c.applySecretFilters(ctx, all, filter), clamped, nil
}

// pageScopedSecrets sorts, pages and annotates a scoped listing result. Shared by
// both scoped list entry points so the truncation signal cannot be set on one and
// forgotten on the other.
func (c *KeyorixCore) pageScopedSecrets(ctx context.Context, all []*models.SecretWithSharingInfo, filter *models.SecretListFilter, clamped bool) *models.SecretListResponse {
	_ = ctx
	c.sortSecrets(all, filter.SortBy, filter.SortOrder)

	total := int64(len(all))
	page := max(filter.Page, 1)
	pageSize := filter.PageSize
	if pageSize < 1 {
		pageSize = 20
	}
	start := (page - 1) * pageSize
	end := start + pageSize
	totalInt := int(total)
	if start > totalInt {
		start = totalInt
	}
	if end > totalInt {
		end = totalInt
	}
	totalPages := (totalInt + pageSize - 1) / pageSize
	if totalPages == 0 {
		totalPages = 1
	}
	resp := &models.SecretListResponse{
		Secrets:    all[start:end],
		Total:      total,
		Page:       page,
		PageSize:   pageSize,
		TotalPages: totalPages,
	}
	// Set HERE rather than in each caller, so every path through a scoped listing
	// is covered by construction: ListReadableSecrets' tier 1 (global reader, no
	// scope filter), its tier 2 union (per scope), and the machine branch all land
	// on this one function. Tier 1 previously had no truncation check at all.
	if clamped {
		resp.Truncated = true
		resp.TruncatedReason = fmt.Sprintf(
			"the secret listing is bounded at %d rows per query and this scope matches more; "+
				"the total shown is a floor, not a count", c.listingMaxRows())
	}
	return resp
}

// ListSecretsInScopeWithSharingInfo lists every secret in the filter's
// project/environment scope — like ListSecretsInScope — but additionally
// attaches per-secret sharing metadata (ownership / share / ACL status) for
// userID where applicable.
//
// Use this instead of ListSecretsWithSharingInfo when userID holds a
// role-based secrets.read grant covering the requested scope: unlike
// ListSecretsWithSharingInfo (which only ever surfaces secrets the user
// personally owns or holds a per-secret ACL/share grant for), this surfaces
// every secret the ROLE itself grants visibility to. Without it, a
// project-scoped viewer role could GET any individual secret in their
// project (RequireScopedPermission's middleware honors the role) but never
// discover it via listing, since the list path checked ownership/ACL/shares
// only and ignored the role entirely.
func (c *KeyorixCore) ListSecretsInScopeWithSharingInfo(ctx context.Context, userID uint, filter *models.SecretListFilter) (*models.SecretListResponse, error) {
	if filter == nil {
		filter = &models.SecretListFilter{}
	}
	// Rows, not a paged response: the sharing metadata is attached and the
	// sharing-dependent filters applied BEFORE pagination below. This used to call
	// ListSecretsInScope, i.e. it paged first and never applied those filters at
	// all -- see secretPassesSharingFilters for what that cost.
	rows, clamped, err := c.listSecretsInScopeRows(ctx, filter)
	if err != nil {
		return nil, err
	}
	// PAT-GUARD-1: every caller authorizes the filter's scope before calling this,
	// so for them this is a no-op. It is here so the function cannot return a row
	// outside a PAT restriction if a future caller forgets to.
	rows = filterSecretsByPATRestriction(ctx, rows)
	if len(rows) == 0 {
		return c.pageScopedSecrets(ctx, rows, filter, clamped), nil
	}

	// Sharing-info lookup, built from the same three sources
	// ListSecretsWithSharingInfo merges. These
	// are raw, UNPAGINATED calls used only to attach metadata onto the
	// already-paginated base set above — never to replace it or its
	// pagination, which reflects the full role-visible scope, not just the
	// owned/ACL/shared subset.
	// The owned rows only decorate here and are never added to the listing, so a share
	// elevation among them is not audited as a list read (auditElevations=false).
	owned, _, err := c.getOwnedSecretsWithSharingInfo(ctx, userID, filter, false)
	if err != nil {
		return nil, err
	}
	// The caller's own shares are looked up for a project-scoped listing too. Here they
	// only DECORATE rows the role already makes visible (the byID join below never adds a
	// row), so the "shared secrets are excluded when filtering by project" rule that
	// ListSecretsWithSharingInfo applies to the rows it adds does not apply. Without them
	// a recipient of a write share on a secret in their own project got no user_permission,
	// and the UI could not offer the Edit / Rotate the share elevates them to.
	shared, err := c.sharedSecretDecorations(ctx, userID)
	if err != nil {
		return nil, err
	}
	// A truncated folder expansion only means some decorations are missing: the rows
	// themselves come from the role-visible scope above, whose own bound is clamped.
	aclGranted, _, err := c.getACLGrantedSecretsWithSharingInfo(ctx, userID, filter)
	if err != nil {
		return nil, err
	}

	// Precedence matches ListSecretsWithSharingInfo's own merge order
	// (owned, then shared, then ACL-granted) so a secret that is e.g. both
	// owned and ACL-granted reports as owned, not ACL-granted.
	byID := make(map[uint]*models.SecretWithSharingInfo, len(owned)+len(shared)+len(aclGranted))
	for _, s := range aclGranted {
		byID[s.ID] = s
	}
	for _, s := range shared {
		byID[s.ID] = s
	}
	for _, s := range owned {
		byID[s.ID] = s
	}

	for _, s := range rows {
		info, ok := byID[s.ID]
		if !ok {
			continue // visible via role only -- no owned/shared/ACL relationship
		}
		s.IsShared = info.IsShared
		s.IsOwnedByUser = info.IsOwnedByUser
		s.OwnerUsername = info.OwnerUsername
		s.UserPermission = info.UserPermission
		s.ShareCount = info.ShareCount
		s.SharedAt = info.SharedAt
		s.SharedBy = info.SharedBy
		s.SharingIndicators = info.SharingIndicators
	}

	// Only now, with IsShared/IsOwnedByUser populated, can the sharing-dependent
	// filters be evaluated -- and before pagination, so Total describes the set
	// actually returned.
	filtered := make([]*models.SecretWithSharingInfo, 0, len(rows))
	for _, s := range rows {
		if secretPassesSharingFilters(s, filter) {
			filtered = append(filtered, s)
		}
	}
	// F3 (coordinator review of #2874): the aggregate counts are wire fields the UI
	// renders, and they were populated only by ListSecretsWithSharingInfo -- so
	// every caller routed here (which, since this PR, is every global and
	// scope-granted reader) got three zeroes. Computed from the same attached
	// metadata, over the WHOLE filtered set rather than the current page, matching
	// Total's own scope.
	resp := c.pageScopedSecrets(ctx, filtered, filter, clamped)
	for _, s := range filtered {
		switch {
		case s.IsOwnedByUser:
			resp.OwnedCount++
		case s.IsShared:
			resp.SharedCount++
		case s.UserPermission != "":
			resp.ACLGrantedCount++
		}
	}
	return resp, nil
}

// secretPassesSharingFilters evaluates the two list filters that depend on
// per-secret SHARING metadata (IsShared / IsOwnedByUser), separately from
// secretPassesFilters, which may run before that metadata is attached.
//
// Splitting them is the F2 fix from the coordinator's review of #2874. The
// sharing-only predicate used to live in secretPassesFilters, which
// listSecretsInScopeRows runs over bare &SecretWithSharingInfo{SecretNode: ...}
// values -- so `filter.ShowSharedOnly && !s.IsShared` was evaluated against the
// ZERO value and dropped everything: ?show_shared_only=true returned total: 0 for
// a global reader who did have shared secrets. And ShowOwnedOnly was not checked
// anywhere at all, so ?show_owned_only=true returned the whole deployment. Both
// params are parsed in secrets_list.go and documented in openapi.yaml, and both
// were honoured by the ListSecretsWithSharingInfo path this PR's tier 1 replaced.
//
// Defined as a free function, not a method: it reads only the two attached
// booleans, so a reviewer can see at a glance that it cannot query anything and
// therefore cannot be correct-looking-but-unpopulated the way the old call site
// was.
func secretPassesSharingFilters(s *models.SecretWithSharingInfo, filter *models.SecretListFilter) bool {
	if filter.ShowSharedOnly && !s.IsShared {
		return false
	}
	if filter.ShowOwnedOnly && !s.IsOwnedByUser {
		return false
	}
	return true
}

// ListSecretsWithSharingInfo lists secrets with sharing information for a specific user.
func (c *KeyorixCore) ListSecretsWithSharingInfo(ctx context.Context, userID uint, filter *models.SecretListFilter) (*models.SecretListResponse, error) { // NOSONAR -- cognitive complexity 19, suppress go:S3776
	if filter == nil {
		filter = &models.SecretListFilter{}
	}

	// A source cut at a bound leaves the list partial; truncated names each one, and
	// the response says so (INV-CORE-46 (d)) instead of passing for complete (#5289).
	var truncated []string

	// Fetch owned secrets (skip when user only wants to see what's shared with them).
	var ownedSecrets []*models.SecretWithSharingInfo
	if !filter.ShowSharedOnly {
		var (
			err  error
			more bool
		)
		ownedSecrets, more, err = c.getOwnedSecretsWithSharingInfo(ctx, userID, filter, true)
		if err != nil {
			return nil, err
		}
		if more {
			truncated = append(truncated, fmt.Sprintf("owned secrets (bounded at %d rows)", c.listingMaxRows()))
		}
	}

	// Fetch shared secrets, direct and through groups. A project or environment
	// filter keeps only the shares in it; it used to drop shares altogether, so a
	// share GET allowed was missing from the project view (#5287).
	var sharedSecrets []*models.SecretWithSharingInfo
	if !filter.ShowOwnedOnly {
		var (
			err  error
			more bool
		)
		sharedSecrets, more, err = c.getSharedSecretsWithSharingInfo(ctx, userID, filter)
		if err != nil {
			return nil, err
		}
		if more {
			truncated = append(truncated, fmt.Sprintf("secrets shared through groups (bounded at %d secrets or %d share rows)",
				maxShareViewBatchSize, maxGroupShareScanRows))
		}
		sharedSecrets = keepSharedRowsInFilter(sharedSecrets, filter)
	}

	// Fetch ACL-granted secrets — secrets the user holds a per-secret or per-folder
	// SecretACL grant for but neither owns nor has a legacy ShareRecord for.
	var aclGrantedSecrets []*models.SecretWithSharingInfo
	var aclTruncated bool
	if !filter.ShowOwnedOnly {
		var err error
		aclGrantedSecrets, aclTruncated, err = c.getACLGrantedSecretsWithSharingInfo(ctx, userID, filter)
		if err != nil {
			return nil, err
		}
	}

	// PAT-GUARD-1: this set is decided by ownership, shares and ACL rows, never by
	// Authorize, so it must apply the caller's PAT restriction itself. Filtered per
	// source, before the merge, so OwnedCount/SharedCount/ACLGrantedCount describe
	// the rows the token can actually see.
	ownedSecrets = filterSecretsByPATRestriction(ctx, ownedSecrets)
	sharedSecrets = filterSecretsByPATRestriction(ctx, sharedSecrets)
	aclGrantedSecrets = filterSecretsByPATRestriction(ctx, aclGrantedSecrets)

	// Merge owned + shared + acl-granted, deduplicating by secret ID.
	// aclDistinctCount tracks how many ACL-granted secrets were NOT already
	// covered by owned or shared, so ACLGrantedCount reflects only net-new grants.
	seen := make(map[uint]bool)
	var all []*models.SecretWithSharingInfo
	for _, s := range ownedSecrets {
		if !seen[s.ID] {
			seen[s.ID] = true
			all = append(all, s)
		}
	}
	for _, s := range sharedSecrets {
		if !seen[s.ID] {
			seen[s.ID] = true
			all = append(all, s)
		}
	}
	aclDistinctCount := 0
	for _, s := range aclGrantedSecrets {
		if !seen[s.ID] {
			seen[s.ID] = true
			all = append(all, s)
			aclDistinctCount++
		}
	}

	// Apply post-fetch filters (search, type, shared-only)
	all = c.applySecretFilters(ctx, all, filter)
	// The sharing-dependent filters, applied here too. They used to be folded into
	// applySecretFilters, where this path's populated metadata made them work and
	// the scoped path's unpopulated metadata made them wrong (F2). Keeping them for
	// THIS caller is not redundant with its own fetch gating above: with
	// ShowSharedOnly set it skips the owned fetch but still fetches ACL-granted
	// secrets, which are not shared -- so without this pass ?show_shared_only=true
	// would start returning ACL grants, a behaviour change this fix must not make.
	sharingFiltered := make([]*models.SecretWithSharingInfo, 0, len(all))
	for _, sec := range all {
		if secretPassesSharingFilters(sec, filter) {
			sharingFiltered = append(sharingFiltered, sec)
		}
	}
	all = sharingFiltered

	// Sort
	c.sortSecrets(all, filter.SortBy, filter.SortOrder)

	total := int64(len(all))

	// Paginate
	page := max(filter.Page, 1)
	pageSize := filter.PageSize
	if pageSize < 1 {
		pageSize = 20
	}
	start := (page - 1) * pageSize
	end := start + pageSize
	totalInt := int(total)
	if start > totalInt {
		start = totalInt
	}
	if end > totalInt {
		end = totalInt
	}
	paged := all[start:end]

	totalPages := (totalInt + pageSize - 1) / pageSize
	if totalPages == 0 {
		totalPages = 1
	}

	resp := &models.SecretListResponse{
		Secrets:         paged,
		Total:           total,
		Page:            page,
		PageSize:        pageSize,
		TotalPages:      totalPages,
		OwnedCount:      len(ownedSecrets),
		SharedCount:     len(sharedSecrets),
		ACLGrantedCount: aclDistinctCount,
	}
	if aclTruncated {
		truncated = append(truncated, fmt.Sprintf(
			"a folder access grant expands to more than the walk bound allows (%d tree rows)", c.listingMaxRows()))
	}
	if len(truncated) > 0 {
		resp.Truncated = true
		resp.TruncatedReason = "the list is partial; cut at a bound: " + strings.Join(truncated, ", ") +
			"; the total shown is a floor, not a count"
	}
	return resp, nil
}

// getOwnedSecretsWithSharingInfo retrieves secrets owned by the user with sharing information.
// auditElevations says whether the rows are listed to the caller (true) or only decorate
// another listing (false); only the former writes the share-elevation summary. more
// reports that the owned fetch stopped at the listing bound with rows left over: its
// total used to be discarded, so a longer owned set was cut with nothing saying so.
func (c *KeyorixCore) getOwnedSecretsWithSharingInfo(ctx context.Context, userID uint, filter *models.SecretListFilter, auditElevations bool) (_ []*models.SecretWithSharingInfo, more bool, _ error) {
	storageFilter := c.convertToStorageFilter(filter)

	// Resolve the user first — fail closed for an unknown/zero principal (e.g. a
	// machine identity has no owning user, so it owns no secrets).
	user, err := c.storage.GetUser(ctx, userID)
	if err != nil || user == nil {
		return nil, false, fmt.Errorf("failed to resolve user for secret listing: %w", err)
	}
	// "Owned" means owner_id == userID — the canonical ownership the permission
	// model uses (CheckSecretPermission), not the created_by username string. The
	// username proxy missed CLI-created secrets (created_by "cli-user") and could
	// mis-attribute ownership across a deleted-then-reused username.
	storageFilter.OwnerID = &userID

	secrets, total, err := c.storage.ListSecrets(ctx, storageFilter)
	if err != nil {
		return nil, false, fmt.Errorf("%s: %w", i18n.T("ErrorRetrievalFailed", nil), err)
	}
	more = total > int64(len(secrets))

	// An owned secret is listed only if GET would let the owner read it: while a live
	// member of the secret's project (requireLiveOwnerAuthority, RBAC-001), or through
	// another term. The share and ACL halves of this listing already apply the
	// membership rule (REVIEW-4628, #4623). Without this a user whose membership ended
	// by a role removal or expiry (only RemoveProjectMember clears the OwnerID tag) kept
	// listing every secret they once created while GET refused them. A failed membership
	// or decision read fails the listing.
	secrets, err = c.filterOwnedByReadDecision(ctx, userID, secrets, auditElevations)
	if err != nil {
		return nil, false, err
	}

	// The active shares of every owned secret in one pass (LIST-ENDPOINTS-1), not
	// one ListSharesBySecret per secret: the query count no longer grows with the
	// number of owned secrets.
	ids := make([]uint, 0, len(secrets))
	for _, secret := range secrets {
		ids = append(ids, secret.ID)
	}
	sharesBySecret := make(map[uint][]*models.ShareRecord, len(secrets))
	now := c.shareEffectiveNow()
	for start := 0; start < len(ids); start += listBatchSize {
		end := min(start+listBatchSize, len(ids))
		batch, berr := c.storage.ListSharesBySecretIDs(ctx, ids[start:end], now)
		if berr != nil {
			return nil, false, fmt.Errorf("%s: %w", i18n.T("ErrorRetrievalFailed", nil), berr)
		}
		for _, sh := range batch {
			sharesBySecret[sh.SecretID] = append(sharesBySecret[sh.SecretID], sh)
		}
	}

	// Direct recipients' usernames for the share details, once for the page.
	var recipientIDs []uint
	for _, shs := range sharesBySecret {
		for _, sh := range shs {
			if !sh.IsGroup {
				recipientIDs = append(recipientIDs, sh.RecipientID)
			}
		}
	}
	recipientNames := map[uint]string{}
	if len(recipientIDs) > 0 {
		if m, nerr := c.storage.GetUsernamesByIDs(ctx, recipientIDs); nerr == nil {
			recipientNames = m
		}
	}

	var result []*models.SecretWithSharingInfo
	for _, secret := range secrets {
		shares := sharesBySecret[secret.ID]
		s := &models.SecretWithSharingInfo{
			SecretNode:        secret,
			IsShared:          len(shares) > 0,
			IsOwnedByUser:     true,
			UserPermission:    "",
			ShareCount:        len(shares),
			SharingIndicators: c.buildSharingIndicatorsNamed(secret, shares, true, "", recipientNames),
		}
		result = append(result, s)
	}
	return result, more, nil
}

// filterOwnedByReadDecision keeps the owned secrets the read gate lets userID read. The
// gate (AuthorizeSecretAction, which the HTTP and gRPC secret routes call before GET)
// has no owner term: ownership alone grants nothing, so an owner who holds no role
// permission, share or ACL on the row cannot read it and must not see it listed. Every
// owned row therefore goes through AuthorizeSecretsBatch, the batch form of that
// decision; the project-membership rule of the share and ACL terms is applied inside it.
// A share-made grant is audited once for the call, as groupSharedSecretRows does, when
// auditElevations is set (the rows are listed, not only used to decorate another listing).
func (c *KeyorixCore) filterOwnedByReadDecision(ctx context.Context, userID uint, secrets []*models.SecretNode, auditElevations bool) ([]*models.SecretNode, error) {
	if len(secrets) == 0 {
		return secrets, nil
	}
	listCtx, rec := shareListElevations(ctx)
	allowed := make(map[uint]bool, len(secrets))
	for start := 0; start < len(secrets); start += maxAuthorizeSecretsBatchSize {
		end := min(start+maxAuthorizeSecretsBatchSize, len(secrets))
		got, err := c.AuthorizeSecretsBatch(listCtx, userID, permSecretsRead, secrets[start:end])
		if err != nil {
			return nil, fmt.Errorf("%s: %w", i18n.T("ErrorRetrievalFailed", nil), err)
		}
		maps.Copy(allowed, got)
	}
	if auditElevations {
		c.writeShareListElevationSummary(ctx, userID, secretListElevationAction, permSecretsRead, rec)
	}
	out := make([]*models.SecretNode, 0, len(secrets))
	for _, sec := range secrets {
		if allowed[sec.ID] {
			out = append(out, sec)
		}
	}
	return out, nil
}

// keepSharedRowsInFilter keeps the shared rows the filter's location terms select:
// project, environment, parent folder and folders-only. The share fetch is by
// recipient, not by location, so these are applied to its rows here; the owned half
// gets them from the storage query.
func keepSharedRowsInFilter(rows []*models.SecretWithSharingInfo, filter *models.SecretListFilter) []*models.SecretWithSharingInfo {
	if filter.ProjectID == nil && filter.EnvironmentID == nil && filter.ParentID == nil && !filter.FolderOnly {
		return rows
	}
	out := rows[:0]
	for _, r := range rows {
		n := r.SecretNode
		switch {
		case n == nil,
			filter.ProjectID != nil && n.ProjectID != *filter.ProjectID,
			filter.EnvironmentID != nil && n.EnvironmentID != *filter.EnvironmentID,
			filter.ParentID != nil && (n.ParentID == nil || *n.ParentID != *filter.ParentID),
			filter.FolderOnly && n.IsSecret:
			continue
		}
		out = append(out, r)
	}
	return out
}

// listBatchSize bounds one IN (...) list when a listing resolves its rows' related
// records in batches.
const listBatchSize = 2000

// getSharedSecretsWithSharingInfo lists the secrets shared with userID. A direct
// share fetch at the storage row cap is refused (ErrShareListOverCap), never listed:
// the cut-off shares would be missing from the list, and from the permissions it
// attaches to secrets, with nothing telling the caller (REVIEW-3018). The group half
// degrades instead (more = true, a partial list the response marks Truncated, #5289):
// anyone able to share many secrets with a group could otherwise make every member's
// list fail.
func (c *KeyorixCore) getSharedSecretsWithSharingInfo(ctx context.Context, userID uint, filter *models.SecretListFilter) (_ []*models.SecretWithSharingInfo, more bool, _ error) {
	shares, err := c.storage.ListSharesByUser(ctx, userID, c.shareEffectiveNow())
	if err != nil {
		return nil, false, fmt.Errorf("%s: %w", i18n.T("ErrorRetrievalFailed", nil), err)
	}
	if shareFetchMayBeTruncated(shares) {
		return nil, false, ErrShareListOverCap
	}
	direct, err := c.sharedSecretRows(ctx, userID, shares)
	if err != nil {
		return nil, false, err
	}
	viaGroup, more, err := c.groupSharedSecretRows(ctx, userID, direct, filter)
	if err != nil {
		return nil, false, err
	}
	return append(direct, viaGroup...), more, nil
}

// errGroupShareWalkFull stops the group share walk once the readable set has reached
// maxShareViewBatchSize; it never leaves groupSharedSecretRows.
var errGroupShareWalkFull = errors.New("group share walk: readable set full")

// groupSharedSecretRows lists the secrets the user can read through a share to a group
// they belong to. The share half of the list used to stop at direct shares
// (ListSharesByUser is is_group = false), so a secret GET allowed through a group share
// was never listed. Candidates come from the shares of the user's live groups (a
// deleted group grants nothing), fetched for all the groups at once and page by page
// (forEachGroupSharePage); a membership scoped to a project other than the filter's
// cannot grant a secret in the filter's project, so under a project filter those
// groups are not walked at all. Each page's new secrets are then decided by
// AuthorizeSecretsBatch, the batch form of the per-secret read decision (project
// membership, group membership scoped to the secret's project, share level and
// expiry), so a row is listed only if GET would allow it: list is a subset of get by
// construction. Secrets already in direct are skipped. The row's UserPermission is the
// highest group share the user holds on it through a membership that applies to the
// secret's project (global or scoped to that project), as the read decision counts it.
// The batch's share elevations are audited as one row for the list call (#3456,
// share_list_elevation_audit.go), not one "secrets.read performed" row per secret.
//
// The bound counts what the user can read, not the raw share rows (#5248). At the
// bound the list degrades instead of failing (#5289): when the readable secrets,
// direct and through groups together, reach maxShareViewBatchSize, or the walk reaches
// maxGroupShareScanRows share rows, the secrets decided so far are listed and more is
// true, which the response reports as Truncated. A share met after the stop can raise
// the UserPermission of a listed row; a truncated list may under-report it, never
// over-report.
func (c *KeyorixCore) groupSharedSecretRows(ctx context.Context, userID uint, direct []*models.SecretWithSharingInfo, filter *models.SecretListFilter) (_ []*models.SecretWithSharingInfo, more bool, _ error) {
	memberships, err := c.storage.ListUserLiveGroupMemberships(ctx, userID)
	if err != nil {
		return nil, false, fmt.Errorf("%s: %w", i18n.T("ErrorRetrievalFailed", nil), err)
	}
	var groupIDs []uint
	walked := map[uint]bool{}
	for _, m := range memberships {
		if filter != nil && filter.ProjectID != nil && m.ProjectID != 0 && m.ProjectID != *filter.ProjectID {
			continue
		}
		if !walked[m.GroupID] {
			walked[m.GroupID] = true
			groupIDs = append(groupIDs, m.GroupID)
		}
	}
	if len(groupIDs) == 0 {
		return nil, false, nil
	}
	have := make(map[uint]bool, len(direct))
	for _, d := range direct {
		have[d.ID] = true
	}
	room := maxShareViewBatchSize - len(direct)

	listCtx, rec := shareListElevations(ctx)
	decided := map[uint]bool{}                   // secret id -> the user can read it
	sharesOf := map[uint][]*models.ShareRecord{} // the group shares of each readable secret
	readable := map[uint]*models.SecretNode{}    // the readable secrets
	var order []uint                             // readable secret ids, first seen first
	err = c.forEachGroupSharePage(ctx, groupIDs, func(page []*models.ShareRecord) error {
		pageShares := map[uint][]*models.ShareRecord{}
		var fresh []uint
		for _, sh := range page {
			if sh == nil || !sh.IsGroup || have[sh.SecretID] {
				continue
			}
			if _, done := decided[sh.SecretID]; !done {
				if _, queued := pageShares[sh.SecretID]; !queued {
					fresh = append(fresh, sh.SecretID)
				}
			}
			pageShares[sh.SecretID] = append(pageShares[sh.SecretID], sh)
		}
		full := false
		if len(fresh) > 0 {
			byID, err := c.secretsByIDs(ctx, fresh)
			if err != nil {
				return err
			}
			candidates := make([]*models.SecretNode, 0, len(byID))
			for _, id := range fresh {
				decided[id] = false
				if sec := byID[id]; sec != nil {
					candidates = append(candidates, sec)
				}
			}
			allowed, err := c.AuthorizeSecretsBatch(listCtx, userID, permSecretsRead, candidates)
			if err != nil {
				return fmt.Errorf("%s: %w", i18n.T("ErrorRetrievalFailed", nil), err)
			}
			for _, sec := range candidates {
				if !allowed[sec.ID] {
					continue
				}
				if len(order) >= room {
					full = true
					break
				}
				decided[sec.ID] = true
				readable[sec.ID] = sec
				order = append(order, sec.ID)
			}
		}
		for id, shs := range pageShares {
			if decided[id] {
				sharesOf[id] = append(sharesOf[id], shs...)
			}
		}
		if full {
			return errGroupShareWalkFull
		}
		return nil
	})
	switch {
	case errors.Is(err, errGroupShareWalkFull), errors.Is(err, ErrShareListOverCap):
		log.Printf("secret listing: user %d's group shares reach the list bound (%d readable secrets or %d share rows); "+
			"listing the first %d and marking the list truncated", userID, maxShareViewBatchSize, maxGroupShareScanRows, len(order))
		more = true
	case err != nil:
		return nil, false, err
	}
	if len(order) == 0 {
		return nil, more, nil
	}
	c.writeShareListElevationSummary(ctx, userID, secretListElevationAction, permSecretsRead, rec)
	ownerIDs := make([]uint, 0, len(order))
	for _, id := range order {
		ownerIDs = append(ownerIDs, readable[id].OwnerID)
	}
	ownerNames := map[uint]string{}
	if m, nerr := c.storage.GetUsernamesByIDs(ctx, ownerIDs); nerr == nil {
		ownerNames = m
	}
	rows := make([]*models.SecretWithSharingInfo, 0, len(order))
	for _, id := range order {
		sec := readable[id]
		memberGroups := map[uint]struct{}{}
		for _, m := range memberships {
			if m.ProjectID == 0 || m.ProjectID == sec.ProjectID {
				memberGroups[m.GroupID] = struct{}{}
			}
		}
		level, _ := c.highestGroupShare(sharesOf[id], memberGroups)
		perm := string(level)
		rows = append(rows, &models.SecretWithSharingInfo{
			SecretNode:        sec,
			IsShared:          true,
			OwnerUsername:     ownerNames[sec.OwnerID],
			UserPermission:    perm,
			SharingIndicators: c.buildSharingIndicators(sec, nil, false, perm),
		})
	}
	return rows, more, nil
}

// groupSharePageRows is the size of one page of group shares. It is below the storage
// row cap (maxUnboundedListRows), so a page is never the possibly-truncated fetch the
// share-list refusal exists for, and it is within one AuthorizeSecretsBatch call.
const groupSharePageRows = 5000

// maxGroupShareScanRows bounds the group share rows one list call walks (CWE-400): a
// group flooded past this stops the walk (ErrShareListOverCap from
// forEachGroupSharePage; the listing then degrades to a truncated list, #5289) instead
// of costing an unbounded run of pages.
const maxGroupShareScanRows = 10 * maxShareViewBatchSize

// forEachGroupSharePage hands fn every active share to any of groupIDs, page by page in
// id order (ListSharesByGroupsPage), up to maxGroupShareScanRows rows. Unlike
// ListSharesByGroup, which cuts a group's shares off at the storage row cap, the walk
// is complete: it ends at the first short page. The groups are walked in the batches
// groupShareWalkBatches forms, smallest groups first, and all pages see one clock
// reading.
func (c *KeyorixCore) forEachGroupSharePage(ctx context.Context, groupIDs []uint, fn func(page []*models.ShareRecord) error) error {
	now := c.shareEffectiveNow()
	batches, err := c.groupShareWalkBatches(ctx, groupIDs, now)
	if err != nil {
		return err
	}
	scanned := 0
	for _, batch := range batches {
		var after uint
		for {
			page, err := c.storage.ListSharesByGroupsPage(ctx, batch, after, groupSharePageRows, now)
			if err != nil {
				return fmt.Errorf("%s: %w", i18n.T("ErrorRetrievalFailed", nil), err)
			}
			scanned += len(page)
			if scanned > maxGroupShareScanRows {
				return ErrShareListOverCap
			}
			if len(page) > 0 {
				last := page[len(page)-1]
				if last == nil || last.ID <= after {
					return fmt.Errorf("%s: share page did not advance past id %d", i18n.T("ErrorRetrievalFailed", nil), after)
				}
				after = last.ID
				if err := fn(page); err != nil {
					return err
				}
			}
			if len(page) < groupSharePageRows {
				break
			}
		}
	}
	return nil
}

// groupShareWalkBatches orders groupIDs for the group share walk: smallest share count
// first (ties by id), groups with no active share dropped, packed into batches of at
// most listBatchSize ids whose counts add up to at most one page (groupSharePageRows),
// a larger group alone in its batch. The walk used to take every group's shares in one
// id-ordered stream, so a group flooded before another group's shares were written used
// up the list bound and the other group's secrets were never listed (#5289); smallest
// first, a flood can cut only rows of groups at least as large as itself. The counts
// come from one query per listBatchSize groups (CountSharesByGroups), not one per group.
// A share written between the count and the walk is still walked if its group is (the
// walk pages to the end); one to a group counted empty is not, as if the list had been
// read a moment earlier.
func (c *KeyorixCore) groupShareWalkBatches(ctx context.Context, groupIDs []uint, now time.Time) ([][]uint, error) { // nosemgrep: keyorix-unbounded-bulk-slice-param -- groupIDs are the caller's own live group memberships (ListUserLiveGroupMemberships), not a client-supplied array; the counts are one batched query per listBatchSize groups, not one per item
	counts := make(map[uint]int64, len(groupIDs))
	for start := 0; start < len(groupIDs); start += listBatchSize {
		m, err := c.storage.CountSharesByGroups(ctx, groupIDs[start:min(start+listBatchSize, len(groupIDs))], now)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", i18n.T("ErrorRetrievalFailed", nil), err)
		}
		maps.Copy(counts, m)
	}
	ordered := make([]uint, 0, len(groupIDs))
	for _, id := range groupIDs {
		if counts[id] > 0 {
			ordered = append(ordered, id)
		}
	}
	slices.SortFunc(ordered, func(a, b uint) int {
		return cmp.Or(cmp.Compare(counts[a], counts[b]), cmp.Compare(a, b))
	})
	var batches [][]uint
	var batch []uint
	var rows int64
	for _, id := range ordered {
		if len(batch) > 0 && (len(batch) == listBatchSize || rows+counts[id] > groupSharePageRows) {
			batches = append(batches, batch)
			batch, rows = nil, 0
		}
		batch = append(batch, id)
		rows += counts[id]
	}
	if len(batch) > 0 {
		batches = append(batches, batch)
	}
	return batches, nil
}

// sharedSecretDecorations is the received-share fetch of
// ListSecretsInScopeWithSharingInfo, where the rows only DECORATE secrets the role
// already makes visible (IsShared, UserPermission, the share indicators); they never
// add a row. A fetch at the storage row cap is therefore used as it came back
// instead of refused (#3943): a share cut off by the cap leaves its secret's row
// undecorated, which under-reports the caller's own share permission (the UI offers
// less, nothing is granted), while the list itself is complete. Refusing it let
// anyone able to share 10000 secrets with a user turn that user's GET
// /api/v1/secrets and gRPC ListSecrets into an error. The share-list endpoints
// (ListUserShareViews, ListSharesByUser) and the no-role listing, where shares ARE
// the rows, still refuse at the cap (REVIEW-3018). Logged, so an operator can see a
// user whose decorations are partial.
func (c *KeyorixCore) sharedSecretDecorations(ctx context.Context, userID uint) ([]*models.SecretWithSharingInfo, error) {
	shares, err := c.storage.ListSharesByUser(ctx, userID, c.shareEffectiveNow())
	if err != nil {
		return nil, fmt.Errorf("%s: %w", i18n.T("ErrorRetrievalFailed", nil), err)
	}
	if shareFetchMayBeTruncated(shares) {
		log.Printf("secret listing: user %d has at least %d received shares (the fetch cap); shares past the cap are not "+
			"shown as IsShared/UserPermission on their rows, the listed rows themselves are complete", userID, len(shares))
	}
	return c.sharedSecretRows(ctx, userID, shares)
}

// sharedSecretRows builds the shared-with-me rows for shares.
func (c *KeyorixCore) sharedSecretRows(ctx context.Context, userID uint, shares []*models.ShareRecord) ([]*models.SecretWithSharingInfo, error) { // nosemgrep: keyorix-unbounded-bulk-slice-param -- shares is the ListSharesByUser result (bounded by the storage fetch cap), not a client-supplied array; the lookups are two batched queries, not one per item
	// Secrets and their owners' names for every share in two batched lookups
	// (LIST-ENDPOINTS-1), not a GetSecret + GetUser per share. A share whose secret
	// is gone is skipped, as before; an owner that cannot be resolved shows "".
	secretIDs := make([]uint, 0, len(shares))
	for _, share := range shares {
		secretIDs = append(secretIDs, share.SecretID)
	}
	secretsByID, err := c.secretsByIDs(ctx, secretIDs)
	if err != nil {
		return nil, err
	}
	// REVIEW-4628 M1: a share is listed only while userID is a live member of the shared
	// secret's project, the rule batchShareStage applies when it authorizes. No path
	// deletes a recipient's share rows when membership ends (RemoveProjectMember only
	// deletes ACL rows). A failed membership read fails the listing rather than list a
	// share unchecked.
	projectIDs := make([]uint, 0, len(secretsByID))
	for _, secret := range secretsByID {
		projectIDs = append(projectIDs, secret.ProjectID)
	}
	members := &batchMembership{known: map[uint]bool{}}
	if err := members.ensure(ctx, c, userID, projectIDs); err != nil {
		return nil, fmt.Errorf("%s: %w", i18n.T("ErrorRetrievalFailed", nil), err)
	}
	ownerIDs := make([]uint, 0, len(secretsByID))
	for _, secret := range secretsByID {
		if members.known[secret.ProjectID] {
			ownerIDs = append(ownerIDs, secret.OwnerID)
		}
	}
	ownerNames := map[uint]string{}
	if len(ownerIDs) > 0 {
		if m, nerr := c.storage.GetUsernamesByIDs(ctx, ownerIDs); nerr == nil {
			ownerNames = m
		}
	}

	var result []*models.SecretWithSharingInfo
	for _, share := range shares {
		secret := secretsByID[share.SecretID]
		if secret == nil || !members.known[secret.ProjectID] {
			continue
		}
		// A stored level other than read|write grants nothing (shareLevel); listing it
		// would show a secret GET refuses. The API only writes those two; this covers a
		// corrupt row.
		if shareLevel(share.Permission) == PermissionNone {
			continue
		}
		s := &models.SecretWithSharingInfo{
			SecretNode:        secret,
			IsShared:          true,
			IsOwnedByUser:     false,
			OwnerUsername:     ownerNames[secret.OwnerID],
			UserPermission:    string(share.Permission),
			ShareCount:        0,
			SharingIndicators: c.buildSharingIndicators(secret, nil, false, string(share.Permission)),
		}
		result = append(result, s)
	}
	return result, nil
}

// secretsByIDs loads the secrets for ids in batches of listBatchSize, keyed by id.
// An id with no row is absent.
func (c *KeyorixCore) secretsByIDs(ctx context.Context, ids []uint) (map[uint]*models.SecretNode, error) {
	out := make(map[uint]*models.SecretNode, len(ids))
	ids = dedupeUints(ids)
	for start := 0; start < len(ids); start += listBatchSize {
		end := min(start+listBatchSize, len(ids))
		batch, err := c.storage.GetSecretsByIDs(ctx, ids[start:end])
		if err != nil {
			return nil, fmt.Errorf("%s: %w", i18n.T("ErrorRetrievalFailed", nil), err)
		}
		for _, sec := range batch {
			if sec != nil {
				out[sec.ID] = sec
			}
		}
	}
	return out, nil
}

func (c *KeyorixCore) applySecretFilters(ctx context.Context, secrets []*models.SecretWithSharingInfo, filter *models.SecretListFilter) []*models.SecretWithSharingInfo { // nosemgrep: keyorix-unbounded-bulk-slice-param -- secrets is an already-fetched, storage-bounded listing result, not a raw client-supplied array in one request
	// Tag filter: require every requested tag (AND). Tags are resolved only when a tag
	// filter or a search term is present, so the common no-tag list path does no extra
	// queries -- and then in batches for the whole listing, not one lookup per secret
	// (LIST-ENDPOINTS-1).
	want := normalizeTagFilter(filter.Tags)
	query := ""
	if filter.Search != nil && *filter.Search != "" {
		query = strings.ToLower(*filter.Search)
	}
	tags := c.listingTags(ctx, secrets, want, query)
	var out []*models.SecretWithSharingInfo
	for _, s := range secrets {
		if c.secretPassesFilters(s, filter, want, query, tags) {
			out = append(out, s)
		}
	}
	return out
}

// listingTagLookup is the batch-resolved tag names for a listing. failed means the
// lookup errored, so the callers' fail-closed / best-effort rules apply to every row.
type listingTagLookup struct {
	byID   map[uint][]string
	failed bool
}

// listingTags resolves, in batches, the tags of the secrets the filters actually
// need them for: every secret when a tag filter is present; otherwise only those a
// search term does not already match by name or description (a name hit costs
// nothing extra).
func (c *KeyorixCore) listingTags(ctx context.Context, secrets []*models.SecretWithSharingInfo, want []string, query string) listingTagLookup { // nosemgrep: keyorix-unbounded-bulk-slice-param -- secrets is the storage listing result (bounded by the listing scan cap), not a client-supplied array; the per-item work is in-memory, tag lookups are batched by listBatchSize
	lookup := listingTagLookup{byID: map[uint][]string{}}
	if len(want) == 0 && query == "" {
		return lookup
	}
	ids := make([]uint, 0, len(secrets))
	for _, s := range secrets {
		if len(want) == 0 && secretMatchesSearchText(s, query) {
			continue
		}
		ids = append(ids, s.ID)
	}
	for start := 0; start < len(ids); start += listBatchSize {
		end := min(start+listBatchSize, len(ids))
		batch, err := c.storage.GetSecretTagsBySecretIDs(ctx, ids[start:end])
		if err != nil {
			return listingTagLookup{byID: map[uint][]string{}, failed: true}
		}
		maps.Copy(lookup.byID, batch)
	}
	return lookup
}

// secretPassesFilters reports whether a secret satisfies every list filter that
// can be decided from the secret ROW (and its batch-resolved tags) alone.
//
// ShowSharedOnly/ShowOwnedOnly are deliberately NOT here: they depend on sharing
// metadata that is attached later, and evaluating ShowSharedOnly here against an
// unpopulated IsShared is precisely the F2 defect. They live in
// secretPassesSharingFilters, which only runs where the metadata exists.
func (c *KeyorixCore) secretPassesFilters(s *models.SecretWithSharingInfo, filter *models.SecretListFilter, want []string, query string, tags listingTagLookup) bool {
	if len(want) > 0 && !secretHasAllTags(tags, s.ID, want) {
		return false
	}
	if query != "" && !secretMatchesSearch(s, query, tags) {
		return false
	}
	if filter.Type != nil && *filter.Type != "" && s.Type != *filter.Type {
		return false
	}
	if !secretMatchesClassification(s, filter) {
		return false
	}
	return secretMatchesExpiration(s, filter)
}

func secretMatchesClassification(s *models.SecretWithSharingInfo, filter *models.SecretListFilter) bool {
	if filter.Classification == nil || *filter.Classification == "" {
		return true
	}
	if *filter.Classification == "unclassified" {
		return s.Classification == ""
	}
	return s.Classification == *filter.Classification
}

func secretMatchesExpiration(s *models.SecretWithSharingInfo, filter *models.SecretListFilter) bool {
	if filter.ExpiresBefore == nil {
		return true
	}
	return s.Expiration != nil && s.Expiration.Before(*filter.ExpiresBefore)
}

// normalizeTagFilter trims/lowercases/de-duplicates requested tag filters (matching
// how tags are stored), dropping empties.
func normalizeTagFilter(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		t := strings.ToLower(strings.TrimSpace(raw))
		if t == "" || seen[t] {
			continue
		}
		seen[t] = true
		out = append(out, t)
	}
	return out
}

// secretHasAllTags reports whether the secret carries every tag in want. A failed tag
// lookup is treated as "no match" (fail closed -- the secret is excluded).
func secretHasAllTags(tags listingTagLookup, secretID uint, want []string) bool {
	if tags.failed {
		return false
	}
	set := make(map[string]bool, len(tags.byID[secretID]))
	for _, t := range tags.byID[secretID] {
		set[t] = true
	}
	for _, w := range want {
		if !set[w] {
			return false
		}
	}
	return true
}

// secretMatchesSearchText reports whether the (lower-cased) query matches the
// secret's name or description.
func secretMatchesSearchText(s *models.SecretWithSharingInfo, q string) bool {
	if strings.Contains(strings.ToLower(s.Name), q) {
		return true
	}
	return s.Description != "" && strings.Contains(strings.ToLower(s.Description), q)
}

// secretMatchesSearch reports whether the secret matches the (lower-cased) search
// query by name, description, or any tag. A failed tag lookup just means tags don't
// contribute to the match.
func secretMatchesSearch(s *models.SecretWithSharingInfo, q string, tags listingTagLookup) bool {
	if secretMatchesSearchText(s, q) {
		return true
	}
	if tags.failed {
		return false
	}
	for _, t := range tags.byID[s.ID] { // stored tags are already lower-cased
		if strings.Contains(t, q) {
			return true
		}
	}
	return false
}

// sortSecrets sorts the secret list by name, created_at, updated_at, or owner.
// Uses strict comparators (Before/After, <, >) so equal elements return false in
// both directions, letting sort.SliceStable preserve insertion order as a tie-break.
func (c *KeyorixCore) sortSecrets(secrets []*models.SecretWithSharingInfo, sortBy, sortOrder string) { // NOSONAR -- cognitive complexity 16, suppress go:S3776
	if sortBy == "" {
		sortBy = "updated_at"
	}
	if sortOrder == "" {
		sortOrder = "desc"
	}
	desc := sortOrder == "desc"
	sort.SliceStable(secrets, func(i, j int) bool {
		a, b := secrets[i], secrets[j]
		switch sortBy {
		case "name":
			if desc {
				return a.Name > b.Name
			}
			return a.Name < b.Name
		case "created_at":
			if desc {
				return a.CreatedAt.After(b.CreatedAt)
			}
			return a.CreatedAt.Before(b.CreatedAt)
		case "owner":
			if desc {
				return a.OwnerUsername > b.OwnerUsername
			}
			return a.OwnerUsername < b.OwnerUsername
		default: // updated_at / recently modified
			if desc {
				return a.UpdatedAt.After(b.UpdatedAt)
			}
			return a.UpdatedAt.Before(b.UpdatedAt)
		}
	})
}

// secretListingMaxRows bounds the single unpaginated storage fetch backing
// ListSecretsInScope / ListSecretsWithSharingInfo (mirrors secretInventoryMaxRows
// in secret_inventory.go). Both callers apply post-fetch filters in Go — tag
// AND-matching and cross-field search need a per-secret storage lookup, and
// ShowSharedOnly only makes sense after owned+shared results are merged — none of
// which can be expressed as a single SQL predicate the storage layer could apply
// before its own LIMIT/OFFSET. If the DB paginated to the caller's requested page
// FIRST and the post-fetch filter ran second, the filter would silently operate on
// (and the code below would re-paginate) an already-sliced page: page >= 2 could
// come back empty even when more genuinely-matching secrets exist beyond page 1,
// and Total/TotalPages would reflect the pre-filter page count rather than the
// true post-filter match count (#251). So the storage fetch always pulls every
// matching row (up to this bound) and pagination is applied once, in Go, after
// filtering the full set.
const secretListingMaxRows = 10000

// listingMaxRows is the storage row bound actually in force. It is injectable for
// the same reason unionPageSize is: a bound that can only be exercised by seeding
// 10001 secrets is a bound nobody has watched behave, and this one had never been
// watched at all — it silently shadowed the union bound every truncation test
// thought it was driving (coordinator review of #2874, F1).
func (c *KeyorixCore) listingMaxRows() int {
	if c.listingMaxRowsOverride > 0 {
		return c.listingMaxRowsOverride
	}
	return secretListingMaxRows
}

// convertToStorageFilter converts SecretListFilter to storage.SecretFilter. It
// deliberately ignores the caller's Page/PageSize — see secretListingMaxRows.
// Search is intentionally NOT forwarded: the storage layer's LIKE filter only
// matches by name, while the in-memory applySecretFilters / secretMatchesSearch
// covers name + description + tags. Pushing Search into SQL would exclude
// description/tag matches before they ever reach the in-memory pass.
func (c *KeyorixCore) convertToStorageFilter(filter *models.SecretListFilter) *storage.SecretFilter {
	return &storage.SecretFilter{
		Page:           1,
		PageSize:       c.listingMaxRows(),
		Type:           filter.Type,
		Classification: filter.Classification,
		CreatedBy:      filter.CreatedBy,
		ProjectID:      filter.ProjectID,
		EnvironmentID:  filter.EnvironmentID,
		ParentID:       filter.ParentID,
		FolderOnly:     filter.FolderOnly,
	}
}

// aclFolderMaxDepth caps the BFS depth when expanding folder-level ACL grants to
// their descendant leaf secrets. Mirrors the ancestor-walk cap in GetSecretAncestors.
const aclFolderMaxDepth = 20

// getACLGrantedSecretsWithSharingInfo returns secrets the user holds a per-secret or
// per-folder SecretACL grant for but neither owns nor has a legacy ShareRecord for.
// It expands folder grants by collecting all descendant leaf secrets via BFS.
//
// truncated is true when a folder expansion hit a walk bound (depth or the shared row
// budget), so the granted set is a floor; a storage fault during the walk fails the
// listing (ErrStorageReadUnavailable) rather than hiding the folder's contents.
func (c *KeyorixCore) getACLGrantedSecretsWithSharingInfo(ctx context.Context, userID uint, filter *models.SecretListFilter) (_ []*models.SecretWithSharingInfo, truncated bool, _ error) {
	acls, err := c.storage.ListSecretACLsByUser(ctx, userID)
	if err != nil {
		return nil, false, fmt.Errorf("%s: %w", i18n.T("ErrorRetrievalFailed", nil), err)
	}
	if len(acls) == 0 {
		return nil, false, nil
	}

	seen := make(map[uint]bool)
	var result []*models.SecretWithSharingInfo

	// The granted nodes in batches (LIST-ENDPOINTS-1), not one GetSecret per grant. A
	// failed lookup fails the listing (like the owned and shared paths) rather than
	// silently hiding every ACL-granted secret behind a 200.
	aclSecretIDs := make([]uint, 0, len(acls))
	for _, acl := range acls {
		aclSecretIDs = append(aclSecretIDs, acl.SecretID)
	}
	nodes, nerr := c.secretsByIDs(ctx, aclSecretIDs)
	if nerr != nil {
		return nil, false, nerr
	}
	// #4623: a grant is listed only while userID is a live member of the granted
	// node's project, the rule aclGrantsPermission (#G13) and batchACLStage apply
	// when they authorize. Only RemoveProjectMember deletes a user's ACL rows;
	// RemoveUserRole or a group removal can end the membership and leave them. A
	// failed membership read fails the listing rather than list a grant unchecked.
	projectIDs := make([]uint, 0, len(acls))
	for _, acl := range acls {
		if node := nodes[acl.SecretID]; node != nil {
			projectIDs = append(projectIDs, node.ProjectID)
		}
	}
	members := &batchMembership{known: map[uint]bool{}}
	if err := members.ensure(ctx, c, userID, projectIDs); err != nil {
		return nil, false, fmt.Errorf("%s: %w", i18n.T("ErrorRetrievalFailed", nil), err)
	}
	budget := c.listingMaxRows()
	for _, acl := range acls {
		node := nodes[acl.SecretID]
		if node == nil || !members.known[node.ProjectID] {
			continue
		}
		cut, err := c.applyACLGrant(ctx, acl, node, filter, seen, &budget, &result)
		if err != nil {
			return nil, false, err
		}
		truncated = truncated || cut
	}

	return result, truncated, nil
}

// aclFolderFrontierChunk bounds how many folder ids one level query carries in its
// parent_id IN (...) list, well under every driver's bind-variable limit.
const aclFolderFrontierChunk = 500

// collectFolderDescendants walks the tree under folderID breadth-first, one storage
// query per level (per aclFolderFrontierChunk folders), and returns every leaf
// (IsSecret=true) descendant. It was one query per folder, recursive, uncapped, and an
// error read as an empty folder.
//
// The walk is bounded two ways. *budget rows read in total says so through truncated
// instead of returning a short list as if complete. aclFolderMaxDepth levels is the
// ancestor-walk cap GET applies (GetSecretAncestors): deeper leaves are not readable
// through the grant, so the list omitting them is parity, not truncation. budget is shared by every
// folder grant of one listing, starts at the storage cap the list family uses
// (listingMaxRows), and is spent as rows are read, so a listing never reads more than
// that many tree rows however many grants it expands. Project/environment filters are
// honoured so a folder grant in project A does not bleed into project B when the
// caller lists project B only.
//
// A storage error fails the walk as ErrStorageReadUnavailable (a retry answer, 503 /
// Unavailable); the caller must not list a partial expansion as the full one.
func (c *KeyorixCore) collectFolderDescendants(ctx context.Context, folderID uint, filter *models.SecretListFilter, budget *int) (leaves []*models.SecretNode, truncated bool, err error) {
	visited := map[uint]bool{folderID: true}
	frontier := []uint{folderID}
	for depth := 0; len(frontier) > 0; depth++ {
		if depth >= aclFolderMaxDepth {
			// GET reads a secret through a folder grant only when the grant is within
			// aclFolderMaxDepth ancestors (GetSecretAncestors), so a leaf below this depth
			// is not readable through the grant: not listing it is the list matching GET,
			// not a cut, and it is not reported as truncation.
			return leaves, false, nil
		}
		var next []uint
		for start := 0; start < len(frontier); start += aclFolderFrontierChunk {
			if *budget <= 0 {
				return leaves, true, nil
			}
			chunk := frontier[start:min(start+aclFolderFrontierChunk, len(frontier))]
			children, total, lerr := c.storage.ListSecrets(ctx, &storage.SecretFilter{
				Page:          1,
				PageSize:      *budget,
				ParentIDs:     chunk,
				ProjectID:     filter.ProjectID,
				EnvironmentID: filter.EnvironmentID,
			})
			if lerr != nil {
				return nil, false, &storageReadFault{cause: lerr}
			}
			*budget -= len(children)
			if total > int64(len(children)) {
				truncated = true
			}
			for _, child := range children {
				switch {
				case child.IsSecret:
					leaves = append(leaves, child)
				case !visited[child.ID]:
					visited[child.ID] = true
					next = append(next, child.ID)
				}
			}
		}
		if truncated {
			return leaves, true, nil
		}
		frontier = next
	}
	return leaves, false, nil
}

// applyACLGrant processes a single ACL grant, expanding folder nodes to leaf
// secrets and appending any un-seen entries to result.
func (c *KeyorixCore) applyACLGrant(ctx context.Context, acl *models.SecretACL, node *models.SecretNode, filter *models.SecretListFilter, seen map[uint]bool, budget *int, result *[]*models.SecretWithSharingInfo) (truncated bool, err error) {
	perm := ""
	if perms := DecodeSecretACLPerms(acl.Permissions); len(perms) > 0 {
		perm = normaliseACLPerm(perms[0])
	}

	if node == nil {
		return false, nil
	}
	if filter.ProjectID != nil && node.ProjectID != *filter.ProjectID {
		return false, nil
	}
	if filter.EnvironmentID != nil && node.EnvironmentID != *filter.EnvironmentID {
		return false, nil
	}

	var leaves []*models.SecretNode
	if node.IsSecret {
		leaves = []*models.SecretNode{node}
	} else {
		leaves, truncated, err = c.collectFolderDescendants(ctx, node.ID, filter, budget)
		if err != nil {
			return false, err
		}
	}

	for _, leaf := range leaves {
		if seen[leaf.ID] {
			continue
		}
		seen[leaf.ID] = true
		*result = append(*result, &models.SecretWithSharingInfo{
			SecretNode:        leaf,
			IsShared:          false,
			IsOwnedByUser:     false,
			UserPermission:    perm,
			SharingIndicators: c.buildSharingIndicators(leaf, nil, false, perm),
		})
	}
	return truncated, nil
}

// normaliseACLPerm maps an RBAC-style ACL permission name ("secrets.read",
// "secrets.write") to the sharing-style short form ("read", "write") used by
// the SharingIndicators builder and the UserPermission field. Unknown values
// are returned unchanged.
func normaliseACLPerm(p string) string {
	switch p {
	case "secrets.read":
		return "read"
	case "secrets.write":
		return "write"
	default:
		return p
	}
}
