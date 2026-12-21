package services

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"

	"github.com/keyorixhq/keyorix/internal/besteffort"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/server/errclass"
	"github.com/keyorixhq/keyorix/server/grpc/interceptors"
	pb "github.com/keyorixhq/keyorix/server/proto/pb"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// SecretGRPCService implements pb.SecretServiceServer, backing each RPC with the
// shared core service. Authentication/identity is established by the auth
// interceptor (see interceptors.AuthInterceptor) and read from the context.
type SecretGRPCService struct {
	pb.UnimplementedSecretServiceServer
	core *core.KeyorixCore
}

// Compile-time assertion that the service satisfies the generated interface.
var _ pb.SecretServiceServer = (*SecretGRPCService)(nil)

const errSecretIDRequired = "secret_id is required" // #nosec G101 -- error message string, not a hardcoded credential

// NewSecretService creates a secret gRPC service backed by the shared core.
func NewSecretService(coreService *core.KeyorixCore) *SecretGRPCService {
	return &SecretGRPCService{core: coreService}
}

// CreateSecret creates a new secret.
func (s *SecretGRPCService) CreateSecret(ctx context.Context, req *pb.CreateSecretRequest) (*pb.Secret, error) {
	user, err := requireUser(ctx)
	if err != nil {
		return nil, err
	}
	if req.GetName() == "" || req.GetValue() == "" || req.GetProjectId() == 0 || req.GetEnvironmentId() == 0 || req.GetType() == "" {
		return nil, status.Error(codes.InvalidArgument, "name, value, project_id, environment_id and type are required")
	}
	// Authorize secrets.write AT THE TARGET project/environment, not the flat
	// global permission set — a project-scoped writer must not create in another
	// project. Mirrors the HTTP CreateSecret handler (scope from the body).
	scope := core.Scope{ProjectID: uint(req.GetProjectId()), EnvironmentID: uint(req.GetEnvironmentId())}
	if allowed, err := s.core.AuthorizePrincipal(ctx, user.ActorKind(), user.PrincipalID(), permSecretsWrite, scope); err != nil || !allowed {
		return nil, authorizeRefusal(ctx, err, "insufficient permissions to create secrets in this project")
	}
	if err := enforceProjectMFA(ctx, s.core, user, scope.ProjectID); err != nil {
		return nil, err
	}

	coreReq := &core.CreateSecretRequest{
		Name:          req.GetName(),
		Value:         []byte(req.GetValue()),
		ProjectID:     uint(req.GetProjectId()),
		EnvironmentID: uint(req.GetEnvironmentId()),
		Type:          req.GetType(),
		MaxReads:      int32PtrToIntPtr(req.MaxReads),
		Expiration:    tsToTimePtr(req.GetExpiration()),
		Metadata:      req.GetMetadata(),
		Tags:          req.GetTags(),
		CreatedBy:     user.Username,
		OwnerID:       user.UserID,
	}
	// #1625 (#1573 machine-actor attribution family, Part 2 continuation
	// finding): mirrors the HTTP CreateSecret handler's identical fix --
	// OwnerMachineIdentityID exists on CreateSecretRequest and is threaded
	// through to the persisted model, but this gRPC entry point never
	// populated it, so a machine caller's secret creation over gRPC landed
	// with zero identifying information (same gap as the HTTP path, just
	// unfixed here too).
	if user.ActorType == core.ActorTypeMachine {
		coreReq.OwnerMachineIdentityID = user.MachineIdentityID
	}
	if req.ParentId != nil && req.GetParentId() != 0 {
		pID := uint(req.GetParentId())
		coreReq.ParentID = &pID
	}
	// The secret.created row commits with the secret, as on the HTTP path.
	secret, err := s.core.CreateSecret(secretMutationAuditContext(ctx, user), coreReq)
	if err != nil {
		return nil, mapSecretError(ctx, err)
	}
	return secretNodeToProto(secret), nil
}

// secretMutationAuditContext tags ctx with the caller's audit attribution, so the
// core secret mutation commits its audit row in the same transaction as the change
// and fails, changing nothing, when that row cannot be written (AUDIT-MUTATION-TX-1;
// the HTTP handlers' function of the same name).
func secretMutationAuditContext(ctx context.Context, user *interceptors.UserContext) context.Context {
	return core.WithSecretMutationAudit(ctx, core.SecretMutationAudit{
		UserID:    user.UserID,
		Username:  user.Username,
		IP:        interceptors.PeerIP(ctx),
		UserAgent: interceptors.ClientUserAgent(ctx),
	})
}

// GetSecret returns a secret's metadata (subject to ownership/share checks).
func (s *SecretGRPCService) GetSecret(ctx context.Context, req *pb.GetSecretRequest) (*pb.Secret, error) {
	user, err := requireUser(ctx)
	if err != nil {
		return nil, err
	}
	if err := authorizeSecretScoped(ctx, s.core, user, uint(req.GetId()), permSecretsRead); err != nil {
		return nil, err
	}
	// Machine principals (ADR-030) are already authorized above by
	// authorizeSecretScoped; the per-user owner/sharing check (and its
	// user-id requirement — a machine caller's user.UserID is always 0) does
	// not apply to them, so fetch directly. Mirrors the isMachine split the
	// HTTP handlers use (W1: this gRPC service was missing it entirely,
	// blocking every machine-token read/write/delete over gRPC).
	var secret *models.SecretNode
	if user.ActorKind() == core.ActorTypeMachine {
		secret, err = s.core.GetSecret(ctx, uint(req.GetId()))
	} else {
		secret, err = s.core.GetSecretWithPermissionCheck(ctx, uint(req.GetId()), user.UserID)
	}
	if err != nil {
		return nil, mapSecretReadError(ctx, err)
	}
	out := secretNodeToProto(secret)
	// Opt-in: the count is O(reads) over the access log (same default as REST).
	if req.GetIncludeTotalReads() {
		out.TotalReads = s.totalReads(ctx, secret.ID)
	}
	return out, nil
}

// totalReads returns the secret's lifetime value-read count (core.SecretTotalReads,
// the same figure the REST API reports as total_reads), or nil when it cannot be
// computed: the field is optional, and a failed count must not fail a metadata read
// (REST/gRPC parity, #2971).
func (s *SecretGRPCService) totalReads(ctx context.Context, secretID uint) *int64 {
	n, err := s.core.SecretTotalReads(ctx, secretID)
	if err != nil {
		log.Printf("total_reads for secret %d unavailable: %v", secretID, err)
		return nil
	}
	return &n
}

// ListSecretDependencies returns a secret's direct dependencies and dependents
// (ADR-052). Requires scoped secrets.read on the secret's project/environment.
func (s *SecretGRPCService) ListSecretDependencies(ctx context.Context, req *pb.GetSecretRequest) (*pb.SecretDependencies, error) {
	user, err := requireUser(ctx)
	if err != nil {
		return nil, err
	}
	if err := authorizeSecretScoped(ctx, s.core, user, uint(req.GetId()), permSecretsRead); err != nil {
		return nil, err
	}
	deps, err := s.core.ListSecretDependencies(ctx, user.ActorKind(), user.PrincipalID(), uint(req.GetId()))
	if err != nil {
		return nil, mapSecretError(ctx, err)
	}
	return secretDependenciesToProto(deps), nil
}

// GetSecretImpact returns the blast radius of rotating a secret — its transitive
// dependents (ADR-052). Requires scoped secrets.read.
func (s *SecretGRPCService) GetSecretImpact(ctx context.Context, req *pb.GetSecretRequest) (*pb.SecretImpact, error) {
	user, err := requireUser(ctx)
	if err != nil {
		return nil, err
	}
	if err := authorizeSecretScoped(ctx, s.core, user, uint(req.GetId()), permSecretsRead); err != nil {
		return nil, err
	}
	impact, err := s.core.GetSecretImpact(ctx, user.ActorKind(), user.PrincipalID(), uint(req.GetId()))
	if err != nil {
		return nil, mapSecretError(ctx, err)
	}
	return secretImpactToProto(impact), nil
}

// GetSecretValue returns a secret's decrypted value (counts toward max_reads).
// version_number/read_count are not populated here — use GetSecretVersions for
// version history.
func (s *SecretGRPCService) GetSecretValue(ctx context.Context, req *pb.GetSecretRequest) (_ *pb.SecretValue, err error) {
	user, err := requireUser(ctx)
	if err != nil {
		return nil, err
	}
	// ADR-061 A1 §3, parity with REST's markAgentPolicy. Best-effort: a context
	// that is not a server stream (a direct call in a test) has nowhere to put it.
	_ = grpc.SetHeader(ctx, metadata.Pairs(strings.ToLower(core.AgentPolicyHeader), "1"))
	// #3273: every refusal from here on is audited as a failed secret.read, the
	// same as REST (middleware.AuditSecretValueReadDenials). Whatever refuses
	// notes the reason on ctx; the answer to the caller is unchanged.
	ctx, note := core.WithSecretReadDenialNote(ctx, core.SecretReadPathGRPCGetValue)
	defer func() {
		if err != nil {
			s.core.RecordNotedSecretReadDenial(core.DetachedAuditContext(ctx), note,
				core.SecretReadDenialActor{UserID: user.UserID, Username: user.Username, IP: interceptors.PeerIP(ctx), UA: interceptors.ClientUserAgent(ctx)},
				core.SecretReadDenialTarget{SecretID: uint(req.GetId())}, grpcReadRefusal(err))
		}
	}()
	if err := authorizeSecretScoped(ctx, s.core, user, uint(req.GetId()), permSecretsRead); err != nil {
		return nil, err
	}
	// Machine principals are already authorized above by authorizeSecretScoped;
	// the per-user owner/sharing check does not apply to them (W1 — see GetSecret).
	isMachine := user.ActorKind() == core.ActorTypeMachine

	// Resolve the name first (metadata read, no read-count side effect). The value
	// read below reuses this resolution, and for a human its read-permission check,
	// instead of fetching and checking the same secret again (PERF-FIX-3).
	var secret *models.SecretNode
	var permitted *core.ReadPermittedSecret
	if isMachine {
		secret, err = s.core.GetSecret(ctx, uint(req.GetId()))
	} else {
		permitted, err = s.core.GetSecretForValueRead(ctx, uint(req.GetId()), user.UserID)
		if err == nil {
			secret = permitted.Secret()
		}
	}
	if err != nil {
		// core.GetSecret (the machine branch) refuses an expired secret itself and
		// is not a value-read entry point, so note the refusal here.
		core.NoteSecretReadDenial(ctx, core.ClassifySecretReadDenial(err))
		return nil, mapSecretReadError(ctx, err)
	}
	var value []byte
	if isMachine {
		value, err = s.core.GetSecretValueResolved(ctx, secret)
	} else {
		value, err = s.core.GetPermittedSecretValue(ctx, permitted)
	}
	if err != nil {
		return nil, mapSecretReadError(ctx, err)
	}
	// Record the read in the audit trail and secret-access log — the same call the
	// HTTP reveal handler fires. Without it, a secret read over gRPC left no
	// secret.read event and no access-log row, so the anomaly detector never saw it:
	// secrets could be exfiltrated over gRPC invisibly to both the audit trail and
	// anomaly detection. SESSION-PERF #2403 follow-up (item 3, audit-before-
	// disclosure): now synchronous and checked, matching the HTTP handler — the
	// value below is only returned AFTER its audit entry has been durably
	// committed; an audit-write failure fails the RPC instead of disclosing the
	// value. DetachedAuditContext preserves the actor-type and impersonation tags
	// the interceptor set, and (same as before) keeps the write from dying on the
	// RPC's own cancellation.
	auditCtx := core.DetachedAuditContext(ctx)
	ip, ua := interceptors.PeerIP(ctx), interceptors.ClientUserAgent(ctx)
	if auditErr := s.core.LogSecretReadWithProject(auditCtx, user.UserID, uint(req.GetId()), secret.ProjectID, user.Username, secret.Name, ip, ua); auditErr != nil {
		if out, ok := auditUnavailableStatus(auditErr); ok {
			return nil, out
		}
		return nil, status.Error(codes.Internal, "failed to record audit trail")
	}
	return &pb.SecretValue{
		Id:    req.GetId(),
		Name:  secret.Name,
		Value: string(value),
	}, nil
}

// UpdateSecret updates a secret; a non-empty value rotates it to a new version.
func (s *SecretGRPCService) UpdateSecret(ctx context.Context, req *pb.UpdateSecretRequest) (*pb.Secret, error) {
	user, err := requireUser(ctx)
	if err != nil {
		return nil, err
	}
	if req.GetId() == 0 {
		return nil, status.Error(codes.InvalidArgument, errIDRequired)
	}
	if err := authorizeSecretScoped(ctx, s.core, user, uint(req.GetId()), permSecretsWrite, core.SecretActionUpdate); err != nil {
		return nil, err
	}

	// Same contract as REST: an explicit clear and a new value for the same field
	// are mutually exclusive (checked before any core call, after authorization).
	if req.GetClearExpiration() && req.GetExpiration() != nil {
		return nil, status.Error(codes.InvalidArgument, "expiration and clear_expiration are mutually exclusive")
	}
	if req.GetClearMaxReads() && req.MaxReads != nil {
		return nil, status.Error(codes.InvalidArgument, "max_reads and clear_max_reads are mutually exclusive")
	}

	updateReq := &core.UpdateSecretRequest{
		ID:              uint(req.GetId()),
		MaxReads:        int32PtrToIntPtr(req.MaxReads),
		Expiration:      tsToTimePtr(req.GetExpiration()),
		ClearExpiration: req.GetClearExpiration(),
		ClearMaxReads:   req.GetClearMaxReads(),
		Metadata:        req.GetMetadata(),
		Tags:            req.GetTags(),
		UpdatedBy:       user.Username,
		UserID:          user.UserID,
	}
	if v := req.GetValue(); v != "" {
		updateReq.Value = []byte(v)
	}

	// Machine principals are already authorized above by authorizeSecretScoped;
	// the per-user owner/sharing check (and its user-id requirement) does not
	// apply to them (W1 — see GetSecret). The secret.updated row, with its
	// before/after diff, commits with the update, as on the HTTP path.
	mctx, lookupFaults := core.WithAuthorizeFaultRecorder(secretMutationAuditContext(ctx, user))
	var secret *models.SecretNode
	if user.ActorKind() == core.ActorTypeMachine {
		secret, err = s.core.UpdateSecret(mctx, updateReq)
	} else {
		secret, err = s.core.UpdateSecretWithPermissionCheck(mctx, updateReq)
	}
	if err != nil {
		return nil, mapSecretMutationError(ctx, lookupFaults, err)
	}
	return secretNodeToProto(secret), nil
}

// DeleteSecret deletes a secret (owner-only, enforced by core).
func (s *SecretGRPCService) DeleteSecret(ctx context.Context, req *pb.DeleteSecretRequest) (*pb.DeleteSecretResponse, error) {
	user, err := requireUser(ctx)
	if err != nil {
		return nil, err
	}
	if req.GetId() == 0 {
		return nil, status.Error(codes.InvalidArgument, errIDRequired)
	}
	if err := authorizeSecretScoped(ctx, s.core, user, uint(req.GetId()), "secrets.delete"); err != nil {
		return nil, err
	}
	// Machine principals are already authorized above by authorizeSecretScoped;
	// the per-user owner/sharing check (and its user-id requirement) does not
	// apply to them (W1 — see GetSecret). The secret.deleted row commits with the
	// delete, as on the HTTP path.
	mctx, lookupFaults := core.WithAuthorizeFaultRecorder(secretMutationAuditContext(ctx, user))
	if user.ActorKind() == core.ActorTypeMachine {
		err = s.core.DeleteSecret(mctx, uint(req.GetId()))
	} else {
		err = s.core.DeleteSecretWithPermissionCheck(mctx, uint(req.GetId()), user.UserID)
	}
	if err != nil {
		return nil, mapSecretMutationError(ctx, lookupFaults, err)
	}
	// The delete is done; a failed read-back of the purge date leaves it unset rather
	// than failing a completed delete (same stance as the HTTP handler's header).
	// A panic in the read-back is left unset the same way as an error (#3508).
	resp := &pb.DeleteSecretResponse{}
	besteffort.Run(ctx, "grpc.SecretGRPCService.DeleteSecret.purgeAt", func() error {
		purgeAt, perr := s.core.DeletedSecretPurgeAt(ctx, uint(req.GetId()))
		if perr != nil {
			return fmt.Errorf("deleted secret %d but could not read back its purge date: %w", req.GetId(), perr)
		}
		resp.PurgeAt = timestamppb.New(purgeAt.UTC())
		return nil
	})
	return resp, nil
}

// SetSecretAutoRotate enables/disables automated rotation for a secret and sets its
// generated-value shape (ADR-046). Scoped secrets.write, mirroring the HTTP endpoint.
func (s *SecretGRPCService) SetSecretAutoRotate(ctx context.Context, req *pb.SetSecretAutoRotateRequest) (*emptypb.Empty, error) {
	user, err := requireUser(ctx)
	if err != nil {
		return nil, err
	}
	if req.GetId() == 0 {
		return nil, status.Error(codes.InvalidArgument, errIDRequired)
	}
	if err := authorizeSecretScoped(ctx, s.core, user, uint(req.GetId()), permSecretsWrite, core.SecretActionSetAutoRotate); err != nil {
		return nil, err
	}
	if err := s.core.SetSecretAutoRotate(ctx, uint(req.GetId()), core.AutoRotateSpec{
		Enabled: req.GetEnabled(), Length: int(req.GetLength()), Charset: req.GetCharset(),
		Backend: req.GetBackend(), Ref: req.GetRef(),
	}, user.PrincipalID()); err != nil {
		return nil, mapSecretError(ctx, err)
	}
	return &emptypb.Empty{}, nil
}

// listTruncatedHeader carries ListSecrets' truncation reason: ListSecretsResponse has
// no field for it, and a list shortened by a storage bound must not pass for complete.
const listTruncatedHeader = "x-keyorix-list-truncated"

// ListSecrets lists secrets visible to the caller with sharing context. A human
// caller gets exactly the HTTP list (GET /api/v1/secrets): core.ListReadableSecrets,
// unscoped or narrowed to the requested project/environment, with no scope
// precondition. It used to require secrets.read at the requested scope (global when
// none was named) and then list only the caller's owned, shared and ACL-granted
// secrets, so a caller with a project role saw neither the role's secrets nor
// anything at all without naming that project, and a caller with only shares or ACLs
// was refused outright (#5288). A machine caller mirrors the HTTP machine branch
// (ADR-030): it must name a project and be authorized there.
func (s *SecretGRPCService) ListSecrets(ctx context.Context, req *pb.ListSecretsRequest) (*pb.ListSecretsResponse, error) {
	user, err := requireUser(ctx)
	if err != nil {
		return nil, err
	}
	listScope := core.Scope{ProjectID: uint(req.GetProjectId()), EnvironmentID: uint(req.GetEnvironmentId())}
	isMachine := user.ActorKind() == core.ActorTypeMachine
	// A token restricted away from secrets.read altogether is refused before any
	// storage read, as before; one confined to a scope is filtered row by row.
	if !core.PATMayReadSecrets(ctx) {
		return nil, status.Error(codes.PermissionDenied, "insufficient permissions to list secrets")
	}
	if isMachine {
		if listScope.ProjectID == 0 {
			return nil, status.Error(codes.InvalidArgument, "machine tokens must specify project_id")
		}
		if allowed, aerr := s.core.AuthorizePrincipal(ctx, user.ActorKind(), user.PrincipalID(), permSecretsRead, listScope); aerr != nil || !allowed {
			return nil, authorizeRefusal(ctx, aerr, "insufficient permissions to list secrets")
		}
	}
	if err := enforceProjectMFA(ctx, s.core, user, listScope.ProjectID); err != nil {
		return nil, err
	}

	page := max(int(req.GetPage()), 1)
	pageSize := int(req.GetPageSize())
	if pageSize < 1 || pageSize > 100 {
		pageSize = 20
	}

	filter := &models.SecretListFilter{
		Search:         optString(req.Search),
		ProjectID:      optUint(req.ProjectId),
		EnvironmentID:  optUint(req.EnvironmentId),
		Type:           optString(req.Type),
		Permission:     req.GetPermission(),
		ShowOwnedOnly:  req.GetShowOwnedOnly(),
		ShowSharedOnly: req.GetShowSharedOnly(),
		Page:           page,
		PageSize:       pageSize,
		ParentID:       optUint(req.ParentId),
		FolderOnly:     req.GetFolderOnly(),
	}

	var resp *models.SecretListResponse
	switch {
	case isMachine && (filter.ShowOwnedOnly || filter.ShowSharedOnly):
		// A machine owns nothing and has nothing shared with it (ADR-030).
		resp = &models.SecretListResponse{Page: page, PageSize: pageSize, TotalPages: 1}
	case isMachine:
		resp, err = s.core.ListSecretsInScope(ctx, filter)
	default:
		resp, err = s.core.ListReadableSecrets(ctx, user.UserID, user.PrincipalID(), filter)
	}
	if err != nil {
		switch {
		case errors.Is(err, core.ErrShareListOverCap):
			// The HTTP list answers this 422 ShareListOverCap (see ShareGRPCService.ListUserShares).
			return nil, status.Error(codes.FailedPrecondition, "secret list is over the per-request cap; narrow the filter first")
		case core.IsAuthorizeTransient(ctx, err):
			return nil, status.Error(codes.Unavailable, authorizeUnavailableMessage)
		}
		log.Printf("ListSecrets: %v", err)
		if serr, ok := storageUnavailableStatus(err); ok {
			return nil, serr
		}
		return nil, status.Error(codes.Internal, "failed to list secrets")
	}
	// enforceProjectMFA above no-ops for an unscoped or environment-only request, which
	// now lists rows from every project the caller reads: apply the per-project MFA
	// policy (ADR-037) over the projects of the rows returned, as ListSharedSecrets does (#G17).
	rowProjects := make([]uint, 0, len(resp.Secrets))
	for _, sec := range resp.Secrets {
		if sec != nil && sec.SecretNode != nil {
			rowProjects = append(rowProjects, sec.ProjectID)
		}
	}
	if err := enforceProjectMFAForProjects(ctx, s.core, user, rowProjects); err != nil {
		return nil, err
	}
	if resp.Truncated {
		// The response message has no truncation field; say it in a header, as the
		// HTTP body's truncated/truncated_reason do (INV-CORE-46 (d)).
		_ = grpc.SetHeader(ctx, metadata.Pairs(listTruncatedHeader, resp.TruncatedReason))
	}

	secrets := make([]*pb.Secret, 0, len(resp.Secrets))
	for _, sec := range resp.Secrets {
		secrets = append(secrets, sharingInfoToProto(sec))
	}
	return &pb.ListSecretsResponse{
		Secrets:     secrets,
		Total:       i64ToU32(resp.Total),
		Page:        intToU32(resp.Page),
		PageSize:    intToU32(resp.PageSize),
		TotalPages:  intToU32(resp.TotalPages),
		OwnedCount:  intToU32(resp.OwnedCount),
		SharedCount: intToU32(resp.SharedCount),
	}, nil
}

// GetSecretVersions returns a secret's version history (subject to access checks).
func (s *SecretGRPCService) GetSecretVersions(ctx context.Context, req *pb.GetSecretVersionsRequest) (*pb.GetSecretVersionsResponse, error) {
	user, err := requireUser(ctx)
	if err != nil {
		return nil, err
	}
	if err := authorizeSecretScoped(ctx, s.core, user, uint(req.GetId()), permSecretsRead); err != nil {
		return nil, err
	}
	// Machine principals are already authorized above by authorizeSecretScoped;
	// the per-user owner/sharing check (and its user-id requirement) does not
	// apply to them (W1 — see GetSecret).
	var versions []*models.SecretVersion
	if user.ActorKind() == core.ActorTypeMachine {
		versions, err = s.core.GetSecretVersions(ctx, uint(req.GetId()))
	} else {
		versions, err = s.core.GetSecretVersionsWithPermissionCheck(ctx, uint(req.GetId()), user.UserID)
	}
	if err != nil {
		return nil, mapSecretError(ctx, err)
	}
	// Audit the listing, mirroring the HTTP handler (secrets_versions.go) —
	// without this, listing version history over gRPC left no audit event, an
	// HTTP<->gRPC audit-parity gap invisible to anomaly detection (#168). It is
	// secret.versions_listed (with an access-log row of action "versions_list",
	// which anomaly detection reads), not secret.read: no value is returned
	// (AUDIT-UX-2, #2951).
	// Plain, unauthorized read, matching the HTTP handler's own GetSecret (not
	// GetSecretWithPermissionCheck) for this exact prefetch: authorizeSecretScoped
	// above already authorized this read, and GetSecretVersionsWithPermissionCheck
	// above authorizes it again — a second *WithPermissionCheck call here bought
	// nothing but a second CheckSecretPermission storage round trip (see
	// docs/findings/2026-09-23-FINDING-redundant-authz-prefetch.md). Best-effort
	// metadata fetch: a miss just skips the audit call.
	if secret, sErr := s.core.GetSecret(ctx, uint(req.GetId())); sErr == nil && secret != nil {
		auditCtx := core.DetachedAuditContext(ctx)
		ip, ua := interceptors.PeerIP(ctx), interceptors.ClientUserAgent(ctx)
		if auditErr := s.core.LogSecretVersionsListed(auditCtx, user.UserID, uint(req.GetId()), secret.ProjectID, user.Username, secret.Name, ip, ua); auditErr != nil {
			return nil, status.Error(codes.Internal, "failed to record audit trail")
		}
	}
	out := make([]*pb.SecretVersion, 0, len(versions))
	for _, v := range versions {
		out = append(out, &pb.SecretVersion{
			VersionNumber: intToU32(v.VersionNumber),
			CreatedAt:     timestamppb.New(v.CreatedAt),
			ReadCount:     intToU32(v.ReadCount),
		})
	}
	resp := &pb.GetSecretVersionsResponse{Versions: out}
	// Opt-in (#3444): the count is O(reads) over the access log (same default as GetSecret and REST).
	if req.GetIncludeTotalReads() {
		resp.TotalReads = s.totalReads(ctx, uint(req.GetId()))
	}
	return resp, nil
}

// GrantSecretACL grants (or updates) a per-secret ACL for a user.
// Requires secrets.manage at the secret's project scope.
func (s *SecretGRPCService) GrantSecretACL(ctx context.Context, req *pb.GrantSecretACLRequest) (*pb.SecretACLEntry, error) {
	user, err := requireUser(ctx)
	if err != nil {
		return nil, err
	}
	if req.GetSecretId() == 0 {
		return nil, status.Error(codes.InvalidArgument, errSecretIDRequired)
	}
	if req.GetUserId() == 0 {
		return nil, status.Error(codes.InvalidArgument, "user_id is required")
	}
	if len(req.GetPermissions()) == 0 {
		return nil, status.Error(codes.InvalidArgument, "at least one permission is required")
	}
	if err := authorizeSecretScoped(ctx, s.core, user, uint(req.GetSecretId()), permSecretsManage); err != nil {
		return nil, err
	}
	if err := s.core.GrantSecretACL(ctx, user.UserID, uint(req.GetSecretId()), uint(req.GetUserId()), req.GetPermissions()); err != nil {
		return nil, mapSecretACLError(ctx, err)
	}
	// Re-fetch so we can return the created/updated row with its ID and timestamps.
	acls, err := s.core.ListSecretACLs(ctx, uint(req.GetSecretId()))
	if err != nil {
		return nil, status.Error(codes.Internal, "failed to retrieve created ACL")
	}
	for _, a := range acls {
		if a.UserID == uint(req.GetUserId()) {
			return secretACLToProto(a), nil
		}
	}
	return nil, status.Error(codes.Internal, "ACL created but not found on re-fetch")
}

// RevokeSecretACL removes a per-secret ACL entry by its ID.
// Requires secrets.manage at the secret's project scope.
func (s *SecretGRPCService) RevokeSecretACL(ctx context.Context, req *pb.RevokeSecretACLRequest) (*emptypb.Empty, error) {
	user, err := requireUser(ctx)
	if err != nil {
		return nil, err
	}
	if req.GetSecretId() == 0 {
		return nil, status.Error(codes.InvalidArgument, errSecretIDRequired)
	}
	if req.GetAclId() == 0 {
		return nil, status.Error(codes.InvalidArgument, "acl_id is required")
	}
	if err := authorizeSecretScoped(ctx, s.core, user, uint(req.GetSecretId()), permSecretsManage); err != nil {
		return nil, err
	}
	if err := s.core.RevokeSecretACL(ctx, user.UserID, uint(req.GetSecretId()), uint(req.GetAclId())); err != nil {
		return nil, mapSecretACLError(ctx, err)
	}
	return &emptypb.Empty{}, nil
}

// ListSecretACLs returns all ACL grants for a secret.
// Requires secrets.manage at the secret's project scope.
func (s *SecretGRPCService) ListSecretACLs(ctx context.Context, req *pb.ListSecretACLsRequest) (*pb.ListSecretACLsResponse, error) {
	user, err := requireUser(ctx)
	if err != nil {
		return nil, err
	}
	if req.GetSecretId() == 0 {
		return nil, status.Error(codes.InvalidArgument, errSecretIDRequired)
	}
	if err := authorizeSecretScoped(ctx, s.core, user, uint(req.GetSecretId()), permSecretsManage); err != nil {
		return nil, err
	}
	acls, err := s.core.ListSecretACLs(ctx, uint(req.GetSecretId()))
	if err != nil {
		return nil, status.Error(codes.Internal, "failed to list ACLs")
	}
	entries := make([]*pb.SecretACLEntry, 0, len(acls))
	for _, a := range acls {
		entries = append(entries, secretACLToProto(a))
	}
	return &pb.ListSecretACLsResponse{Acls: entries}, nil
}

// secretACLToProto converts a models.SecretACL to its proto representation.
func secretACLToProto(a *models.SecretACL) *pb.SecretACLEntry {
	perms := core.DecodeSecretACLPerms(a.Permissions)
	return &pb.SecretACLEntry{
		Id:          uint64(a.ID),
		SecretId:    uint64(a.SecretID),
		UserId:      uint64(a.UserID),
		Permissions: perms,
		GrantedBy:   uint64(a.GrantedBy),
		CreatedAt:   a.CreatedAt.UTC().Format("2006-01-02T15:04:05Z"),
	}
}

// mapSecretACLError translates core ACL errors into gRPC status codes through the
// shared classifier (coreErrorStatus); the texts are this family's own and fixed, so a
// driver error never reaches the client (matches mapUserError's GRPC-003 remediation).
func mapSecretACLError(ctx context.Context, err error) error {
	return coreErrorStatus(ctx, err, coreErrorStatusOpts{op: "ACL operation", texts: coreErrorTexts{
		errclass.NotFound: "ACL or secret not found",
		// ERRSTRING-CLASS-1: GrantSecretACL's own validation is typed
		// (storage.ErrInvalidSecretACLRequest).
		errclass.InvalidInput:     "invalid ACL request",
		errclass.PermissionDenied: "not authorized to manage this secret's ACLs",
	}})
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

// requireUser returns the authenticated user from the context or an
// Unauthenticated error. The auth interceptor populates this on every
// non-public RPC.
// authorizeSecretScoped resolves a secret's project/environment and checks the
// permission AT that scope — mirroring the HTTP RequireScopedPermission gate, so
// gRPC enforces the same scoped-RBAC model as HTTP rather than the flat, global
// permission set. Routes through the shared authorizeScopedTarget (ADR-096 §4):
// a missing secret and a found-but-unauthorized one both deny as
// PermissionDenied by default, with a genuine NotFound reserved for a caller
// who holds perm at GLOBAL scope — closing the existence oracle across every
// project/tenant boundary without silently absorbing global-scope callers'
// legitimate "doesn't exist" answer into a denial. The downstream
// *WithPermissionCheck core calls still enforce ownership/share on top of this.
//
// The found-secret decision is core.AuthorizeSecretPrincipalForSecret — the SAME
// per-secret check HTTP's RequireScopedSecretPermission makes (role, per-secret ACL,
// and the #2941 share term) — not the role-only AuthorizePrincipal, which left a
// share-elevated member or an ACL grantee allowed on HTTP and denied on gRPC.
// share_authz_guard_test.go pins this.
//
// action (#3001 follow-up) names the secrets.write operation, as on HTTP: a write
// share elevates only allowlisted actions, and a secrets.write call naming none gets
// no elevation (share_authz_rpc_guard_test.go requires every one to name it). A
// refusal for a caller whose share covers secrets.write but not this action says so;
// that caller already knows the secret exists, so INV-GRPCSVC-02 is unaffected.
func authorizeSecretScoped(ctx context.Context, cs *core.KeyorixCore, actor *interceptors.UserContext, secretID uint, perm string, action ...core.SecretAction) error {
	var act core.SecretAction
	if len(action) > 0 {
		act = action[0]
	}
	// The core.NoteSecretRead* calls are no-ops unless a value read put a
	// denial note on ctx (GetSecretValue, #3273); they never change the answer.
	secret, err := cs.Storage().GetSecret(ctx, secretID)
	if err != nil {
		if !core.IsAuthorizeTransient(ctx, err) {
			// A read FAULT is an outage on a secret that may exist: the audit row
			// says internal_error for every caller, whatever the answer (as REST's
			// handleScopeResolutionError notes it). Only a true miss is not_found.
			reason := core.SecretReadDeniedNotFound
			if core.ReadFault(err) != nil {
				reason = core.SecretReadDeniedInternalError
			}
			core.NoteSecretReadDenial(ctx, reason)
		}
		return authorizeScopedTarget(ctx, cs, actor, perm, err, core.Scope{}, "secret not found")
	}
	core.NoteSecretReadSubject(ctx, secret)
	decision, aerr := cs.AuthorizeSecretPrincipalForSecretAction(ctx, actor.ActorKind(), actor.PrincipalID(), secret, perm, act)
	if aerr == nil && decision.ShareNotElevated {
		core.NoteSecretReadDenial(ctx, core.SecretReadDeniedForbidden)
		return status.Error(codes.PermissionDenied, core.ShareActionNotElevatedMessage)
	}
	if aerr != nil && core.IsAuthorizeTransient(ctx, aerr) {
		return authorizeRefusal(ctx, aerr, "insufficient permissions")
	}
	if aerr != nil || !decision.Allowed {
		core.NoteSecretReadDenial(ctx, core.SecretReadDeniedForbidden)
		return authorizeRefusal(ctx, aerr, "insufficient permissions")
	}
	if err := enforceProjectMFA(ctx, cs, actor, secret.ProjectID); err != nil {
		core.NoteSecretReadDenial(ctx, core.SecretReadDeniedMFARequired)
		return err
	}
	return nil
}

// mapSecretReadError is mapSecretError for a secret read whose authorization
// (authorizeSecretScoped, then the per-user check for a human) already passed:
// a refusal by the secret's own state gets its own code and fixed message
// (ERRMAP-1) instead of Internal — PermissionDenied for the access schedule,
// FailedPrecondition for expired, suspended and max-reads exhausted. The
// stable code the REST twin (server/http/handlers' sendSecretReadRefusal) puts
// in the `error` field rides here as an ErrorInfo detail's Reason. Never use it
// before authorization: a refusal names the secret's state, which would
// confirm the secret exists to a caller who cannot see it.
func mapSecretReadError(ctx context.Context, err error) error {
	refusal, ok := core.ClassifySecretReadRefusal(err)
	if !ok {
		return mapSecretError(ctx, err)
	}
	code := codes.FailedPrecondition
	if refusal.Kind == core.SecretReadRefusalDenied {
		code = codes.PermissionDenied
	}
	st := status.New(code, refusal.Message)
	info := &errdetails.ErrorInfo{Reason: refusal.Code, Domain: SecretReadRefusalDomain}
	if d := refusal.AgentRelease; d != nil {
		// The REST twin's `details` (ADR-061 A1 §3), flattened into ErrorInfo metadata.
		info.Metadata = map[string]string{
			"identity": d.Identity, "project": d.Project, "environment": d.Environment,
			"required_role": d.RequiredRole, "secret_name": d.Secret.Name, "secret_type": d.Secret.Type,
			"secret_classification": d.Secret.Classification,
		}
	}
	if withInfo, derr := st.WithDetails(info); derr == nil {
		st = withInfo
	}
	return st.Err()
}

// grpcReadRefusal is the reason for a refused GetSecretValue no layer noted:
// PermissionDenied is forbidden, NotFound not_found; any other failure (an
// audit-write failure on the success path, for one) is not a read refusal.
func grpcReadRefusal(err error) core.SecretReadDenialReason {
	switch status.Code(err) {
	case codes.PermissionDenied:
		return core.SecretReadDeniedForbidden
	case codes.NotFound:
		return core.SecretReadDeniedNotFound
	default:
		return ""
	}
}

// SecretReadRefusalDomain is the ErrorInfo.Domain of a secret-read refusal.
const SecretReadRefusalDomain = "keyorix.secrets"

// mapSecretMutationError is mapSecretError for the update and delete RPCs, which
// authorize inside core: a permission refusal that core reached because a TRANSIENT
// storage failure stopped the permission lookup is Unavailable (retry), not
// PermissionDenied (STORAGE-ERR-CLASS-4, INV-MW-authorize-lookup-error-is-503). A
// verdict, and any non-transient lookup error, stays the fail-closed denial.
func mapSecretMutationError(ctx context.Context, faults *core.AuthorizeFaultRecorder, err error) error {
	// The mutation's audit row could not be written, so nothing changed: Unavailable.
	if aerr, ok := auditUnavailableStatus(err); ok {
		return aerr
	}
	if errors.Is(err, core.ErrPermissionDenied) {
		if ferr := faults.Err(); ferr != nil {
			return authorizeRefusal(ctx, ferr, "access denied to this secret")
		}
	}
	return mapSecretError(ctx, err)
}

// mapSecretError translates core errors into gRPC status codes through the shared
// classifier (coreErrorStatus), like the other family mappers: an audit or storage read
// outage, a canceled request ctx and a permission-lookup outage answer Unavailable, a
// sentinel answers its class, and the texts below are this family's own and fixed.
//
// The pre-checks run only where the classifier table cannot say it:
//   - codes with no errclass class (ResourceExhausted, Aborted);
//   - core's per-refusal share text (ShareRefusalMessage);
//   - core.ErrSecretAlreadyExists, which has no sentinel-table row (REST's CreateSecret
//     handler answers it itself);
//   - the untyped rotation validation errors, which only have text to match.
//
// The last two run only for an error the classifier table leaves Internal
// (secretErrorUnclassified): an audit or storage outage or a partial mutation that also
// wraps ErrSecretAlreadyExists stays Unavailable, and a typed fault or sentinel whose text
// happens to contain "out of range" or "exceeds" keeps its class. ErrSecretAlreadyExists
// is a verdict, so it keeps AlreadyExists under a canceled ctx like the Conflict rows of
// the table do; the rotation text match is skipped for an authorize-transient error.
//
// The "name already exists" text is given only to the two name/version conflicts the old
// switch answered with it (ErrSecretAlreadyExists, ErrDuplicateSecretVersion); any other
// Conflict sentinel (ErrDuplicateSecretDependency, ...) gets the class's default text.
func mapSecretError(ctx context.Context, err error) error {
	// Checked via errors.As, BEFORE anything text-based: this error's own message
	// contains the substring "exceeds" (deliberately, so it names the actual limit),
	// which the rotation text match below would otherwise misreport as an invalid
	// rotation configuration instead of ResourceExhausted.
	if tooLarge, ok := errors.AsType[*core.SecretValueTooLargeError](err); ok {
		return status.Error(codes.ResourceExhausted, tooLarge.Error()) // nosemgrep: keyorix-raw-error-to-client -- SecretValueTooLargeError.Error() is a fixed-format string carrying only the submitted size and configured limit (both already known to the caller), never secret content
	}
	// W3 (Session W, 2026-09-29): under sustained heavy concurrent writes to the
	// SAME secret, the version-number retry loop can legitimately exhaust — this
	// is expected contention, not a server malfunction. codes.Aborted is gRPC's
	// canonical "concurrency issue, retry the whole operation" status (matches
	// the HTTP side's 409, see secrets_crud.go's sendUpdateSecretError).
	if errors.Is(err, core.ErrSecretVersionContentionExhausted) {
		return status.Error(codes.Aborted, "high write contention on this secret; retry the request")
	}
	// A write share covers the update but not its lifecycle change: core's fixed reason.
	if reason, ok := core.ShareRefusalMessage(err); ok {
		return status.Error(codes.PermissionDenied, reason)
	}
	unclassified := secretErrorUnclassified(err)
	// The refusal names only the caller's own ref, the backend and the backend's reason;
	// SetSecretAutoRotate produces it after the admin-authority gate.
	if msg, ok := core.RotationRefRefusalMessage(err); ok {
		return status.Error(codes.InvalidArgument, msg)
	}
	if unclassified && errors.Is(err, core.ErrSecretAlreadyExists) {
		return status.Error(codes.AlreadyExists, secretAlreadyExistsText)
	}
	if unclassified && !core.IsAuthorizeTransient(ctx, err) && isRotationValidationError(err) {
		// Fixed message, not the text: these are genuinely safe caller-echo validation
		// text today (rotation_executor.go), but "exceeds" in particular is used for
		// dozens of unrelated validations across internal/core; matching a coincidental
		// substring in some future wrapped error must not turn into a raw-error leak here
		// (matches mapUserError's GRPC-003 remediation).
		return status.Error(codes.InvalidArgument, "invalid rotation configuration")
	}
	// core.ErrSecretTargetInvalid (CreateSecret's target environment is missing or in
	// another project) is a NotFound row of the table, so a foreign environment reads
	// the same as a missing one.
	texts := coreErrorTexts{
		errclass.NotFound:         "secret not found",
		errclass.PermissionDenied: "access denied to this secret",
	}
	if errors.Is(err, storage.ErrDuplicateSecretVersion) {
		texts[errclass.Conflict] = secretAlreadyExistsText
	}
	return coreErrorStatus(ctx, err, coreErrorStatusOpts{op: "secret operation", texts: texts})
}

// secretAlreadyExistsText is the client text of a secret name or version that exists.
const secretAlreadyExistsText = "secret with this name already exists"

// secretErrorUnclassified reports whether the classifier table leaves err Internal: no
// partial mutation, no audit or storage outage and no sentinel with a class. Only such an
// error may be answered by mapSecretError's pre-checks that the table cannot express.
func secretErrorUnclassified(err error) bool {
	if _, ok := core.AsPartialMutationError(err); ok {
		return false
	}
	return errclass.Of(err) == errclass.Internal
}

// isRotationValidationError reports whether err is one of the untyped rotation
// validation errors of rotation_executor.go (no sentinel exists to match them by). It takes
// the error, not its text, so the text read stays visible to TestNoErrorTextClassification
// (which does not follow error text passed through a parameter).
func isRotationValidationError(err error) bool {
	msg := err.Error()
	for _, s := range []string{"unknown rotation charset", "out of range", "must be set together",
		"unknown rotation backend", "no rotation backends", "exceeds"} {
		if strings.Contains(msg, s) {
			return true
		}
	}
	return false
}

// Shared proto-conversion, pagination, and identity helpers live in conversions.go.
