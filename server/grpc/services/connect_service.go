package services

import (
	"context"
	"errors"
	"log"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/server/grpc/interceptors"
	pb "github.com/keyorixhq/keyorix/server/proto/pb"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
)

// ConnectGRPCService implements pb.ConnectServiceServer — the read-through
// federation surface over gRPC (ADR-043), mirroring the HTTP /connect routes. Both
// read RPCs require connect.read (ADR-044) at global scope or in the project that
// owns the connector (core.AuthorizeConnectRead, ADR-082 D-A). Values are proxied
// on demand and never persisted.
type ConnectGRPCService struct {
	pb.UnimplementedConnectServiceServer
	core *core.KeyorixCore
}

var _ pb.ConnectServiceServer = (*ConnectGRPCService)(nil)

// NewConnectService creates a connect gRPC service.
func NewConnectService(coreService *core.KeyorixCore) *ConnectGRPCService {
	return &ConnectGRPCService{core: coreService}
}

// connectReadRefusal maps a refused connect.read gate to the REST route's refusal
// text (core.ConnectReadDeniedMessage); a lookup fault keeps authorizeRefusal's
// Unavailable answer.
func connectReadRefusal(ctx context.Context, err error) error {
	return authorizeRefusal(ctx, err, core.ConnectReadDeniedMessage)
}

// authorizeConnectRead is the gate for one connector (ReadSecret): connect.read
// at global scope, or in the project that owns connector, whose MFA policy then
// applies (core.AuthorizeConnectRead). The same decision as the REST handler.
func authorizeConnectRead(ctx context.Context, cs *core.KeyorixCore, actor *interceptors.UserContext, connector string) error {
	allowed, mfaProjectID, err := cs.AuthorizeConnectRead(ctx, actor.ActorKind(), actor.PrincipalID(), connector)
	if err != nil || !allowed {
		return connectReadRefusal(ctx, err)
	}
	return enforceProjectMFA(ctx, cs, actor, mfaProjectID)
}

// ListConnectors returns the connector names the caller can reach (ADR-082 §E) —
// discovery is filtered by ownership so a caller never sees a connector name they
// cannot subsequently read.
func (s *ConnectGRPCService) ListConnectors(ctx context.Context, _ *emptypb.Empty) (*pb.ConnectorList, error) {
	actor, err := requireUser(ctx)
	if err != nil {
		return nil, err
	}
	authority, err := s.core.ConnectReadAuthorityFor(ctx, actor.ActorKind(), actor.PrincipalID())
	if err != nil || !authority.Allowed() {
		return nil, connectReadRefusal(ctx, err)
	}
	if !authority.Global {
		if err := enforceProjectMFAForProjects(ctx, s.core, actor, authority.Projects); err != nil {
			return nil, err
		}
	}
	names, err := s.core.ConnectListableConnectorNames(ctx, actor.ActorKind(), actor.PrincipalID(), authority)
	if err != nil {
		log.Printf("Error listing readable connectors: %v", err)
		return nil, status.Error(codes.Internal, clientSafe(err))
	}
	return &pb.ConnectorList{Connectors: names}, nil
}

// ReadSecret proxies a read-through of a secret's current value from a connector.
func (s *ConnectGRPCService) ReadSecret(ctx context.Context, req *pb.ReadFederatedSecretRequest) (*pb.FederatedSecretValue, error) {
	actor, err := requireUser(ctx)
	if err != nil {
		return nil, err
	}
	if err := authorizeConnectRead(ctx, s.core, actor, req.GetConnector()); err != nil {
		return nil, err
	}
	if req.GetRef() == "" {
		return nil, status.Error(codes.InvalidArgument, "ref is required")
	}
	value, err := s.core.ReadFederatedSecret(ctx, actor.ActorKind(), actor.PrincipalID(), req.GetConnector(), req.GetRef())
	if err != nil {
		if out, ok := storageUnavailableStatus(err); ok {
			return nil, out
		}
		// The success row was refused: the value was withheld (audit before disclosure).
		if out, ok := auditUnavailableStatus(err); ok {
			return nil, out
		}
		if errors.Is(err, core.ErrPermissionDenied) {
			return nil, status.Error(codes.PermissionDenied, err.Error()) // nosemgrep: keyorix-raw-error-to-client -- matched by errors.Is(core.ErrPermissionDenied), a typed core authorization refusal built from core's own fixed text (no backend/driver text; storage faults are handled above by storageUnavailableStatus); REST sends the same text with its 403
		}
		msg := err.Error()
		code := codes.FailedPrecondition
		if !isSafeConnectError(err) {
			log.Printf("Error reading federated secret via connector %q: %v", req.GetConnector(), err)
			msg = clientSafe(err)
			code = codes.Internal
		}
		return nil, status.Error(code, msg)
	}
	return &pb.FederatedSecretValue{
		Connector: req.GetConnector(),
		Ref:       req.GetRef(),
		Value:     value,
	}, nil
}

// ListRefGrants returns all per-reference grants (ADR-045). Gated by roles.read —
// grants are role-authorization config, mirroring the HTTP /connect/ref-grants routes.
func (s *ConnectGRPCService) ListRefGrants(ctx context.Context, _ *emptypb.Empty) (*pb.ConnectRefGrantList, error) {
	actor, err := requireUser(ctx)
	if err != nil {
		return nil, err
	}
	if err := authorizeGlobal(ctx, s.core, actor, "roles.read"); err != nil {
		return nil, err
	}
	grants, err := s.core.ListConnectRefGrants(ctx)
	if err != nil {
		log.Printf("Error listing connect ref-grants: %v", err)
		return nil, status.Error(codes.Internal, clientSafe(err))
	}
	out := make([]*pb.ConnectRefGrant, 0, len(grants))
	for _, g := range grants {
		out = append(out, &pb.ConnectRefGrant{
			Id:        intToU32(int(g.ID)),
			RoleId:    intToU32(int(g.RoleID)),
			Connector: g.Connector,
			RefPrefix: g.RefPrefix,
			ExpiresAt: timePtrToTs(g.ExpiresAt),
		})
	}
	return &pb.ConnectRefGrantList{Grants: out}, nil
}

// CreateRefGrant adds a per-reference grant. Gated by roles.write. ExpiresAt is
// optional (ADR-045 follow-up): omitted/nil makes the grant permanent, mirroring
// how share creation handles an optional expiry.
func (s *ConnectGRPCService) CreateRefGrant(ctx context.Context, req *pb.CreateConnectRefGrantRequest) (*pb.ConnectRefGrant, error) {
	actor, err := requireUser(ctx)
	if err != nil {
		return nil, err
	}
	if err := authorizeGlobal(ctx, s.core, actor, "roles.write"); err != nil {
		return nil, err
	}
	g, err := s.core.CreateConnectRefGrant(ctx, actor.PrincipalID(), uint(req.GetRoleId()), req.GetConnector(), req.GetRefPrefix(), tsToTimePtr(req.GetExpiresAt()))
	if err != nil {
		if aerr, ok := auditUnavailableStatus(err); ok {
			return nil, aerr
		}
		if serr, ok := storageUnavailableStatus(err); ok {
			return nil, serr
		}
		msg := err.Error()
		code := codes.InvalidArgument
		if !isSafeConnectError(err) {
			log.Printf("Error creating connect ref-grant: %v", err)
			msg = clientSafe(err)
			code = codes.Internal
		}
		return nil, status.Error(code, msg)
	}
	return &pb.ConnectRefGrant{
		Id:        intToU32(int(g.ID)),
		RoleId:    intToU32(int(g.RoleID)),
		Connector: g.Connector,
		RefPrefix: g.RefPrefix,
		ExpiresAt: timePtrToTs(g.ExpiresAt),
	}, nil
}

// DeleteRefGrant removes a per-reference grant by id. Gated by roles.write.
func (s *ConnectGRPCService) DeleteRefGrant(ctx context.Context, req *pb.DeleteConnectRefGrantRequest) (*emptypb.Empty, error) {
	actor, err := requireUser(ctx)
	if err != nil {
		return nil, err
	}
	if err := authorizeGlobal(ctx, s.core, actor, "roles.write"); err != nil {
		return nil, err
	}
	if err := s.core.DeleteConnectRefGrant(ctx, actor.PrincipalID(), uint(req.GetId())); err != nil {
		if aerr, ok := auditUnavailableStatus(err); ok {
			return nil, aerr
		}
		if serr, ok := storageUnavailableStatus(err); ok {
			return nil, serr
		}
		log.Printf("Error deleting connect ref-grant %d: %v", req.GetId(), err)
		return nil, status.Error(codes.Internal, clientSafe(err))
	}
	return &emptypb.Empty{}, nil
}
