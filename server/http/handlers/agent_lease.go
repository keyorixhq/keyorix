package handlers

// Agent leases (ADR-061 Amendment 1 §4): issue by reference and revoke-own.
// Authorization runs in core (KeyorixCore.AuthorizeLeaseRef / RevokeOwnLease),
// not in route middleware: the scope comes from the ref, and the caller's
// authority is checked before the config name is looked up.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/server/middleware"
)

// IssueLeaseByRef handles POST /api/v1/dynamic-secrets/issue?ref=project/env/config-name.
// Gate: dynamic_secrets.lease or secrets.write at the ref's (project, environment)
// scope; an agent identity needs dynamic_secrets.lease itself. No such project or
// environment answers 403 like a denial; no such config at an authorized scope, 404.
func (h *DynamicSecretHandler) IssueLeaseByRef(w http.ResponseWriter, r *http.Request) {
	userCtx, ok := mustGetUser(w, r)
	if !ok {
		return
	}
	ref := r.URL.Query().Get("ref")
	scope, err := h.coreService.AuthorizeLeaseRef(r.Context(), ref, userCtx.UserID)
	if err != nil {
		h.refuseLeaseRef(w, r, err)
		return
	}
	if blocked, fault := middleware.ProjectMFAVerdict(r, h.coreService, scope.ProjectID); blocked || fault != nil {
		middleware.WriteProjectMFARefusal(w, fault)
		return
	}
	var body struct {
		TTLSeconds int `json:"ttl_seconds"`
	}
	// The body is optional (default TTL on absence); a malformed one is refused,
	// never read as "no TTL asked".
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil && !errors.Is(err, io.EOF) {
		sendError(w, "InvalidBody", "invalid JSON request body", http.StatusBadRequest, nil)
		return
	}
	lease, err := h.coreService.IssueLeaseByRef(r.Context(), ref, body.TTLSeconds, userCtx.UserID)
	if err != nil {
		if sendStorageUnavailable(w, err) || sendAuditUnavailable(w, err) {
			return
		}
		msg := dynamicSecretClientMessage(err, fmt.Sprintf("Error issuing dynamic-secret lease for %q", ref))
		sendError(w, "Error", msg, dynamicSecretStatus(err, http.StatusBadGateway), nil)
		return
	}
	sendSuccess(w, lease, "Credential issued — it is shown once and will auto-revoke at expiry.")
}

// refuseLeaseRef answers a failed AuthorizeLeaseRef: 400 for a malformed ref,
// 403 for a denial, 503 for a permission lookup that failed (never allowed).
func (h *DynamicSecretHandler) refuseLeaseRef(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, core.ErrValidation):
		sendError(w, "BadRequest", err.Error(), http.StatusBadRequest, nil)
	case errors.Is(err, core.ErrPermissionDenied):
		sendError(w, "Forbidden", "Insufficient permissions", http.StatusForbidden, nil)
	default:
		h.denyAuthz(w, r, false, err)
	}
}

// RevokeOwnLease handles POST /api/v1/dynamic-secrets/leases/{leaseID}/revoke-own:
// revoke a lease the caller issued. Another identity's lease, or an unknown id,
// is 403 (core.ErrLeaseNotOwn).
func (h *DynamicSecretHandler) RevokeOwnLease(w http.ResponseWriter, r *http.Request) {
	userCtx, ok := mustGetUser(w, r)
	if !ok {
		return
	}
	leaseID := chi.URLParam(r, "leaseID")
	if err := h.coreService.RevokeOwnLease(r.Context(), leaseID, userCtx.UserID); err != nil {
		if sendStorageUnavailable(w, err) || sendAuditUnavailable(w, err) {
			return
		}
		msg := dynamicSecretClientMessage(err, "Error revoking own dynamic-secret lease")
		if errors.Is(err, core.ErrLeaseNotOwn) {
			msg = err.Error()
		}
		sendError(w, "Error", msg, dynamicSecretStatus(err, http.StatusBadGateway), nil)
		return
	}
	sendSuccess(w, map[string]any{"lease_id": leaseID, "status": "revoked"}, "Lease revoked.")
}

// AgentAccessHandler serves the calling agent's read-only access view.
type AgentAccessHandler struct {
	coreService *core.KeyorixCore
}

// NewAgentAccessHandler creates an AgentAccessHandler.
func NewAgentAccessHandler(coreService *core.KeyorixCore) *AgentAccessHandler {
	return &AgentAccessHandler{coreService: coreService}
}

// GetAccess handles GET /api/v1/agent/access: the secret refs the calling agent
// identity may read (each marked released or not) and the dynamic configs it
// may lease from. Never a value or a credential. Any other principal is 403.
func (h *AgentAccessHandler) GetAccess(w http.ResponseWriter, r *http.Request) {
	if _, ok := mustGetUser(w, r); !ok {
		return
	}
	view, err := h.coreService.AgentAccess(r.Context())
	if err != nil {
		if errors.Is(err, core.ErrPermissionDenied) {
			sendError(w, "Forbidden", err.Error(), http.StatusForbidden, nil)
			return
		}
		if sendStorageUnavailable(w, err) {
			return
		}
		refuseUnlessAuthorized(w, r, false, err, func() {
			sendError(w, "Forbidden", "Insufficient permissions", http.StatusForbidden, nil)
		})
		return
	}
	sendSuccess(w, view, "Access view of the calling agent identity.")
}
