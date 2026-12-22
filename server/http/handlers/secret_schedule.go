// secret_schedule.go — temporal access schedule handlers.
//
// Routes (under /api/v1/secrets/{id}/schedule):
//
//	GET    /{id}/schedule — return the current schedule; 404 when none set
//	PUT    /{id}/schedule — set/replace the schedule; body: {allowed_days, start_hour, end_hour, timezone}
//	DELETE /{id}/schedule — remove the schedule (idempotent)
//
// All three routes require secrets.manage at the secret's project scope.
package handlers

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/server/middleware"
)

// GetSecretSchedule handles GET /api/v1/secrets/{id}/schedule.
func (h *SecretHandler) GetSecretSchedule(w http.ResponseWriter, r *http.Request) {
	secretID, err := strconv.ParseUint(chi.URLParam(r, "id"), 10, 32)
	if err != nil {
		h.sendError(w, "InvalidParameter", errInvalidSecretID, http.StatusBadRequest, nil)
		return
	}
	sched, err := h.coreService.GetSecretSchedule(r.Context(), uint(secretID))
	if err != nil {
		log.Printf("GetSecretSchedule error for secret %d: %v", uint(secretID), err)
		h.sendError(w, "Error", clientSafe(err), http.StatusInternalServerError, nil)
		return
	}
	if sched == nil {
		h.sendError(w, "NotFound", "no schedule configured for this secret", http.StatusNotFound, nil)
		return
	}
	h.sendSuccess(w, sched, "")
}

// SetSecretSchedule handles PUT /api/v1/secrets/{id}/schedule.
func (h *SecretHandler) SetSecretSchedule(w http.ResponseWriter, r *http.Request) {
	secretID, err := strconv.ParseUint(chi.URLParam(r, "id"), 10, 32)
	if err != nil {
		h.sendError(w, "InvalidParameter", errInvalidSecretID, http.StatusBadRequest, nil)
		return
	}
	// The spec requires allowed_days, start_hour and end_hour and declares them
	// non-nullable. Pointers tell an absent or null member from an explicit zero
	// value: a missing start_hour used to read as 0 and open the window at
	// midnight (#5791). An explicit start_hour of 0 stays valid.
	var body struct {
		AllowedDays *string `json:"allowed_days"`
		StartHour   *int    `json:"start_hour"`
		EndHour     *int    `json:"end_hour"`
		Timezone    string  `json:"timezone"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		h.sendError(w, "InvalidJSON", errInvalidJSON, http.StatusBadRequest, nil)
		return
	}
	for _, missing := range []struct {
		name string
		set  bool
	}{
		{"allowed_days", body.AllowedDays != nil},
		{"start_hour", body.StartHour != nil},
		{"end_hour", body.EndHour != nil},
	} {
		if !missing.set {
			h.sendError(w, "InvalidParameter", missing.name+" is required and must not be null", http.StatusBadRequest, nil)
			return
		}
	}
	if body.Timezone == "" {
		body.Timezone = "UTC"
	}
	var actorID uint
	if userCtx := middleware.GetUserFromContext(r.Context()); userCtx != nil {
		actorID = userCtx.UserID
	}
	// Tagged: core writes the secret.schedule_set row inside the write's
	// transaction (owed for a first schedule, fail closed for a replacement).
	sched, err := h.coreService.SetSecretSchedule(core.WithMutationAuditActor(r.Context(), actorID), uint(secretID), *body.AllowedDays, *body.StartHour, *body.EndHour, body.Timezone)
	if err != nil {
		if sendAuditUnavailable(w, err) {
			return
		}
		if errors.Is(err, core.ErrSecretScheduleChangedConcurrently) {
			// The text carries the secret ID and a retry hint, nothing else.
			h.sendError(w, "Conflict", err.Error(), http.StatusConflict, nil)
			return
		}
		// Only validateScheduleParams' refusals are the caller's fault (400, their
		// own text). Anything else is the server's: a storage error used to be
		// answered 400 too, telling the caller to fix a valid request during an
		// outage (#5789). The classifier answers it 500 (clientSafe text, cause
		// logged) or 503 for a read fault.
		if errors.Is(err, core.ErrValidation) {
			h.sendError(w, "Error", err.Error(), http.StatusBadRequest, nil)
			return
		}
		answerCoreError(w, r, err, coreErrorAnswer{op: fmt.Sprintf("setting the schedule of secret %d", uint(secretID))})
		return
	}
	h.sendSuccess(w, sched, "schedule set")
}

// DeleteSecretSchedule handles DELETE /api/v1/secrets/{id}/schedule.
func (h *SecretHandler) DeleteSecretSchedule(w http.ResponseWriter, r *http.Request) {
	secretID, err := strconv.ParseUint(chi.URLParam(r, "id"), 10, 32)
	if err != nil {
		h.sendError(w, "InvalidParameter", errInvalidSecretID, http.StatusBadRequest, nil)
		return
	}
	var actorID uint
	if userCtx := middleware.GetUserFromContext(r.Context()); userCtx != nil {
		actorID = userCtx.UserID
	}
	// Tagged: core writes the secret.schedule_deleted row inside the delete's
	// transaction and fails closed (no schedule = readable at any time).
	if err := h.coreService.DeleteSecretSchedule(core.WithMutationAuditActor(r.Context(), actorID), uint(secretID)); err != nil {
		if sendAuditUnavailable(w, err) {
			return
		}
		log.Printf("DeleteSecretSchedule error for secret %d: %v", uint(secretID), err)
		h.sendError(w, "Error", clientSafe(err), http.StatusInternalServerError, nil)
		return
	}
	h.sendSuccess(w, map[string]bool{"deleted": true}, "schedule removed")
}
