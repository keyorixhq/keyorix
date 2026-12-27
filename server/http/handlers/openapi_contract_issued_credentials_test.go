// openapi_contract_issued_credentials_test.go — ADR-074 coverage for the three
// offboarding-view operations (INFOSEC-LEASE-HOLDER-1, issued_credentials.go). Each
// test drives the real handler through its happy path and calls
// contracttest.AssertOpenAPIResponse so the operation is exercised, not just listed.
package handlers

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/server/http/handlers/contracttest"
)

func TestContractIssuedCredentials_ListUser(t *testing.T) {
	h, _, _ := machineHandlerWithDB(t)

	req := withUserCtx(withChiParamsPR2(
		httptest.NewRequest(http.MethodGet, "/api/v1/users/1/issued-credentials", nil),
		"id", "1",
	))
	w := httptest.NewRecorder()
	h.ListUserIssuedCredentials(w, req)

	contracttest.AssertOpenAPIResponse(t, req, w)
	require.Equal(t, http.StatusOK, w.Code)
}

func TestContractIssuedCredentials_ListProjectMember(t *testing.T) {
	h, _, projID := machineHandlerWithDB(t)

	req := withUserCtx(withChiParamsPR2(
		httptest.NewRequest(http.MethodGet, "/api/v1/projects/1/members/1/issued-credentials", nil),
		"id", machineUintToStr(projID), "userId", "1",
	))
	w := httptest.NewRecorder()
	h.ListProjectMemberIssuedCredentials(w, req)

	contracttest.AssertOpenAPIResponse(t, req, w)
	require.Equal(t, http.StatusOK, w.Code)
}

func TestContractIssuedCredentials_ListMachine(t *testing.T) {
	h, db, projID := machineHandlerWithDB(t)
	machine := &models.MachineIdentity{ProjectID: projID, Name: "svc-issued", IdentityType: "service", State: "active"}
	require.NoError(t, db.Create(machine).Error)

	req := withUserCtx(withChiParamsPR2(
		httptest.NewRequest(http.MethodGet, "/api/v1/projects/1/machine-identities/1/issued-credentials", nil),
		"id", machineUintToStr(projID), "machineId", machineUintToStr(machine.ID),
	))
	w := httptest.NewRecorder()
	h.ListMachineIssuedCredentials(w, req)

	contracttest.AssertOpenAPIResponse(t, req, w)
	require.Equal(t, http.StatusOK, w.Code)
}
