package core

import (
	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/core/storage/storagetest"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/stretchr/testify/mock"
)

// allowOwnedReads lets the owned-row read decision of a mock-storage listing test pass:
// owned rows are decided by AuthorizeSecretsBatch (the read gate has no owner term), so
// a fixture that only wants the decoration path gives the caller one admin-bypass role
// and no ACL. The stubs are optional, so a test that never reaches them is unaffected.
func allowOwnedReads(m *storagetest.MockStorage) {
	m.On("ListSecretACLsByUser", mock.Anything, mock.Anything).Return([]*models.SecretACL{}, nil).Maybe()
	m.On("ListUserRoleGrants", mock.Anything, mock.Anything).Return([]storage.UserRoleGrant{{RoleID: 1, Bypass: true}}, nil).Maybe()
}
