package core

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// TestNameText_CreateOwnPATRefusesUnsafeNames: a token name is refused when it holds a
// control character, a bidirectional formatting character or invalid UTF-8, with the
// same generic text as the other names, and no token row is written.
func TestNameText_CreateOwnPATRefusesUnsafeNames(t *testing.T) {
	t.Parallel()
	require.NoError(t, i18n.InitializeForTesting())
	ctx := context.Background()
	for label, name := range unsafeNames {
		t.Run(label, func(t *testing.T) {
			ms := new(MockStorage)
			c := NewKeyorixCore(ms)
			// Expectations let a missing refusal fail the assertions below instead of
			// panicking in the mock; the call itself is what AssertNotCalled forbids.
			ms.On("CreatePersonalAccessToken", ctx, mock.AnythingOfType("*models.PersonalAccessToken")).
				Return(&models.PersonalAccessToken{ID: 1}, nil).Maybe()
			ms.On("LogAuditEvent", ctx, mock.AnythingOfType("*models.AuditEvent")).Return(nil).Maybe()
			res, err := c.CreateOwnPAT(ctx, 1, name, nil, nil, 0, 0, nil)
			assert.Nil(t, res)
			assertNameRefusal(t, err, ErrValidation, "token name", name)
			ms.AssertNotCalled(t, "CreatePersonalAccessToken", mock.Anything, mock.Anything)
		})
	}
}

// TestNameText_CreateOwnPATKeepsOrdinaryNames: the rule refuses control and formatting
// characters only; the stored name stays the trimmed one, as before.
func TestNameText_CreateOwnPATKeepsOrdinaryNames(t *testing.T) {
	t.Parallel()
	require.NoError(t, i18n.InitializeForTesting())
	ctx := context.Background()
	for _, name := range append([]string{"  ci token \t\n"}, safeNames...) {
		ms := new(MockStorage)
		c := NewKeyorixCore(ms)
		var captured *models.PersonalAccessToken
		ms.On("CreatePersonalAccessToken", ctx, mock.AnythingOfType("*models.PersonalAccessToken")).
			Run(func(args mock.Arguments) { captured = args.Get(1).(*models.PersonalAccessToken) }).
			Return(&models.PersonalAccessToken{ID: 1}, nil)
		ms.On("LogAuditEvent", ctx, mock.AnythingOfType("*models.AuditEvent")).Return(nil)

		_, err := c.CreateOwnPAT(ctx, 1, name, nil, nil, 0, 0, nil)
		require.NoError(t, err, "safe name %q", name)
		require.NotNil(t, captured)
		assert.NotEmpty(t, captured.Name)
		assert.Equal(t, strings.TrimSpace(name), captured.Name)
	}
}
