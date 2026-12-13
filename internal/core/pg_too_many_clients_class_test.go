package core

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/assert"

	kxstorage "github.com/keyorixhq/keyorix/internal/storage"
)

// PG-STORAGE-UNAVAILABLE-1: a SQLSTATE 53300 refusal is a storage outage on every
// path. The typed error the database/sql pools return matches
// ErrStorageReadUnavailable; the native read pool (pgxpool) returns the driver's own
// error, which only serves the credential and permission lookups and is classified
// there as an outage too.
func TestTooManyClients_ClassifiedAsStorageOutage(t *testing.T) {
	pgErr := &pgconn.PgError{Code: "53300", Message: "sorry, too many clients already"}
	typed := fmt.Errorf("reading: %w", kxstorage.NewPostgresTooManyClientsError(pgErr))
	assert.True(t, IsStorageReadUnavailable(typed))
	assert.True(t, IsAuthorizeTransient(context.Background(), typed), "typed error: permission lookup is an outage")

	// the raw driver error from the native read pool's dial
	raw := fmt.Errorf("failed to connect to `host=db user=keyorix`: %w", pgErr)
	assert.True(t, IsAuthorizeTransient(context.Background(), raw), "raw 53300: permission lookup is an outage, not a denial")
	assert.ErrorIs(t, credentialLookupError(raw, "invalid token"), ErrAuthStorageUnavailable,
		"raw 53300: credential lookup is an outage, not an invalid token")

	// a plain error that only mentions it is neither
	assert.False(t, IsStorageReadUnavailable(errors.New("53300 too many clients")))
}
