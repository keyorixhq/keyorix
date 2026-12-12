package store_test

import (
	"errors"
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

// TestPGDivergenceExcuse_JudgedFromPayloadNotErrorText is the KFZ-2026-179 record: the
// "pg-text-encoding-reject" excuse used to key on PG's error text, so any PG error that
// mentioned SQLSTATE 22021 excused a divergence whatever the payload was. It must follow the
// payload AND the structured SQLSTATE: only an input invalid for a PG text column, refused by
// PG with a *pgconn.PgError of class 22021 while SQLite accepted it. Any other PG error on
// an invalid payload stays a finding.
func TestPGDivergenceExcuse_JudgedFromPayloadNotErrorText(t *testing.T) {
	pgReject := &pgconn.PgError{Code: "22021", Message: "invalid byte sequence for encoding \"UTF8\""}
	wrapped := fmt.Errorf("list secrets: %w", pgReject)
	textOnly := errors.New("ERROR: invalid byte sequence for encoding \"UTF8\" (SQLSTATE 22021)")
	otherState := &pgconn.PgError{Code: "42601"}
	other := errors.New("connection reset")
	cases := []struct {
		name        string
		payload     string
		sErr, pErr  error
		wantExcused bool
	}{
		{"invalid utf8, pg refuses", "a\xffb", nil, pgReject, true},
		{"NUL, pg refuses", "a\x00b", nil, pgReject, true},
		{"valid payload, pg error mentions 22021", "plain", nil, pgReject, false},
		{"invalid payload, pg accepted", "a\xffb", nil, nil, false},
		{"invalid utf8, pg refuses through a wrapped chain", "a\xffb", nil, wrapped, true},
		{"invalid payload, unrelated pg error", "a\xffb", nil, other, false},
		{"invalid payload, pg error text says 22021 but not a PgError", "a\xffb", nil, textOnly, false},
		{"invalid payload, other SQLSTATE", "a\xffb", nil, otherState, false},
		{"invalid payload, sqlite errored, pg refused", "a\xffb", other, pgReject, false},
		{"valid payload, unrelated pg error", "plain", nil, other, false},
	}
	for _, c := range cases {
		if got := pgDivergenceExcused(c.payload, c.sErr, c.pErr); got != c.wantExcused {
			t.Errorf("%s: excused=%v want %v", c.name, got, c.wantExcused)
		}
	}
}
