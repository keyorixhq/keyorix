// Package fixture is a toy lifecycle for the statevocab tests. It plants three
// things the tool must find: a constant nothing references (StatusArchived),
// a transition the documented machine does not have (Active -> Pending in
// Reopen) and a type with too few constants to count as enum-like.
package fixture

type Status string

const (
	StatusPending  Status = "pending"
	StatusActive   Status = "active"
	StatusRevoked  Status = "revoked"
	StatusArchived Status = "archived" // planted: never referenced
)

// Pair has two constants only: not enum-like.
type Pair int

const (
	PairA Pair = iota
	PairB
)

type Account struct {
	Status Status
	Pair   Pair
}

func New() *Account { return &Account{Status: StatusPending} }

func (a *Account) Activate() {
	if a.Status == StatusPending {
		a.Status = StatusActive
	}
}

func (a *Account) Revoke() {
	switch a.Status {
	case StatusPending, StatusActive:
		a.Status = StatusRevoked
	}
}

// Reopen is the planted extra transition: the documented machine has no edge
// from active back to pending.
func (a *Account) Reopen() {
	if a.Status == StatusActive {
		a.Status = StatusPending
	}
}

func (a *Account) Reset() { a.Status = "" }

func (a *Account) Flip() { a.Pair = PairB }
