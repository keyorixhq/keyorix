package fixture

// Invite is a stringly-typed lifecycle: the vocabulary is the comment list,
// plus whatever the code assigns, compares or updates.
type Invite struct {
	State string // pending | accepted | revoked
}

// Query stands in for a gorm chain; only the call shape matters.
type Query struct{}

func (q Query) Model(any) Query              { return q }
func (q Query) Where(string, ...any) Query   { return q }
func (q Query) Update(string, any) Query     { return q }
func (q Query) Updates(map[string]any) Query { return q }

func Accept(i *Invite) {
	if i.State == "pending" {
		i.State = "accepted"
	}
}

func Revoke(q Query) {
	q.Model(&Invite{}).Where("state = ?", "pending").Update("state", "revoked")
}

// Expire plants a value the comment list never mentioned.
func Expire(q Query) {
	q.Model(&Invite{}).Updates(map[string]any{"state": "expired"})
}

// Reject has no model in its chain; the value is declared by exactly one
// vocabulary, so the store is attributed to Invite.State.
func Reject(q Query) {
	q.Update("state", "revoked")
}

// Unknown has no model and a value no vocabulary declares: listed, not guessed.
func Unknown(q Query) {
	q.Update("state", "mystery")
}
