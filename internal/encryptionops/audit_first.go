// audit_first.go — the audit-first seam of the state-changing operations
// (#4720 leftover, AUDIT-ADMIN-TAILS-DEC-1). The admin tree records each
// command in the audit chain before it acts. Written by the caller before the
// call, that record also landed for a command this package then refused (wrong
// passphrase, a live server holding the key lock, missing keys), followed by a
// `<event>_failed` row for a change that was never attempted. The caller now
// hands its audit write to the operation, which runs it at the one point that
// tells the two apart: every refusal check has passed and nothing is written
// yet.
package encryptionops

// Option configures one call of a state-changing operation of this package.
type Option func(*options)

type options struct {
	auditFirst func() error
}

// WithAuditFirst makes the operation call write once all of its refusal
// checks have passed and before its first write of its own, and on every path
// that returns nil (a no-op such as "already enabled" or "nothing to clean up"
// included), at most once. When write fails the operation returns write's error
// unchanged and changes nothing.
//
// Not this operation's write, and so allowed before write: the crash recovery
// openKeyWriter runs under the key lock (promoting an interrupted rotation's
// pending DEK, finishing an interrupted rotate-kek the key-set manifest proves
// finishable). It completes an earlier command's change, exactly as the
// server's own start does, and must run before the passphrase check that is the
// last refusal.
//
// Two operations call write before a refusal they cannot move ahead of their
// first write: `init` and `auth-encryption enable` without keys, whose key
// creation (Service.Initialize) is itself the step that checks the passphrase
// against existing keys. A wrong passphrase there is recorded as the event plus
// its `_failed` row. The same two re-check an interrupted restore's journal
// under the exclusive key lock after the write, right before Initialize; it was
// checked before the write as well, so only a restore that started in between
// is recorded that way.
func WithAuditFirst(write func() error) Option {
	return func(o *options) { o.auditFirst = write }
}

func collectOptions(opts []Option) *options {
	o := &options{}
	for _, opt := range opts {
		opt(o)
	}
	return o
}

// beforeFirstWrite runs the audit write once; a no-op without WithAuditFirst.
func (o *options) beforeFirstWrite() error {
	if o.auditFirst == nil {
		return nil
	}
	write := o.auditFirst
	o.auditFirst = nil
	return write()
}
