package ports

import "context"

// AuditAnchor is one published audit checkpoint (ADR-127 §5.1): the fields
// of an `admin audit export-checkpoint` file
// (internal/auditverify.ExternalAnchorBundle), which internal/core cannot
// import (ADR-109, INV-AUDITVERIFY-01 the other way round).
type AuditAnchor struct {
	ChainedEvents  int64
	HeadID         uint
	HeadHash       string
	KeyVersion     string
	Signature      string
	AnchorToken    []byte
	AnchorProvider string
	// DeploymentID binds the anchor to one deployment (#5291); empty before
	// an id is minted.
	DeploymentID string
}

// AuditAnchorFile is one `*.json` entry of the anchor directory. Anchor is
// nil when Problem says why the entry is not an anchor; such an entry is
// reported, never trusted.
type AuditAnchorFile struct {
	Path    string
	Anchor  *AuditAnchor
	Problem string
}

// AuditAnchorPublisher is the anchor directory of audit.anchor_publication.dir
// (ADR-127 §5.1-§5.3, Amendment 1). server/ wires internal/auditanchor's
// file implementation; internal/core holds it behind this interface.
type AuditAnchorPublisher interface {
	// Dir names the directory, for messages.
	Dir() string
	// PublishAuditAnchor writes a as its own file, created exclusively. A file
	// of the same name with identical bytes is success (a retry, another
	// replica); with other bytes it is an error. It never overwrites, renames
	// or deletes a file and never creates the directory.
	PublishAuditAnchor(ctx context.Context, a AuditAnchor) (path string, err error)
	// AnchorPublished reports whether the file a would be published as exists.
	AnchorPublished(ctx context.Context, a AuditAnchor) (bool, error)
	// ReadAuditAnchors reads every `*.json` entry. A directory that is missing
	// or cannot be read is an error, never an empty list. It calls
	// ReportAuditAnchorReadProgress(ctx) after the listing and after each
	// entry: the server gives up on a read that reports no progress for its
	// bound, not on one that is merely long (a large directory).
	ReadAuditAnchors(ctx context.Context) ([]AuditAnchorFile, error)
}

type auditAnchorReadProgressKey struct{}

// WithAuditAnchorReadProgress returns ctx carrying fn, which
// ReportAuditAnchorReadProgress calls.
func WithAuditAnchorReadProgress(ctx context.Context, fn func()) context.Context {
	return context.WithValue(ctx, auditAnchorReadProgressKey{}, fn)
}

// ReportAuditAnchorReadProgress tells the caller of ReadAuditAnchors that the
// read moved on (a no-op when ctx carries no progress function).
func ReportAuditAnchorReadProgress(ctx context.Context) {
	if fn, ok := ctx.Value(auditAnchorReadProgressKey{}).(func()); ok && fn != nil {
		fn()
	}
}
