package rotation

import (
	"context"

	"github.com/keyorixhq/keyorix/internal/dynamic"
)

const executorComponent = "rotation executor"

// containedExecutor decorates an Executor so a client-library panic in Rotate comes
// back as *dynamic.EngineClientPanicError (errors.Is dynamic.ErrEngineClientPanic),
// the same containment internal/dynamic applies to its engines. NewManager applies it
// to every executor it registers.
type containedExecutor struct {
	inner Executor
}

// containedGenerating additionally exposes GenerateUpstream. It is a separate type so
// an executor that cannot generate upstream never starts to look like one: core
// type-asserts ports.GeneratingRotationExecutor to choose GenerateUpstream over Rotate.
type containedGenerating struct {
	containedExecutor
	gen GeneratingExecutor
}

// containedCommitGenerating additionally exposes GenerateUpstreamCommit, for the same
// reason as containedGenerating: only a backend that implements CommitAwareGenerator may
// look like one, or core would pick a commit path the backend does not have.
type containedCommitGenerating struct {
	containedGenerating
	commitGen CommitAwareGenerator
}

func containExecutor(e Executor) Executor {
	switch v := e.(type) {
	case *containedExecutor, *containedGenerating, *containedCommitGenerating:
		return e
	case CommitAwareGenerator:
		return &containedCommitGenerating{
			containedGenerating: containedGenerating{containedExecutor: containedExecutor{inner: v}, gen: v},
			commitGen:           v,
		}
	case GeneratingExecutor:
		return &containedGenerating{containedExecutor: containedExecutor{inner: v}, gen: v}
	default:
		return &containedExecutor{inner: e}
	}
}

// unwrapInner returns the decorated executor; the decorators embed containedExecutor, so
// all three carry it. It does not widen what the decorator exposes (see containedGenerating).
func (c *containedExecutor) unwrapInner() Executor { return c.inner }

func (c *containedExecutor) Name() string { return c.inner.Name() }
func (c *containedExecutor) Type() string { return c.inner.Type() }

func (c *containedExecutor) Rotate(ctx context.Context, ref, newValue string) (err error) {
	defer dynamic.RecoverClientPanic(executorComponent, c.inner.Name(), "Rotate", &err)()
	return c.inner.Rotate(ctx, ref, newValue)
}

// GenerateUpstream: a panic after the cloud minted the key loses the key material the
// upstream returns only once; the typed error tells the operator the rotation did not
// complete and the log line names the executor, so the leftover key can be removed.
func (c *containedGenerating) GenerateUpstream(ctx context.Context, ref string) (value string, err error) {
	defer dynamic.RecoverClientPanic(executorComponent, c.inner.Name(), "GenerateUpstream", &err)()
	return c.gen.GenerateUpstream(ctx, ref)
}

// GenerateUpstreamCommit: a panic here (in the client, or in the commit callback) comes back
// as the typed error. The caller knows from its own commit bookkeeping whether the new value
// was stored before the panic; the backend's own cleanup does not run.
func (c *containedCommitGenerating) GenerateUpstreamCommit(ctx context.Context, ref string, commit func(string) error) (err error) {
	defer dynamic.RecoverClientPanic(executorComponent, c.inner.Name(), "GenerateUpstreamCommit", &err)()
	return c.commitGen.GenerateUpstreamCommit(ctx, ref, commit)
}
