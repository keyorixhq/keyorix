package dynamic

import (
	"context"
	"errors"
	"fmt"
	"log"
	"reflect"
	"runtime"
	"runtime/debug"
	"strconv"
	"time"

	"github.com/keyorixhq/keyorix/internal/core/dsn"
	"github.com/keyorixhq/keyorix/internal/core/ports"
)

// ErrEngineClientPanic is what a contained client-library panic looks like to the
// caller: errors.Is(err, ErrEngineClientPanic). The third-party DB/cloud clients behind
// the dynamic-secret engines and rotation executors parse bytes from an
// operator-configured (so possibly hostile) target; a malformed reply can panic inside
// the client. Without containment that panic unwinds through core code holding a lease
// row or an uncommitted audit step.
var ErrEngineClientPanic = errors.New("backend client library failed unexpectedly")

// EngineClientPanicError carries WHERE the panic happened and nothing it said: the
// panic value can embed target data or the admin DSN, so it goes to the (redacted)
// server log only, never into this error, which reaches audit rows and API replies.
type EngineClientPanicError struct {
	Component string // "dynamic-secret engine" or "rotation executor"
	Name      string // backend type or executor name
	Op        string // Issue, Revoke, Renew, Rotate, GenerateUpstream, ...
}

func (e *EngineClientPanicError) Error() string {
	return fmt.Sprintf("%s %q: %s: client library failed unexpectedly (panic contained; see server log)", e.Component, e.Name, e.Op)
}

func (e *EngineClientPanicError) Is(target error) bool { return target == ErrEngineClientPanic }

// RecoverClientPanic is the shared containment primitive. Call it directly as a
// deferred call (recover only works there) in a function with a named error result:
//
//	func (w *wrapper) Op(...) (err error) {
//	    defer dynamic.RecoverClientPanic("rotation executor", w.Name(), "Rotate", &err)()
//
// It is the same shape as besteffort.RunRecover: one security-prefixed, one-line,
// quoted log line (a panic text from the target cannot forge a second line), but it
// converts to an error instead of swallowing, because the caller needs the failure.
// The panic text and the stack go through ports.RedactSensitive, so a DSN in either
// is masked.
func RecoverClientPanic(component, name, op string, errp *error) func() {
	return func() {
		r := recover()
		if r == nil {
			return
		}
		msg := ports.RedactSensitive(panicSummary(r))
		stack := ports.RedactSensitive(string(debug.Stack()))
		log.Printf("SECURITY: %s %q panicked in %s (contained, reported as a typed error): %s\n%s",
			component, name, op, strconv.Quote(msg), stack)
		*errp = &EngineClientPanicError{Component: component, Name: name, Op: op}
	}
}

// panicSummary is what the log may say about a recovered panic value. A client library
// that panics while parsing a target reply can put reply bytes into the value
// (panic(fmt.Sprintf("unexpected %q", frame))), and the target is the party we do not
// trust, so only two things are logged: the message of a runtime.Error (a bounds,
// nil-dereference or type-assertion failure: it carries indices, lengths and type
// names, never data) and the Go type of anything else. The stack still says where.
// Only a runtime.Error whose type is declared in package runtime counts: any type can
// implement the interface's RuntimeError marker method, and a library's own error
// type would otherwise get its text, reply bytes included, into the log.
func panicSummary(r any) string {
	if re, ok := r.(runtime.Error); ok && declaredInRuntime(re) {
		return re.Error()
	}
	return fmt.Sprintf("%T (value withheld: it may carry target reply bytes)", r)
}

func declaredInRuntime(v any) bool {
	t := reflect.TypeOf(v)
	if t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	return t.PkgPath() == "runtime"
}

// containedEngine decorates a CredentialEngine so a client-library panic in Issue,
// Revoke or Renew comes back as *EngineClientPanicError. Apply it with Contain; New
// already does.
type containedEngine struct {
	inner CredentialEngine
}

// Contain wraps e (idempotent). A nil engine is returned as is.
func Contain(e CredentialEngine) CredentialEngine {
	if e == nil {
		return nil
	}
	if _, ok := e.(*containedEngine); ok {
		return e
	}
	return &containedEngine{inner: e}
}

const engineComponent = "dynamic-secret engine"

func (c *containedEngine) Issue(ctx context.Context, adminDSN, creationTemplate string, ttl time.Duration) (cred Credential, roleName string, err error) {
	defer RecoverClientPanic(engineComponent, c.inner.BackendType(), "Issue", &err)()
	cred, roleName, err = c.inner.Issue(ctx, adminDSN, creationTemplate, ttl)
	return cred, roleName, err
}

func (c *containedEngine) Revoke(ctx context.Context, adminDSN, roleName string) (err error) {
	defer RecoverClientPanic(engineComponent, c.inner.BackendType(), "Revoke", &err)()
	return c.inner.Revoke(ctx, adminDSN, roleName)
}

func (c *containedEngine) Renew(ctx context.Context, adminDSN, roleName string, expiresAt time.Time) (err error) {
	defer RecoverClientPanic(engineComponent, c.inner.BackendType(), "Renew", &err)()
	return c.inner.Renew(ctx, adminDSN, roleName, expiresAt)
}

func (c *containedEngine) SupportsNativeExpiry() bool { return c.inner.SupportsNativeExpiry() }
func (c *containedEngine) BackendType() string        { return c.inner.BackendType() }
func (c *containedEngine) IsEphemeralBackend() bool   { return c.inner.IsEphemeralBackend() }

// AdminDSNTransportWeakness forwards to an engine that inspects its admin_dsn
// transport (ports.DynamicAdminDSNTransportInspector); other engines have none to
// report. A panic while the driver parses the DSN answers a weakness, so a save
// is refused rather than let through unchecked.
func (c *containedEngine) AdminDSNTransportWeakness(adminDSN string) (w *dsn.TransportWeakness) {
	inspector, ok := c.inner.(ports.DynamicAdminDSNTransportInspector)
	if !ok {
		return nil
	}
	var err error
	defer func() {
		if err != nil {
			w = &dsn.TransportWeakness{Backend: c.inner.BackendType(), Option: "admin_dsn (the driver failed to parse it)"}
		}
	}()
	defer RecoverClientPanic(engineComponent, c.inner.BackendType(), "AdminDSNTransportWeakness", &err)()
	return inspector.AdminDSNTransportWeakness(adminDSN)
}

// CheckAdminDSNParses forwards to an engine whose admin_dsn parser quotes its input
// (ports.DynamicAdminDSNParseChecker); other engines answer nil. A panic while the
// driver parses the DSN answers a fixed-reason parse error, so a save is refused
// rather than let through unchecked.
func (c *containedEngine) CheckAdminDSNParses(adminDSN string) (err error) {
	checker, ok := c.inner.(ports.DynamicAdminDSNParseChecker)
	if !ok {
		return nil
	}
	var panicErr error
	defer func() {
		if panicErr != nil {
			err = &DSNParseError{Backend: c.inner.BackendType(), Reason: "the driver failed while parsing it"}
		}
	}()
	defer RecoverClientPanic(engineComponent, c.inner.BackendType(), "CheckAdminDSNParses", &panicErr)()
	return checker.CheckAdminDSNParses(adminDSN)
}

// RevokeInvalidatesCredential parses the DSN in some engines; a panic there answers
// false (the conservative audit wording: do not claim the provider credential died).
func (c *containedEngine) RevokeInvalidatesCredential(adminDSN string) (ok bool) {
	var err error
	defer func() {
		if err != nil {
			ok = false
		}
	}()
	defer RecoverClientPanic(engineComponent, c.inner.BackendType(), "RevokeInvalidatesCredential", &err)()
	return c.inner.RevokeInvalidatesCredential(adminDSN)
}
