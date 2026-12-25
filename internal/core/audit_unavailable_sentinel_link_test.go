package core

// audit_unavailable_sentinel_link_test.go — AUDIT-REFUSED-503-1: every package-level
// audit-unavailable sentinel in internal/core must unwrap to ErrMutationAuditUnavailable,
// because the transports decide by errors.Is on that one sentinel (HTTP
// sendAuditUnavailable / errclass -> 503 audit_unavailable, gRPC auditUnavailableStatus
// -> codes.Unavailable). v0.97.0 shipped ErrSecretMutationAuditUnavailable as a separate
// errors.New, so secret create/update/delete answered 500 with no retry signal.
//
// The set is DERIVED: every `var Err…AuditUnavailable = …` declared in a non-test file
// of internal/core or a package extracted from it (srcpath.CoreFamilyGoFiles). A new one fails here until it is linked or listed below with the
// reason it deliberately answers something else.
//
// A sentinel moved into an extracted package fails here as unlisted, because this
// package cannot reference it; link it there and move this check with it.
//
// What it does not see: sentinels outside the core family, names that do not end in
// AuditUnavailable (ErrValueReadUnrecorded and ErrCredentialDisplayUnrecorded are
// message selectors returned together with ErrMutationAuditUnavailable at their call
// sites, not linked by value), and a sentinel wrapped correctly but returned through a
// call site that drops the %w. The reverse direction is not required and is false by
// design: errors.Is(ErrMutationAuditUnavailable, ErrSecretMutationAuditUnavailable)
// would make every audit outage look like a secret one to bulk rename and rotation.

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"slices"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/testutil/srcpath"
)

// auditUnavailableSentinels maps each derived name to its value. Add a new sentinel here.
var auditUnavailableSentinels = map[string]error{
	"ErrMutationAuditUnavailable":       ErrMutationAuditUnavailable,
	"ErrSecretMutationAuditUnavailable": ErrSecretMutationAuditUnavailable,
	"ErrSuspendAuditUnavailable":        ErrSuspendAuditUnavailable,
	"ErrBulkSuspendAuditUnavailable":    ErrBulkSuspendAuditUnavailable,
}

// auditUnavailableNotLinked lists the sentinels that deliberately do not unwrap to
// ErrMutationAuditUnavailable, with the reason.
var auditUnavailableNotLinked = map[string]string{
	"ErrSuspendAuditUnavailable":     "answered as HTTP 500 SuspendAuditUnavailable with the clear-synced-copies hint (SuspendAuditUnavailableCode); the CLI branches on that code",
	"ErrBulkSuspendAuditUnavailable": "same contract as ErrSuspendAuditUnavailable for the bulk and project suspend",
}

func derivedAuditUnavailableSentinels(t *testing.T) []string {
	t.Helper()
	paths, err := srcpath.CoreFamilyGoFiles()
	if err != nil {
		t.Fatalf("listing the core family: %v", err)
	}
	fset := token.NewFileSet()
	var names []string
	for _, path := range paths {
		f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("parse %s: %v", srcpath.CoreFamilyRel(path), err)
		}
		for _, d := range f.Decls {
			gd, ok := d.(*ast.GenDecl)
			if !ok || gd.Tok != token.VAR {
				continue
			}
			for _, s := range gd.Specs {
				for _, id := range s.(*ast.ValueSpec).Names {
					if strings.HasPrefix(id.Name, "Err") && strings.HasSuffix(id.Name, "AuditUnavailable") {
						names = append(names, id.Name)
					}
				}
			}
		}
	}
	slices.Sort(names)
	return names
}

func TestAuditUnavailableSentinelsUnwrapToTheSharedOne(t *testing.T) {
	derived := derivedAuditUnavailableSentinels(t)
	// Tripwire: the derivation must still find the sentinel whose miss this guard is for.
	if !slices.Contains(derived, "ErrSecretMutationAuditUnavailable") || !slices.Contains(derived, "ErrMutationAuditUnavailable") {
		t.Fatalf("derivation lost the known sentinels; found %v", derived)
	}
	for _, name := range derived {
		v, ok := auditUnavailableSentinels[name]
		if !ok {
			t.Errorf("%s is declared in internal/core but not in auditUnavailableSentinels: add it, and link it to ErrMutationAuditUnavailable (fmt.Errorf(\"%%w\", ErrMutationAuditUnavailable)) unless it deliberately answers something other than 503 audit_unavailable", name)
			continue
		}
		linked := errors.Is(v, ErrMutationAuditUnavailable)
		reason, exempt := auditUnavailableNotLinked[name]
		switch {
		case !linked && !exempt:
			t.Errorf("%s does not unwrap to ErrMutationAuditUnavailable, so HTTP answers 500 and gRPC Internal instead of 503 audit_unavailable / Unavailable", name)
		case linked && exempt:
			t.Errorf("%s now unwraps to ErrMutationAuditUnavailable but is still listed in auditUnavailableNotLinked (%s): remove the row", name, reason)
		}
	}
	for name := range auditUnavailableSentinels {
		if !slices.Contains(derived, name) {
			t.Errorf("auditUnavailableSentinels lists %s, which is no longer declared: remove it", name)
		}
	}
}
