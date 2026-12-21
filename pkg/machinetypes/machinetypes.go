// Package machinetypes is the one list of machine-identity types (`keyorix machine create
// --type`). internal/core validates an identity's type against it and the CLI generates its
// --type help from it, so the help cannot omit a type the server accepts (#5822). The CLI
// module may not import internal/core (ADR-108 Decision A), which is why the list lives in a
// leaf package both can import. Standard library only.
package machinetypes

import (
	"slices"
	"strings"
)

// All is every valid machine-identity type, in the order help text shows them. Treat it as
// read-only; use Valid and the Usage/Pipe renderings rather than copying it.
var All = []string{"ci", "k8s", "service", "automation", "other", "node", "agent"}

// Valid reports whether t is a machine-identity type.
func Valid(t string) bool { return slices.Contains(All, t) }

// Usage renders the types for flag help: "ci | k8s | ...".
func Usage() string { return strings.Join(All, " | ") }

// Pipe renders the types for an error message: "ci|k8s|...".
func Pipe() string { return strings.Join(All, "|") }
