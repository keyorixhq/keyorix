// Package sdkdiff is the cross-SDK differential for stateful flows (SDKDIFF-1).
//
// One operation sequence, generated from the OpenAPI document, is executed
// through the Go, Node, Python and Java SDKs and through raw HTTP, each leg
// against its own fresh in-process server; the requests the server received,
// the final state and the audit entries are then compared. See
// docs/fuzzing/sdk-diff.md.
//
// This is the stateful-mutation companion of scripts/e2e/sdkdiff (read-mostly
// scenarios behind a recording proxy). Test-only world building lives in the
// _test.go files; this file set is pure logic and has no server dependency.
package sdkdiff

import (
	"context"
	"fmt"
	"sort"

	"github.com/getkin/kin-openapi/openapi3"
)

// Op is one OpenAPI operation as the generator needs it.
type Op struct {
	ID       string // operationId
	Method   string
	Path     string // template, e.g. /api/v1/secrets/{id}
	Required []string
	Props    map[string]bool // request-body property names
}

// Spec is the operation index of an OpenAPI document.
type Spec struct {
	ByID map[string]Op
}

// LoadSpec reads the OpenAPI document at path.
func LoadSpec(path string) (*Spec, error) {
	l := openapi3.NewLoader()
	doc, err := l.LoadFromFile(path)
	if err != nil {
		return nil, fmt.Errorf("sdkdiff: load %s: %w", path, err)
	}
	if err := doc.Validate(context.Background(), openapi3.DisableExamplesValidation()); err != nil {
		return nil, fmt.Errorf("sdkdiff: validate %s: %w", path, err)
	}
	s := &Spec{ByID: map[string]Op{}}
	for p, item := range doc.Paths.Map() {
		for method, op := range item.Operations() {
			if op.OperationID == "" {
				continue
			}
			o := Op{ID: op.OperationID, Method: method, Path: p, Props: map[string]bool{}}
			if op.RequestBody != nil && op.RequestBody.Value != nil {
				if mt := op.RequestBody.Value.Content.Get("application/json"); mt != nil && mt.Schema != nil && mt.Schema.Value != nil {
					o.Required = append(o.Required, mt.Schema.Value.Required...)
					for name := range mt.Schema.Value.Properties {
						o.Props[name] = true
					}
				}
			}
			sort.Strings(o.Required)
			s.ByID[o.ID] = o
		}
	}
	return s, nil
}

// Require returns the operation or an error naming the missing operationId:
// the generator fails when the document drops or renames an operation a flow
// relies on, instead of silently skipping it.
func (s *Spec) Require(id string) (Op, error) {
	o, ok := s.ByID[id]
	if !ok {
		return Op{}, fmt.Errorf("sdkdiff: operationId %q is not in the OpenAPI document", id)
	}
	return o, nil
}

// CheckBody verifies that every key of body is a documented property of the
// operation and every required property is present.
func (o Op) CheckBody(body map[string]any) error {
	for k := range body {
		if len(o.Props) > 0 && !o.Props[k] {
			return fmt.Errorf("sdkdiff: %s: body field %q is not in the OpenAPI schema", o.ID, k)
		}
	}
	for _, r := range o.Required {
		if _, ok := body[r]; !ok {
			return fmt.Errorf("sdkdiff: %s: required body field %q missing", o.ID, r)
		}
	}
	return nil
}
