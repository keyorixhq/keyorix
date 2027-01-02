// Package hookcheck checks that GORM registers every lifecycle hook a model
// implements. It is shared by the unit test in internal/storage/models and by
// cmd, a small program built with the release flags (stripped, dead code
// eliminated), because a hook GORM finds only through reflection is exactly
// the kind of method the linker may drop without any compile error.
package hookcheck

import (
	"fmt"
	"reflect"
	"sync"

	"gorm.io/gorm/callbacks"
	"gorm.io/gorm/schema"
)

// Result is one model checked: the hooks it implements (by type assertion on
// GORM's own callback interfaces) and the hooks the parsed schema registered.
type Result struct {
	Model       string
	Implemented []string
	Registered  []string
}

// Check parses every model with GORM's schema parser and returns one Result
// per model plus an error naming every hook that is implemented but not
// registered, or registered but not implemented.
func Check(models []any) ([]Result, error) {
	cache := &sync.Map{}
	var out []Result
	var bad []string
	for _, m := range models {
		s, err := schema.Parse(m, cache, schema.NamingStrategy{})
		if err != nil {
			return nil, fmt.Errorf("parse %T: %w", m, err)
		}
		r := Result{Model: fmt.Sprintf("%T", m), Implemented: implemented(m), Registered: registered(s)}
		if !reflect.DeepEqual(r.Implemented, r.Registered) {
			bad = append(bad, fmt.Sprintf("%s: implements %v, schema registered %v", r.Model, r.Implemented, r.Registered))
		}
		out = append(out, r)
	}
	if len(bad) > 0 {
		return out, fmt.Errorf("GORM hook registration mismatch:\n  %v", bad)
	}
	return out, nil
}

// implemented lists the hooks m has, in GORM's callbackTypes order.
func implemented(m any) []string {
	var h []string
	if _, ok := m.(callbacks.BeforeCreateInterface); ok {
		h = append(h, "BeforeCreate")
	}
	if _, ok := m.(callbacks.BeforeUpdateInterface); ok {
		h = append(h, "BeforeUpdate")
	}
	if _, ok := m.(callbacks.AfterCreateInterface); ok {
		h = append(h, "AfterCreate")
	}
	if _, ok := m.(callbacks.AfterUpdateInterface); ok {
		h = append(h, "AfterUpdate")
	}
	if _, ok := m.(callbacks.BeforeSaveInterface); ok {
		h = append(h, "BeforeSave")
	}
	if _, ok := m.(callbacks.AfterSaveInterface); ok {
		h = append(h, "AfterSave")
	}
	if _, ok := m.(callbacks.BeforeDeleteInterface); ok {
		h = append(h, "BeforeDelete")
	}
	if _, ok := m.(callbacks.AfterDeleteInterface); ok {
		h = append(h, "AfterDelete")
	}
	if _, ok := m.(callbacks.AfterFindInterface); ok {
		h = append(h, "AfterFind")
	}
	return h
}

// registered lists the hook flags the parsed schema set, in the same order.
func registered(s *schema.Schema) []string {
	var h []string
	for _, f := range []struct {
		name string
		on   bool
	}{
		{"BeforeCreate", s.BeforeCreate},
		{"BeforeUpdate", s.BeforeUpdate},
		{"AfterCreate", s.AfterCreate},
		{"AfterUpdate", s.AfterUpdate},
		{"BeforeSave", s.BeforeSave},
		{"AfterSave", s.AfterSave},
		{"BeforeDelete", s.BeforeDelete},
		{"AfterDelete", s.AfterDelete},
		{"AfterFind", s.AfterFind},
	} {
		if f.on {
			h = append(h, f.name)
		}
	}
	return h
}
