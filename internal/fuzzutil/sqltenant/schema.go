package sqltenant

import (
	"sort"
	"sync"

	"gorm.io/gorm/schema"
)

// TenantColumn is the column that carries the tenant on a tenant-scoped table.
// A tenant is a project (ADR-103: every tenant-scoped table is at most one join
// away from a table that carries project_id directly).
const TenantColumn = "project_id"

// Schema says which tables are tenant-scoped (and by which column) and which are
// global. It is derived from the GORM models, never hand-listed, so a new model
// with a ProjectID field is covered the day it lands.
type Schema struct {
	// Tenant maps table name -> tenant column, for tables whose model has the tenant column.
	Tenant map[string]string
	// Global lists every other table of the models, sorted.
	Global []string
	// Indirect maps a Global table that has a <x>_id column naming a tenant table
	// (secret_node_id -> secret_nodes) to those parent tables: the tenant is one
	// join away. The oracle does not judge these tables in v1 (no tenant column to
	// compare); the doc lists them so the gap is visible.
	Indirect map[string][]string
}

// DeriveSchema parses models with GORM's own naming and reports which tables carry
// TenantColumn. A model GORM cannot parse is returned as an error, not skipped.
func DeriveSchema(models []any) (*Schema, error) {
	s := &Schema{Tenant: map[string]string{}, Indirect: map[string][]string{}}
	cache := &sync.Map{}
	naming := schema.NamingStrategy{}
	var global []*schema.Schema
	for _, m := range models {
		sch, err := schema.Parse(m, cache, naming)
		if err != nil {
			return nil, err
		}
		if f, ok := sch.FieldsByDBName[TenantColumn]; ok {
			s.Tenant[sch.Table] = f.DBName
			continue
		}
		s.Global = append(s.Global, sch.Table)
		global = append(global, sch)
	}
	sort.Strings(s.Global)
	for _, sch := range global {
		for _, f := range sch.Fields {
			name := f.DBName
			if len(name) <= 3 || name[len(name)-3:] != "_id" || name == TenantColumn {
				continue
			}
			parent := naming.TableName(name[:len(name)-3])
			if _, ok := s.Tenant[parent]; ok {
				s.Indirect[sch.Table] = append(s.Indirect[sch.Table], parent)
			}
		}
	}
	return s, nil
}

// TenantTables returns the tenant-scoped table names, sorted.
func (s *Schema) TenantTables() []string {
	out := make([]string, 0, len(s.Tenant))
	for t := range s.Tenant {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}
