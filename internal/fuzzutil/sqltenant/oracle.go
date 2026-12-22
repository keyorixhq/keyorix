// Package sqltenant is a test-only database/sql driver wrapper that checks
// tenant isolation below the storage layer (docs/fuzzing/sql-tenant-oracle.md).
//
// It judges three things, and only where it can decide them:
//   - a SELECT, UPDATE or DELETE on a tenant table whose WHERE has no tenant
//     predicate (HitNoPredicate), unless the statement shape is on the allow-list;
//   - an INSERT whose tenant column differs from the caller's tenants (HitInsert);
//   - a row returned by a simple SELECT whose tenant column is not one of the
//     caller's tenants (HitRow).
//
// The last two need the caller, supplied with WithCaller; without one they are
// counted as "not judged". Everything the tokenizer cannot decide (joins, subselects,
// CTEs, compound predicates) is counted as UNKNOWN and never fails.
//
// What it does not see: tables without a tenant column (see the doc), statements
// issued through a connection that was not opened through the wrapper, and any
// caller the harness did not declare.
package sqltenant

import (
	"context"
	"database/sql/driver"
	"fmt"
	"maps"
	"math"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// HitType names a clear violation.
type HitType string

const (
	HitNoPredicate HitType = "no-tenant-predicate"
	HitInsert      HitType = "insert-tenant-mismatch"
	HitRow         HitType = "row-tenant-mismatch"
)

// AllowRule excuses one statement shape on a tenant table. Reason is mandatory:
// an allow-list row without one is a programming error, not a quiet skip.
type AllowRule struct {
	Table     string
	Kind      Kind
	WhereCols []string // exact set of top-level WHERE columns (order-free)
	Reason    string
}

func (r AllowRule) shape() string { return shapeKey(r.Table, r.Kind, r.WhereCols) }

func shapeKey(table string, kind Kind, cols []string) string {
	c := append([]string(nil), cols...)
	sort.Strings(c)
	return strings.ToLower(table) + "|" + string(kind) + "|" + strings.Join(c, ",")
}

// Caller is the tenant set a harness declares for the code under test.
type Caller struct {
	Tenants  []int64
	Platform bool // platform scope: sees every tenant; rows and inserts are not judged
}

type callerKey struct{}

// WithCaller declares the caller of the storage calls made with the returned context.
func WithCaller(ctx context.Context, c Caller) context.Context {
	return context.WithValue(ctx, callerKey{}, c)
}

func callerFrom(ctx context.Context) (Caller, bool) {
	c, ok := ctx.Value(callerKey{}).(Caller)
	return c, ok
}

func (c Caller) has(id int64) bool {
	return slices.Contains(c.Tenants, id)
}

// Hit is one aggregated violation shape.
type Hit struct {
	Type      HitType  `json:"type"`
	Table     string   `json:"table"`
	Kind      Kind     `json:"kind"`
	WhereCols []string `json:"where_cols"`
	Count     int64    `json:"count"`
	Example   string   `json:"example"` // normalised statement: literals replaced by ?
}

// Report is the machine-readable result. It carries counts and statement shapes
// only: never a row value or a literal.
type Report struct {
	Connections   int64            `json:"connections"`
	Statements    int64            `json:"statements"`
	Untouched     int64            `json:"untouched"`
	Judged        int64            `json:"judged"`
	Unknown       int64            `json:"unknown"`
	UnknownByWhy  map[string]int64 `json:"unknown_by_why"`
	ByKind        map[string]int64 `json:"by_kind"`
	Allowed       map[string]int64 `json:"allowed"` // allow-list shape -> statements excused
	InsertsJudged int64            `json:"inserts_judged"`
	InsertsNoCall int64            `json:"inserts_no_caller"`
	RowsOnTenant  int64            `json:"rows_on_tenant_tables"`
	RowsJudged    int64            `json:"rows_judged"`
	RowsSentinel  int64            `json:"rows_platform_sentinel"`
	RowsNoCaller  int64            `json:"rows_no_caller"`
	Hits          []Hit            `json:"hits"`
}

// Oracle collects what the wrapped connections observe.
type Oracle struct {
	schema *Schema
	allow  map[string]AllowRule

	mu   sync.Mutex
	r    Report
	hits map[string]*Hit
}

// NewOracle returns an oracle for sc. An allow-list row without a Reason panics.
func NewOracle(sc *Schema, allow ...AllowRule) *Oracle {
	o := &Oracle{
		schema: sc,
		allow:  map[string]AllowRule{},
		hits:   map[string]*Hit{},
		r: Report{
			UnknownByWhy: map[string]int64{},
			ByKind:       map[string]int64{},
			Allowed:      map[string]int64{},
		},
	}
	for _, a := range allow {
		if strings.TrimSpace(a.Reason) == "" {
			panic("sqltenant: allow-list rule for " + a.Table + " has no reason")
		}
		o.allow[a.shape()] = a
	}
	return o
}

func (o *Oracle) connOpened() {
	o.mu.Lock()
	o.r.Connections++
	o.mu.Unlock()
}

// plan is what a Query needs to judge rows afterwards.
type plan struct {
	column string
	caller Caller
	ok     bool
	hit    func(HitType)
}

// observe classifies one executed statement and records its counters and hits.
// args are the bind values, used only to resolve an INSERT's tenant parameter.
func (o *Oracle) observe(ctx context.Context, query string, args []driver.NamedValue) *plan {
	st := Classify(query, o.schema)
	caller, haveCaller := callerFrom(ctx)

	o.mu.Lock()
	defer o.mu.Unlock()
	o.r.Statements++
	o.r.ByKind[string(st.Kind)]++
	switch st.Verdict {
	case Untouched:
		o.r.Untouched++
		return nil
	case Unknown:
		o.r.Unknown++
		o.r.UnknownByWhy[st.Why]++
		return nil
	}
	o.r.Judged++

	hit := func(t HitType) {
		key := string(t) + "|" + shapeKey(st.Table, st.Kind, st.WhereCols)
		h := o.hits[key]
		if h == nil {
			h = &Hit{Type: t, Table: st.Table, Kind: st.Kind, WhereCols: st.WhereCols, Example: Normalize(query)}
			o.hits[key] = h
		}
		h.Count++
	}

	switch st.Kind {
	case KindInsert:
		if len(st.InsertRows) == 0 {
			return nil
		}
		if !haveCaller {
			o.r.InsertsNoCall++
			return nil
		}
		for _, v := range st.InsertRows {
			id, ok := insertTenant(v, args)
			if !ok {
				continue
			}
			o.r.InsertsJudged++
			if id != 0 && !caller.Platform && !caller.has(id) {
				hit(HitInsert)
			}
		}
		return nil
	default:
		if st.NoPredicate {
			if a, ok := o.allow[shapeKey(st.Table, st.Kind, st.WhereCols)]; ok {
				o.r.Allowed[a.shape()]++
			} else {
				hit(HitNoPredicate)
			}
		}
		if st.Kind == KindSelect {
			return &plan{column: st.Column, caller: caller, ok: haveCaller, hit: hit}
		}
		return nil
	}
}

func insertTenant(v TenantValue, args []driver.NamedValue) (int64, bool) {
	switch {
	case v.Complex:
		return 0, false
	case v.Param > 0:
		for _, a := range args {
			if a.Ordinal == v.Param {
				return toInt64(a.Value)
			}
		}
		return 0, false
	default:
		n, err := strconv.ParseInt(v.Literal, 10, 64)
		return n, err == nil
	}
}

func toInt64(v any) (int64, bool) {
	switch x := v.(type) {
	case int64:
		return x, true
	case int:
		return int64(x), true
	case int32:
		return int64(x), true
	case uint64:
		if x > math.MaxInt64 {
			return 0, false
		}
		return int64(x), true
	case []byte:
		n, err := strconv.ParseInt(string(x), 10, 64)
		return n, err == nil
	case string:
		n, err := strconv.ParseInt(x, 10, 64)
		return n, err == nil
	}
	return 0, false
}

// row records one returned row's tenant value for a judged SELECT.
func (o *Oracle) row(p *plan, v any) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.r.RowsOnTenant++
	if !p.ok {
		o.r.RowsNoCaller++
		return
	}
	id, ok := toInt64(v)
	if !ok || id == 0 || p.caller.Platform {
		o.r.RowsSentinel++
		return
	}
	o.r.RowsJudged++
	if !p.caller.has(id) {
		p.hit(HitRow) // the closure takes no lock: o.mu is held here
	}
}

// Report returns a snapshot.
func (o *Oracle) Report() Report {
	o.mu.Lock()
	defer o.mu.Unlock()
	r := o.r
	r.UnknownByWhy = cloneMap(o.r.UnknownByWhy)
	r.ByKind = cloneMap(o.r.ByKind)
	r.Allowed = cloneMap(o.r.Allowed)
	r.Hits = nil
	for _, h := range o.hits {
		r.Hits = append(r.Hits, *h)
	}
	sort.Slice(r.Hits, func(i, j int) bool {
		a, b := r.Hits[i], r.Hits[j]
		return a.Type+HitType(a.Table)+HitType(a.Kind)+HitType(strings.Join(a.WhereCols, ",")) <
			b.Type+HitType(b.Table)+HitType(b.Kind)+HitType(strings.Join(b.WhereCols, ","))
	})
	return r
}

func cloneMap(m map[string]int64) map[string]int64 {
	out := make(map[string]int64, len(m))
	maps.Copy(out, m)
	return out
}

// Summary is a one-line account of a run: counts, the UNKNOWN share and the hits.
func (r Report) Summary() string {
	share := 0.0
	if tenantish := r.Judged + r.Unknown; tenantish > 0 {
		share = 100 * float64(r.Unknown) / float64(tenantish)
	}
	var hits int64
	for _, h := range r.Hits {
		hits += h.Count
	}
	return fmt.Sprintf("sqltenant: connections=%d statements=%d untouched=%d judged=%d unknown=%d (%.1f%% of tenant-table statements) hit_shapes=%d hit_statements=%d rows_judged=%d rows_no_caller=%d",
		r.Connections, r.Statements, r.Untouched, r.Judged, r.Unknown, share, len(r.Hits), hits, r.RowsJudged, r.RowsNoCaller)
}
