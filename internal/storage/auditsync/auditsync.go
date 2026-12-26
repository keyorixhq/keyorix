// Package auditsync publishes the state of the SQLite -wal sync task of
// storage.database.audit_durability standard (ADR-112 Amendment 8, Decision 1)
// to readers that must not reach the storage itself: GET /system/info reads it
// from here. It holds no storage handle and runs nothing; internal/storage's
// task registers a Provider while it runs.
package auditsync

import (
	"sync/atomic"
	"time"
)

// Status is one reading of the sync task. A field set by a failure stays set
// until the process restarts; nothing here can be reset over the API.
type Status struct {
	// IntervalMS is the effective audit_sync_interval in milliseconds: the
	// longest a successful read audit committed on the synchronous=NORMAL
	// connection waits before the task makes it durable.
	IntervalMS int64 `json:"interval_ms"`
	// Pending is true while some NORMAL commit is not yet known to be durable.
	Pending bool `json:"pending"`
	// SyncsTotal counts successful fsyncs of the -wal file by the task.
	SyncsTotal uint64 `json:"syncs_total"`
	// FailuresTotal counts failed fsyncs since start, stalls included.
	FailuresTotal uint64 `json:"failures_total"`
	// StallsTotal counts fsyncs that had not returned within three intervals;
	// each moved audit to strict at once.
	StallsTotal uint64 `json:"stalls_total"`
	// ConsecutiveFailures counts failures since the last success.
	ConsecutiveFailures uint64 `json:"consecutive_failures"`
	// FailedClosedToStrict is true once repeated failures or a stall moved every audit
	// commit to synchronous=FULL (strict) for the rest of this process's life.
	FailedClosedToStrict bool `json:"failed_closed_to_strict"`
	// LastSyncAt and LastFailureAt are the times of the last success and the
	// last failure, absent before the first one.
	LastSyncAt    *time.Time `json:"last_sync_at,omitempty"`
	LastFailureAt *time.Time `json:"last_failure_at,omitempty"`
	// StalledSince is the start of an fsync that is past its deadline and
	// still has not returned; absent otherwise.
	StalledSince *time.Time `json:"stalled_since,omitempty"`
}

// Provider returns the current Status.
type Provider func() Status

var current atomic.Pointer[Provider]

// Register makes p the provider Current reads and returns the function that
// removes it again (only if it is still the registered one).
func Register(p Provider) (unregister func()) {
	ptr := &p
	current.Store(ptr)
	return func() { current.CompareAndSwap(ptr, nil) }
}

// Current returns the running task's status, or nil when no task runs: every
// backend and level other than SQLite standard.
func Current() *Status {
	p := current.Load()
	if p == nil {
		return nil
	}
	st := (*p)()
	return &st
}
