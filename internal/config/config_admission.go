package config

import (
	"fmt"
	"time"
)

// AdmissionConfig is server.admission (ADR-142): one limit on the authenticated
// API requests a replica works on at once, shared by the HTTP and gRPC
// listeners. Off unless enabled; the default turns on only with a measured
// per-dialect max_in_flight (ADR-142 implementation PR 5), so until then an
// operator who enables it must set max_in_flight.
type AdmissionConfig struct {
	// Enabled turns the limit on. Off (the zero value) behaves exactly as before.
	Enabled bool `yaml:"enabled"`
	// MaxInFlight is how many admitted requests run at once; the narrowing and
	// emergency classes are not counted. Required when Enabled.
	MaxInFlight int `yaml:"max_in_flight"`
	// MaxWait is how long a request over the limit waits for a slot ("500ms").
	// Empty = DefaultAdmissionMaxWait; above MaxAdmissionMaxWait is refused.
	MaxWait string `yaml:"max_wait"`
	// MaxWaiting is how many requests may wait at once; the next is refused
	// without waiting. 0 = MaxInFlight.
	MaxWaiting int `yaml:"max_waiting"`
	// ExportMaxInFlight is the export sub-limit. 0 = MaxInFlight/16, at least 2
	// (never above MaxInFlight).
	ExportMaxInFlight int `yaml:"export_max_in_flight"`
	// RetryAfterSeconds is the Retry-After of a refusal. 0 = DefaultAdmissionRetryAfterSeconds.
	RetryAfterSeconds int `yaml:"retry_after_seconds"`
}

const (
	// DefaultAdmissionMaxWait is the wait for a slot when server.admission.max_wait is unset.
	DefaultAdmissionMaxWait = 500 * time.Millisecond
	// MaxAdmissionMaxWait bounds server.admission.max_wait: the wait counts against
	// the 60 s request deadline and must stay far below it.
	MaxAdmissionMaxWait = 5 * time.Second
	// DefaultAdmissionRetryAfterSeconds is the Retry-After when retry_after_seconds is unset.
	DefaultAdmissionRetryAfterSeconds = 2
)

// GetMaxWait returns the wait for a slot: MaxWait, or DefaultAdmissionMaxWait
// when it is unset or unparsable (validateAdmissionSection refuses the latter).
func (a AdmissionConfig) GetMaxWait() time.Duration {
	if d, err := time.ParseDuration(a.MaxWait); err == nil && d > 0 {
		return d
	}
	return DefaultAdmissionMaxWait
}

// GetMaxWaiting returns how many requests may wait at once.
func (a AdmissionConfig) GetMaxWaiting() int {
	if a.MaxWaiting > 0 {
		return a.MaxWaiting
	}
	return a.MaxInFlight
}

// GetExportMaxInFlight returns the export sub-limit.
func (a AdmissionConfig) GetExportMaxInFlight() int {
	if a.ExportMaxInFlight > 0 {
		return a.ExportMaxInFlight
	}
	return min(max(a.MaxInFlight/16, 2), a.MaxInFlight)
}

// GetRetryAfterSeconds returns the Retry-After value of a refusal.
func (a AdmissionConfig) GetRetryAfterSeconds() int {
	if a.RetryAfterSeconds > 0 {
		return a.RetryAfterSeconds
	}
	return DefaultAdmissionRetryAfterSeconds
}

// validateAdmissionSection stops the boot on an enabled limit the server could
// not apply as written. A disabled block is not checked: it does nothing.
func validateAdmissionSection(c *Config) error {
	a := c.Server.Admission
	if !a.Enabled {
		return nil
	}
	if a.MaxInFlight <= 0 {
		return fmt.Errorf("server.admission.max_in_flight must be a positive integer when server.admission.enabled is true (got %d); it has no default yet, set it or set server.admission.enabled: false", a.MaxInFlight)
	}
	if a.MaxWait != "" {
		d, err := time.ParseDuration(a.MaxWait)
		if err != nil || d <= 0 || d > MaxAdmissionMaxWait {
			return fmt.Errorf("server.admission.max_wait %q must be a positive duration of at most %s such as \"500ms\"; unset it for the default (%s)", a.MaxWait, MaxAdmissionMaxWait, DefaultAdmissionMaxWait)
		}
	}
	for _, n := range []struct {
		key string
		v   int
	}{
		{"server.admission.max_waiting", a.MaxWaiting},
		{"server.admission.export_max_in_flight", a.ExportMaxInFlight},
		{"server.admission.retry_after_seconds", a.RetryAfterSeconds},
	} {
		if n.v < 0 {
			return fmt.Errorf("%s must not be negative (got %d); unset it for the default", n.key, n.v)
		}
	}
	if a.ExportMaxInFlight > a.MaxInFlight {
		return fmt.Errorf("server.admission.export_max_in_flight (%d) must not exceed server.admission.max_in_flight (%d)", a.ExportMaxInFlight, a.MaxInFlight)
	}
	return nil
}
