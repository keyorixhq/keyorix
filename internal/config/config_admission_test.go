package config

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestAdmissionConfig_RefusesInvalidValues: an enabled server.admission block
// the server could not apply as written stops the boot through Validate (the
// configValidators registration, not just the function), naming the key; a
// disabled block is never checked, and the zero optional keys take defaults.
func TestAdmissionConfig_RefusesInvalidValues(t *testing.T) {
	valid := func() AdmissionConfig {
		return AdmissionConfig{Enabled: true, MaxInFlight: 8}
	}
	for _, tc := range []struct {
		name    string
		mutate  func(*AdmissionConfig)
		wantKey string
	}{
		{"max_in_flight unset", func(a *AdmissionConfig) { a.MaxInFlight = 0 }, "server.admission.max_in_flight"},
		{"max_in_flight negative", func(a *AdmissionConfig) { a.MaxInFlight = -1 }, "server.admission.max_in_flight"},
		{"max_wait unparsable", func(a *AdmissionConfig) { a.MaxWait = "soon" }, "server.admission.max_wait"},
		{"max_wait zero", func(a *AdmissionConfig) { a.MaxWait = "0s" }, "server.admission.max_wait"},
		{"max_wait negative", func(a *AdmissionConfig) { a.MaxWait = "-1s" }, "server.admission.max_wait"},
		{"max_wait above 5s", func(a *AdmissionConfig) { a.MaxWait = "6s" }, "server.admission.max_wait"},
		{"max_waiting negative", func(a *AdmissionConfig) { a.MaxWaiting = -1 }, "server.admission.max_waiting"},
		{"export_max_in_flight negative", func(a *AdmissionConfig) { a.ExportMaxInFlight = -1 }, "server.admission.export_max_in_flight"},
		{"export_max_in_flight above max_in_flight", func(a *AdmissionConfig) { a.ExportMaxInFlight = 9 }, "server.admission.export_max_in_flight"},
		{"retry_after_seconds negative", func(a *AdmissionConfig) { a.RetryAfterSeconds = -1 }, "server.admission.retry_after_seconds"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := validLocalConfig()
			c.Server.Admission = valid()
			tc.mutate(&c.Server.Admission)
			err := c.Validate()
			require.Error(t, err)
			require.Contains(t, err.Error(), tc.wantKey)

			c.Server.Admission.Enabled = false
			require.NoError(t, validateAdmissionSection(c), "a disabled block is not checked")
		})
	}

	c := validLocalConfig()
	c.Server.Admission = valid()
	c.Server.Admission.MaxWait = "5s"
	require.NoError(t, c.Validate(), "the 5s bound itself is accepted")

	a := valid()
	require.Equal(t, DefaultAdmissionMaxWait, a.GetMaxWait())
	require.Equal(t, 8, a.GetMaxWaiting())
	require.Equal(t, 2, a.GetExportMaxInFlight())
	require.Equal(t, DefaultAdmissionRetryAfterSeconds, a.GetRetryAfterSeconds())
	a.MaxInFlight = 64
	require.Equal(t, 4, a.GetExportMaxInFlight())
	a.MaxInFlight = 1
	require.Equal(t, 1, a.GetExportMaxInFlight(), "never above max_in_flight")
}
