package sqliteintegrity

import (
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/keyorixhq/keyorix/internal/protectedmetrics"
)

// The periodic check's metrics are on the authenticated registry
// (internal/protectedmetrics): whether the database was found damaged, and when
// it is checked, is detection information an anonymous reader must not get.

// outcomes is the closed set of the last_result outcome label: one per
// Outcome, plus OutcomeError.
var outcomes = []string{"passed", "damaged", "gave_up", OutcomeError}

// OutcomeError is the outcome label of a check that could not run.
const OutcomeError = "error"

// OutcomeLabel is the last_result label of o.
func OutcomeLabel(o Outcome) string { return strings.ReplaceAll(string(o), " ", "_") }

type collector struct {
	result, lastRun, duration *prometheus.Desc

	mu      sync.Mutex
	ran     bool
	outcome string
	at      time.Time
	took    time.Duration
}

var periodicMetrics = &collector{
	result: prometheus.NewDesc(
		"keyorix_sqlite_integrity_check_last_result",
		"Outcome of the last finished periodic SQLite integrity check, one series per outcome (passed|damaged|gave_up|error) with value 1 for the last one. Absent until the first check has run.",
		[]string{"outcome"}, nil,
	),
	lastRun: prometheus.NewDesc(
		"keyorix_sqlite_integrity_check_last_run_timestamp_seconds",
		"Unix time the last periodic SQLite integrity check ended. Absent until the first check has run.",
		nil, nil,
	),
	duration: prometheus.NewDesc(
		"keyorix_sqlite_integrity_check_duration_seconds",
		"How long the last periodic SQLite integrity check took, pre-read included. Absent until the first check has run.",
		nil, nil,
	),
}

func init() { protectedmetrics.MustRegister(periodicMetrics) }

func (c *collector) Describe(ch chan<- *prometheus.Desc) {
	ch <- c.result
	ch <- c.lastRun
	ch <- c.duration
}

func (c *collector) Collect(ch chan<- prometheus.Metric) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.ran {
		return
	}
	for _, o := range outcomes {
		v := 0.0
		if o == c.outcome {
			v = 1
		}
		ch <- prometheus.MustNewConstMetric(c.result, prometheus.GaugeValue, v, o)
	}
	ch <- prometheus.MustNewConstMetric(c.lastRun, prometheus.GaugeValue, float64(c.at.Unix()))
	ch <- prometheus.MustNewConstMetric(c.duration, prometheus.GaugeValue, c.took.Seconds())
}

// RecordRun publishes the outcome of one periodic check. outcome is
// OutcomeLabel of the Outcome, or OutcomeError when the check could not run. A check stopped by
// shutdown is not recorded.
func RecordRun(outcome string, at time.Time, took time.Duration) {
	periodicMetrics.mu.Lock()
	defer periodicMetrics.mu.Unlock()
	periodicMetrics.ran, periodicMetrics.outcome, periodicMetrics.at, periodicMetrics.took = true, outcome, at, took
}
