package admission

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

// The ADR-142 section 9 series. Every label is a closed set: class (Class),
// transport (Transport), reason (Reason), outcome (admitted|refused), to
// (overloaded|ready).
var (
	inFlight = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "keyorix_admission_in_flight",
		Help: "Requests this replica works on now, by admission class (normal|export|narrowing|emergency); narrowing and emergency take no slot.",
	}, []string{"class"})
	limitGauge = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "keyorix_admission_limit",
		Help: "Configured admission limit by class (normal = server.admission.max_in_flight, export = the export sub-limit); absent while the limit is off.",
	}, []string{"class"})
	waitingGauge = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "keyorix_admission_waiting",
		Help: "Requests waiting for an admission slot now.",
	})
	waitSeconds = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "keyorix_admission_wait_seconds",
		Help:    "How long a request waited for an admission slot, by outcome (admitted|refused).",
		Buckets: []float64{0.001, 0.005, 0.01, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5},
	}, []string{"outcome"})
	refusedTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "keyorix_admission_refused_total",
		Help: "Requests refused by the admission limit (HTTP 503 Overloaded / gRPC Unavailable), by transport (http|grpc), class (normal|export) and reason (timeout|queue_full).",
	}, []string{"transport", "class", "reason"})
	exemptTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "keyorix_admission_exempt_total",
		Help: "Narrowing and emergency requests that went around the admission limit, by transport (http|grpc) and class (narrowing|emergency).",
	}, []string{"transport", "class"})
	readinessOverloaded = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "keyorix_readiness_overloaded",
		Help: "1 while /readyz reports this replica not_ready with reason overloaded (ADR-142 section 8), else 0.",
	})
	readinessTransitions = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "keyorix_readiness_overload_transitions_total",
		Help: "Readiness switches caused by overload, by the state switched to (overloaded|ready).",
	}, []string{"to"})
)
