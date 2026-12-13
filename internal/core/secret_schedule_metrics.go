// secret_schedule_metrics.go — the server-side trace of ErrScheduleUnenforceable, in
// the one-counter-per-file shape of account_state_metrics.go.
//
// A stored schedule the check cannot evaluate (unknown zone, malformed days, hours the
// writer would have refused) denies the read as a 403 that looks like a closed window.
// Nothing on the server said which of the two it was, so an operator could not tell a
// mis-set schedule from a secret read outside its hours.
package core

import (
	"log"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

// scheduleUnenforceableTotal counts every read refused because the secret's stored
// schedule could not be evaluated. Any increase is a schedule to repair: set it again
// or delete it.
var scheduleUnenforceableTotal = promauto.NewCounter(prometheus.CounterOpts{
	Name: "keyorix_secret_schedule_unenforceable_total",
	Help: "Secret reads refused because the secret's stored access schedule cannot be evaluated (unknown time zone, malformed allowed_days, or hours outside what the API accepts); access fails closed. Any increase means a schedule to set again or delete; the log line names the secret node id and the cause.",
})

// scheduleUnenforceableLogInterval is the least time between two log lines; every
// refusal is still counted.
const scheduleUnenforceableLogInterval = time.Minute

// intervalLog writes a line at most once per interval, by the caller-supplied clock
// (the core's c.now(), so an injected clock decides it).
type intervalLog struct {
	mu   sync.Mutex
	last time.Time
}

var scheduleUnenforceableLog = &intervalLog{}

// allow reports whether a line may be written at now, and records it when so.
func (l *intervalLog) allow(now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.last.IsZero() && now.Sub(l.last) < scheduleUnenforceableLogInterval {
		return false
	}
	l.last = now
	return true
}

// reset forgets the last line (tests).
func (l *intervalLog) reset() {
	l.mu.Lock()
	l.last = time.Time{}
	l.mu.Unlock()
}

// noteScheduleUnenforceable counts one refusal and, at most once a minute, logs it.
// The line names the secret node id and the cause, never a stored value.
func noteScheduleUnenforceable(secretNodeID uint, err error, now time.Time) {
	scheduleUnenforceableTotal.Inc()
	if !scheduleUnenforceableLog.allow(now) {
		return
	}
	log.Printf("WARN: read of secret node %d refused: its access schedule cannot be evaluated (%s), so access fails closed; "+
		"set the schedule again or delete it. Refusals are counted in keyorix_secret_schedule_unenforceable_total; "+
		"this line is logged at most once a minute.", secretNodeID, scheduleUnenforceableCause(err))
}
