package main

import (
	"context"
	"log"
	"strings"
	"sync/atomic"
	"time"

	"github.com/keyorixhq/keyorix/internal/license"
	"github.com/keyorixhq/keyorix/internal/secretenv"
	"github.com/keyorixhq/keyorix/pkg/trust"
)

// loadLicenseToken reads the operator-configured license file. An unset path, or a
// file that cannot be read (missing, unreadable, or not a regular file -- a FIFO
// must not hang the boot), yields "" and a warning: the server runs the community
// baseline.
func loadLicenseToken(path string) string {
	p := strings.TrimSpace(path)
	if p == "" {
		return ""
	}
	b, err := secretenv.ReadRegularFile("license file", p) // operator-configured license path; a FIFO is refused, not waited on
	if err != nil {
		log.Printf("WARNING: license file %q unreadable: %v (running community baseline)", p, err)
		return ""
	}
	return strings.TrimSpace(string(b))
}

// wireLicenseGate is a core wiring step (coreWiringSteps in main.go).
func wireLicenseGate(cw *coreWiring) error {
	cfg, coreService := cw.cfg, cw.core
	// Wire the offline-license feature gate (ADR-065). Fail-safe throughout: a missing,
	// unreadable, or invalid license never blocks startup — the gate degrades to the
	// community baseline. A non-release build embeds no license key, so any token evaluates
	// to the baseline anyway. The gate evaluates the token freshly on every call.
	reg, terr := trust.DefaultRegistry()
	if terr != nil {
		// A malformed embedded key spec is a build/release misconfiguration; surface it,
		// but still run (no trusted keys → baseline).
		log.Printf("WARNING: trusted-key registry: %v (running community baseline)", terr)
		reg = nil
	}
	token := loadLicenseToken(cfg.License.Path)
	gate := license.NewGate(token, reg, cfg.License.DeploymentID, cfg.LicenseGrace())
	if cw.store != nil {
		// The clock high-water mark (#5820): a clock set back more than a day behind the
		// latest recorded time degrades the licence, never the server.
		mark := startLicenseClockMark(cw.store)
		gate.SetClockMark(mark.Mark)
		licenseClockMark.Store(mark)
	}
	coreService.SetLicenseGate(gate)
	logLicenseStatus(gate.Status())
	return nil
}

// licenseClockMark is the keeper wireLicenseGate built; startLicenseClockScheduler records
// it every license.ClockMarkInterval. nil when no storage was wired.
var licenseClockMark atomic.Pointer[license.ClockMark]

// licenseClockMarkStartTimeout bounds the start observation, so a slow database delays the
// boot by at most this much; on a timeout the gate starts without a mark (Evaluate's
// behaviour) and the scheduler retries.
const licenseClockMarkStartTimeout = 10 * time.Second

// startLicenseClockMark builds the clock-mark keeper over store and takes its start
// observation (read the recorded mark, record this host's clock when the rules allow).
func startLicenseClockMark(store license.ClockMarkStore) *license.ClockMark {
	mark := license.NewClockMark(store)
	ctx, cancel := context.WithTimeout(context.Background(), licenseClockMarkStartTimeout)
	defer cancel()
	_ = mark.Observe(ctx) // a fault is logged by Observe; the boot goes on
	return mark
}

// logLicenseStatus writes the one startup line that says what the licence evaluated to. A
// non-granting licence carries the reason Evaluate computed (bad signature, unknown key,
// key or licence expired, grace exhausted, clock before issued_at, deployment mismatch) so
// an operator does not have to run `keyorix license status` to learn why. The reason is
// Evaluate's own text: it never contains the token or the signature bytes, and this line
// must not be extended with either. %q keeps an attacker-chosen key-id on one line.
func logLicenseStatus(st license.Status) {
	if st.Grants() {
		log.Printf("License: %s (%s) — state %s", st.Licensee, st.Plan, st.State)
		return
	}
	log.Printf("License: community baseline (state %s) reason=%q", st.State, st.Reason)
}
