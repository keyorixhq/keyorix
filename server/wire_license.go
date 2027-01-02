package main

import (
	"context"
	"log"
	"strings"
	"sync/atomic"
	"time"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/license"
	"github.com/keyorixhq/keyorix/internal/secretenv"
	"github.com/keyorixhq/keyorix/internal/version"
	"github.com/keyorixhq/keyorix/pkg/bundleverify"
	"github.com/keyorixhq/keyorix/pkg/licenseverify"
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
	tok, err := readLicenseToken(p)
	if err != nil {
		log.Printf("WARNING: license file %q unreadable: %v (running community baseline)", p, err)
		return ""
	}
	return tok
}

// readLicenseToken reads the licence file at p, trimmed.
func readLicenseToken(p string) (string, error) {
	b, err := secretenv.ReadRegularFile("license file", p) // operator-configured license path; a FIFO is refused, not waited on
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

// licenseTimeFloor is the time floor of the licence gate (FABLE-INFOSEC-LICENSE-1 F3): the
// build date compiled into this binary, which is not stored in the database, so a restored
// backup or a deleted clock mark plus a clock set back cannot judge the licence earlier than
// the binary that runs it. A variable for tests.
var licenseTimeFloor = func() time.Time { return licenseverify.BuildTimeFloor(version.BuildDate) }

// licenseTimeFloorSource names the floor in the licence WARNING.
const licenseTimeFloorSource = "the build date of this binary"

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
	gate := buildLicenseGate(cfg, token, reg)
	if cw.store != nil {
		// The clock high-water mark (#5820): a clock set back more than a day behind the
		// latest recorded time degrades the licence, never the server.
		mark := startLicenseClockMark(cw.store)
		gate.SetClockMark(mark.Mark)
		licenseClockMark.Store(mark)
	}
	coreService.SetLicenseGate(gate)
	logLicenseStatus(gate.Status())
	if p := strings.TrimSpace(cfg.License.Path); p != "" {
		licenseFile.Store(&licenseFileReloader{path: p, gate: gate, reg: reg, content: token, read: readLicenseToken, logf: log.Printf})
	}
	if cw.store != nil {
		fp := license.NewFingerprintKeeper(cw.store)
		ctx, cancel := context.WithTimeout(context.Background(), licenseClockMarkStartTimeout)
		_ = fp.Observe(ctx, license.FingerprintOf(gate.Token(), gate.Status())) // a fault is logged; the boot goes on
		cancel()
		licenseFingerprint.Store(&licenseFingerprintJob{keeper: fp, gate: gate})
	}
	return nil
}

// licenseBundleFloorSource names the floor in the licence WARNING when license.bundle_dest set it.
const licenseBundleFloorSource = "the release date of the last verified bundle import in license.bundle_dest"

// buildLicenseGate is the gate wireLicenseGate installs: the configured licence, deployment
// and grace, never judged below licenseTimeFloor, or below the signed release date of the last
// import in license.bundle_dest when that is later (SECREVIEW-TAILS-JAN01-1). The
// licence-signing key's validity end is judged at the same floor (LICENSE-TAILS-1): reg is the
// registry the gate and the licence-file reload verify against.
func buildLicenseGate(cfg *config.Config, token string, reg *trust.KeyRegistry) *license.Gate {
	floor, source := licenseTimeFloor(), licenseTimeFloorSource
	if reg != nil {
		reg.RaiseTimeFloor(floor) // before the record is verified: an update key expired by the build date verifies nothing
	}
	if dest := strings.TrimSpace(cfg.License.BundleDest); dest != "" {
		released, ok := bundleverify.VerifiedReleasedAt(dest, reg)
		switch {
		case !ok:
			log.Printf("WARNING: license.bundle_dest %q holds no bundle import record that verifies; the licence is never judged below %s (%s)",
				dest, floor.Format(time.RFC3339), source)
		case released.After(floor):
			floor, source = released.UTC(), licenseBundleFloorSource
			reg.RaiseTimeFloor(floor)
		}
	}
	gate := license.NewGate(token, reg, cfg.License.DeploymentID, cfg.LicenseGrace())
	gate.SetTimeFloor(floor, source)
	return gate
}

// licenseFile is the reloader wireLicenseGate built when license.path is set;
// startLicenseClockScheduler runs it every license.ClockMarkInterval.
var licenseFile atomic.Pointer[licenseFileReloader]

// licenseFingerprint is the replica-agreement check wireLicenseGate built when storage is
// wired (F7); it runs on the same interval, after the reload.
var licenseFingerprint atomic.Pointer[licenseFingerprintJob]

type licenseFingerprintJob struct {
	keeper *license.FingerprintKeeper
	gate   *license.Gate
}

func (j *licenseFingerprintJob) observe(ctx context.Context) error {
	return j.keeper.Observe(ctx, license.FingerprintOf(j.gate.Token(), j.gate.Status()))
}

// licenseFileReloader re-reads the licence file so a renewed or replaced licence is used
// without a restart (FABLE-INFOSEC-LICENSE-1 F6). Rules, each enforced in reload:
//   - Content equal to the licence in use changes nothing.
//   - A file that cannot be read (missing, unreadable, not a regular file) never replaces the
//     licence in use: a replacement that removes the file before it writes the new one must
//     not drop a valid licence. It is logged once, with what a restart would do.
//   - Changed content that is a well-formed licence signed by a trusted key
//     (licenseverify.Check) replaces the licence at once, whatever its dates or deployment
//     binding say.
//   - Changed content that is not (a file caught half written, garbage, an empty file)
//     replaces the licence only when the next check, one interval later, reads exactly the
//     same content: a half-written file does not stay half written for a minute, and content
//     that does is what a restart would read anyway.
//   - Every replacement logs the new state line.
type licenseFileReloader struct {
	path    string
	gate    *license.Gate
	reg     *trust.KeyRegistry
	read    func(path string) (string, error)
	logf    func(format string, args ...any)
	content string  // the token the gate runs, as read from the file
	pending *string // changed content that failed Check at the previous reload
	missing bool    // the unreadable file was logged
}

// reload re-reads the file and swaps the gate's token by the rules above. It reports whether
// it swapped.
func (r *licenseFileReloader) reload() bool {
	tok, err := r.read(r.path)
	if err != nil {
		r.pending = nil
		if !r.missing {
			r.missing = true
			r.logf("WARNING: license file %q unreadable: %v; keeping the licence read earlier (state %s); a restart would run the community baseline",
				r.path, err, r.gate.Status().State)
		}
		return false
	}
	if r.missing {
		r.missing = false
		r.logf("License file %q is readable again", r.path)
	}
	if tok == r.content {
		r.pending = nil
		return false
	}
	reg := r.reg
	if reg == nil {
		reg = trust.NewRegistry()
	}
	if cerr := licenseverify.Check(tok, reg); cerr != nil && (r.pending == nil || *r.pending != tok) {
		r.pending = &tok
		r.logf("WARNING: license file %q changed but does not hold a valid signed licence (%v); keeping the licence in use (state %s) and checking again in %s",
			r.path, cerr, r.gate.Status().State, license.ClockMarkInterval)
		return false
	}
	r.pending, r.content = nil, tok
	r.gate.SetToken(tok)
	r.logf("License file %q changed; the licence in it is now in use", r.path)
	logLicenseStatus(r.gate.Status())
	return true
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
		if st.Reason != "" {
			// expiring_soon, an unbound licence, or a clock judged at the mark or the floor.
			log.Printf("License: %s (%s) — state %s reason=%q", st.Licensee, st.Plan, st.State, st.Reason)
			return
		}
		log.Printf("License: %s (%s) — state %s", st.Licensee, st.Plan, st.State)
		return
	}
	log.Printf("License: community baseline (state %s) reason=%q", st.State, st.Reason)
}
