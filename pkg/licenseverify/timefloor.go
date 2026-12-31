package licenseverify

import (
	"runtime/debug"
	"time"

	"github.com/keyorixhq/keyorix/pkg/trust"
)

// DefaultGrace is the post-expiry grace window when none is configured: 14 days. The server
// (license.grace_hours), `keyorix license install/status` (--grace-hours) and `keyorix bundle
// import` (license.grace_hours of --config) all turn their setting into a window through
// GraceFromHours, so the same setting gives the same verdict everywhere
// (FABLE-INFOSEC-LICENSE-1 F5).
const DefaultGrace = 14 * 24 * time.Hour

// GraceFromHours is the grace window for a configured number of hours: DefaultGrace when
// hours is zero or negative, never more than MaxGrace.
func GraceFromHours(hours int) time.Duration {
	if hours <= 0 {
		return DefaultGrace
	}
	if hours > MaxGraceHours {
		return MaxGrace
	}
	return time.Duration(hours) * time.Hour
}

// MinTimeFloor is the time floor of a binary that carries no build date (a plain `go build`
// outside a git checkout): the date the floor was introduced, 2026-10-01. It equals
// internal/clockcheck.MinPlausible (TestMinTimeFloorIsClockcheckMinPlausible). No correctly set
// clock that runs any build of this code can read earlier.
var MinTimeFloor = time.Date(2026, time.October, 1, 0, 0, 0, 0, time.UTC)

// BuildTimeFloor is the earliest time a binary built from the revision dated buildDate can be
// running at (FABLE-INFOSEC-LICENSE-1 F3). buildDate is the RFC 3339 commit date the Makefile
// injects (internal/version.BuildDate, cli/internal/cliversion.BuildDate); it is the commit
// date, not the wall-clock build time, so release builds stay reproducible. When it is unset
// or unparseable, the commit time the Go toolchain stamps into a build made inside a git
// checkout (vcs.time) is used; when neither exists, MinTimeFloor. The floor is never earlier
// than MinTimeFloor.
func BuildTimeFloor(buildDate string) time.Time {
	vcsTime := ""
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, s := range info.Settings {
			if s.Key == "vcs.time" {
				vcsTime = s.Value
			}
		}
	}
	return buildTimeFloor(buildDate, vcsTime)
}

func buildTimeFloor(buildDate, vcsTime string) time.Time {
	for _, v := range []string{buildDate, vcsTime} {
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			if t.Before(MinTimeFloor) {
				return MinTimeFloor
			}
			return t.UTC()
		}
	}
	return MinTimeFloor
}

// Clock is what a licence is judged against: the host clock, and the two lower bounds the
// host clock is never trusted below.
type Clock struct {
	// Now is the host clock.
	Now time.Time
	// Mark is the clock high-water mark the server keeps in its database (zero: none). A Now
	// more than ClockMarkSkew behind it is judged at Mark - ClockMarkSkew.
	Mark time.Time
	// Floor is a time not stored in any database (zero: none): the build date of the running
	// binary (BuildTimeFloor), or the release date of the newest verified update bundle if
	// later. A Now earlier than Floor is judged at Floor.
	Floor time.Time
	// FloorSource names Floor in the WARNING ("the build date of this binary").
	FloorSource string
}

// EvaluateWithClock is Evaluate judged at the latest of c.Now, c.Mark - ClockMarkSkew and
// c.Floor (FABLE-INFOSEC-LICENSE-1 F3, LICENSE-HARDEN-1). That time is never earlier than the
// host clock, so it can only bring an expiry closer: setting the clock back below the floor
// never revives an expired licence, even with the mark deleted from the database, and an
// in-date licence keeps granting. Whenever the host clock is not the time used, Reason carries
// a WARNING that names the clock and the bound that replaced it. A zero Mark and Floor is
// Evaluate.
func EvaluateWithClock(token string, reg *trust.KeyRegistry, deploymentID string, grace time.Duration, c Clock) Status {
	return evaluate(token, reg, deploymentID, grace, c)
}

// Check reports whether token is a well-formed licence signed by a key reg trusts, whatever
// its dates and deployment binding say. The server's licence-file reload uses it to tell a
// replaced licence from a file caught half written (a truncated token fails the signature).
func Check(token string, reg *trust.KeyRegistry) error {
	payload, set, err := parseToken(token)
	if err != nil {
		return err
	}
	if _, err := reg.VerifySet(trust.PurposeLicense, payload, set); err != nil {
		return err
	}
	_, err = parsePayload(payload)
	return err
}
