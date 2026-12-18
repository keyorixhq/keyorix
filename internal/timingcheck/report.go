package timingcheck

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strings"
	"time"
)

// ReportVersion is bumped when the JSON shape changes incompatibly.
const ReportVersion = 1

// TargetResult is one target's (or control's) outcome.
type TargetResult struct {
	Name      string    `json:"name"`
	Surface   string    `json:"surface"`
	Kind      string    `json:"kind"`
	Code      []string  `json:"code,omitempty"`
	ClassA    string    `json:"class_a"`
	ClassB    string    `json:"class_b"`
	Planted   string    `json:"planted,omitempty"`
	NPerClass int       `json:"n_per_class"`
	Batch     int       `json:"batch"`
	Seed      [2]uint64 `json:"schedule_seed"`
	Seconds   float64   `json:"seconds"`
	// Verdict is the final word; Raw is what the statistics said before the controls
	// were consulted (kept for debugging a REFUSED target).
	Verdict string `json:"verdict"`
	Raw     string `json:"raw_verdict,omitempty"`
	// FloorNs is the bound a negative verdict is stated against (see Floor), taken on
	// the whole sample. FloorBestCropNs is the smaller best-case bound at the
	// FloorBestCrop percentile crop.
	FloorNs         float64  `json:"detectable_effect_ns"`
	FloorBestCropNs float64  `json:"detectable_effect_best_crop_ns"`
	FloorBestCrop   float64  `json:"detectable_effect_best_crop_percentile"`
	Claim           string   `json:"claim"`
	Notes           []string `json:"notes,omitempty"`

	OutcomesA map[int]int `json:"outcomes_a,omitempty"`
	OutcomesB map[int]int `json:"outcomes_b,omitempty"`

	Analysis  *Analysis `json:"analysis,omitempty"`
	SplitNull *Analysis `json:"split_null,omitempty"`
	NullPass  *bool     `json:"split_null_pass,omitempty"`
}

// Report is the JSON document a run writes.
type Report struct {
	Version     int            `json:"report_version"`
	StartedAt   time.Time      `json:"started_at"`
	FinishedAt  time.Time      `json:"finished_at"`
	Environment Environment    `json:"environment"`
	Params      map[string]any `json:"params"`
	// ControlsOK is true when every control that applies to a measured surface passed,
	// both before and after the targets. When false, every target verdict is withheld.
	ControlsOK     bool           `json:"controls_ok"`
	ControlFailure []string       `json:"control_failures,omitempty"`
	Controls       []TargetResult `json:"controls"`
	Targets        []TargetResult `json:"targets"`
}

// Run measures the controls of every surface that has a target, then the targets,
// then the controls again, and withholds target verdicts if any control failed.
func Run(controls, targets []Target, cfg Config, params map[string]any, log io.Writer) *Report {
	r := &Report{
		Version: ReportVersion, StartedAt: time.Now().UTC(), Params: params,
		Environment: CollectEnvironment(),
	}
	surfaces := map[string]bool{}
	for _, t := range targets {
		surfaces[t.Surface] = true
	}
	var active []Target
	for _, c := range controls {
		if surfaces[c.Surface] {
			active = append(active, c)
		}
	}

	say := func(format string, a ...any) {
		if log != nil {
			_, _ = fmt.Fprintf(log, format+"\n", a...)
		}
	}
	say("timingcheck: %d controls (run before and after), %d targets", len(active), len(targets))

	var failures []string
	// A surface with no NULL or no POSITIVE control cannot be trusted: fail closed.
	for _, s := range slices.Sorted(maps.Keys(surfaces)) {
		for _, kind := range []string{KindControlNull, KindControlPositive} {
			if !slices.ContainsFunc(active, func(c Target) bool { return c.Surface == s && c.Kind == kind }) {
				failures = append(failures, fmt.Sprintf("surface %s: no %s configured", s, kind))
			}
		}
	}
	runControls := func(phase string) {
		for _, c := range active {
			say("control %s (%s)", c.Name, phase)
			res := measureOne(c, cfg, log)
			res.Notes = append(res.Notes, "phase: "+phase)
			if msg := controlProblem(c, res); msg != "" {
				failures = append(failures, fmt.Sprintf("%s (%s): %s", c.Name, phase, msg))
			}
			r.Controls = append(r.Controls, res)
		}
	}
	runControls("before")
	for _, t := range targets {
		say("target %s", t.Name)
		r.Targets = append(r.Targets, measureOne(t, cfg, log))
	}
	runControls("after")

	r.applyControls(failures)
	r.FinishedAt = time.Now().UTC()
	return r
}

// applyControls records the control failures and withholds the verdict of every target
// that depends on them: all of them when any control failed, and a single target whose
// own split-null control flagged. Targets that errored or were invalid keep that status.
func (r *Report) applyControls(failures []string) {
	r.ControlFailure = failures
	r.ControlsOK = len(failures) == 0
	for i := range r.Targets {
		t := &r.Targets[i]
		if t.Verdict == VerdictError || t.Verdict == VerdictInvalid {
			continue
		}
		t.Raw = t.Verdict
		switch {
		case !r.ControlsOK:
			t.Verdict = VerdictRefused
			t.Notes = append(t.Notes, "verdict withheld: a control failed in this run: "+strings.Join(failures, "; "))
		case t.NullPass != nil && !*t.NullPass:
			t.Verdict = VerdictRefused
			t.Notes = append(t.Notes, "verdict withheld: this target's own split-null control flagged")
		}
		if t.Verdict == VerdictRefused {
			t.Claim = "no verdict: the controls failed, so this run cannot say anything about the target"
		}
	}
}

// controlProblem returns why a control failed, or "".
func controlProblem(t Target, res TargetResult) string {
	switch res.Verdict {
	case VerdictError, VerdictInvalid:
		return res.Verdict + ": " + strings.Join(res.Notes, "; ")
	}
	switch t.Kind {
	case KindControlNull:
		if res.Verdict != VerdictNone {
			return "NULL control flagged (" + res.Verdict + "): the tool or the machine is producing a difference between identical classes"
		}
	case KindControlPositive:
		if res.Verdict != VerdictLeak {
			return "POSITIVE control not detected (" + res.Verdict + "): the planted leak is below this machine's noise floor"
		}
	}
	return ""
}

func measureOne(t Target, cfg Config, log io.Writer) TargetResult {
	res := TargetResult{
		Name: t.Name, Surface: t.Surface, Kind: t.Kind, Code: t.Code,
		ClassA: t.ClassA, ClassB: t.ClassB, Planted: t.PlantedEffectN,
		NPerClass: t.N, Batch: max(t.Batch, 1),
	}
	s, err := Measure(t, cfg, log)
	if err != nil {
		res.Verdict = VerdictError
		res.Notes = []string{err.Error()}
		res.Claim = "no measurement"
		return res
	}
	res.Seed, res.Seconds = s.Seed, s.Duration.Seconds()
	res.OutcomesA, res.OutcomesB = s.OutA, s.OutB
	if note, ok := OutcomeCheck(t, s); !ok {
		res.Verdict = VerdictInvalid
		res.Notes = []string{note}
		res.Claim = "no verdict: the two classes did not take the same code path the target assumes"
		return res
	}
	an := Analyze(s.A, s.B, cfg.Crops)
	res.Analysis = &an
	res.Verdict = Classify(an, cfg)
	res.FloorNs, res.FloorBestCropNs, res.FloorBestCrop = Floor(an, cfg)
	if t.Kind == KindTarget {
		null := SplitNull(s.A, cfg, s.Seed)
		pass := Classify(null, cfg) == VerdictNone
		res.SplitNull, res.NullPass = &null, &pass
	}
	res.Claim = claim(res, an)
	return res
}

func claim(res TargetResult, an Analysis) string {
	m := an.Max
	switch res.Verdict {
	case VerdictLeak:
		return fmt.Sprintf("class A is %+.1f ns (95%% CI +-%.1f) slower than class B at the %.4g%% crop (t=%.1f, MW z=%.1f)",
			m.EffectNs, m.CI95Ns, m.Crop, m.WelchT, m.MannWhitneyZ)
	case VerdictInconclusive:
		return fmt.Sprintf("a difference of %+.1f ns shows at the %.4g%% crop (t=%.1f, MW z=%.1f) but does not meet the leak rule: repeat the run",
			m.EffectNs, m.Crop, m.WelchT, m.MannWhitneyZ)
	}
	// State the bound and the observed effect on the same sample (the whole one), not at
	// the max-|t| crop.
	at, _ := uncroppedStat(an)
	return fmt.Sprintf("no constant shift above %.1f ns (80%% power at the verdict threshold) with %d samples per class on this machine; uncropped: observed %+.1f ns (95%% CI +-%.1f), t=%.1f; best case %.1f ns at the %.4g%% crop, valid only if trimming does not attenuate the leak",
		res.FloorNs, res.NPerClass, at.EffectNs, at.CI95Ns, at.WelchT, res.FloorBestCropNs, res.FloorBestCrop)
}

// WriteJSON writes the report, indented, to path.
func (r *Report) WriteJSON(path string) error {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o600)
}

// Summary writes a human-readable table of the report.
func (r *Report) Summary(w io.Writer) {
	_, _ = fmt.Fprintf(w, "\ncontrols ok: %v\n", r.ControlsOK)
	for _, f := range r.ControlFailure {
		_, _ = fmt.Fprintf(w, "  CONTROL FAILED: %s\n", f)
	}
	row := func(t TargetResult) {
		var tt, z, eff float64
		if t.Analysis != nil {
			tt, z, eff = t.Analysis.Max.WelchT, t.Analysis.Max.MannWhitneyZ, t.Analysis.Max.EffectNs
		}
		_, _ = fmt.Fprintf(w, "%-34s n=%-8d t=%8.2f z=%8.2f effect=%9.1fns floor=%9.1fns  %s\n",
			t.Name, t.NPerClass, tt, z, eff, t.FloorNs, t.Verdict)
	}
	_, _ = fmt.Fprintln(w, "-- controls")
	for _, t := range r.Controls {
		row(t)
	}
	_, _ = fmt.Fprintln(w, "-- targets")
	for _, t := range r.Targets {
		row(t)
		_, _ = fmt.Fprintf(w, "    %s\n", t.Claim)
		for _, n := range t.Notes {
			_, _ = fmt.Fprintf(w, "    note: %s\n", n)
		}
	}
	for _, wn := range r.Environment.Warnings {
		_, _ = fmt.Fprintf(w, "ENVIRONMENT WARNING: %s\n", wn)
	}
}
