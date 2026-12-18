package timingcheck

import (
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Environment records the conditions a run happened under, so a verdict can be read
// next to the noise it was measured in.
type Environment struct {
	GoVersion  string `json:"go_version"`
	GOOS       string `json:"goos"`
	GOARCH     string `json:"goarch"`
	NumCPU     int    `json:"num_cpu"`
	GOMAXPROCS int    `json:"gomaxprocs"`
	Hostname   string `json:"hostname,omitempty"`
	CPUModel   string `json:"cpu_model,omitempty"`
	// Linux-only; empty elsewhere.
	CPUGovernor string   `json:"cpu_governor,omitempty"`
	NoTurbo     string   `json:"intel_pstate_no_turbo,omitempty"`
	SMTActive   string   `json:"smt_active,omitempty"`
	CPUsAllowed string   `json:"cpus_allowed_list,omitempty"`
	LoadAvg     string   `json:"loadavg,omitempty"`
	Hypervisor  bool     `json:"hypervisor_flag"`
	SysVendor   string   `json:"sys_vendor,omitempty"`
	TimerCostNs float64  `json:"timer_cost_ns"`
	TimerTickNs float64  `json:"timer_tick_ns"`
	Warnings    []string `json:"warnings,omitempty"`
}

// CollectEnvironment gathers what it can; every field is best effort.
func CollectEnvironment() Environment {
	e := Environment{
		GoVersion: runtime.Version(), GOOS: runtime.GOOS, GOARCH: runtime.GOARCH,
		NumCPU: runtime.NumCPU(), GOMAXPROCS: runtime.GOMAXPROCS(0),
	}
	e.Hostname, _ = os.Hostname()
	e.TimerCostNs, e.TimerTickNs = timerCost()

	rd := func(p string) string {
		b, err := os.ReadFile(p) // #nosec G304 -- p is one of the fixed /sys and /proc literals below, never user input
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(b))
	}
	e.CPUGovernor = rd("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor")
	e.NoTurbo = rd("/sys/devices/system/cpu/intel_pstate/no_turbo")
	e.SMTActive = rd("/sys/devices/system/cpu/smt/active")
	e.LoadAvg = rd("/proc/loadavg")
	e.SysVendor = rd("/sys/class/dmi/id/sys_vendor")
	for l := range strings.SplitSeq(rd("/proc/self/status"), "\n") {
		if v, ok := strings.CutPrefix(l, "Cpus_allowed_list:"); ok {
			e.CPUsAllowed = strings.TrimSpace(v)
		}
	}
	for l := range strings.SplitSeq(rd("/proc/cpuinfo"), "\n") {
		if v, ok := strings.CutPrefix(l, "model name"); ok && e.CPUModel == "" {
			e.CPUModel = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(v), ":"))
		}
		if strings.HasPrefix(l, "flags") && slices.Contains(strings.Fields(l), "hypervisor") {
			e.Hypervisor = true
		}
	}

	if runtime.GOOS != "linux" {
		e.Warnings = append(e.Warnings, "not Linux: no governor/affinity information; this host is only good for a smoke run")
	}
	if e.CPUGovernor != "" && e.CPUGovernor != "performance" {
		e.Warnings = append(e.Warnings, "cpu governor is "+e.CPUGovernor+", not performance")
	}
	if e.Hypervisor {
		e.Warnings = append(e.Warnings, "hypervisor flag set: this is a VM, expect a higher noise floor (runbook: shared VM section)")
	}
	if e.GOMAXPROCS > 1 {
		e.Warnings = append(e.Warnings, "GOMAXPROCS="+strconv.Itoa(e.GOMAXPROCS)+": set GOMAXPROCS=1 (or pin with taskset) for the lowest noise")
	}
	if f := strings.Fields(e.LoadAvg); len(f) > 0 {
		if l, err := strconv.ParseFloat(f[0], 64); err == nil && l > 0.5 {
			e.Warnings = append(e.Warnings, "1-minute load average is "+f[0]+" at start: the machine is not quiet")
		}
	}
	return e
}

// timerCost returns the median cost of one time.Now/time.Since pair and the smallest
// non-zero step of the clock, both in ns. The cost is the floor under every sample;
// the tick is the clock's quantisation (many ties in the samples when it is coarse).
func timerCost() (cost, tick float64) {
	const n = 20000
	ds := make([]float64, n)
	for i := range ds {
		t0 := time.Now()
		ds[i] = float64(time.Since(t0).Nanoseconds())
	}
	slices.Sort(ds)
	cost = ds[n/2]
	for _, d := range ds {
		if d > 0 {
			tick = d
			break
		}
	}
	return cost, tick
}
