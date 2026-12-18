package timingcheck

import (
	"math"
	"slices"
)

// Percentile cut-offs applied to the COMBINED sample of both classes before the
// two-sample statistics are computed (dudect's "percentile cropping": the right tail
// of a timing distribution is dominated by interrupts and preemption, which carry no
// information about the code under test). 100 means "no cropping".
var DefaultCrops = []float64{100, 99.9, 99, 95, 90}

// quantileProbs are the points of the per-class percentile table in the report.
var quantileProbs = []float64{1, 5, 10, 25, 50, 75, 90, 95, 99}

// CropStat is the comparison of class A against class B after cropping everything
// above the Crop-th percentile of the combined sample. Differences are A minus B, so
// a positive EffectNs means class A is slower.
type CropStat struct {
	Crop   float64 `json:"crop_percentile"`
	ThrNs  float64 `json:"threshold_ns"`
	NA     int     `json:"n_a"`
	NB     int     `json:"n_b"`
	MeanA  float64 `json:"mean_a_ns"`
	MeanB  float64 `json:"mean_b_ns"`
	WelchT float64 `json:"welch_t"`
	// MannWhitneyZ is the normal approximation of the Mann-Whitney U statistic with
	// tie correction (timer quantisation produces many ties). Positive: A is stochastically larger.
	MannWhitneyZ float64 `json:"mann_whitney_z"`
	EffectNs     float64 `json:"effect_ns"`
	// SEns is the standard error of EffectNs under the independence assumption of the
	// Welch test; CI95Ns and DetectableNs derive from it.
	SEns    float64 `json:"se_ns"`
	CI95Ns  float64 `json:"ci95_halfwidth_ns"`
	FloorNs float64 `json:"detectable_effect_ns"`
}

// Quantile is one row of the per-class percentile table.
type Quantile struct {
	P      float64 `json:"percentile"`
	A      float64 `json:"a_ns"`
	B      float64 `json:"b_ns"`
	DiffNs float64 `json:"a_minus_b_ns"`
}

// Analysis is the full two-class comparison of one sample set.
type Analysis struct {
	NA        int        `json:"n_a"`
	NB        int        `json:"n_b"`
	MedianA   float64    `json:"median_a_ns"`
	MedianB   float64    `json:"median_b_ns"`
	MedianDif float64    `json:"median_diff_ns"`
	Crops     []CropStat `json:"crops"`
	Quantiles []Quantile `json:"quantiles"`
	// Max is the crop with the largest |Welch t| (dudect's rule); it drives the verdict.
	Max CropStat `json:"max_crop"`
}

type tagged struct {
	v float64
	b bool // true: class B
}

// Analyze compares two timing samples (nanoseconds per operation). crops lists the
// percentile cut-offs (nil: DefaultCrops). Both samples need at least 2 values.
func Analyze(a, b []float64, crops []float64) Analysis {
	if crops == nil {
		crops = DefaultCrops
	}
	out := Analysis{NA: len(a), NB: len(b)}
	if len(a) < 2 || len(b) < 2 {
		return out
	}
	sa := slices.Clone(a)
	sb := slices.Clone(b)
	slices.Sort(sa)
	slices.Sort(sb)
	out.MedianA, out.MedianB = quantile(sa, 50), quantile(sb, 50)
	out.MedianDif = out.MedianA - out.MedianB
	for _, p := range quantileProbs {
		qa, qb := quantile(sa, p), quantile(sb, p)
		out.Quantiles = append(out.Quantiles, Quantile{P: p, A: qa, B: qb, DiffNs: qa - qb})
	}

	all := make([]tagged, 0, len(a)+len(b))
	for _, v := range a {
		all = append(all, tagged{v: v})
	}
	for _, v := range b {
		all = append(all, tagged{v: v, b: true})
	}
	slices.SortFunc(all, func(x, y tagged) int {
		switch {
		case x.v < y.v:
			return -1
		case x.v > y.v:
			return 1
		}
		return 0
	})
	out.Crops = sweepCrops(all, crops)
	for i, c := range out.Crops {
		if i == 0 || math.Abs(c.WelchT) > math.Abs(out.Max.WelchT) {
			out.Max = c
		}
	}
	return out
}

// sweepCrops computes every crop's statistics in one pass over the sorted combined
// sample: a crop keeps a prefix of the sorted order, and the ranks of a prefix are the
// ranks of the full sample, so running sums are enough. Values are centred on the
// overall median before squaring to keep the variance numerically stable.
func sweepCrops(all []tagged, crops []float64) []CropStat {
	n := len(all)
	centre := all[n/2].v
	type bound struct {
		crop float64
		thr  float64
		end  int // exclusive index of the last kept element (ties included)
	}
	bounds := make([]bound, 0, len(crops))
	for _, p := range crops {
		idx := int(p / 100 * float64(n-1))
		idx = min(max(idx, 0), n-1)
		thr := all[idx].v
		end := idx + 1
		for end < n && all[end].v == thr {
			end++
		}
		bounds = append(bounds, bound{crop: p, thr: thr, end: end})
	}
	slices.SortFunc(bounds, func(x, y bound) int { return x.end - y.end })

	var (
		na, nb       float64
		sa, sb       float64 // sums of centred values
		qa, qb       float64 // sums of squares of centred values
		rankSumA     float64
		tieTerm      float64 // sum over tie groups of t^3 - t
		pos          int
		results      = make([]CropStat, 0, len(bounds))
		consumeGroup = func() {
			// consume one tie group starting at pos
			j := pos
			for j < n && all[j].v == all[pos].v {
				j++
			}
			t := float64(j - pos)
			avgRank := float64(pos+1+j) / 2 // mean of ranks pos+1..j
			for k := pos; k < j; k++ {
				d := all[k].v - centre
				if all[k].b {
					nb++
					sb += d
					qb += d * d
				} else {
					na++
					sa += d
					qa += d * d
					rankSumA += avgRank
				}
			}
			tieTerm += t*t*t - t
			pos = j
		}
	)
	for _, bd := range bounds {
		for pos < bd.end {
			consumeGroup()
		}
		results = append(results, cropStat(bd.crop, bd.thr, centre, na, nb, sa, sb, qa, qb, rankSumA, tieTerm))
	}
	// restore the caller's crop order
	slices.SortStableFunc(results, func(x, y CropStat) int {
		return slices.Index(crops, x.Crop) - slices.Index(crops, y.Crop)
	})
	return results
}

func cropStat(crop, thr, centre, na, nb, sa, sb, qa, qb, rankSumA, tieTerm float64) CropStat {
	cs := CropStat{Crop: crop, ThrNs: thr, NA: int(na), NB: int(nb)}
	if na < 2 || nb < 2 {
		return cs
	}
	ma, mb := sa/na, sb/nb
	va := max((qa-na*ma*ma)/(na-1), 0)
	vb := max((qb-nb*mb*mb)/(nb-1), 0)
	cs.MeanA, cs.MeanB = ma+centre, mb+centre
	cs.EffectNs = ma - mb
	cs.SEns = math.Sqrt(va/na + vb/nb)
	if cs.SEns > 0 {
		cs.WelchT = cs.EffectNs / cs.SEns
	}
	cs.CI95Ns = 1.96 * cs.SEns
	cs.FloorNs = (1.96 + 0.84) * cs.SEns // 80% power at alpha 0.05 (two-sided)

	nTot := na + nb
	u := rankSumA - na*(na+1)/2
	mu := na * nb / 2
	variance := na * nb / 12 * ((nTot + 1) - tieTerm/(nTot*(nTot-1)))
	if variance > 0 {
		cs.MannWhitneyZ = (u - mu) / math.Sqrt(variance)
	}
	return cs
}

// quantile returns the p-th percentile (0..100) of an ascending sample using linear
// interpolation between closest ranks.
func quantile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return math.NaN()
	}
	pos := p / 100 * float64(len(sorted)-1)
	lo := int(math.Floor(pos))
	hi := min(lo+1, len(sorted)-1)
	frac := pos - float64(lo)
	return sorted[lo]*(1-frac) + sorted[hi]*frac
}
