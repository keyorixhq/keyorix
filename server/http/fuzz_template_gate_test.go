package http

// thinGateCorpus keeps the first seeds inputs (the fuzz seeds) and every
// gateStride-th of the generated rest.
func thinGateCorpus[T any](corpus []T, seeds int) []T {
	out := corpus[:seeds:seeds]
	for i := seeds; i < len(corpus); i += gateStride {
		out = append(out, corpus[i])
	}
	return out
}
