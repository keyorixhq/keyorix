//go:build race

package http

// gateStride thins the generated part of a template gate corpus under the race
// detector, where one from-scratch world takes seconds; without it every input runs.
const gateStride = 6
