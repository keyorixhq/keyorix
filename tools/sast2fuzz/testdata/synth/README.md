Synthetic fixture module for tools/sast2fuzz tests. Not product code. Every
file ends in `.tmpl` (`go.mod.tmpl`, `*.go.tmpl`) so neither the go tool nor
the CI scanners (gosec, Semgrep, CodeQL) treat these deliberately sink-shaped
sources as repository code; tests copy the tree to a temp dir and drop the
suffix. Line numbers are referenced by `../sarif/*.sarif`: edit with care.

Shape (what the clustering tests expect):

- `authz.Authorize` is the only caller of `store.Query` and `store.ReadFile`:
  the sql and path sinks share it as a chokepoint.
- `egress.Dialer.Fetch` and `egress.Dialer.Probe` each lead to one ssrf sink
  through different entries: no shared chokepoint below the entry points.
- `api.run` holds a command sink called from two handlers: its own function
  is its deepest dominator, so it stays a single-alert harness.
- `codec.Decode` (deserialization) and `codec.Weak` (crypto) have one caller,
  `api.HandleImport`, which becomes their chokepoint; plain `emit` (no call
  graph) calls each of them directly since their parameters are fuzzable.
