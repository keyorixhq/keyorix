### Testing

- Validate/use differential fuzz targets: the user-roles body scope read by the route middleware versus the handler decode, the NUL body scan versus the JSON decoder, and `return_to` versus the Location header writer, each with a planted-reader red proof. Inventory and proxy runbook in `docs/fuzzing/validate-use.md` and `docs/fuzzing/validate-use-proxy-runbook.md`.
