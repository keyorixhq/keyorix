### Fixed
- **One shared definition of text that is safe to display (`pkg/textsafety`).** The CLI's terminal encoder now also removes bidirectional formatting characters and replaces invalid UTF-8, table cells are always encoded, and the final `Error:` line encodes control characters while keeping its line breaks.
