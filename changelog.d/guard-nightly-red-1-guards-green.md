### Fixed
- **Two recovered panic values are no longer written to the log as raw multi-line text.** The setup-session purge and the owed-audit-row path of an external effect now render a recovered value on one line, so a newline in it cannot forge a separate `SECURITY:` log line.
