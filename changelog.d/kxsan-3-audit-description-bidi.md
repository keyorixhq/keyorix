### Changed
- **Audit descriptions drop bidirectional formatting characters.** New audit events no longer
  store U+202A-202E, U+2066-2069, U+200E, U+200F or U+061C in their description, so a
  description reads in the order its characters are stored. Events already in the audit chain
  are not changed and keep verifying, including with `keyorix-server admin verify-audit` from
  earlier releases. Invariant `INV-CORE-audit-description-drops-bidi-new-events-only`.
