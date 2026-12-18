### Changed
- **Compliance page no longer reads as a certification.** The per-framework figure is labelled "of mapped Keyorix controls pass" instead of "compliance score", shows "n/a" instead of 100% when no mapped control was evaluated, and an informational line under the title says the page is not a certification or an assessment. SOC 2 is named "SOC 2 (Trust Services Criteria)". The ENS paragraph says on-premise deployment supports ENS data-location requirements and that conformity is assessed for the operator's system as a whole; the ISO 27001 paragraph says audit logging is part of every installation instead of "full audit trails".
- **Audit wording is no longer absolute.** The Audit Log page and the NIS2 paragraph on the Compliance page describe the recorded events as secret reads and changes, sign-ins, configuration and system events, and both state "Successful secret reads are not audited on this installation (insecure_audit_skip_reads)." when the system-info API reports `audit_reads_skipped`.

### Removed
- **Roadmap page removed from the web UI** (route `/roadmap` and sidebar entry). It went stale in every on-prem install; the sidebar footer links to the website instead. `/roadmap` now shows the not-found page. No API change; a breaking UI change is acceptable before 1.0 (no customers yet).

### Testing
- Web unit tests cover the n/a score for every framework (no percentage with zero evaluated controls), the new labels and wording, the audit-reads-skipped note on both pages, the removed roadmap route and sidebar entry. The roadmap entry is dropped from the real-server route walk.
