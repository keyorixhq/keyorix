### Fixed

- `POST /api/v1/admin/jobs/anomaly-alerts` no longer answers 503 "nothing was changed" after a run that announced some anomalies and then met an audit-log fault. A partial run answers 200 with `alerted` (what was committed) and `failed` (how many stay unalerted for a retry or the next scheduled pass); 503 is kept for a run that committed nothing. The admin Maintenance panel shows such a run as a warning with the number still unalerted, not as a plain success (#5069).
- The anomaly scheduler and the admin trigger no longer announce the same anomaly twice when they run at the same time. Marking an anomaly alerted is now a compare-and-set, so only the run that claims it writes the `security.anomaly_detected` row and notifies the project admins (#5039).
