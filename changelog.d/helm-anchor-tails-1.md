### Fixed

- Helm chart: `audit.anchorPublication.mountPath` now refuses a path with a `.` or `..` segment or an empty segment (`//`, a trailing `/`, `/./`), as well as a relative path, and the failure names the value and the rule. Before, such a value rendered, so the volume mount and `audit.anchor_publication.dir` could disagree on the spelling of the directory. Use a clean absolute path such as `/app/anchors`.
