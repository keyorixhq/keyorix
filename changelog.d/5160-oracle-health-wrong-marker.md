### Testing

- Oracle health: a planted defect that is caught only by a marker the unmodified, green harness already prints (every ` || ` part present in the control log, such as the harness's own name from its `--- PASS` line) is now reported as `WRONG-MARKER` instead of `DETECTED`. The plant still runs first, so a blind harness stays `MISSED` and a `KNOWN_BLIND` entry stays `KNOWN-BLIND`. The 24 entries whose only marker was the harness name now name the check their plant trips. Test tooling only; no product change.
