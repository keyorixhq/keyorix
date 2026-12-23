### Testing

- Oracle-health: re-cut the 16 planted-defect patches that no longer applied (`backupfmt-total-cap-dropped`, `cli-apierror-*`, `cli-sanitize-*`, `clock-session-expiry-grace`, `core-clock-session-grace`, `connect-resp-sizecap-removed`, `dyn-k8s-no-uid`, `oidc-jwks-*`, `rot-azure-*`, `saml-groups-from-any-attribute`) against the current code; `check-patches.sh` reports 0 stale and each plant is still detected by its target. Test tooling only; no product change.
