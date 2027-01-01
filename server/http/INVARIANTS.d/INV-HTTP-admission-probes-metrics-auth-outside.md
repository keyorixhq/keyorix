- **INV-HTTP-admission-probes-metrics-auth-outside** Health and readiness probes
  (`/health`, `/readyz`, `/status`), `/metrics`, `/api/v1/version` and the `/auth/*`
  and `/api/v1/auth/login` routes are outside the admission limit: they are never
  refused by it and take no slot, so an overloaded replica still answers its probes,
  its scrape and a login. The limit is mounted only inside the authenticated
  `/api/v1` group. Why: ADR-142 section 3: a replica that fails its liveness probe
  under load is restarted, which sheds everything. Guard:
  `server/http/admission_router_test.go`
  (`TestAdmission_ProbesMetricsAndAuthRoutesOutside`, with every slot held).
  Not covered: readiness hysteresis under load (ADR-142 implementation PR 3).
