- **INV-HTTP-notification-channel-routes-require-alerts-write** Every route under
  `/api/v1/notification-channels` in `router.go`, reads included, is gated on
  `permAlertsWrite` (ADR-110 F1). Why: `GET .../retry-policy` was on `system.read`, which
  every account holds, while the rest of the family required `alerts.write`
  (AUTHZ-TAILS-1). Guard: `notification_channels_alerts_write_test.go`
  (`TestEveryNotificationChannelRouteRequiresAlertsWrite`, population from
  `extractAllRouterRoutes` with a size tripwire); behaviour against the wired router:
  `generic_oracles_batch2_test.go` `TestGenericOracles_Batch2` (`outsiderDenied` on the GET).
  Not seen: a gate added by a group-level `r.Use(...)`.
