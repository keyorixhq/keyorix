- **INV-GRPCSVC-audit-integrity-notice-never-silent** gRPC `AuditService.GetAuditLogs` carries
  `integrity_notice` and `StreamAuditLogs` sends the response header
  `keyorix-audit-integrity-notice-bin` (`AuditIntegrityNoticeHeader`, a serialized
  `AuditIntegrityNotice`) before its first event, both from `core.AuditIntegrityNotice`, so the
  content is the same as REST `data.integrity_notice` (ADR-134 D7, §6.4). Absent only when the
  core answers nil. A notice that cannot be read is `Internal`: never a response, and never a
  stream event, without it. `GetRBACAuditLogs` has no notice, like the REST RBAC audit log
  (`docs/operator/known-limitations.md`). Why: after a segment restart the alarm is off, and the
  notice is the only thing that tells a gRPC reader that rows are not verified. Guard:
  `TestAuditService_GetAuditLogs_ClosedSegmentNotice`,
  `TestAuditService_GetAuditLogs_UnreadableSealRowFailsClosed`,
  `TestAuditService_StreamAuditLogs_NoticeInHeaderBeforeFirstEvent`,
  `TestAuditService_StreamAuditLogs_UnreadableSealRowFailsToStart`,
  `TestAuditService_StreamAuditLogs_NoticeHeaderOverTheWire`,
  `TestAuditIntegrityNotice_RESTAndGRPCSameText` (`server/grpc/services`).
