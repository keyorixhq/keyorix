- **INV-AUDITVERIFY-no-signed-trace-never-valid** With a checkpoint key supplied and a
  non-empty trail, `Verify` never returns VALID unless something signed authenticates it:
  an authenticated checkpoint, high-water mark or verification state row whose signed head
  still matches the chain (or lies below the authenticated retention anchor), or an external
  anchor (`--anchor`, `--anchor-dir`). A kept mark whose head was rewritten, and a checkpoint
  or state row that pins no head (head_id 0, signed on an empty trail), are not a trace. Otherwise the verdict is at most
  INDETERMINATE with reason code `no_signed_trace` (exit 2), the reason names the missing
  evidence and `--anchor-dir` / `--anchor`, and the "a DB-only actor could not have tampered
  undetectably" claim is not printed. An empty trail and a keyed server's trail stay VALID (its
  first tick runs at startup and signs the checkpoint, mark and state row over the rows
  `admin init`/`migrate` logged; a state row saved on an empty trail pins no head and
  counts only once a later tick pins one; the same holds for the empty-trail checkpoint). Why: a DB-write actor
  can delete all in-DB signed evidence and re-chain the unkeyed hash chain (attack matrix
  A26, S7, S4, S6). Guard: `TestNoSignedTrace_A26_TruncatedAndRechained`,
  `TestNoSignedTrace_S7_CertifiedRowRewrittenAndRechained`,
  `TestNoSignedTrace_S6_BrokenStoreLaundered`, `TestNoSignedTrace_S4_SealedStoreLaundered`,
  `TestNoSignedTrace_UnauthenticatedHighWaterIsNotATrace`,
  `TestNoSignedTrace_HighWaterKeptRewriteNotValid`,
  `TestNoSignedTrace_ReplayedUnpinnedStateRowNotValid`,
  `TestNoSignedTrace_ReplayedEmptyTrailCheckpointNotValid`.
