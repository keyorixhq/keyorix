### Fixed

- `keyorix-server admin verify-audit --checkpoint-key-file <key>` reads a segment restart that stopped before it saved the verification state as BROKEN (exit 1), naming `run admin audit restart-chain --resume-seal <digest>` like the online status, instead of RESTARTED (exit 7). A completed restart whose state row was put back reads BROKEN naming the completion event. The diagnosis needs a present, authentic state row; a missing or garbled one keeps its own BROKEN reason (#6169).
