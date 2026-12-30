### Fixed
- **The web UI now shows the server's reason when a legal hold action, an admin maintenance job or a role save is refused.** These screens showed the short error code (for example `conflict`) instead of the explanation the server sends, so a refusal by legal hold or separation of duties read as a bare code. They now show the explanation and fall back to the code only when there is none.
