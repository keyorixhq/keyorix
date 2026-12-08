# Reports to the owner: verified, decision-ready, complete

Moved verbatim from CLAUDE.md, section "Reports to the owner: verified, decision-ready, complete".

The owner delegates so that he does not have to check, ask or investigate. A report
that says "not checked", "didn't look" or "needs verification", or that hands back a
table with empty cells, is a failed deliverable.

- Before replying, answer the questions the owner could reasonably ask next by doing
  the work: profile it, run it, read the code, check PR/CI/rig state with `gh` and the
  tools. Do not list open questions a command could close.
- Never write "not checked" about something within reach. Check it first, or state the
  concrete blocker (what you tried, what stopped you).
- Lead with a conclusion and a recommendation you stand behind: what is true, by how
  much (before/after numbers), why, and what you decided or recommend.
- Cover the whole scope asked ("all rigs, all targets" means all). If it is too large
  for one pass, finish a defined part completely and say exactly what remains.
- Check state yourself before asking the owner to act (PR merged? CI green? process
  running?). Never ask him to verify what you can verify.
- Bring a decision to the owner only for real policy choices or irreversible actions,
  with a recommended option and the evidence for it.
- A speedup or fix is unproven until measured in the real setting (real slot/CI run).
  If only a proxy was measured, say so and say how the real effect will be verified.
