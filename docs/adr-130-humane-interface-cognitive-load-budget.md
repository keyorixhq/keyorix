# ADR-130: Cognitive load is a product budget: humane interface and opinionated security

**Status:** Proposed (2026-12-07). Direction given by Andrei on 2026-12-07; it becomes Accepted when
he approves this text. It is a principle for the whole product (web UI, CLI, configuration, errors,
documentation). No code follows before approval; the first step after approval is the audit in
"Applying it to the web UI".
**Date:** 2026-12-07

## The principle

Keyorix is a security product whose main promise is that the operator and the owner **carry less in
their heads**. Every screen, command, option, message and default is judged by one question: how
much does it ask the person to know, decide, remember or check, and could the product have done that
itself? Two tools reduce that load, and this ADR makes both mandatory:

1. **A humane interface**, taken from Jef Raskin's *The Humane Interface* (2000).
2. **Opinionated security**: the product chooses the secure option, and a different choice is a
   deliberate, loud, audited act (the model of ADR-112).

## Rules drawn from Raskin's work

1. **No modes.** The same action gives the same result everywhere. A control that behaves
   differently depending on a hidden state (a toggle somewhere else, a role, an environment) is a
   defect. Where a state really changes behaviour it is visible next to the control it affects.
2. **One locus of attention.** A page, a command output or an error has one main thing: the
   verdict, the next action. Detail is one step away, never in front of it.
3. **Never lose the person's work.** No action silently discards input, state or history. Destructive
   steps are reversible where the domain allows it, and where it does not (a destroyed secret
   version) the consequence is stated before the act, once, in plain words.
4. **Habit over decision.** Common work takes the same few steps every time, so it becomes habit.
   Repeating work (rotation, sharing, onboarding a project) is shorter the second time than the first.
5. **No decision the product can make.** An option exists only when the right answer genuinely
   differs between sites. Otherwise the product decides, and the choice is not exposed.
6. **Cost is measured, not felt.** Every primary task has a counted cost: steps, fields, concepts
   the person must already know. Changes that raise the count need a reason in their PR.

## Rules for opinionated security

7. **Secure by default, no setup to be safe.** A fresh install is in its safest supported state.
   Being safe never requires reading a document first (ADR-112, ADR-126).
8. **A weaker setting is an act, not a field.** It has a name that says so (`insecure_*`), is
   audited, and is visible in the UI wherever it applies (ADR-112).
9. **Errors tell what to do.** A refusal names the cause and the one next step. It does not expose
   internals the person cannot act on and does not hide the cause behind a generic failure.
10. **Fewer exceptions is better.** When a policy question can be answered with fewer special cases,
    it is (the rule Andrei applied in the audit-outage decisions of 2026-12-05).

## Relation to other decisions

ADR-112 (secure-by-default baseline, loud opt-outs), ADR-123 (the UI teaches itself with one-time
hints, no tours) and ADR-126 (TLS bootstrap that needs no certificate expertise) are already
instances of this principle. This ADR names the principle they share so later work is checked against
it and so conflicts between them are settled by it.

## Applying it to the web UI

The web application (`web/`) has not been reviewed against these rules as a whole. Before approval
of any UI work, one audit covers the primary pages (dashboard, secrets, projects, sharing, audit,
settings, integrations, compliance, profile, auth) and the first-run path, and produces for each
page:

- the primary task and its counted cost (steps, fields, concepts) today;
- every mode (state-dependent behaviour), every decision the product could take instead, every place
  where work can be lost, every error that does not say what to do;
- a list of changes ranked by load removed per effort, each small enough for one PR.

The same audit is run for the CLI and for the DashDiag command surface. Findings that conflict with
an existing ADR are listed as questions for Andrei, not changed silently.

## Test plan

- A short UI checklist in `docs/` derived from rules 1 to 6 that a UI PR is reviewed against.
- The counted cost of the five most common tasks is recorded once and re-measured when the page
  changes.

## Open questions

1. Which five tasks are the primary ones for the first measurement (proposal: first login and
   project setup, create and read a secret, share a secret, rotate a secret, read the audit trail).
2. Whether DashDiag adopts this ADR by reference or gets its own copy in its repository.
