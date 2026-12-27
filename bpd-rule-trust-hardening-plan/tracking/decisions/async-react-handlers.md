# Overlap Family Decision

## Family

Name: async-react-handlers

## Candidate rules

| Rule | Public/internal | Evidence | Scope |
|---|---|---|---|
| `unhandled-promise-in-handler` | public, regex, HIGH (no prior test reference — covered first here) | unguarded async click handler | handler |
| `unsafe-async-handler-without-guard` | public, regex, MEDIUM | unguarded async handler | handler |
| `form-double-submit` | public, regex, HIGH (no prior test reference — covered first here) | form submit without double-submit guard | form submit |

## Root concern

Unguarded async work causes unhandled rejections and duplicate submissions.

## Fixture evidence

| Case | promise | guard | double-submit | Expected final |
|---|---|---|---|---|
| unguarded `handleSave` (`await api.post`) | 1 HIGH | 1 MEDIUM | — | 1 (Phase 04: one owner per handler) |
| guarded (busy flag + try/finally + disabled) | 0 | 0 | — | 0 |
| form submit without double-submit guard | — | — | 1 HIGH | 1 (distinct submit-guard concern) |

Proven duplication: one unguarded handler yields two findings (HIGH + MEDIUM) for the same root cause.

## Relationship

- `unhandled-promise-in-handler` vs `unsafe-async-handler-without-guard`: **duplicate** — same condition (unguarded async handler), same remediation (guard/disable), same scope.
- `form-double-submit`: **complementary** — submit-specific guard concern, disjoint trigger.

## Canonical ownership

Deferred to Phase 04. Direction: one public owner per handler scope; the other's evidence folded as provenance or scoped fallback.

## Overlap identity

```text
overlap_group =
overlap_scope =
overlap_rank policy =
```

Unassigned in Phase 02. Phase 04: shared handler-scope identity.

## Compatibility plan

No ID changes in Phase 02.

## Regression tests

- backend/tests/rule_hardening/test_overlap_memo_async_focus.py (async tests)

## Decision

Duplicate proven for the promise pair; double-submit stays separate. Ownership in Phase 04.

## Phase 04 outcome

Pattern B implemented: `overlap_group=async-react-handler`,
`overlap_scope=file:line:async-handler`; unhandled (HIGH) rank 80, guard
(MEDIUM) rank 70. One handler now yields one finding owned by
`unhandled-promise-in-handler` with provenance. `form-double-submit` carries
no group (complementary, untouched).

## Phase 05 outcome

`form-double-submit` now excludes test paths via the shared helper. Remaining
FPs (sync/native/GET/busy-only/prevent-only submits) are evidence-layer
(Phase 06), not applicability.

## Phase 06 outcome

Evidence tiers replace the binary fire: 0.85 for unguarded async handlers
(handler-aware evidence window incl. the referenced submit function);
0.50 weak heuristic for native-action/unknown handlers (filtered in balanced,
visible in strict); silent for busy-guarded, debounced, GET, disabled,
useForm+processing. Confidence bounds pinned in corpus; floor boundaries
pinned in `test_confidence_floors.py`.

## Phase 08 outcome

`unhandled-promise-in-handler` now covers promise chains: `handle*`
functions with `.then(` but no `.catch(` (0.82, same overlap identity, so
the async-owner collapse still holds). `useMutation`/`mutateAsync` and
try/catch exemptions preserved. Corpus NEAR flipped TP.
