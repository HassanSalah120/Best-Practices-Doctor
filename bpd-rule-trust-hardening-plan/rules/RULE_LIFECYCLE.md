# Rule Lifecycle

## `unreviewed`

The rule has not completed the corpus review protocol. It may remain executable during the transition, but it cannot be used as evidence that the hardening program is complete.

## `validated`

The rule's behavior is supported by representative positive, near-miss, and negative fixtures, its applicability is understood, and known overlaps are resolved.

## `tune`

The concern is valid but precision, scope, confidence, or messaging does not yet meet the release standard.

## `duplicate`

Another detector owns the same semantic concern and scope with equal or stronger evidence. The duplicate should become internal, alias to a canonical rule, or be removed after compatibility review.

## `deprecate`

The rule's premise is too opinionated, obsolete, not locally provable, or not valuable enough for default product output. Preserve compatibility only where needed.

## `blocked`

The rule could be valuable but current facts/AST/dataflow cannot support it reliably. Keep the design record and do not emit it by default until the required evidence exists.

## Allowed transitions

```text
unreviewed → validated
unreviewed → tune
unreviewed → duplicate
unreviewed → deprecate
unreviewed → blocked

tune → validated
tune → duplicate
tune → deprecate
tune → blocked

blocked → tune → validated
duplicate → deprecated internal implementation after compatibility window
```

## Required record

Every non-`unreviewed` transition must include:

- rule ID;
- previous state;
- new state;
- corpus cases reviewed;
- overlap family;
- implementation change;
- compatibility impact;
- tests proving the decision.
