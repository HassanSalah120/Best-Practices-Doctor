# Phase 03 — Labeled False-Positive Corpus


**Global constraints:** `NON_NEGOTIABLE_RULES.md` applies in full.

**Required tracking:** update the applicable Markdown files under `tracking/` before declaring this phase complete.


## Goal

Create the regression corpus that makes false-positive cleanup safe.

## Implement

Use `testing/LABELED_CORPUS_SPEC.md` and `testing/FIXTURE_STANDARD.md`.

## Priority order

1. `review-first` + critical/high;
2. regex-only critical/high;
3. no-test-reference critical/high;
4. absence/suggestion/consistency rules;
5. families with proven duplicate output;
6. remaining medium;
7. low/advisory.

## Required critical/high review-first start

Prioritize the queue generated in `tracking/REVIEW_FIRST_QUEUE.md`, especially rules such as:

- `high-privilege-action-missing-authorization`
- `webhook-signature-parameter-unused`
- `password-reset-token-hardening-missing`
- `tenant-global-scope-missing`
- `laravel-sql-injection-risk` as an internal compatibility detector
- `malformed-authorization-call`
- `missing-error-boundary-general`
- `unhandled-promise-in-handler`
- `unvalidated-login-redirect`

The exact queue is authoritative over this illustrative subset.

## False-positive intake

When a real scan finding is judged wrong:

1. save the smallest realistic reproducer;
2. label why it is false;
3. make the reproducer fail against current behavior;
4. only then change the detector.

## Exit gate

- all critical/high review-first rules have at least the minimum corpus for their lifecycle decision;
- every overlap family has shared fixtures;
- false positives are no longer tracked only in chat/issues.

## Commit pattern

```text
test(corpus): add <rule-or-family> labeled cases
```
