# Corpus Coverage (Phase 03)

Generated 2026-09-13 from `backend/tests/rule_hardening/fixtures/corpus/*.yaml`
(20 files). Runner: `test_corpus_cases.py`. Metrics gate: `test_corpus_metrics.py`.

## Totals

| Metric | Value |
|---|---|
| Labeled cases | 517 |
| Rules with cases | 121 / 339 |
| Overlap families with shared fixtures | 22 / 22 |
| Known-FP register entries | 0 (all fixed; history below) |
| Corpus precision (TP/TN slice) | 1.0 by construction (any drift fails the suite) |
| Critical/high FPs in TN slice | 0 |

## Minimums (crit/high review-first, 5 TP / 5 TN / 3 near-miss)

All 20 non-internal rules meet 5/5/3 (verified by
`test_critical_high_review_first_minimums`). Internal/compat detectors
(`api-debug-trace-leak`, `laravel-sql-injection-risk`, `unvalidated-login-redirect`)
are covered through canonical wrapper cases (alias + single-finding proofs).

## Known-FP register (fix phases)

The register is EMPTY as of Phase 06 — every entry was fixed or reclassified
to tiered confidence with floor filtering (see git log). Historical entries:
mutglobal-read, formdouble sync/debounce/busy/native/GET/prevent-only,
scroll rAF/once/test-path, stampede test/seeder paths, mixed-sink silence,
post-hoc gates, memo contradiction.

## Fixed in Phase 06 (evidence calibration)

- form-double-submit tiers: 0.85 strong / 0.50 weak / silent guards
  (busy, debounce, GET, disabled, useForm+processing)
- mutable-global-state: read-only silent; write-proven 0.90 with
  `mutation=*` signals; declarations 0.75
- high-privilege/forced-login: gate-precedes-primitive ordering (post-hoc → TP)
- scroll: rAF pacing + `once:true` silence with pacing signals
- dangerous-html: per-sink value evidence (mixed-file FN closed) + style fix
- usecallback-overuse: parameterized-forwarder exemption

## Fixed in Phase 05 (flipped to TN + contract tests)

- auth-route-mutating-near-miss-guest-except (public-form scope)
- routeauth-can-middleware-tn (`can:` boundary)
- auth-broadcast-ownership-near-miss (ownership-with-logic silence)
- stampede-test-path-fp, stampede-seeder-fp (test + seeder exclusion)
- formdouble-test-path-fp, scroll-test-path-fp (test exclusion)

## Confidence note

TP-vs-NEAR average confidence is informational only: labels mark
boundary-ness, not strength (a near-miss that fires may carry legitimately
high match confidence, e.g. placeholder secrets). The enforced guarantee is
that every TP finding meets the balanced floor (0.55).

## Detection gaps recorded as NEAR_MISS (fix phases in case files)

- mixed safe/unsafe sink silence (false negative) → 06/08
- while/do-while loop variants (array-unpacking, string-concat) → 08
- pipe-string validation syntax → 08
- $GLOBALS superglobal, rememberForever, wheel/touchmove/onscroll events,
  tagged-fluent cache, then-chain promises → 08
- post-hoc gates silence (ordering blindness) → 06
- dead fetch-signal alternative in error-boundary rule → 08
- ownership-callback broadcast conservatism → 05
- dead style-sink confidence branch (dangerous-html) → 06

## Family fixture counts

async-react-handlers 34; authorization-ownership 21; cache-behavior 15;
tenancy 14; error-boundaries 14; sql-raw-safety 9; react-dangerous-html 7;
memoization-hooks 7; accessibility-focus 7; rate-limiting 5;
react-list-keys 4; tailwind-css-values 3; file-upload-archive 3;
security-headers-csp 3; controller-architecture 3; debug-exposure 2;
queue-async 2; large-data-pagination 2; redirect-safety 2;
api-response-shape 1; inertia-api-boundary 1; suggestion-advisory 1.

Thin families (1–3 cases) are scope pins with explicit Phase 03-extension
notes in their decision records; behavioral depth lands with Phases 04–08.
