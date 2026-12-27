# Seed Overlap Families

These are **review candidates**, not pre-declared duplicates. The coding agent must prove the relationship with fixtures before merging/suppressing anything.

## Family decision tree

For two or more detectors touching the same concern:

```text
Do they represent the same user action/remediation?
  ├─ no → complementary or independent
  └─ yes
      ↓
Do they operate on the same root scope?
  ├─ no → keep both, ensure scopes are distinct
  └─ yes
      ↓
Does one detector strictly dominate the other's evidence?
  ├─ yes → specific rule owns output; generic becomes fallback/internal
  └─ no
      ↓
Are they alternate detectors for one public concern?
  ├─ yes → canonical wrapper/public ID
  └─ no → shared overlap_group + deterministic precedence
```

## A. Authorization / ownership

Candidates:

- `authorization-bypass-risk`
- `authorization-missing-on-sensitive-reads`
- `high-privilege-action-missing-authorization`
- `idor-risk-missing-ownership-check`
- `malformed-authorization-call`
- `missing-auth-on-mutating-api-routes`
- `policy-coverage-on-mutations`
- `forced-login-without-authorization`
- `broadcast-channel-authorization-missing`

Likely result: multiple subfamilies. Do **not** collapse route authentication, object ownership, policy coverage, malformed calls, and broadcast authorization into one issue unless the same endpoint/root cause is proven.

## B. SQL / raw query safety

Candidates:

- `sql-injection-risk` — current canonical runtime rule
- `laravel-sql-injection-risk` — already mapped as internal/wrapped
- `eloquent-raw-where-string`
- `raw-sql`

Expected review question: distinguish **raw SQL usage advisory** from **proven variable interpolation/injection risk**. A generic raw-SQL advisory must not replace a specific injection-risk finding.

## C. React dangerous HTML / DOM XSS

Candidates:

- `dangerous-html-sink-without-sanitizer`
- `no-dangerously-set-inner-html`

This is the recommended first cross-rule overlap fixture. Both currently inspect the same React sink and sanitizer signals. Determine whether one should own the public result or whether one is a stricter subset.

## D. Debug exposure

Current wrapper family:

- canonical `debug-exposure-risk`
- internal `debug-mode-exposure`
- internal `api-debug-trace-leak`

Verify the wrapper fully preserves unique evidence and old ID compatibility.

## E. Rate limiting

Current wrapper family:

- canonical `missing-rate-limiting`
- internal `missing-throttle-on-auth-api-routes`
- internal `sensitive-route-rate-limit-missing`

Related but probably complementary:

- `missing-api-rate-limit-headers`

Headers are observability/API-contract behavior, not identical to protection.

## F. Redirect safety

Current wrapper family:

- canonical `unsafe-redirect`
- internal `unsafe-external-redirect`
- internal `unvalidated-login-redirect`

Related frontend concern:

- `client-open-redirect-unvalidated-navigation`

Keep backend and frontend scopes distinct unless one root route/navigation flow genuinely triggers both.

## G. React list keys

Candidates:

- `duplicate-key-source`
- `missing-key-on-list-render`
- `react-no-array-index-key`
- `react-no-random-key`
- `unstable-react-key`

Expected result: one family with distinct subconditions. A missing key is not the same defect as an unstable key; array-index and random keys are specific unstable-key evidence.

## H. Error boundaries

Candidates:

- `missing-error-boundary-general`
- `route-shell-missing-error-boundary`
- `inertia-page-missing-error-boundary`

Model hierarchy explicitly:

```text
application shell
→ route shell
→ page/component
```

Do not report all three when one higher-level boundary satisfies the requirement.

## I. React memoization/hooks

Candidates:

- `missing-usecallback-for-event-handlers`
- `usecallback-ast`
- `usecallback-overuse`
- `missing-usememo-for-expensive-calc`
- `usememo-ast`
- `usememo-overuse`
- `react-useeffect-deps`
- `exhaustive-deps-ast`

These may contain conflicting advice. Build paired fixtures to ensure the scanner never recommends adding memoization and simultaneously reports that memoization as overuse for the same scope.

## J. Tenancy

Candidates:

- `tenant-global-scope-missing`
- `tenant-scope-enforcement`
- `tenant-access-middleware-missing`
- `console-command-missing-tenant-scope`
- `composite-index-on-tenant-models`

Separate enforcement layers: model/global scope, query scope, request middleware, console paths, index advisory. Use a shared tenancy capability gate, not blanket dedupe.

## K. Queue / async reliability

Candidates:

- `job-missing-retry-policy`
- `queue-job-missing-failure-handling`
- `job-missing-idempotency-guard`
- `job-http-call-missing-timeout`
- `listener-shouldqueue-missing-for-io-bound-handler`
- `notification-shouldqueue-missing`
- `missing-queue-worker-supervision`

Same domain, different failure modes. Focus here on avoiding duplicate "queue hardening" messages that point to one missing primitive.

## L. File upload / archive handling

Candidates:

- `unsafe-file-upload`
- `upload-mime-extension-mismatch`
- `upload-size-limit-missing`
- `archive-upload-zip-slip-risk`
- `zip-bomb-risk`
- `path-traversal-file-access`
- `insecure-file-download-response`

Likely multiple subfamilies. Keep upload validation, archive extraction, path traversal, and download authorization distinct.

## M. Security headers / CSP

Candidates:

- `missing-content-security-policy`
- `unsafe-csp-policy`
- `security-headers-baseline-missing`
- `missing-hsts-header`
- `obsolete-x-xss-protection-header`
- `missing-https-enforcement`

A baseline missing-header rule should not duplicate a dedicated specific rule for the same header. Specific rule should usually own the detailed result.

## N. Cache behavior

Candidates:

- `missing-cache-for-reference-data`
- `cache-missing-fallback`
- `cache-stampede-risk`
- `sensitive-response-cache-control-missing`

Mostly complementary; verify that generic cache recommendations do not fire on security-sensitive response caching.

## O. Large data / pagination

Candidates:

- `missing-pagination`
- `no-pagination-on-relationship`
- `chunk-missing-for-large-datasets`
- `bulk-insert-missing`

Treat read pagination, relationship pagination, streaming/chunking, and bulk writes separately but share dataset-size evidence.

## P. Controller architecture

Candidates:

- `controller-business-logic`
- `fat-controller`
- `service-extraction`
- `controller-query-direct`
- `controller-index-filter-duplication`

Expected issue: one large controller method can trigger several architecture findings. Preserve truly distinct actionable concerns, but avoid 4 copies of "extract this controller logic."

## Q. API response/resource shape

Candidates:

- `api-resource-usage`
- `missing-api-resource`
- `api-response-inconsistent-shape`
- `no-json-encode-in-controllers`

Determine whether `api-resource-usage` and `missing-api-resource` are legacy/general-specific variants.

## R. Inertia / API boundary

Candidates:

- `controller-returning-view-in-api`
- `inertia-api-route-returns-inertia`
- `inertia-route-returns-json-response`
- `inertia-hybrid-controller`
- `inertia-conditional-wants-json`
- `inertia-post-returns-render`
- `inertia-session-flash-on-api`

Model route contract first, then decide which violation is canonical for a route.

## S. Async React handlers

Candidates:

- `unhandled-promise-in-handler`
- `unsafe-async-handler-without-guard`
- `form-double-submit`

The first two are direct overlap candidates; double-submit is usually complementary.

## T. Accessibility focus

Candidates:

- `focus-indicator-missing`
- `css-focus-outline-without-replacement`
- `modal-trap-focus`
- `dialog-focus-restore-missing`
- `focus-lost-on-route-change`
- `focus-not-obscured`

Do not collapse distinct WCAG behavior. Remove duplicate presentation when the same missing CSS focus replacement triggers both general and CSS-specific detectors.

## U. Tailwind/CSS arbitrary values and pixel policies

Candidates:

- `css-fixed-layout-px`
- `css-font-size-px`
- `css-spacing-px`
- `tailwind-arbitrary-value-overuse`
- `tailwind-arbitrary-text-size`
- `tailwind-arbitrary-spacing`
- `tailwind-arbitrary-layout-size`
- `tailwind-arbitrary-radius-shadow`

These are especially likely to create style-noise. Validate whether specific rules suppress generic "overuse" findings at the same class token/scope.

## V. Suggestion/advisory architecture rules

Candidates:

- `action-class-suggestion`
- `contract-suggestion`
- `custom-exception-suggestion`
- `dto-suggestion`
- `enum-suggestion`
- `repository-suggestion`
- `null-filtering-suggestion`
- `column-selection-suggestion`

These should be reviewed as advisory policy, not defects. The key task is classification/applicability/noise, not necessarily dedupe.
