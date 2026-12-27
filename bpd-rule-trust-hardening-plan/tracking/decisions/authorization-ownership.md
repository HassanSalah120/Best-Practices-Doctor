# Overlap Family Decision

## Family

Name: authorization-ownership (split into subfamilies below)

## Candidate rules

| Rule | Public/internal | Evidence | Scope |
|---|---|---|---|
| `missing-auth-on-mutating-api-routes` | public, regex, HIGH | route facts: mutating method + no auth middleware | API route |
| `forced-login-without-authorization` | public, regex, CRITICAL | `Auth::login*` without preceding Gate/authorize | login call site |
| `malformed-authorization-call` | public, regex, HIGH, conf high | `$this->authorize->` property-access pattern | call site |
| `high-privilege-action-missing-authorization` | public, regex, CRITICAL | impersonation/elevation primitives without gate | privileged call site |
| `authorization-bypass-risk` | public, cross-file, HIGH | route+controller+policy correlation | request flow |
| `authorization-missing-on-sensitive-reads` | public, cross-file, MEDIUM | sensitive reads without authorization | read path |
| `idor-risk-missing-ownership-check` | public, cross-file, HIGH | model binding without ownership check | object scope |
| `policy-coverage-on-mutations` | public, cross-file, HIGH | write queries without policy signals | mutation |
| `broadcast-channel-authorization-missing` | public, ast, HIGH | channel without `guarded`/`deny_all` kind | broadcast channel |

## Root concern

Split — there is no single root concern. Subfamilies:

- A1 route authentication: `missing-auth-on-mutating-api-routes` (route has no auth layer at all).
- A2 dangerous primitives: `forced-login-without-authorization`, `high-privilege-action-missing-authorization`, `malformed-authorization-call` (a specific risky call shape; malformed-call is a typo/bypass pattern, complementary to the others).
- A3 flow/policy/ownership: `authorization-bypass-risk`, `authorization-missing-on-sensitive-reads`, `idor-risk-missing-ownership-check`, `policy-coverage-on-mutations` (different layers: flow auth, read auth, object ownership, write policy).
- A4 broadcast: `broadcast-channel-authorization-missing` (realtime channel scope).

## Fixture evidence

| Case | Fires | Silent | Expected final |
|---|---|---|---|
| POST route, no auth middleware | `missing-auth-on-mutating-api-routes` HIGH | other A members on same facts | 1 route finding (+ deeper layer findings only with their own evidence) |
| POST route + `auth:sanctum` | — | `missing-auth-on-mutating-api-routes` | 0 for A1 |
| `Auth::login($u)` bare | `forced-login-without-authorization` CRITICAL | guarded variant | 1 |
| `Gate::allows` before login | — | forced-login | 0 |
| `$this->authorize->update($x)` | `malformed-authorization-call` HIGH | `$this->authorize('update', $x)` | 1 (distinct typo defect, keep) |
| `Auth::loginUsingId` bare | `high-privilege-action-missing-authorization` CRITICAL | — | 1 |
| write query, no policy signals | `policy-coverage-on-mutations` HIGH | authorized + validated variant | 1 |
| `allow_all` broadcast channel | `broadcast-channel-authorization-missing` (conf 0.92) | `guarded` kind | 1 |

Precision note: only `guarded`/`deny_all` channel kinds silence the broadcast rule — an `ownership` callback with authorization logic still fires (conf 0.84). Conservative by design; Phase 05/06 must decide whether proven ownership callbacks should silence it.

## Relationship

**complementary** across subfamilies (different layer, different remediation); **independent** until a joint fixture proves the same endpoint/root cause triggers two members for the same reason. Explicitly NOT collapsed: route authentication ≠ object ownership ≠ policy coverage ≠ malformed calls ≠ broadcast authorization.

## Canonical ownership

None across subfamilies. Within a subfamily, Phase 04 may assign precedence only with joint-endpoint fixtures proving same-root-cause duplication.

## Overlap identity

```text
overlap_group =
overlap_scope =
overlap_rank policy =
```

Unassigned in Phase 02. If Phase 04 proves same-endpoint duplication, identity must be endpoint-scoped (method + URI), never family-global.

## Compatibility plan

No ID changes in Phase 02.

## Regression tests

- backend/tests/rule_hardening/test_overlap_auth_keys_boundaries.py (auth tests)

## Decision

Split into A1/A2/A3/A4; no merges. Each proven member keeps its scope. Deep cross-rule endpoint fixtures (same route firing route-auth + ownership + policy rules) are Phase 03 corpus work.

## Phase 05 outcome

- A1 `missing-auth-on-mutating-api-routes`: `can:` middleware now counts as an
  authorization boundary; intentionally guest-accessible public-form surfaces
  (contact/feedback/support/newsletter/lead/demo, mirroring the
  rate-limiting taxonomy) are out of scope. Corpus FP cases flipped to TN.
- A4 broadcast: `ownership` kind WITH authorization logic is proven
  user-scoped authorization and stays silent; `allow_all`/unknown still fire.
  Corpus near-miss flipped to TN. Only `guarded`/`deny_all` silenced before;
  the conservative gap is closed for the proven-logic case.

## Phase 06 outcome

Ordering enforced: a gate counts only when it precedes the primitive.
High-privilege checks `body[:signal.start()]`; forced-login drops the
`loginas`/`impersonate` post-hoc carve-out and includes the same-line prefix
in the preceding window. Post-hoc authorization cases flipped TP (a late
gate does not protect an executed login). Evidence signals already concrete
(`method_authorization_signal=false`); unchanged.
