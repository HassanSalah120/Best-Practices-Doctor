# Overlap Family Decision

## Family

Name: security-headers-csp

## Candidate rules

| Rule | Public/internal | Evidence | Scope |
|---|---|---|---|
| `missing-content-security-policy` | public, regex, HIGH | (needs response/config shape; no trigger in probe) | CSP presence |
| `unsafe-csp-policy` | public, regex, HIGH | `Content-Security-Policy` with `unsafe-inline`/wildcard | CSP content |
| `security-headers-baseline-missing` | public, cross-file, MEDIUM | (needs middleware facts; no trigger in probe) | header baseline |
| `missing-hsts-header` | public, regex, HIGH | (no trigger in probe) | HSTS |
| `obsolete-x-xss-protection-header` | public, regex, LOW | (no trigger in probe) | obsolete header |
| `missing-https-enforcement` | public, cross-file, HIGH | (no trigger in probe) | transport enforcement |

## Root concern

Response hardening headers: presence, safe values, baseline posture, transport.

## Fixture evidence

| Case | unsafe-csp | Expected final |
|---|---|---|
| CSP with `default-src * 'unsafe-inline'` | 1 HIGH | 1 (value finding) |
| (other shapes) | silent in probe | Phase 03 corpus |

Proven: value analysis fires independently of presence analysis. Structural contract pinned in tests: baseline is MEDIUM/cross-file, specifics are HIGH/regex — a baseline missing-header rule must not duplicate a dedicated specific rule for the same header; the specific rule owns the detail.

## Relationship

**complementary with precedence rule** — presence vs value vs baseline are different findings; where they coincide on one header, the specific rule owns the detailed result (per plan §M).

## Canonical ownership

None (no wrapper). Precedence, not ownership: specific-beats-baseline per header.

## Overlap identity

```text
overlap_group =
overlap_scope =
overlap_rank policy =
```

Unassigned in Phase 02. If Phase 04 proves baseline+specific double-report one header, use header-scoped identity with specific-wins rank.

## Compatibility plan

No ID changes in Phase 02.

## Regression tests

- backend/tests/rule_hardening/test_overlap_upload_headers_style_architecture.py (header tests)

## Decision

Complementary with recorded precedence direction. Header-shape corpus deferred to Phase 03.
