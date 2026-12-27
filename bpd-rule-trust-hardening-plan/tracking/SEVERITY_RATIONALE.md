# Severity & Classification Rationale (Phase 09)

Severity = consequence **if true**. Classification = evidence intent
(defect / risk / advisory). Confidence is separate (see CONFIDENCE_BANDS.md).

## Critical (consequence: takeover, leak, or forgery)

| Rule | Rationale |
|---|---|
| `api-key-in-client-bundle` | Exposed secret = active credential leak (lexical proof sufficient). |
| `env-committed-to-git` | Secrets in VCS history (facts-backed). |
| `password-hash-weak-algorithm` | Broken password storage = credential compromise on leak. |
| `plain-text-sensitive-config` | Secrets in cleartext config. |
| `unsafe-file-include-variable` | Variable include = potential RCE. |
| `webhook-signature-parameter-unused` | Forged billing/payment events reach business logic. |
| `forced-login-without-authorization` | Authentication bypass primitive. |
| `high-privilege-action-missing-authorization` | Privilege escalation primitive. |
| `no-dangerously-set-inner-html` | DOM XSS sink (classification RISK: source untaintedness unknown). |

## High (selection): consequence if true

- Authorization/ownership gaps → broken access control (HIGH, RISK unless
  proven exploit path).
- Injection risks with interpolation proof → HIGH (MEDIUM where the sink is
  advisory-grade, e.g. `sql-injection-risk` MEDIUM by design: dynamic SQL
  without proven taint).
- Unguarded async/submit, missing boundaries/keys, stampede, unsafe
  redirects → HIGH where user-facing breakage or abuse is direct.

## Advisory by design (LOW, explicit ADVISORY)

All eight `*-suggestion` rules: architecture/design guidance with multiple
valid designs. `custom-exception-suggestion` recalibrated HIGH→LOW in Phase 09
(style suggestion mislabeled; corpus `sugg-custom-exception-low-advisory`
pins LOW/advisory). No other severity values changed: precision-phase
evidence fixes stand on their own, and no severity was lowered to satisfy
precision targets.

## Classification notes

- Suggestions carry explicit `default_classification = ADVISORY` (no longer
  derived).
- `no-dangerously-set-inner-html` stays CRITICAL/RISK: critical impact with
  medium confidence is legitimate per the confidence standard; evidence too
  weak for output would be an applicability fix, not a severity cut.
- Overlap primaries are rank-ordered, so the Phase 09 severity values cannot
  accidentally flip a canonical owner (verified by ownership tests).
