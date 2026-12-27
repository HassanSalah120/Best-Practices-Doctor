# Changelog

## Unreleased

### Rule trust hardening program (Phases 00–12)

No public rule IDs were added, removed, or renamed; all existing IDs,
aliases, suppressions, and baselines keep working.

- Duplicate findings collapsed to one owned finding with provenance for the
  dangerous-HTML, list-keys, async-handler, redirect-sink, queue-resilience,
  tailwind-token, and error-boundary families (`suppressed_overlap_rules` /
  `source_rule_ids` in finding metadata, expandable in the report UI).
- Applicability gates: test/seeder exclusion for request-scope performance
  rules; `can:` middleware and public-form scope for route auth; proven
  ownership callbacks silence broadcast findings; tenancy capability matrix.
- Confidence tiers tied to evidence strength with profile-floor filtering
  (startup 0.65 / balanced 0.55 / strict 0.45), plus per-sink sanitizer
  evidence, gate-ordering enforcement, and fix-aware memo exemptions.
- Detector coverage widened where evidence supports it (pipe-string
  validation, `$GLOBALS`, `rememberForever`/tagged cache, wheel/touch/onscroll
  events, promise chains, balanced loop patterns, comment masking).
- `custom-exception-suggestion` recalibrated HIGH→LOW advisory; all
  suggestions explicitly advisory.
- Findings explain themselves: `why_flagged`/`why_not_ignored` with
  contributing detectors, rendered as expandable provenance on one finding.
- Permanent governance: lifecycle audit manifest (`backend/rule_audit.yaml`),
  500+ case labeled corpus, and CI gates blocking untested/unaudited rules,
  dangling relations, and broken aliases.

- Added dependency-free Windows NSIS, MSI, and portable desktop packages containing the compiled UI and packaged Python backend.
- Added CI artifacts and tagged GitHub Release publishing for Windows x64 and macOS Apple Silicon.
- Clarified that Node.js, Python, and Rust are source-build dependencies, not end-user requirements.
- Made pipeline cache invalidation content-aware so same-size or timestamp-preserving source/config edits cannot reuse stale findings.
- Fixed nested Laravel route-group prefix and middleware inheritance for route-level security analysis.

## 1.0.0 (2026-07-14)

Initial public release.

### Features

- 344 static analysis rules across Laravel, React, PHP, and DevOps
- AST-based analysis using Tree-sitter for Laravel/PHP code
- Regex-based analysis for React/TypeScript
- Three ruleset profiles: startup (fast, P1), balanced (default), strict (everything)
- 16 category taxonomy with scoring per category (0-100)
- Inertia.js-aware scanning with architecture profile detection (MVC, Layered, Modular, API-first)
- Auto-fix suggestions with strategy and risk metadata
- MCP server for agent-driven scan workflows (31 tools)
- Triage scoring (impact × risk × effort × context)
- Fingerprint-stable findings with baseline diffing
- FastAPI backend with SSE live progress
- Cross-platform Tauri desktop shell

### Improvements (2026-07-03)

- **Rule registry consolidation**: eliminated 742 lines of duplicated `ALL_RULES` dict from `core/rule_engine.py`; single source of truth in `core/rule_registry.py`
- **Category expansion**: added 6 new categories (DATA_INTEGRITY, OBSERVABILITY, OPERATIONS, RELIABILITY, SEO, COMPATIBILITY); recategorized 52 rules into more appropriate groups
- **SRP removal**: removed dead `Category.SRP` (Single Responsibility Principle) — no rules mapped to it; cleaned up across 7 files (schema, scoring, tests, frontend)
- **Hardcoded path removal**: eliminated 16 hardcoded path fallbacks across 20 rule files (route file defaults, Inertia page paths, HandleInertiaRequests, model factory paths, etc.)
- **Inertia page resolution**: now checks both `Pages/` and `pages/` conventions, plus bare `js/Pages` and `js/pages`
- **Architecture heuristics**: detects `src/Services` and `src/Repositories` alongside `app/` variants
- **Legacy alias fix**: moved `sql-injection-raw-php` out of `ALL_RULES` into `LEGACY_RULE_ALIASES` (resolves at runtime)
- **Temp script cleanup**: removed 8 stale development helper scripts from `backend/`
- **BPD_RULES_CATALOG.md regenerated**: updated from 313 to 332 rules across 26 groups

### Known Issues

- `css_tailwind` rule updated for between-scale value handling (`text-[13px]` no longer flagged as it's an intentional design choice between scale values)
- `test_laravel_architecture_profiles.py` needs maintainer review for updated service detection heuristics
