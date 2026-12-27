# Overlap Family Decision

## Family

Name: file-upload-archive (subfamilies below)

## Candidate rules

| Rule | Public/internal | Evidence | Scope |
|---|---|---|---|
| `unsafe-file-upload` | public, ast, HIGH | `store()` call in method facts | upload handling |
| `upload-mime-extension-mismatch` | public, regex, HIGH | (capability-gated; no content trigger in probe) | type validation |
| `upload-size-limit-missing` | public, regex, MEDIUM | (capability-gated; no content trigger in probe) | size validation |
| `archive-upload-zip-slip-risk` | public, regex, HIGH | `extractTo` without traversal guard | archive extraction |
| `zip-bomb-risk` | public, ast, HIGH | (no trigger: zip-extract snippet silent) | decompression bombs |
| `path-traversal-file-access` | public, regex, HIGH | (no trigger in probe) | path traversal |
| `insecure-file-download-response` | public, regex, HIGH | (no trigger in probe) | download authorization |

## Root concern

Split: upload validation, archive extraction, path traversal, download authorization.

## Fixture evidence

| Case | unsafe-upload | zip-slip | zip-bomb | Expected final |
|---|---|---|---|---|
| `$file->store('avatars')` in method | 1 HIGH | — | — | 1 |
| `ZipArchive::extractTo('/tmp/out')` | — | 1 HIGH | 0 | 1 (extraction, not bomb) |

Proven: extraction and bomb are distinct triggers (slip fires where bomb stays silent). Upload validation members are capability-gated (`file_upload_storage_heavy`) and need upload-flow facts — no content trigger in probe; keep in family, Phase 03 corpus.

## Relationship

**complementary** (distinct subfamilies by construction; extraction vs bomb disjointness proven).

## Canonical ownership

None.

## Overlap identity

```text
overlap_group =
overlap_scope =
overlap_rank policy =
```

Intentionally unassigned.

## Compatibility plan

No ID changes in Phase 02.

## Regression tests

- backend/tests/rule_hardening/test_overlap_upload_headers_style_architecture.py (upload tests)

## Decision

Complementary; no merges. Upload-validation triggers deferred to Phase 03 corpus.
