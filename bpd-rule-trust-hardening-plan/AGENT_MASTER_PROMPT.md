# Agent Master Prompt

> **For agentic workers:** execute this program one phase at a time. Do not start the next phase until the current phase's exit gate is satisfied and recorded.

## Mission

Harden Best Practices Doctor's existing 339-rule inventory so that:

- the same root cause does not appear as multiple user-facing findings;
- false positives are reproducible, labeled, and converted into regression fixtures;
- absence/semantic rules run only when the scanner has enough project context;
- high-severity findings require strong evidence;
- existing IDs, baselines, suppressions, profiles, and automation remain compatible wherever practical.

## Required workflow

For every task:

1. Read the exact target implementation before editing.
2. Define the expected behavioral change in a test.
3. Run the narrowest test and confirm it fails for the intended reason.
4. Make the smallest coherent code change.
5. Run the narrow test again.
6. Run the phase regression set.
7. Update the corresponding tracking Markdown record.
8. Commit the task as one reviewable unit.

## Repository commands

From repository root on the current Windows contributor setup:

```powershell
npm run test:backend
npm run test:frontend
npm test
npm run lint
npm run build:frontend
```

For narrow backend tests, use:

```powershell
backend\.venv\Scripts\python.exe -m pytest backend/tests/<path> -q
```

The backend test discovery contract comes from the root `pyproject.toml`: `backend/tests`, `test_*.py`.

## Must not happen

- Do not add new product rules during Phases 00-12.
- Do not lower severity merely to hide a false positive.
- Do not add blanket suppressions for noisy rules.
- Do not mark two rules duplicate from their names alone.
- Do not change `Finding.compute_fingerprint()` to ignore `rule_id` as a shortcut for cross-rule dedupe.
- Do not remove a public rule ID without checking aliases, rulesets, suppressions, baselines, API/UI references, docs, and tests.
- Do not convert every regex detector to AST mechanically; upgrade only where semantic claims require stronger evidence.
- Do not make a general "family" rule that loses useful distinct evidence.
- Do not treat a test-string reference as proof of behavioral coverage.
- Do not modify unrelated frontend, Tauri, MCP, packaging, or product behavior.

## Decision rule

When evidence is insufficient, prefer **not reporting** over presenting a high-confidence semantic conclusion. This follows the repository's existing principle that rules should prefer false negatives to conclusions unsupported by local code structure.

## Required sub-documents

Before changing any rule family, read:

- `rules/RULE_REVIEW_PROTOCOL.md`
- `rules/OVERLAP_FAMILIES.md`
- `rules/APPLICABILITY_STANDARD.md`
- `rules/CONFIDENCE_STANDARD.md`
- `rules/EVIDENCE_STANDARD.md`
- `rules/SUPPRESSION_ALIAS_COMPATIBILITY.md`
- `testing/FIXTURE_STANDARD.md`

## Completion proof

The agent may not say the program is complete from passing unit tests alone. Completion requires the gates in `DEFINITION_OF_DONE.md` and `phases/PHASE_12_RELEASE_GATE.md`.
