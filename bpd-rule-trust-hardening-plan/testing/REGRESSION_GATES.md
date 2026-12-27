# Regression Gates

Every phase must pass its narrow tests. Phases that alter engine/finding identity must also run the compatibility suite.

## Engine-changing gate

Required when editing `backend/core/rule_engine.py`, `backend/schemas/finding.py`, or rule registry behavior:

```powershell
backend\.venv\Scripts\python.exe -m pytest backend/tests/rule_hardening/test_overlap_pipeline.py -q
backend\.venv\Scripts\python.exe -m pytest backend/tests/rule_hardening/test_alias_suppression_compatibility.py -q
npm run test:backend
```

## Rule-family gate

Required when changing detectors in a family:

```powershell
backend\.venv\Scripts\python.exe -m pytest backend/tests/rule_hardening -q
backend\.venv\Scripts\python.exe -m pytest <existing relevant test module(s)> -q
```

Then run full backend tests before the family is marked validated.

## UI/report gate

If report shape/UI changes:

```powershell
npm run test:frontend
npm run lint
npm run build:frontend
```

## Final gate

```powershell
npm test
npm run lint
npm run build
```

If a command is platform-specific or unavailable in CI, run the repository's equivalent canonical command and record the exact command/output in the phase record.
