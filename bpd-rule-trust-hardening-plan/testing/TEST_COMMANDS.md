# Test Command Reference

## Full backend

```powershell
npm run test:backend
```

Equivalent current workspace script:

```powershell
backend\.venv\Scripts\python.exe -m pytest backend/tests -q
```

## Full frontend

```powershell
npm run test:frontend
```

## Combined

```powershell
npm test
```

## Lint/build

```powershell
npm run lint
npm run build:frontend
npm run build:mcp
npm run build
```

## Narrow hardening suite

After Phase 01 creates it:

```powershell
backend\.venv\Scripts\python.exe -m pytest backend/tests/rule_hardening -q
```

## Rule-specific

Prefer exact test paths and test names:

```powershell
backend\.venv\Scripts\python.exe -m pytest backend/tests/rule_hardening/test_overlap_pipeline.py::test_dangerous_html_family_emits_one_public_finding -q
```
