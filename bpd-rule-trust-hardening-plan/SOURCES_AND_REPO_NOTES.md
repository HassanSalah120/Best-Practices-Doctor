# Sources and Repository Notes

The plan was prepared against the public repository:

`https://github.com/HassanSalah120/Best-Practices-Doctor`

Key implementation files reviewed on main:

- `backend/core/rule_engine.py`
- `backend/core/rule_registry.py`
- `backend/schemas/finding.py`
- `backend/rules/base.py`
- `backend/rules/laravel/missing_rate_limiting.py`
- `backend/rules/react/dangerous_html_sink_without_sanitizer.py`
- `backend/rules/react/no_dangerously_set_inner_html.py`
- `backend/rules/laravel/sql_injection_risk.py`
- `backend/rules/php/sql_injection_risk.py`
- root `package.json`
- root `pyproject.toml`

The supplied `RULE_CATALOG_SNAPSHOT.md` came from the user's audit snapshot dated 2026-09-13.

Before implementation, Phase 00 must pin the actual commit SHA and re-check these assumptions against that commit.
