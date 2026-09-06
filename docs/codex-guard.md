# BPD Continuous Guard for Codex

BPD generates a project-specific Codex pack from a completed scan. The pack
contains:

- `AGENTS.md` for concise durable project instructions.
- `.agents/skills/bpdoctor-remediation/SKILL.md` for the repeatable
  scan/triage/fix/verify workflow.
- `.bpdoctor/effective-policy.json` for the exact rule execution contract.
- `.bpdoctor/effective-ruleset.json` for the portable rule thresholds, scan
  limits, ignores, and scoring configuration used by the reviewed scan.
- `.bpdoctor/guard.json` for guard settings.
- `.codex/hooks.json` for Codex `PreToolUse` protection and the `Stop` hook.
  BPD structurally merges its hook groups and preserves unrelated project
  hooks.

## First run

After reviewing a full scan, select **Accept current scan as baseline** in the
report's **AI Agent Rules** panel. This is the normal flow for installed
Windows and macOS apps and requires no Python, Node.js, or Rust installation.

For command-line use, run the platform-specific `accept_command` recorded in
`.bpdoctor/guard.json`. An installed CLI can also use:

```text
bpdoctor guard --git-root --profile balanced --accept
```

When using the source checkout instead of the packaged executable:

```text
python /path/to/Best-Practices-Doctor/backend/main.py guard --git-root --profile balanced --accept
```

This writes `.bpdoctor/accepted-baseline.json`. The guard never updates this
file automatically.

## Normal remediation loop

```text
Codex edits
    |
focused verification
    |
bpdoctor guard --git-root --changed --profile balanced
    |
clean -> finish
new blocking finding -> fix and guard again
```

The generated Codex hook runs the same check at the end of a Codex turn:

```text
bpdoctor guard --git-root --changed --profile balanced --format codex-hook
```

The generated `PreToolUse` hook blocks agent-side attempts to edit the accepted
baseline, effective policy, guard configuration, or Codex hook. A human must
deliberately change those control files.

Project-local hooks are executable project configuration. Review the generated
`.codex/hooks.json` and trust the repository's `.codex` layer before enabling
the hook. Hook commands resolve the Git root, so they still scan the right
project when Codex starts a tool from a nested directory. Regenerate the pack
after moving or reinstalling BPD so its local packaged-backend launcher path is
refreshed.

## Before and after

Before the guard pack, a generated rule catalog could list every enabled rule,
including rules skipped because the project did not contain the required
framework or evidence. A later scan could also roll an unresolved finding into
the next baseline.

After the guard pack:

- The scan records each rule as `executed` or `skipped` with a reason.
- Codex receives `.bpdoctor/effective-policy.json`, not only prose.
- The guard reuses the reviewed scan's portable ruleset, selected-rule list,
  context overrides, profile, and gate preset instead of silently switching to
  a hard-coded profile.
- New findings are compared against an explicit accepted baseline.
- Every remediation fingerprint requires an explicit disposition and evidence.
- A run cannot complete from a fingerprint disappearance alone: verification,
  rescan, and the final regression gate must pass.
- A unique rule/symbol finding can remain unchanged when its file is moved or
  renamed; ambiguous matches remain visible as new/resolved.
- Route, manifest, provider, environment, and build-configuration edits expand
  the guard to a full applicable scan because they can change project-wide
  applicability and relationships.
- A Stop hook can send blocking findings back to Codex for another repair pass.
- A user must explicitly run `--accept` to change the accepted baseline.
