# Suppression, Alias, and Compatibility Policy

Canonicalization is allowed, but existing user intent must remain stable.

## Existing mechanisms to preserve

- registry aliases / wrappers;
- selected-rule resolution;
- ruleset config lookup with alias fallback;
- inline `@bpd-ignore`;
- inline `@bpd-ignore-next-line`;
- optional `until:YYYY-MM-DD`;
- baseline/fingerprint behavior.

## Canonicalization requirements

When `old-rule` becomes internal or aliases to `canonical-rule`:

1. selecting `old-rule` must resolve predictably;
2. configuration written for `old-rule` must either resolve or produce a documented migration;
3. suppression behavior must be defined:
   - suppress old ID only;
   - suppress canonical family;
   - or support both during a compatibility window;
4. baseline behavior must be tested;
5. API/UI rule lists must not expose a retired internal detector as a second public rule.

## Preferred suppression rule

For a true alias/wrapper where the old ID is no longer a distinct public concern, an old-ID suppression should continue to suppress the canonical output that represents that same concern.

For merely overlapping but still distinct concerns, do not broaden suppressions across the family.

## Required tests

Create compatibility tests covering:

- alias resolution;
- selected rules;
- ruleset config alias fallback;
- inline ignore using canonical ID;
- inline ignore using legacy/wrapped ID when supported;
- expiration behavior;
- unrelated family finding remains unsuppressed.
