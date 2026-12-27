# Rule Deprecation Policy

A rule may be deprecated when one or more are proven:

- another detector fully subsumes it with stronger evidence;
- the premise is obsolete;
- the concern cannot be locally established with acceptable precision;
- it is an opinionated style preference unsuitable for default output;
- it repeatedly produces false positives and required evidence is unavailable;
- it duplicates a canonical wrapper with no unique value.

## Before deprecation

Check:

- registry entry;
- wrapper maps;
- aliases;
- default rulesets/profiles;
- API rule listing;
- frontend rule UI/filtering;
- docs;
- baselines;
- suppressions;
- tests;
- generated agent docs.

## Deprecation modes

### Internalize
Keep class as an internal detector used by a canonical wrapper.

### Alias
Old public ID resolves to canonical ID.

### Disable from default profiles
Keep opt-in behavior while removing default noise.

### Remove implementation
Only after compatibility references are removed or migrated.

## Required register

Every action goes into `tracking/DEPRECATION_REGISTER.md` with evidence and migration behavior.
