# Fixture Standard

## Positive fixture

Must represent the actual concern and contain enough evidence for the intended confidence/severity.

## Negative fixture

Must look similar to the positive case but be safe. Examples:

- parameterized SQL beside interpolated SQL;
- sanitized `dangerouslySetInnerHTML` beside unsanitized;
- authorized mutation beside unauthorized;
- stable React key beside index/random key;
- error boundary at accepted hierarchy level.

## Near-miss fixture

Must challenge the detector's assumptions:

- enforcement lives in middleware/policy/base class;
- wrapper/helper hides a safe primitive;
- dynamic code prevents proof;
- framework idiom differs from detector's common pattern;
- project does not use the capability.

Near-miss expectations should usually be "no finding" or a lower-confidence advisory, according to the rule's explicit contract.

## False-positive regression fixture

Name the real failure mode in the fixture/case metadata. A bugfix is incomplete until this fixture fails on old behavior and passes on new behavior.

## Scope identity

Fixtures for overlap families must assert the user-facing root scope:

```text
route
method/symbol
component
JSX sink
model
migration
config key
deployment capability
```

Two findings on different root scopes are not duplicates merely because they share a file.
