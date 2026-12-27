# Rule Review Protocol

Use this protocol for every candidate rule.

## Step 1 — Read the detector

Record:

- rule ID and class;
- source file;
- execution type (`facts`, `ast`, `regex`, process);
- severity/classification;
- `applicable_project_types`;
- `context_policy`;
- `related_rules`;
- thresholds;
- evidence emitted;
- known wrappers/aliases.

## Step 2 — State the claim precisely

Write one sentence:

```text
This rule reports when <observable condition> establishes <specific concern>
for <scope>, except when <safe/unknown conditions>.
```

If the sentence requires information the analyzer does not index, the rule is immediately `tune` or `blocked` until the gap is addressed.

## Step 3 — Locate overlaps

Search by:

- `related_rules`;
- shared concern tags;
- same framework API/sink;
- same route/model/component scope;
- similar remediation;
- same finding titles;
- same evidence signals.

Do not decide from names alone.

## Step 4 — Build fixtures before edits

Minimum per review:

- one true positive;
- one safe negative;
- one near-miss;
- one context/applicability case when relevant.

For critical/high rules use the larger matrix in `testing/FIXTURE_STANDARD.md`.

## Step 5 — Run detectors independently

Capture for each fixture:

- finding count;
- final rule ID;
- line/context;
- severity;
- classification;
- confidence;
- evidence signals;
- metadata;
- whether post-processing dedupes the result.

## Step 6 — Classify relationship

Choose exactly one:

### Duplicate
Same concern + same scope + same actionable remediation.

### Subset
One rule is a more specific, stronger-evidence form of another.

### Complementary
Same domain but different condition/remediation; both may remain.

### Independent
Similarity is superficial.

### Wrapper/internal
Multiple detectors should contribute to one public concern.

## Step 7 — Choose presentation ownership

Use the decision tree in `OVERLAP_FAMILIES.md`.

## Step 8 — Fix the smallest layer

Preferred order:

1. detector safe-case logic;
2. applicability;
3. evidence/confidence;
4. wrapper ownership;
5. overlap metadata;
6. deprecation.

Do not first reach for global dedupe.

## Step 9 — Verify compatibility

Check:

- selected-rule execution;
- aliases;
- ruleset config;
- suppressions;
- baseline identity;
- differential scans;
- report/API/frontend rendering.

## Step 10 — Record decision

Create a completed record using `tracking/OVERLAP_DECISION_TEMPLATE.md` or `tracking/RULE_AUDIT_TEMPLATE.md`.
