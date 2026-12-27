# Labeled Corpus Specification

The corpus is the source of truth for false-positive and overlap decisions.

## Directory plan

Create:

```text
backend/tests/rule_hardening/
├── fixtures/
│   ├── react/
│   ├── laravel/
│   ├── php/
│   ├── devops/
│   └── mixed/
├── test_overlap_pipeline.py
├── test_rule_lifecycle_contract.py
├── test_alias_suppression_compatibility.py
├── test_confidence_contract.py
├── test_applicability_contract.py
└── test_corpus_metrics.py
```

Use existing fixture conventions when the repository already has a more specific established pattern; do not duplicate fixture infrastructure unnecessarily.

## Case labels

Each case must have:

```text
case_id
rule_ids_under_review
family
expected_findings
expected_public_rule_id
expected_classification
expected_min/max confidence when relevant
label = TP | TN | NEAR_MISS | FP_REGRESSION | APPLICABILITY
rationale
```

## Corpus philosophy

The corpus must include code that is realistic enough to exercise parser/fact extraction, not only isolated strings.

## Required sources

1. synthetic minimal fixtures;
2. false positives reproduced from real BPD scans when available;
3. safe framework idioms;
4. dangerous idioms;
5. ambiguous/unknown cases.

## Rule-count scaling

Minimum evidence before `validated`:

### Critical/high
- 5 positive cases
- 5 negative cases
- 3 near-miss/ambiguous cases
- applicability cases when relevant

### Medium
- 3 positive
- 3 negative
- 2 near-miss

### Low/advisory
- 2 positive
- 2 negative
- 1 near-miss

These can be shared across detectors in the same family when the case truly exercises all of them.

## No metric gaming

Do not duplicate trivially equivalent fixtures just to meet counts. Diversity of code shape is more important than raw fixture count.
