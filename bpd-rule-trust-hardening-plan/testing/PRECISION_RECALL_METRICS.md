# Precision and Recall Metrics

## Primary metrics

For labeled cases:

```text
precision = TP / (TP + FP)
recall    = TP / (TP + FN)
```

The hardening program optimizes precision first, but recall must still be tracked so false-positive fixes do not silently disable useful detection.

## Additional metrics

Track per rule and per family:

- TP
- FP
- FN
- TN
- precision
- recall
- emitted findings
- final findings after dedupe
- overlap suppression count
- confidence-filter count
- suppression count
- average confidence for TP vs FP
- execution time

## Noise metrics

Add:

```text
duplicate_final_findings_per_root_scope
findings_per_1k_source_lines
advisory_to_defect_ratio
critical_high_fp_count
```

## Baseline comparison

Phase 00 captures the current metrics. Each later phase must show deltas rather than relying on subjective "looks cleaner" claims.
