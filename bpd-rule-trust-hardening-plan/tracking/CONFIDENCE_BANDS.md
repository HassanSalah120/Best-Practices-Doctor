# Confidence Bands (Phase 06)

Bands per `rules/CONFIDENCE_STANDARD.md`: 0.95–1.00 proven; 0.85–0.94 strong;
0.70–0.84 probable; 0.55–0.69 weak; <0.55 hidden in balanced (floors:
startup 0.65 / balanced 0.55 / strict 0.45, pinned by
`test_confidence_floors.py`).

## Calibrated in Phase 06

| Rule | Strong | Weak (< balanced floor) | Silent |
|---|---|---|---|
| `form-double-submit` | 0.85 async handler, no guard | 0.50 native-action / unknown handler | disabled, busy-guard, debounce, GET, useForm+processing, tests |
| `mutable-global-state` | 0.90 proven write (`mutation=*`) | 0.75 shared declaration, write unproven | read-only import |
| `unthrottled-scroll-resize-handler` | 0.90 + `raf_pacing=false`, `once_listener=false` signals | — | throttle/debounce, rAF pacing, `once:true`, tests |
| `dangerous-html-sink-without-sanitizer` | 0.90 per-sink value evidence; 0.94 style-tag sink (dead branch fixed) | — | value wrapped in sanitizer; identifier assigned sanitizer nearby |
| `usecallback-overuse` | 0.81 trivial closure | — | parameterized forwarders (fix-aware exemption), async/fetch bodies |
| `high-privilege-action-missing-authorization` | 0.76, gate must precede primitive | — | preceding gate, test/seed shapes |
| `forced-login-without-authorization` | 0.74, gate must precede login incl. same line | — | preceding/same-line gate, entry flows |

## Audit notes (not changed)

- 25 crit/high rules emit flat 0.90 from regex name matches; 14 inherit the
  1.00 default. Blanket recalibration is out of scope: only detectors with
  corpus-proven FP/ordering defects were touched. The audit script output is
  summarized here so Phase 09/11 can revisit with metrics.
- Corpus TP-vs-NEAR_MISS average confidence is asserted higher for TP
  (`test_tp_findings_carry_higher_confidence_than_weak_cases`).
