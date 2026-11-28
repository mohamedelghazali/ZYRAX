# Detection Validation Corpus — v0.5

ZYRAX includes a deterministic, offline synthetic validation corpus for the shipped explainable rules.

## Run

```bash
python -m app.validation
python -m pytest -q
```

## Scope

- Five positive scenarios: one for each shipped rule (SUR-001, NET-001, NET-002, DNS-001, DNS-002).
- Five negative controls: one no-alert Suricata control and one just-below-threshold control for each threshold rule.
- Deterministic timestamps, private documentation-range addresses, and synthetic hostnames.
- Per-rule TP/FP/FN/TN, precision, recall, and F1 computed against explicit scenario labels.
- Case-level expected-versus-actual rule output.

## Interpretation

This is a **synthetic smoke-validation corpus**, not a representative benchmark. Its precision/recall values describe only these deliberately constructed cases. They are not estimates of production detection performance and must not be used to claim operational accuracy. Real-world calibration requires representative telemetry, documented sampling, class-prevalence awareness, independently adjudicated labels, and separate train/tune/evaluation partitions.

The corpus runs entirely offline. It does not generate network traffic, connect to sensors, transmit PCAP data, or trigger response actions.
