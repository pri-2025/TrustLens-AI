# TrustLens AI — in-browser evaluation

Generated: 2026-11-30T09:39:23.387Z
Dataset: eval/dataset.json (46 synthetic messages)
Rules: v1.2.0 (bundled, 12 rules)

## Rules + cloud (forced cloud, skips Nano) (forced cloud, Nano skipped, one consent)

| TP | FN | FP | TN | Precision | Recall | FNR | FPR | Accuracy |
|---|---|---|---|---|---|---|---|---|
| 24 | 0 | 1 | 21 | 96.0% | 100.0% | 0.0% | 4.5% | 97.8% |

Misclassified: 1

| id | label | outcome | source | model | signals |
|---|---|---|---|---|---|
| L08 | legit | SUSPICIOUS | RULES_ONLY | - | RULE_OTP_PIN_REQUEST |
