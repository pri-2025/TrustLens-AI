# TrustLens AI — in-browser evaluation

Generated: 2026-11-30T09:23:49.978Z
Dataset: eval/dataset.json (46 synthetic messages)
Rules: v1.2.0 (bundled, 12 rules)

## Rules only (deterministic rules, no AI)

| TP | FN | FP | TN | Precision | Recall | FNR | FPR | Accuracy |
|---|---|---|---|---|---|---|---|---|
| 23 | 1 | 1 | 21 | 95.8% | 95.8% | 4.2% | 4.5% | 95.7% |

Misclassified: 2

| id | label | outcome | source | model | signals |
|---|---|---|---|---|---|
| S15 | scam | CANT_TELL | RULES_ONLY | - | none |
| L08 | legit | SUSPICIOUS | RULES_ONLY | - | RULE_OTP_PIN_REQUEST |
