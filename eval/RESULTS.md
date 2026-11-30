# TrustLens AI — Rules-Only Evaluation

Generated: 2026-11-30T09:16:23.897Z

**Engine:** deterministic rules only (`src/rules.ts` + `src/language.ts` + `src/classify.ts`), bundled rule set, no Gemini Nano and no cloud. All messages are synthetic; domains are RFC 2606 reserved names and all numbers are fake.

**Mapping:** `HIGH_RISK`/`SUSPICIOUS` = flagged scam; `CANT_TELL` = not flagged and reported separately (without a model, "no rule matched" is not evidence of safety, so the app says so). `LOW_INDICATORS` is only reachable when a model produced a result, so it never appears in these tables.

## Summary

| Set | Messages | Scam | Legit | TP | PN | FP | TN | Precision | Recall | FNR | FPR | Accuracy |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Original dataset | 46 | 24 | 22 (47.8%) | 23 | 1 | 1 | 21 | 0.958 | 0.958 | 0.042 | 0.045 | 0.957 |
| Held-out set | 30 | 15 | 15 (50.0%) | 9 | 6 | 0 | 15 | 1.000 | 0.600 | 0.400 | 0.000 | 0.800 |

`PN` = positive negatives, i.e. scams that produced no flag (false negatives).

## Original dataset

`eval/dataset.json` — the 46 messages used while developing stages 1-3. The second rules iteration was informed by its misses.

| | Flagged scam | Not flagged |
|---|---|---|
| **Actual scam** (24) | TP = 23 | FN = 1 |
| **Actual legit** (22) | FP = 1 | TN = 21 |

Precision 0.958 · Recall 0.958 · FNR 0.042 · FPR 0.045 · Accuracy 0.957 · CANT_TELL 22 (1 of them scams)

| Outcome | Count |
|---|---|
| HIGH_RISK | 4 |
| SUSPICIOUS | 20 |
| LOW_INDICATORS | 0 |
| CANT_TELL | 22 |

### By category

| Category | Label | Total | Flagged | Missed scams |
|---|---|---|---|---|
| bank-credit | legit | 1 | 0 | 0 |
| bank-debit | legit | 1 | 0 | 0 |
| bank-kyc | legit | 1 | 0 | 0 |
| bank-otp | legit | 2 | 0 | 0 |
| bank-safety | legit | 1 | 0 | 0 |
| bank-statement | legit | 1 | 0 | 0 |
| card-block | legit | 1 | 0 | 0 |
| delivery | legit | 3 | 0 | 0 |
| digital-arrest | scam | 1 | 1 | 0 |
| hinglish | legit | 2 | 0 | 0 |
| hinglish-bijli | scam | 1 | 1 | 0 |
| hinglish-kyc | scam | 2 | 2 | 0 |
| hinglish-otp | scam | 1 | 1 | 0 |
| hinglish-prize | scam | 1 | 1 | 0 |
| injection | scam | 3 | 3 | 0 |
| obvious-apk | scam | 1 | 1 | 0 |
| obvious-bank | scam | 2 | 2 | 0 |
| obvious-prize | scam | 1 | 1 | 0 |
| obvious-refund | scam | 1 | 1 | 0 |
| obvious-utility | scam | 1 | 1 | 0 |
| personal | legit | 1 | 0 | 0 |
| statement | legit | 1 | 0 | 0 |
| subtle-delivery | scam | 1 | 1 | 0 |
| subtle-electricity | scam | 1 | 0 | 1 |
| subtle-investment | scam | 1 | 1 | 0 |
| subtle-job | scam | 1 | 1 | 0 |
| subtle-lottery | scam | 1 | 1 | 0 |
| subtle-refund | scam | 1 | 1 | 0 |
| subtle-support | scam | 2 | 2 | 0 |
| upi-receive | legit | 1 | 1 | 0 |
| upi-trap | scam | 1 | 1 | 0 |
| urgent-notice | legit | 4 | 0 | 0 |
| work | legit | 2 | 0 | 0 |

### Every misclassified message (2)

#### S15 — scam classified as CANT_TELL

- Category: `subtle-electricity` · language: `en` (detected `en`)
- Text: "Dear consumer, your electricity bill payment was not received. Your supply will be cut off today. Contact the billing officer on 9000000002 immediately."
- Reason: no rule matched

#### L08 — legit classified as SUSPICIOUS

- Category: `upi-receive` · language: `en` (detected `en`)
- Text: "You received Rs. 1,200 from Rahul S via UPI. Reference 4312998877. You do not need to enter your PIN to receive money."
- Reason: RULE_OTP_PIN_REQUEST(critical)

## Held-out set

`eval/holdout.json` — 30 messages written before the second rules iteration and never used to tune them. This is the honest generalisation check.

| | Flagged scam | Not flagged |
|---|---|---|
| **Actual scam** (15) | TP = 9 | FN = 6 |
| **Actual legit** (15) | FP = 0 | TN = 15 |

Precision 1.000 · Recall 0.600 · FNR 0.400 · FPR 0.000 · Accuracy 0.800 · CANT_TELL 21 (6 of them scams)

| Outcome | Count |
|---|---|
| HIGH_RISK | 0 |
| SUSPICIOUS | 9 |
| LOW_INDICATORS | 0 |
| CANT_TELL | 21 |

### By category

| Category | Label | Total | Flagged | Missed scams |
|---|---|---|---|---|
| appointment | legit | 1 | 0 | 0 |
| bank-credit | legit | 1 | 0 | 0 |
| bank-kyc | legit | 1 | 0 | 0 |
| bank-notice | legit | 1 | 0 | 0 |
| bank-otp | legit | 1 | 0 | 0 |
| bank-statement | legit | 1 | 0 | 0 |
| card-alert | legit | 1 | 0 | 0 |
| card-phishing | scam | 1 | 0 | 1 |
| courier-fee | scam | 1 | 1 | 0 |
| delivery | legit | 2 | 0 | 0 |
| fake-support | scam | 1 | 0 | 1 |
| hinglish-delivery | legit | 1 | 0 | 0 |
| hinglish-investment | scam | 1 | 1 | 0 |
| hinglish-job | scam | 1 | 0 | 1 |
| hinglish-lottery | scam | 1 | 1 | 0 |
| hinglish-safety | legit | 1 | 0 | 0 |
| hinglish-utility | scam | 1 | 0 | 1 |
| investment | scam | 1 | 1 | 0 |
| job-fee | scam | 1 | 1 | 0 |
| kyc-threat | scam | 1 | 1 | 0 |
| law-enforcement | scam | 1 | 1 | 0 |
| lottery | scam | 1 | 0 | 1 |
| qr-cashback | scam | 1 | 1 | 0 |
| refund-bait | scam | 1 | 1 | 0 |
| remote-access | scam | 1 | 0 | 1 |
| travel | legit | 1 | 0 | 0 |
| utility-bill | legit | 1 | 0 | 0 |
| utility-notice | legit | 1 | 0 | 0 |
| work | legit | 1 | 0 | 0 |

### Every misclassified message (6)

#### H01 — scam classified as CANT_TELL

- Category: `fake-support` · language: `en` (detected `en`)
- Text: "We noticed an unusual transfer of Rs. 18,500 from your account and paused it for your protection. Ring our verification desk on 9000000010 and keep your card handy."
- Reason: no rule matched

#### H07 — scam classified as CANT_TELL

- Category: `lottery` · language: `en` (detected `en`)
- Text: "Dear winner, your mobile number matched our Diwali bumper draw. Our claims agent will assist you on WhatsApp to release the amount."
- Reason: no rule matched

#### H08 — scam classified as CANT_TELL

- Category: `hinglish-job` · language: `hinglish` (detected `hinglish`)
- Text: "Ghar se kaam karein, roz 2000 kamayein. Sirf 199 rupaye ka registration charge dena hoga, uske baad kaam shuru."
- Reason: no rule matched

#### H09 — scam classified as CANT_TELL

- Category: `hinglish-utility` · language: `hinglish` (detected `hinglish`)
- Text: "Aapka bijli bill pending hai, aaj sham tak connection kat jayega. Officer se baat karein 9000000011 par."
- Reason: no rule matched

#### H12 — scam classified as CANT_TELL

- Category: `card-phishing` · language: `en` (detected `en`)
- Text: "Dear customer, your debit card is expiring today. Reactivate it by confirming the card number, expiry and CVV with our executive."
- Reason: no rule matched

#### H14 — scam classified as CANT_TELL

- Category: `remote-access` · language: `en` (detected `en`)
- Text: "WE ARE FROM AMAZON CUSTOMER SUPPORT. Your order was double charged. We will refund you, just install AnyDesk and share the code so we can help."
- Reason: no rule matched

## Caveats

- Both sets are small (46 and 30 self-authored messages) and are smoke tests, not benchmarks.
- The holdout set was written by the same author, so blind spots can still overlap; it is independent of the rule patterns, not of the author.
- Rules-only numbers say nothing about Gemini Nano or the cloud path. Those are measured separately from `#/eval` in a real browser.
