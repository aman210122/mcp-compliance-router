# Evaluation report: mcp-compliance-router

Dataset: 36 synthetic examples (eval/dataset.jsonl). All PHI is fabricated.

## Per-entity detection

| Entity | TP | FP | FN | Precision | Recall | F1 |
|--------|----|----|----|-----------|--------|----|
| SSN | 4 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| MRN | 3 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| NAME | 7 | 0 | 1 | 1.00 | 0.88 | 0.93 |
| DOB | 3 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| ADDRESS | 4 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| EMAIL | 4 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| PHONE | 4 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| **macro avg** | | | | **1.00** | **0.98** | **0.99** |

## Document-level outcomes

- Classification accuracy (clean / sensitive / restricted): **36/36** (100%)
- Routing tier accuracy under the policy: **36/36** (100%)

## Failure analysis

- id 34: missed `NAME` in: "Rosa Delgado emailed about her deductible from rdelgado88@mailbox.org."

## Notes

- Detectors are intentionally simple regex heuristics; this report exists to make their limits measurable rather than assumed.
- Known limitation by design: bare person names without an honorific or a patient-context cue are not detected. See README, Design notes.
