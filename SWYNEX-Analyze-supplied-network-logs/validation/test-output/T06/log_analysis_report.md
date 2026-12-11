# Log analysis report (generated)

_Synthetic practice data. Verdicts are rule-based triage, not confirmed ground truth._

- Input: `T06_duplicate_event_id.csv`; rows read: 2; valid alerts analysed: 1; rejected: 1
- Baseline: baseline loaded from input/asset_register_task1.csv (3 assets)

## Alerts grouped by asset

| Asset | Alerts | High/Med/Low | Likely FP | Likely TP | Needs review | FP rate | Matches Task 1 |
|---|---|---|---|---|---|---|---|
| LAB-03 | 1 | 0/0/1 | 1 | 0 | 0 | 100.0% | NO |

Overall: 1 likely false positive, 0 likely true positive, 0 need analyst review.

## Likely false positives

- `EVENT-9401` on LAB-03 (Repair, login): low severity and allowed; no escalation or block recorded

## Contradictions flagged for review (rule R3)

- none
