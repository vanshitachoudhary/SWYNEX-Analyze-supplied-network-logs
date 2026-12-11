# Log analysis report (generated)

_Synthetic practice data. Verdicts are rule-based triage, not confirmed ground truth._

- Input: `T05_contradiction_not_fp.csv`; rows read: 2; valid alerts analysed: 2; rejected: 0
- Baseline: baseline loaded from input/asset_register_task1.csv (3 assets)

## Alerts grouped by asset

| Asset | Alerts | High/Med/Low | Likely FP | Likely TP | Needs review | FP rate | Matches Task 1 |
|---|---|---|---|---|---|---|---|
| LAB-02 | 2 | 0/0/2 | 1 | 0 | 1 | 50.0% | NO |

Overall: 1 likely false positive, 0 likely true positive, 1 need analyst review.

## Likely false positives

- `EVENT-9302` on LAB-02 (Repair, login): low severity and allowed; no escalation or block recorded

## Contradictions flagged for review (rule R3)

- `EVENT-9301` on LAB-02: event_type says access_denied but decision is allow (contradictory); not auto-dismissed
