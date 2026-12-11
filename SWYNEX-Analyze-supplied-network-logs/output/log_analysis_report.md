# Log analysis report (generated)

_Synthetic practice data. Verdicts are rule-based triage, not confirmed ground truth._

- Input: `practice-data.csv`; rows read: 24; valid alerts analysed: 24; rejected: 0
- Baseline: baseline loaded from input/asset_register_task1.csv (3 assets)

## Alerts grouped by asset

| Asset | Alerts | High/Med/Low | Likely FP | Likely TP | Needs review | FP rate | Matches Task 1 |
|---|---|---|---|---|---|---|---|
| LAB-01 | 8 | 3/3/2 | 0 | 1 | 7 | 0.0% | yes |
| LAB-02 | 10 | 4/0/6 | 2 | 0 | 8 | 20.0% | yes |
| LAB-03 | 6 | 3/1/2 | 0 | 1 | 5 | 0.0% | yes |

Overall: 2 likely false positive, 2 likely true positive, 20 need analyst review.

## Likely false positives

- `EVENT-0010` on LAB-02 (Installation, configuration_change): low severity and allowed; no escalation or block recorded
- `EVENT-0015` on LAB-02 (Consultation, configuration_change): low severity and allowed; no escalation or block recorded

## Contradictions flagged for review (rule R3)

- `EVENT-0001` on LAB-02: event_type says access_denied but decision is allow (contradictory); not auto-dismissed
- `EVENT-0024` on LAB-01: event_type says access_denied but decision is allow (contradictory); not auto-dismissed
