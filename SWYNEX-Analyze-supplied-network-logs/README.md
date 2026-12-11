# SWYNEX Task 2: Analyze Supplied Network Logs

**Project:** Authorized practice lab audit (simulated) | **Program:** SWYNEX Cyber Security Internship
**Author:** Vanshita Choudhary

> All data is **fictional/synthetic**, supplied by SWYNEX. No real systems, accounts, credentials or personal data were used.

## What this does
Takes the 24 supplied alerts in `input/practice-data.csv`, **groups them by asset**, and labels each alert as a *likely false positive*, *likely true positive* or *needs analyst review* using documented rules. It builds on Task 1 by reading the Task 1 asset register as its baseline.

## Important: how "false positive" is decided
The practice data has **no ground-truth label** saying which alerts are false positives. So the verdicts are a **rule-based triage heuristic**, not proven truth. The rules are applied in this order (first match wins):

| Rule | Condition | Verdict | Why |
|---|---|---|---|
| R3 | `event_type = access_denied` AND `decision = allow` | needs_analyst_review | Contradictory record; never auto-dismissed |
| R1 | `severity = low` AND `decision = allow` | likely_false_positive | Low-risk alert, allowed, nothing escalated |
| R2 | `severity = high` AND `decision = deny` | likely_true_positive | High-risk activity that the control blocked |
| R4 | anything else | needs_analyst_review | No clear benign or confirmed pattern |

R3 runs before R1 on purpose: an "access denied" event that was allowed is suspicious, so it should not be written off as noise.

## Workflow (original to output)
```
input/asset_register_task1.csv  (Task 1 output = baseline of known assets)
input/practice-data.csv         (original alerts, unmodified)
        |
        v   src/analyze_logs.py  (validate rows -> classify with R1-R4 -> group by asset -> reconcile with Task 1)
        |
        +--> output/log_analysis_by_asset.csv   (alerts grouped by asset)  <- main deliverable
        +--> output/alert_classification.csv    (every alert + verdict + rule + reason)
        +--> output/false_positives.csv         (the likely false positives)
        +--> output/log_analysis_report.md      (readable summary, generated from the data)
        +--> output/rejected_rows.csv           (rows that failed a check, with reason)
```

## Result (supplied data)
| Asset | Alerts | High/Med/Low | Likely FP | Likely TP | Needs review | Matches Task 1 |
|---|---|---|---|---|---|---|
| LAB-01 | 8 | 3/3/2 | 0 | 1 | 7 | yes |
| LAB-02 | 10 | 4/0/6 | 2 | 0 | 8 | yes |
| LAB-03 | 6 | 3/1/2 | 0 | 1 | 5 | yes |

Overall: **2 likely false positives** (EVENT-0010 and EVENT-0015, both on LAB-02), **2 likely true positives** (EVENT-0003 on LAB-01, EVENT-0005 on LAB-03), **20 need analyst review**. Two alerts (EVENT-0001, EVENT-0024) are flagged by R3 as contradictory.

## How to reproduce
Python 3.8+, no extra packages.
```bash
python3 src/analyze_logs.py --input input/practice-data.csv --baseline input/asset_register_task1.csv --out-dir output
python3 src/run_validation.py     # runs all validation cases, rewrites validation/validation-results.csv
```
(On Windows use `python` or `py` instead of `python3`.)

## Assumptions and decisions
1. Every row of the log is treated as one alert.
2. Assets must exist in the Task 1 asset register; unknown assets are rejected. If the register is missing, a baseline is reconstructed from the input (learning guide step 3) and a message says so.
3. `severity` must be low/medium/high and `decision` must be allow/deny/review (the data dictionary says "fictional practice value", so these sets are my documented assumption based on the data). `event_type` is not restricted.
4. Empty values are never filled in; those rows are rejected with a reason. Duplicate `event_id`s are rejected so nothing is counted twice.
5. Owner stays `NOT SUPPLIED` (carried over from Task 1; the data still has no owner field).
6. Rules use only fields present in the data; no outside threat intelligence was used.

## Validation
Nine cases in `validation/validation-results.csv` (expected / observed / pass_fail / evidence), all PASS. `pass_fail` is computed by `src/run_validation.py` from observed output. Evidence logs are in `validation/evidence/`; synthetic test inputs (labelled as such) are in `validation/test-inputs/`.

| ID | Case | Result |
|---|---|---|
| T01 | Normal input (supplied data + Task 1 baseline) | PASS |
| T02 | Empty input (header only) | PASS |
| T02b | Blank value in a row | PASS |
| T03 | Constraint violation: severity "critical" | PASS |
| T04 | Constraint violation: asset not in Task 1 register | PASS |
| T05 | Rule precedence (contradiction is not a false positive) | PASS |
| T06 | Duplicate event_id | PASS |
| T07 | Required column missing | PASS |
| T08 | Task 1 baseline unavailable | PASS |

T01's expected numbers come from an **independent awk count** (`validation/evidence/T01_independent_count.txt`), not from the script being tested.

## Limitations
- Verdicts are heuristic. Without ground truth, "likely false positive" means "matches a low-risk pattern", not "confirmed harmless". Only 2 of 24 alerts matched R1, and 20 stay undecided.
- The log has no timestamps, IPs, ports or user names, so no pattern or sequence analysis (e.g. repeated failed logins over time) is possible.
- The rules are simple on purpose; real triage would use more context.
- Validation covers the cases listed, not every possible malformed input.

## Files
`input/` original data, dictionary, Task 1 baseline | `src/` code | `output/` analysis | `validation/` results, evidence, synthetic test inputs
