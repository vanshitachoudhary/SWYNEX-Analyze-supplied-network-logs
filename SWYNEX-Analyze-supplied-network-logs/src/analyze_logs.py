#!/usr/bin/env python3
"""Task 2: group sample alerts by asset and identify likely false positives.

Usage:
  python src/analyze_logs.py --input input/practice-data.csv \
      --baseline input/asset_register_task1.csv --out-dir output

IMPORTANT: practice-data.csv has NO ground-truth label saying which alerts are
false positives. The verdicts below come from transparent, documented RULES
(a triage heuristic), not from known truth. See README.md.

Classification rules (first match wins):
  R3  event_type == access_denied AND decision == allow
        -> needs_analyst_review   (contradiction: never auto-dismissed)
  R1  severity == low AND decision == allow
        -> likely_false_positive  (low-risk alert, allowed, nothing escalated)
  R2  severity == high AND decision == deny
        -> likely_true_positive   (high-risk activity, control blocked it)
  R4  anything else
        -> needs_analyst_review   (no clear benign / confirmed pattern)

Exit codes: 0 = ran (rows may be rejected, input may be empty), 2 = unusable input.
"""
import argparse
import csv
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

REQUIRED = ["event_id", "asset", "service", "severity", "event_type", "decision"]
EVENT_PATTERN = re.compile(r"^EVENT-\d{4}$")
ASSET_PATTERN = re.compile(r"^LAB-\d{2}$")
SEVERITIES = {"low", "medium", "high"}
DECISIONS = {"allow", "deny", "review"}
VERDICTS = ["likely_false_positive", "likely_true_positive", "needs_analyst_review"]

CLASS_COLS = REQUIRED + ["verdict", "rule_id", "rationale"]
ASSET_COLS = ["asset_id", "owner", "baseline_event_count", "analyzed_alerts", "reconciles_with_task1",
              "severity_high", "severity_medium", "severity_low",
              "decision_allow", "decision_deny", "decision_review",
              "likely_false_positive", "likely_true_positive", "needs_analyst_review",
              "false_positive_rate_pct", "false_positive_event_ids"]


def classify(r):
    if r["event_type"] == "access_denied" and r["decision"] == "allow":
        return "needs_analyst_review", "R3", "event_type says access_denied but decision is allow (contradictory); not auto-dismissed"
    if r["severity"] == "low" and r["decision"] == "allow":
        return "likely_false_positive", "R1", "low severity and allowed; no escalation or block recorded"
    if r["severity"] == "high" and r["decision"] == "deny":
        return "likely_true_positive", "R2", "high severity and denied; control acted on high-risk activity"
    return "needs_analyst_review", "R4", "no clear benign or confirmed pattern (e.g. decision=review or mixed signals)"


def load_baseline(path):
    """Return ({asset: (owner, event_count)}, note). Reconstructs later if file absent."""
    if path and Path(path).is_file():
        with Path(path).open(newline="", encoding="utf-8") as f:
            b = {r["asset_id"]: (r.get("owner", "NOT SUPPLIED"), int(r["event_count"])) for r in csv.DictReader(f)}
        return b, f"baseline loaded from {path} ({len(b)} assets)"
    return None, "baseline file not found; reconstructed from supplied input"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", required=True)
    ap.add_argument("--baseline", default=None)
    ap.add_argument("--out-dir", required=True)
    a = ap.parse_args()
    src, out = Path(a.input), Path(a.out_dir)
    out.mkdir(parents=True, exist_ok=True)

    if not src.is_file():
        print(f"ERROR: input file not found: {src}")
        return 2
    with src.open(newline="", encoding="utf-8") as f:
        rd = csv.DictReader(f)
        miss = [c for c in REQUIRED if c not in (rd.fieldnames or [])]
        if miss:
            print(f"ERROR: missing required column(s): {', '.join(miss)}")
            return 2
        rows = list(rd)
    print(f"Input: {src}  rows read: {len(rows)}")

    baseline, note = load_baseline(a.baseline)
    reconstructed = baseline is None
    if reconstructed:
        # Guide step 3: if preceding output unavailable, reconstruct a small baseline from the input.
        baseline = {}
        for r in rows:
            v = (r.get("asset") or "").strip()
            if ASSET_PATTERN.match(v):
                n = baseline.get(v, ("NOT SUPPLIED", 0))[1] + 1
                baseline[v] = ("NOT SUPPLIED", n)
    print("Baseline:", note)

    seen, valid, rejected = set(), [], []
    for ln, r in enumerate(rows, start=2):
        why = [f"empty {c}" for c in REQUIRED if (r.get(c) or "").strip() == ""]
        if not why:
            v = {c: r[c].strip() for c in REQUIRED}
            if not EVENT_PATTERN.match(v["event_id"]):
                why.append("event_id does not match EVENT-NNNN")
            if v["asset"] not in baseline:
                why.append("asset not in baseline asset register")
            if v["severity"] not in SEVERITIES:
                why.append("severity not in {low, medium, high}")
            if v["decision"] not in DECISIONS:
                why.append("decision not in {allow, deny, review}")
            if v["event_id"] in seen:
                why.append("duplicate event_id")
        if why:
            rejected.append({"line": ln, **{c: r.get(c, "") for c in REQUIRED}, "reason": "; ".join(why)})
        else:
            seen.add(v["event_id"])
            verdict, rule, rat = classify(v)
            valid.append({**v, "verdict": verdict, "rule_id": rule, "rationale": rat})

    by_asset = defaultdict(list)
    for r in valid:
        by_asset[r["asset"]].append(r)

    summary = []
    for asset in sorted(by_asset):
        ev = by_asset[asset]
        sev, dec, vd = (Counter(e[k] for e in ev) for k in ("severity", "decision", "verdict"))
        fps = sorted(e["event_id"] for e in ev if e["verdict"] == "likely_false_positive")
        owner, base_n = baseline[asset]
        summary.append({
            "asset_id": asset, "owner": owner, "baseline_event_count": base_n,
            "analyzed_alerts": len(ev),
            "reconciles_with_task1": "yes" if base_n == len(ev) else "NO",
            "severity_high": sev["high"], "severity_medium": sev["medium"], "severity_low": sev["low"],
            "decision_allow": dec["allow"], "decision_deny": dec["deny"], "decision_review": dec["review"],
            "likely_false_positive": vd["likely_false_positive"],
            "likely_true_positive": vd["likely_true_positive"],
            "needs_analyst_review": vd["needs_analyst_review"],
            "false_positive_rate_pct": round(100 * vd["likely_false_positive"] / len(ev), 1),
            "false_positive_event_ids": "; ".join(fps) if fps else "none",
        })

    def write(name, cols, data):
        with (out / name).open("w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=cols)
            w.writeheader()
            w.writerows(data)

    write("alert_classification.csv", CLASS_COLS, valid)
    write("log_analysis_by_asset.csv", ASSET_COLS, summary)
    write("false_positives.csv", CLASS_COLS, [r for r in valid if r["verdict"] == "likely_false_positive"])
    write("rejected_rows.csv", ["line"] + REQUIRED + ["reason"], rejected)

    # human-readable report (generated from the data so numbers always match the CSVs)
    tot = Counter(r["verdict"] for r in valid)
    L = ["# Log analysis report (generated)", "",
         "_Synthetic practice data. Verdicts are rule-based triage, not confirmed ground truth._", "",
         f"- Input: `{src.name}`; rows read: {len(rows)}; valid alerts analysed: {len(valid)}; rejected: {len(rejected)}",
         f"- Baseline: {note}", ""]
    if not valid:
        L += ["**WARNING: no valid alerts; nothing to analyse.**", ""]
    else:
        L += ["## Alerts grouped by asset", "",
              "| Asset | Alerts | High/Med/Low | Likely FP | Likely TP | Needs review | FP rate | Matches Task 1 |",
              "|---|---|---|---|---|---|---|---|"]
        for s in summary:
            L.append(f"| {s['asset_id']} | {s['analyzed_alerts']} | {s['severity_high']}/{s['severity_medium']}/{s['severity_low']} | "
                     f"{s['likely_false_positive']} | {s['likely_true_positive']} | {s['needs_analyst_review']} | "
                     f"{s['false_positive_rate_pct']}% | {s['reconciles_with_task1']} |")
        L += ["", f"Overall: {tot['likely_false_positive']} likely false positive, "
                  f"{tot['likely_true_positive']} likely true positive, {tot['needs_analyst_review']} need analyst review.", "",
              "## Likely false positives", ""]
        fp = [r for r in valid if r["verdict"] == "likely_false_positive"]
        L += [f"- `{r['event_id']}` on {r['asset']} ({r['service']}, {r['event_type']}): {r['rationale']}" for r in fp] or ["- none"]
        L += ["", "## Contradictions flagged for review (rule R3)", ""]
        r3 = [r for r in valid if r["rule_id"] == "R3"]
        L += [f"- `{r['event_id']}` on {r['asset']}: {r['rationale']}" for r in r3] or ["- none"]
    (out / "log_analysis_report.md").write_text("\n".join(L) + "\n", encoding="utf-8")

    print(f"Valid alerts: {len(valid)}  Rejected: {len(rejected)}")
    print("Verdicts:", dict(tot))
    for s in summary:
        print(f"  {s['asset_id']}: {s['analyzed_alerts']} alerts, FP={s['likely_false_positive']}, "
              f"TP={s['likely_true_positive']}, review={s['needs_analyst_review']}, matches Task 1: {s['reconciles_with_task1']}")
    for r in rejected:
        print(f"  REJECTED line {r['line']} ({r['event_id'] or 'no id'}): {r['reason']}")
    if not valid:
        print("WARNING: no valid records; outputs are header-only.")
    print(f"Wrote outputs to {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
