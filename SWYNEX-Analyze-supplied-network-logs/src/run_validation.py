#!/usr/bin/env python3
"""Run validation cases against src/analyze_logs.py -> validation/validation-results.csv.
pass_fail is computed from observed output, never typed by hand.
Inputs in validation/test-inputs/ are SYNTHETIC and created by this script."""
import csv
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TI, EV = ROOT / "validation/test-inputs", ROOT / "validation/evidence"
BASE = "input/asset_register_task1.csv"
HDR = "event_id,asset,service,severity,event_type,decision\n"
TI.mkdir(parents=True, exist_ok=True)
EV.mkdir(parents=True, exist_ok=True)


def run(tid, rel_input, baseline=BASE):
    out = f"validation/test-output/{tid}"
    cmd = [sys.executable, "src/analyze_logs.py", "--input", rel_input, "--out-dir", out]
    if baseline:
        cmd += ["--baseline", baseline]
    p = subprocess.run(cmd, capture_output=True, text=True, cwd=ROOT)
    log = EV / f"{tid}.log"
    log.write_text(f"$ {' '.join(['analyze_logs.py'] + cmd[2:])}\nexit code: {p.returncode}\n"
                   f"--- stdout ---\n{p.stdout}--- stderr ---\n{p.stderr}")
    def rd(n):
        f = ROOT / out / n
        return list(csv.DictReader(f.open())) if f.exists() else []
    return p, rd("alert_classification.csv"), rd("log_analysis_by_asset.csv"), rd("rejected_rows.csv"), f"validation/evidence/{tid}.log"


def synth(name, body):
    f = TI / name
    f.write_text(HDR + body)
    return f.relative_to(ROOT).as_posix()


res = []

# T01 normal. Expected values come from an INDEPENDENT awk count (validation/evidence/T01_independent_count.txt)
p, cl, by, rej, ev = run("T01", "input/practice-data.csv")
got = {r["asset_id"]: (int(r["analyzed_alerts"]), int(r["likely_false_positive"]), int(r["likely_true_positive"]),
                       int(r["needs_analyst_review"]), r["reconciles_with_task1"]) for r in by}
want = {"LAB-01": (8, 0, 1, 7, "yes"), "LAB-02": (10, 2, 0, 8, "yes"), "LAB-03": (6, 0, 1, 5, "yes")}
fps = sorted(r["event_id"] for r in cl if r["verdict"] == "likely_false_positive")
ok = p.returncode == 0 and got == want and fps == ["EVENT-0010", "EVENT-0015"] and not rej
res.append(("T01", "Normal input (supplied practice-data.csv, Task 1 baseline)",
            "exit 0; alerts/FP/TP/review: LAB-01 8/0/1/7, LAB-02 10/2/0/8, LAB-03 6/0/1/5; all reconcile with Task 1; FPs = EVENT-0010, EVENT-0015; 0 rejected",
            f"exit {p.returncode}; " + ", ".join(f"{k} {'/'.join(map(str, v[:4]))} reconcile={v[4]}" for k, v in sorted(got.items())) + f"; FPs = {', '.join(fps)}; {len(rej)} rejected",
            ok, ev))

# T02 empty
p, cl, by, rej, ev = run("T02", synth("T02_empty_header_only.csv", ""))
ok = p.returncode == 0 and not cl and not by and "WARNING" in p.stdout
res.append(("T02", "Missing or empty input (header-only file)", "exit 0, no crash; 0 classified alerts; 0 asset rows; warning printed",
            f"exit {p.returncode}; {len(cl)} alerts; {len(by)} asset rows; warning printed: {'WARNING' in p.stdout}", ok, ev))

# T02b blank value
p, cl, by, rej, ev = run("T02b", synth("T02b_blank_service.csv",
    "EVENT-9001,LAB-01,Repair,low,login,review\nEVENT-9002,LAB-01,,low,login,review\n"))
ok = [r["event_id"] for r in rej] == ["EVENT-9002"] and "empty service" in rej[0]["reason"] and len(cl) == 1
res.append(("T02b", "Missing value inside a row (blank service)", "blank value not filled in; EVENT-9002 rejected ('empty service'); EVENT-9001 still analysed",
            f"rejected={[(r['event_id'], r['reason']) for r in rej]}; analysed={[r['event_id'] for r in cl]}", ok, ev))

# T03 constraint violation: severity outside allowed set
p, cl, by, rej, ev = run("T03", synth("T03_invalid_severity.csv",
    "EVENT-9101,LAB-01,Repair,low,login,review\nEVENT-9102,LAB-01,Repair,critical,login,deny\n"))
ok = [r["event_id"] for r in rej] == ["EVENT-9102"] and "severity" in rej[0]["reason"] and len(cl) == 1
res.append(("T03", "Constraint violation (severity 'critical' not in low/medium/high)", "EVENT-9102 rejected with severity reason; not classified; EVENT-9101 analysed",
            f"rejected={[(r['event_id'], r['reason']) for r in rej]}; analysed={[r['event_id'] for r in cl]}", ok, ev))

# T04 asset not in baseline
p, cl, by, rej, ev = run("T04", synth("T04_unknown_asset.csv",
    "EVENT-9201,LAB-01,Repair,low,login,review\nEVENT-9202,LAB-09,Repair,low,login,allow\n"))
ok = [r["event_id"] for r in rej] == ["EVENT-9202"] and "baseline" in rej[0]["reason"] and [r["asset_id"] for r in by] == ["LAB-01"]
res.append(("T04", "Constraint violation (asset LAB-09 not in Task 1 asset register)", "EVENT-9202 rejected ('asset not in baseline'); only LAB-01 grouped",
            f"rejected={[(r['event_id'], r['reason']) for r in rej]}; grouped assets={[r['asset_id'] for r in by]}", ok, ev))

# T05 contradiction must not be dismissed as false positive (R3 before R1)
p, cl, by, rej, ev = run("T05", synth("T05_contradiction_not_fp.csv",
    "EVENT-9301,LAB-02,Repair,low,access_denied,allow\nEVENT-9302,LAB-02,Repair,low,login,allow\n"))
v = {r["event_id"]: (r["verdict"], r["rule_id"]) for r in cl}
ok = v.get("EVENT-9301") == ("needs_analyst_review", "R3") and v.get("EVENT-9302") == ("likely_false_positive", "R1")
res.append(("T05", "Rule precedence (low + access_denied + allow is a contradiction, not a false positive)",
            "EVENT-9301 -> needs_analyst_review (R3); EVENT-9302 (low+login+allow) -> likely_false_positive (R1)", f"{v}", ok, ev))

# T06 duplicate event_id
p, cl, by, rej, ev = run("T06", synth("T06_duplicate_event_id.csv",
    "EVENT-9401,LAB-03,Repair,low,login,allow\nEVENT-9401,LAB-03,Repair,low,login,allow\n"))
ok = len(rej) == 1 and "duplicate" in rej[0]["reason"] and len(cl) == 1 and by[0]["analyzed_alerts"] == "1"
res.append(("T06", "Duplicate event_id", "second EVENT-9401 rejected as duplicate; LAB-03 has 1 alert (no double counting)",
            f"rejected={[r['reason'] for r in rej]}; analysed={len(cl)}", ok, ev))

# T07 missing column
p, cl, by, rej, ev = run("T07", (TI / "T07_missing_column.csv").relative_to(ROOT).as_posix()
                         if (TI / "T07_missing_column.csv").write_text("event_id,asset,service,severity,event_type\nEVENT-9501,LAB-01,Repair,low,login\n") else "")
ok = p.returncode == 2 and "decision" in p.stdout and not cl
res.append(("T07", "Required column missing (decision)", "exit 2 with 'missing required column(s): decision'; no outputs classified",
            f"exit {p.returncode}; message: {p.stdout.strip()}", ok, ev))

# T08 baseline unavailable -> reconstruct from input (learning guide step 3)
p, cl, by, rej, ev = run("T08", "input/practice-data.csv", baseline="input/does_not_exist.csv")
ok = p.returncode == 0 and "reconstructed" in p.stdout and len(cl) == 24 and len(by) == 3
res.append(("T08", "Task 1 baseline unavailable (reconstruct from supplied input)", "exit 0; message says baseline reconstructed; still 24 alerts across 3 assets",
            f"exit {p.returncode}; reconstructed note printed: {'reconstructed' in p.stdout}; {len(cl)} alerts; {len(by)} assets", ok, ev))

with (ROOT / "validation/validation-results.csv").open("w", newline="", encoding="utf-8") as fh:
    w = csv.writer(fh)
    w.writerow(["test_id", "test_case", "expected", "observed", "pass_fail", "evidence"])
    for t in res:
        w.writerow([t[0], t[1], t[2], t[3], "PASS" if t[4] else "FAIL", t[5]])
for t in res:
    print("PASS" if t[4] else "FAIL", t[0], t[1])
sys.exit(0 if all(t[4] for t in res) else 1)
