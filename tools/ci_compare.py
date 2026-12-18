"""Used by CI after the fix script runs: every failure the script claimed to fix must now pass,
and nothing that passed before may fail.

    python tools/ci_compare.py before.json after.json
"""
import json
import sys

before = {f["id"]: f for f in json.load(open(sys.argv[1]))["findings"]}
after = {f["id"]: f for f in json.load(open(sys.argv[2]))["findings"]}
claimed = [i for i, f in before.items() if f["status"] == "fail" and f["scripted"]]
not_fixed = [i for i in claimed if after[i]["status"] != "pass"]
regressed = [i for i, f in before.items() if f["status"] == "pass" and after[i]["status"] == "fail"]
score_b = json.load(open(sys.argv[1]))["score"]
score_a = json.load(open(sys.argv[2]))["score"]
print(f"Score {score_b} -> {score_a}. The script claimed {len(claimed)} fixes: {', '.join(claimed) or 'none'}.")
for i in not_fixed:
    print(f"NOT FIXED {i}: {after[i]['detail']}")
for i in regressed:
    print(f"REGRESSED {i}: {after[i]['detail']}")
if not claimed:
    print("The script had nothing to fix; the test proves nothing.")
sys.exit(1 if not_fixed or regressed or not claimed else 0)
