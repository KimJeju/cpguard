"""C# 층화 표본(CWE × 필터마다 12개)의 파일별 판정. usage: perfile.py <cpguard_root> <out.json>"""
import json, random, re, sys
from pathlib import Path
from collections import defaultdict
root_code, out = sys.argv[1], sys.argv[2]
sys.path.insert(0, root_code); sys.path.insert(0, root_code + "/bench")
from owasp_benchmark import SARD_CSHARP_CWE
from cpguard.taint.spec import load_rules
from cpguard.scanner import scan_file
random.seed(21)
root = Path(r"C:\dev\test_source\bench\csharp-suite")
def state(f):
    try: return json.loads((f.parent.parent/"manifest.sarif").read_text(encoding="utf-8"))["runs"][0]["properties"].get("state")
    except Exception: return None
samp = []
for cwe in SARD_CSHARP_CWE:
    b = defaultdict(list)
    for f in sorted(root.glob(f"*/src/{cwe}__*.cs")):
        m = re.search(r"__F_(.+?)__S_", f.name); b[m.group(1) if m else "?"].append(f)
    for flt in sorted(b):
        for f in random.sample(b[flt], min(12, len(b[flt]))): samp.append((cwe, f, state(f)))
rules = load_rules()
res = {str(f): {"state": st, "hit": any(x.rule_id == f"csharp.{SARD_CSHARP_CWE[cwe]}" for x in scan_file(f, rules))} for cwe, f, st in samp}
json.dump(res, open(out, "w"), ensure_ascii=False)
tp=sum(1 for v in res.values() if v["state"]=="bad" and v["hit"]); fn=sum(1 for v in res.values() if v["state"]=="bad" and not v["hit"])
fp=sum(1 for v in res.values() if v["state"]=="good" and v["hit"]); tn=sum(1 for v in res.values() if v["state"]=="good" and not v["hit"])
print(f"N={len(res)} TP={tp} FN={fn} FP={fp} TN={tn} score={tp/(tp+fn)-fp/(fp+tn):.3f}")
