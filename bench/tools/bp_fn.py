"""BenchProctor 스위트에서 카테고리의 미탐/정탐 파일 이름. usage: bp_fn.py <cpguard_root> <suite_dir> <category> [n]"""
import sys
from pathlib import Path
root_code, suite, cat = sys.argv[1], Path(sys.argv[2]), sys.argv[3]
n = int(sys.argv[4]) if len(sys.argv) > 4 else 3
sys.path.insert(0, root_code); sys.path.insert(0, root_code + "/bench")
import owasp_benchmark as ob
from cpguard.taint.spec import load_rules
from cpguard.scanner import scan_file
corpus = ob.detect_corpus(suite); expected = ob.load_expected(suite, corpus)
key = ob._camel if corpus.camel_key else (lambda s: s)
rule = corpus.category_rule.get(cat); rules = load_rules()
src = suite.joinpath(*corpus.testdir.split("/"))
fn, tp, fp = [], [], []
for p in sorted(src.glob(corpus.glob)):
    e = expected.get(key(p.stem))
    if not e or e[0] != cat: continue
    hit = any(x.rule_id == rule for x in scan_file(p, rules))
    (tp if hit else fn).append(p) if e[1] else (fp.append(p) if hit else None)
print(f"{suite.name}/{cat} rule={rule}: TP={len(tp)} FN={len(fn)} FP={len(fp)}")
for label, lst in (("FN", fn), ("TP", tp[:1]), ("FP", fp[:1])):
    for p in lst[:n]:
        body = [l.rstrip() for l in p.read_text(encoding="utf-8").splitlines() if l.strip() and not l.strip().startswith(("//", "*", "/*"))]
        print(f"--- {label} {p.name}"); print("\n".join(body[:16]))
