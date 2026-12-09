"""카테고리의 bad 케이스를 소스 형태 × 싱크 호출로 교차 집계. usage: bp_cross.py <cpguard_root> <suite_dir> <category>..."""
import re, sys
from pathlib import Path
from collections import Counter, defaultdict
root_code, suite = sys.argv[1], Path(sys.argv[2])
sys.path.insert(0, root_code); sys.path.insert(0, root_code + "/bench")
import owasp_benchmark as ob
from cpguard.taint.spec import load_rules
from cpguard.scanner import scan_file
corpus = ob.detect_corpus(suite); expected = ob.load_expected(suite, corpus)
key = ob._camel if corpus.camel_key else (lambda s: s)
rules = load_rules(); src_dir = suite.joinpath(*corpus.testdir.split("/"))
SRC = re.compile(r"(?:const|let|var)\s+userInput\s*(?::\s*\w+)?\s*=\s*(.+?);?\s*$", re.M)
CALL = re.compile(r"\b((?:[A-Za-z_$][\w$]*\.)*[A-Za-z_$][\w$]*)\(")
SKIP = {"require", "res.json", "res.status", "String", "Number", "Promise.resolve", "module.exports", "JSON.stringify",
        "res.status(403).json", "Buffer.from", "resolve", "Promise", "Set", "URL", "ctx.throw"}
def src_of(text):
    m = SRC.search(text)
    if not m: return "?(param/other)"
    e = m.group(1).strip().lstrip("(")
    e = re.sub(r"await\s+", "", e)
    p = re.match(r"[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*){0,2}", e)
    return p.group(0) if p else e[:20]
for cat in sys.argv[3:]:
    rule = corpus.category_rule.get(cat)
    by_src = defaultdict(lambda: [0, 0]); by_sink = defaultdict(lambda: [0, 0])
    for p in sorted(src_dir.glob(corpus.glob)):
        e = expected.get(key(p.stem))
        if not e or e[0] != cat or not e[1]: continue
        text = p.read_text(encoding="utf-8")
        hit = any(x.rule_id == rule for x in scan_file(p, rules))
        by_src[src_of(text)][0 if hit else 1] += 1
        calls = [c for c in CALL.findall(text) if c not in SKIP and not c.startswith(("Benchmark", "normalize", "transform"))]
        for c in set(calls): by_sink[c][0 if hit else 1] += 1
    print(f"\n===== {suite.name}/{cat} ({rule}) =====")
    print("소스 형태          TP  FN"); 
    for k, (tp, fn) in sorted(by_src.items(), key=lambda kv: -kv[1][1]): print(f"  {k:28s} {tp:3d} {fn:3d}")
    print("호출(파일 단위)     TP  FN  · FN 많은 순")
    for k, (tp, fn) in sorted(by_sink.items(), key=lambda kv: -kv[1][1])[:10]: print(f"  {k:28s} {tp:3d} {fn:3d}")
