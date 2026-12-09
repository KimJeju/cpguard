"""결과 지문(sha1, 프로세스 간 안정). usage: fingerprint.py <cpguard_root> <target> [lang]"""
import sys, os, time, hashlib
sys.path.insert(0, sys.argv[1])
from cpguard.scanner import scan_path
from cpguard.taint.spec import load_rules
rules = load_rules()
if len(sys.argv) > 3: rules = [r for r in rules if sys.argv[3] in r.languages]
t = time.perf_counter(); f, _ = scan_path(sys.argv[2], rules=rules, jobs=1); dt = time.perf_counter() - t
def key(x):
    st = x.steps[-1] if getattr(x, 'steps', None) else None
    return (x.rule_id, os.path.basename(st.loc.file) if st else '', st.loc.start_line if st else 0, bool(getattr(x,'uncertain',False)))
d = hashlib.sha1(repr(sorted(key(x) for x in f)).encode()).hexdigest()[:12]
print(f"time={dt:.1f}s findings={len(f)} uncertain={sum(1 for x in f if getattr(x,'uncertain',False))} sha={d}")
