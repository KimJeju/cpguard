"""JS/TS · try 문 안의 흐름과, 검사 결과를 변수에 담아 쓰는 가드.

    let host = '';
    try { host = new URL(data).hostname; } catch (e) { res.status(403).json({}); return; }
    const blocked = /^10[.]/.test(host) || host === 'localhost';
    if (blocked) { res.status(403).json({}); return; }
    http.get(data);                                   // data 는 검증됐다

- JS 정규화기는 try 문을 통째로 불투명 덩어리로 접어 그 안의 대입을 추적하지 못했다.
  위 가드는 host 와 data 의 유래가 끊겨 듣지 않았고, try 안에서 시작하는 오염도 놓쳤다.
- 검사 결과를 `blocked` 에 담으면 조건에는 이름만 남아 무엇을 검사했는지 보이지 않았다.
BenchProctor 의 ssrf · cloud_ssrf_metadata 안전 변형이 전부 이 둘의 조합이다(44/50 · 46/50 오탐).
"""
import pytest

from cpguard.scanner import scan_file
from cpguard.taint.spec import load_rules

RULES = load_rules()
_HEAD = ("const http = require('http');\nasync function h(req, res) {\n  const data = req.query.u;\n"
         "  const allowed = ['a.internal', 'b.io'];\n")
_TAIL = "\n}\nmodule.exports = { h };\n"
_REJECT = "{ res.status(403).json({}); return; }"
_HOST_TRY = "  let host = '';\n  try { host = new URL(data).hostname; } catch (e) " + _REJECT + "\n"

CASES = [
    # try 안의 대입이 흐름에 들어온다
    ("try-assign-flows", "취약", "  let x = '';\n  try { x = req.query.q; } catch (e) { }\n  http.get(x);"),
    ("catch-assign-does-not-wipe", "취약",   # catch 는 안 돌 수도 있다
     "  let x = '';\n  try { x = req.query.q; } catch (e) { x = 'safe'; }\n  http.get(x);"),
    ("try-constant-stays-clean", "안전", "  let x = '';\n  try { x = 'fixed'; } catch (e) { }\n  http.get(x);"),
    ("finally-assign-applies", "안전", "  let x = req.query.q;\n  try { res.json({}); } finally { x = 'fixed'; }\n  http.get(x);"),
    # 허용 목록 관용구(try 로 호스트를 꺼낸 뒤 검사)
    ("allowlist-after-try", "안전", _HOST_TRY + "  if (!allowed.includes(host)) " + _REJECT + "\n  http.get(data);"),
    # 플래그 변수
    ("flag-blocklist", "안전",
     _HOST_TRY + "  const blocked = /^10[.]/.test(host) || host === 'localhost';\n  if (blocked) " + _REJECT + "\n  http.get(data);"),
    ("flag-negated-allowlist", "안전",
     _HOST_TRY + "  const ok = allowed.includes(host);\n  if (!ok) " + _REJECT + "\n  http.get(data);"),
    ("flag-negated-then-is-failing-side", "취약",   # 실패한 쪽 가지에서 쓰면 검증된 값이 아니다
     _HOST_TRY + "  const ok = allowed.includes(host);\n  if (!ok) { http.get(data); }"),
    ("flag-reassigned-in-nested-block", "취약",     # 검사 없이 참이 되는 길이 있다
     _HOST_TRY + "  let ok = allowed.includes(host);\n  if (req.query.force) { ok = true; }\n  if (!ok) " + _REJECT + "\n  http.get(data);"),
    ("flag-unrelated-check", "취약",                # 다른 값을 검사한 플래그는 data 를 씻지 않는다
     "  const blocked = req.query.other === 'x';\n  if (blocked) " + _REJECT + "\n  http.get(data);"),
]


@pytest.mark.parametrize("name,want,body", CASES, ids=[c[0] for c in CASES])
def test_js_try_and_flags(tmp_path, name, want, body):
    f = tmp_path / "t.js"
    f.write_text(_HEAD + body + _TAIL, encoding="utf-8")
    hit = any(x.rule_id == "js.ssrf" for x in scan_file(f, RULES))
    if want == "취약":
        assert hit, f"미탐: {name}"
    else:
        assert not hit, f"오탐: {name}"
