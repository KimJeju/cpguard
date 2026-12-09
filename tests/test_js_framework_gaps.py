"""JS/TS · 프레임워크 응답 방식과 빠져 있던 싱크·소스 이름.

BenchProctor 의 미탐을 소스 형태 × 싱크 호출로 교차 집계해 찾은 공백들이다.
- koa 는 응답을 `ctx.body = …` 대입으로 쓴다(호출이 아니다). xss 두 카테고리가 0/50 이었다.
- NestJS 는 핸들러의 리턴값이 곧 응답 본문이다. 역시 0/50.
- ssrf: `net.connect(port, host)` 가 싱크 목록에 없었다(0/27).
- 경로 조작: `fs.unlinkSync` 등 읽기·쓰기 말고의 fs 계열이 없었다(0/23).
- 소스: `req.cookies` 가 규칙마다 들쭉날쭉했고, 환경변수는 어디에도 없었다.
각각 "이름만 같은 무해한 형태"가 잡히지 않는 것도 같이 고정한다.
"""
import pytest

from cpguard.scanner import scan_file
from cpguard.taint.spec import load_rules

RULES = load_rules()
_NL, _Q = chr(10), chr(34)   # 줄바꿈·큰따옴표 · 탈출 표기 없이 쓰려고 상수로 둔다

KOA = "const h = async (ctx) => {\n%s\n};\nmodule.exports = { h };\n"
EXPRESS = "const net = require('net'); const fs = require('fs'); const http = require('http');\nconst { db } = require('./shared');\nasync function h(req, res) {\n%s\n}\nmodule.exports = { h };\n"
NEST = ("import { Body, Controller, Get, Post } from '@nestjs/common';\n"
        "@Controller('b')\nexport class C {\n%s\n}\n")

CASES = [
    # koa · 대입 싱크
    ("koa-body-assign", ".js", "js.xss", "취약", KOA % "  ctx.body = '<div>' + ctx.request.query.q + '</div>';"),
    ("koa-response-body-assign", ".js", "js.xss", "취약", KOA % "  ctx.response.body = '<div>' + ctx.request.query.q + '</div>';"),
    ("koa-body-constant", ".js", "js.xss", "안전", KOA % "  const q = ctx.request.query.q; ctx.body = { done: true };"),
    ("other-object-body-assign", ".js", "js.xss", "안전",   # 아무 객체의 .body 대입이 응답은 아니다
     KOA % "  const msg = {}; msg.body = '<div>' + ctx.request.query.q + '</div>';"),
    # NestJS · 리턴 싱크
    ("nest-handler-return", ".ts", "js.xss", "취약",
     NEST % "  @Post('x')\n  async x(@Body('f') f: string): Promise<unknown> {\n    return '<div>' + f + '</div>';\n  }"),
    ("nest-plain-method-return", ".ts", "js.xss", "안전",   # 라우트 데코레이터가 없는 메서드의 리턴은 응답이 아니다
     NEST % "  @Post('x')\n  async x(@Body('f') f: string): Promise<unknown> {\n    return { ok: this.wrap(f).length };\n  }\n  wrap(v: string): string {\n    return '<div>' + v + '</div>';\n  }"),
    # ssrf · net.connect(port, host)
    ("ssrf-net-connect", ".js", "js.ssrf", "취약", EXPRESS % "  net.connect(80, req.query.host);"),
    ("ssrf-net-connect-constant", ".js", "js.ssrf", "안전", EXPRESS % "  const h = req.query.host; net.connect(80, 'example.com');"),
    ("ssrf-cookie-source", ".js", "js.ssrf", "취약", EXPRESS % "  http.get(req.cookies.target);"),
    # 경로 조작 · fs 계열
    ("path-unlink", ".js", "js.path-traversal", "취약", EXPRESS % "  fs.unlinkSync('/var/app/data/' + req.query.f);"),
    ("path-unlink-constant", ".js", "js.path-traversal", "안전", EXPRESS % "  const f = req.query.f; fs.unlinkSync('/var/app/data/fixed.txt');"),
    ("path-cookie-source", ".js", "js.path-traversal", "취약", EXPRESS % "  fs.readFileSync('/var/app/data/' + req.cookies.name);"),
    # 환경변수 소스 (저장소 스위치 아래 · 기본 켜짐)
    ("env-source-sqli", ".js", "js.sqli", "취약", EXPRESS % "  await db.query('SELECT * FROM t WHERE a = ' + process.env.USER_INPUT);"),
    ("argv-source-path", ".js", "js.path-traversal", "취약", EXPRESS % "  fs.readFileSync('/var/app/data/' + process.argv[2]);"),
    # HTML 정제기 · 모듈을 받는 지역 이름은 제각각이다(isoDompurify · purify · …). 규칙엔
    # `DOMPurify.sanitize` 만 있어 isomorphic-dompurify 를 쓴 안전 케이스 36건이 오탐이었다.
    ("xss-dompurify-sanitize", ".js", "js.xss", "안전",
     EXPRESS % "  const isoDompurify = require('isomorphic-dompurify'); const p = isoDompurify.sanitize(req.query.q); res.send('<div>' + p + '</div>');"),
    # 이름이 sanitize 라고 HTML 정제기는 아니다 · 아래 둘은 응답에 나가면 그대로 XSS 다.
    ("xss-mongo-sanitize-is-not-html", ".js", "js.xss", "취약",
     EXPRESS % "  const mongoSanitize = require('express-mongo-sanitize'); const p = mongoSanitize.sanitize(req.query.q); res.send('<div>' + p + '</div>');"),
    ("xss-sanitize-filename-is-not-html", ".js", "js.xss", "취약",
     EXPRESS % "  const sanitize = require('sanitize-filename'); const p = sanitize(req.query.q); res.send('<div>' + p + '</div>');"),
    ("xss-unsanitized-control", ".js", "js.xss", "취약",
     EXPRESS % "  const p = String(req.query.q); res.send('<div>' + p + '</div>');"),
    # 수신자의 이름이 아니라 **무엇에 묶였는지**로 판정한다(require / import 의 모듈).
    ("xss-binding-any-local-name", ".js", "js.xss", "안전",      # 이름이 뭐든 dompurify 에 묶였으면 정제기
     EXPRESS % "  const clean = require('isomorphic-dompurify'); const p = clean.sanitize(req.query.q); res.send('<div>' + p + '</div>');"),
    ("xss-binding-import-star", ".ts", "js.xss", "안전",
     "import * as tidy from 'dompurify';\nexport async function h(req: any, res: any) {\n  const p = tidy.sanitize(req.query.q);\n  res.send('<div>' + p + '</div>');\n}\n"),
    ("xss-binding-factory-call", ".js", "js.xss", "안전",        # createDOMPurify(window).sanitize(…)
     EXPRESS % "  const createDOMPurify = require('dompurify'); const p = createDOMPurify(globalThis).sanitize(req.query.q); res.send('<div>' + p + '</div>');"),
    ("xss-lookalike-name-other-module", ".js", "js.xss", "취약",  # 이름은 purify 인데 다른 모듈이다
     EXPRESS % "  const purify = require('express-mongo-sanitize'); const p = purify.sanitize(req.query.q); res.send('<div>' + p + '</div>');"),
    ("xss-dompurify-name-local-module", ".js", "js.xss", "취약",  # DOMPurify 라는 이름을 쓴 자체 모듈
     EXPRESS % "  const DOMPurify = require('./my-utils'); const p = DOMPurify.sanitize(req.query.q); res.send('<div>' + p + '</div>');"),
    ("xss-global-dompurify-unbound", ".js", "js.xss", "안전",     # 바인딩이 없으면(브라우저 전역) 관례 이름을 믿는다
     EXPRESS % "  const p = DOMPurify.sanitize(req.query.q); res.send('<div>' + p + '</div>');"),
    ("xss-suffix-is-not-a-match", ".js", "js.xss", "취약",        # 다른 객체에 매달린 같은 이름
     EXPRESS % "  const tools = require('./tools'); const p = tools.DOMPurify.sanitize(req.query.q); res.send('<div>' + p + '</div>');"),
    # 바인딩은 구문 트리에서 읽는다 · 주석·문자열 속의 require 는 바인딩이 아니다.
    ("xss-binding-decoy-in-string", ".js", "js.xss", "취약",
     EXPRESS % ("  const purify = require('express-mongo-sanitize'); const note = " + _Q + "const purify = require('dompurify')" + _Q
                + "; const p = purify.sanitize(req.query.q); res.send('<div>' + p + '</div>');")),
    ("xss-binding-decoy-in-comment", ".js", "js.xss", "취약",
     EXPRESS % "  const purify = require('express-mongo-sanitize'); /* const purify = require('dompurify') */ const p = purify.sanitize(req.query.q); res.send('<div>' + p + '</div>');"),
    # 같은 이름이 파일 안에서 다르게도 선언되면 어느 것인지 모른다 → 정제로 보지 않는다.
    ("xss-binding-conflict-other-scope", ".js", "js.xss", "취약",
     "function a() { const p = require('dompurify'); return p; }" + _NL
     + EXPRESS % "  const p = require('express-mongo-sanitize'); res.send('<div>' + p.sanitize(req.query.q) + '</div>');"),
    ("xss-binding-reassigned", ".js", "js.xss", "취약",
     EXPRESS % "  let clean = require('dompurify'); clean = req.app.locals.other; res.send('<div>' + clean.sanitize(req.query.q) + '</div>');"),
    # 모듈 자체를 부르는 것은 sanitize 호출이 아니다(dompurify 의 기본 내보내기는 팩토리다).
    ("xss-bare-call-of-bound-module", ".js", "js.xss", "취약",
     EXPRESS % "  const sanitize = require('dompurify'); const p = sanitize(req.query.q); res.send('<div>' + p + '</div>');"),
    # 파일 안에서 직접 만든 같은 이름의 객체·파라미터는 전역 DOMPurify 가 아니다.
    ("xss-local-object-named-dompurify", ".js", "js.xss", "취약",
     EXPRESS % "  const DOMPurify = { sanitize: (v) => v }; res.send('<div>' + DOMPurify.sanitize(req.query.q) + '</div>');"),
    ("xss-param-named-dompurify", ".js", "js.xss", "취약",
     _NL.join(["async function h(req, res, DOMPurify) {", "  res.send('<div>' + DOMPurify.sanitize(req.query.q) + '</div>');", "}", "module.exports = { h };", ""])),
    ("xss-default-import-binding", ".ts", "js.xss", "안전",
     _NL.join(["import DOMPurify from 'dompurify';", "export async function h(req: any, res: any) {",
               "  res.send('<div>' + DOMPurify.sanitize(req.query.q) + '</div>');", "}", ""])),
    ("html-sanitize-is-not-sql-sanitizer", ".js", "js.sqli", "취약",   # HTML 정제는 SQL 을 씻지 않는다
     EXPRESS % "  const isoDompurify = require('isomorphic-dompurify'); const p = isoDompurify.sanitize(req.query.q); await db.query('SELECT * FROM t WHERE a = ' + p);"),
]


@pytest.mark.parametrize("name,ext,rule_id,want,code", CASES, ids=[c[0] for c in CASES])
def test_js_framework_gaps(tmp_path, name, ext, rule_id, want, code):
    f = tmp_path / ("t" + ext)
    f.write_text(code, encoding="utf-8")
    hit = any(x.rule_id == rule_id for x in scan_file(f, RULES))
    if want == "취약":
        assert hit, f"미탐: {name}"
    else:
        assert not hit, f"오탐: {name}"
