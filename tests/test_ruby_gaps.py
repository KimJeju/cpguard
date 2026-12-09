"""Ruby · 암묵적 리턴 · 범위 지정(`A::B`) 수신자 · 시나트라 라우트의 응답.

BenchProctor rails/sinatra 의 미탐을 소스 형태 × 싱크 줄 머리로 교차 집계해 찾았다.
- 루비는 마지막 식이 곧 리턴값인데 `return` 을 쓴 것만 리턴으로 봤다. `def h(x); x; end` 를
  거치는 흐름이 통째로 끊겼다(루비는 거의 아무도 return 을 쓰지 않는다).
- `ActiveRecord::Base.connection.execute(…)` · 수신자 사슬이 `A::B` 에서 끊겨 호출 경로가
  만들어지지 않았다. 규칙에 execute 가 있는데도 rails 의 sqli 가 0/50 이었다.
- 시나트라는 라우트 블록의 마지막 식이 응답 본문이다. xss 두 카테고리가 0/50 이었다.
"""
import pytest

from cpguard.scanner import scan_file
from cpguard.taint.spec import load_rules

RULES = load_rules()
_NL = chr(10)


def _rb(*lines: str) -> str:
    return _NL.join(lines) + _NL


def _action(*body: str) -> list[str]:
    return ["class TController < ApplicationController", "  def t", *["    " + b for b in body], "  end", "end"]


CMD = "ruby.command-injection"
CASES = [
    # 암묵적 리턴
    ("implicit-return-helper", CMD, "취약",
     _rb("def helper(x)", "  x", "end", *_action('system("ls " + helper(params[:id]))'))),
    ("explicit-return-helper", CMD, "취약",
     _rb("def helper(x)", "  return x", "end", *_action('system("ls " + helper(params[:id]))'))),
    ("implicit-return-constant", CMD, "안전",
     _rb("def helper(x)", '  "fixed"', "end", *_action('system("ls " + helper(params[:id]))'))),
    ("implicit-return-if-else", CMD, "취약",
     _rb("def helper(x)", "  if x.empty?", '    "a"', "  else", "    x", "  end", "end",
         *_action('system("ls " + helper(params[:id]))'))),
    ("implicit-return-lambda", CMD, "취약",
     _rb(*_action("u = params[:id]", "reader = -> { u.to_s }", 'system("ls " + reader.call)'))),
    # 범위 지정 수신자
    ("scope-resolution-sink", "ruby.sqli", "취약",
     _rb(*_action('ActiveRecord::Base.connection.execute("SELECT * FROM u WHERE id = " + params[:id])'))),
    ("scope-resolution-sink-constant", "ruby.sqli", "안전",
     _rb(*_action("x = params[:id]", 'ActiveRecord::Base.connection.execute("SELECT * FROM u")'))),
    # 시나트라 라우트 · 블록의 마지막 식이 응답
    ("sinatra-route-implicit-response", "ruby.xss", "취약",
     _rb("class A < Sinatra::Base", '  get "/x" do', '    "<div>" + params[:q].to_s + "</div>"', "  end", "end")),
    ("sinatra-route-constant-response", "ruby.xss", "안전",
     _rb("class A < Sinatra::Base", '  get "/x" do', "    q = params[:q]", '    "<div>ok</div>"', "  end", "end")),
    ("block-with-receiver-is-not-a-route", "ruby.xss", "안전",     # conn.get(…) do … end 는 응답이 아니다
     _rb(*_action('conn.get("/x") do |req|', "  params[:q].to_s", "end"))),
    # ssrf · 소켓
    ("ssrf-tcpsocket", "ruby.ssrf", "취약", _rb(*_action("TCPSocket.new(params[:host], 80).close"))),
    ("ssrf-tcpsocket-constant", "ruby.ssrf", "안전", _rb(*_action("h = params[:host]", 'TCPSocket.new("example.com", 80).close'))),
    # 다중 대입 · 자리끼리 짝짓는다
    ("multi-assign", CMD, "취약", _rb(*_action("u = params[:id]", "payload, _origin = u, 'http'", 'system("ls " + payload)'))),
    ("multi-assign-other-slot", CMD, "안전", _rb(*_action("u = params[:id]", "_p, origin = u, 'http'", 'system("ls " + origin)'))),
    # 수식어 루프 · data = q.shift until q.empty?
    ("until-modifier", CMD, "취약",
     _rb(*_action("pending = params[:id].split(',')", "data = ''", "data = pending.shift until pending.empty?", 'system("ls " + data)'))),
    ("until-modifier-constant", CMD, "안전",
     _rb(*_action("pending = params[:id].split(',')", "data = ''", "data = 'x' until pending.empty?", 'system("ls " + data)'))),
    # instance_variable_set/get · 심볼이 리터럴이면 그 인스턴스 변수의 대입·읽기다
    ("ivar-set-get", CMD, "취약",
     _rb(*_action("instance_variable_set(:@v, params[:id])", "data = instance_variable_get(:@v)", 'system("ls " + data)'))),
    ("ivar-get-other-name", CMD, "안전",
     _rb(*_action("instance_variable_set(:@v, params[:id])", "data = instance_variable_get(:@w)", 'system("ls " + data)'))),
    # 저장소·외부 응답 소스
    ("store-sequel-dataset", CMD, "취약", _rb(*_action("u = DB[:comments].first&.fetch(:body, '').to_s", 'system("ls " + u)'))),
    ("store-model-finder", CMD, "취약", _rb(*_action("u = User.first&.name.to_s", 'system("ls " + u)'))),
    ("store-constant-list-is-not-a-model", CMD, "안전", _rb("NAMES = ['a', 'b']", *_action("u = NAMES.first", 'system("ls " + u)'))),
    ("store-local-array-first", CMD, "안전", _rb(*_action("names = ['a', 'b']", "u = names.first", 'system("ls " + u)'))),
    ("store-redis", CMD, "취약", _rb(*_action("u = Redis.new.get('k').to_s", 'system("ls " + u)'))),
    ("store-http-response", CMD, "취약", _rb(*_action("u = Net::HTTP.get(URI('http://example.com/'))", 'system("ls " + u)'))),
    # sqli · 바인딩 인자에 들어간 값은 SQL 이 아니다
    ("sqli-bound-parameter", "ruby.sqli", "안전", _rb(*_action('DB.execute("SELECT * FROM u WHERE id = ?", [params[:id]])'))),
    ("sqli-concat-with-binds", "ruby.sqli", "취약", _rb(*_action('DB.execute("SELECT * FROM " + params[:t] + " WHERE id = ?", [1])'))),
    # ssrf · URI.parse 는 요청을 보내지 않는다
    ("ssrf-uri-parse-alone", "ruby.ssrf", "안전", _rb(*_action("host = URI.parse(params[:u]).host", "render json: { ok: 1 }"))),
    ("ssrf-get-parsed-uri", "ruby.ssrf", "취약", _rb(*_action("Net::HTTP.get(URI.parse(params[:u]))"))),
    # xss · sanitize gem
    ("xss-sanitize-gem", "ruby.xss", "안전",
     _rb("class A < Sinatra::Base", '  get "/x" do', "    clean = Sanitize.fragment(params[:q].to_s, Sanitize::Config::BASIC)", '    "<div>" + clean + "</div>"', "  end", "end")),
    # ssrf · 요청을 보내는 것은 URI 객체의 open/read 다. 주소는 수신자 쪽 호출의 인자에 있다.
    ("ssrf-uri-parse-open", "ruby.ssrf", "취약", _rb(*_action("URI.parse(params[:u]).open"))),
    ("ssrf-uri-call-read", "ruby.ssrf", "취약", _rb(*_action("body = URI(params[:u]).read", "render plain: 'ok'"))),
    ("ssrf-uri-fixed-open", "ruby.ssrf", "안전", _rb(*_action("q = params[:u]", 'URI.parse("https://example.com/").open'))),
    # sqli · 해시 조건은 값이 바인딩된다. 레일즈에서 가장 흔한 안전한 형태다.
    ("sqli-where-hash", "ruby.sqli", "안전", _rb(*_action("User.where(name: params[:n])"))),
    ("sqli-where-hash-literal", "ruby.sqli", "안전", _rb(*_action("User.where({ name: params[:n] })"))),
    ("sqli-where-interpolation", "ruby.sqli", "취약", _rb(*_action('User.where("name = #{params[:n]}")'))),
    ("sqli-where-raw-params", "ruby.sqli", "취약", _rb(*_action("User.where(params[:cond])"))),
]


@pytest.mark.parametrize("name,rule_id,want,code", CASES, ids=[c[0] for c in CASES])
def test_ruby_gaps(tmp_path, name, rule_id, want, code):
    f = tmp_path / "t.rb"
    f.write_text(code, encoding="utf-8")
    hit = any(x.rule_id == rule_id for x in scan_file(f, RULES))
    if want == "취약":
        assert hit, f"미탐: {name}"
    else:
        assert not hit, f"오탐: {name}"
