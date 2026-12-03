r"""글자 단위 이스케이프 루프 — 손수 쓴 인코더를 정제로 알아보는가.

    StringBuilder sb = new StringBuilder();
    for (int i = 0; i < x.Length; ++i) {
        char c = x[i];
        switch (c) {
            case '\': sb.Append(@"\5c"); break;      // 특수문자는 상수로 치환
            case '*':  sb.Append(@"\2a"); break;
            …
            default:   sb.Append(c); break;            // 나머지만 원문 그대로
        }
    }
    v = sb.ToString();

이름이 없는 진짜 인코더다. 빌더에 붙는 것이 상수 아니면 default 의 원문 글자뿐이고,
case 라벨이 규칙이 선언한 필수 문자(LDAP: \ * ( ) NUL — RFC 4515)를 전부 덮을 때만
그 빌더를 오염이 아닌 것으로 본다. 필수 문자가 하나라도 빠지거나, case 가 원문을 그대로
붙이거나, switch 없이 복사만 하면 정제가 아니다. 무엇이 필수인지는 싱크마다 달라
규칙이 선언한다 — 선언하지 않은 규칙(SQL)에는 같은 코드가 정제가 아니다.
"""
import pytest

from cpguard.scanner import scan_file
from cpguard.taint.spec import load_rules

RULES = load_rules()
_HEAD = ("using System; using System.Text; using System.DirectoryServices; using MySql.Data.MySqlClient;\n"
         "class C { static void Main(string[] args){\nstring x = args[1];\n"
         "StringBuilder sb = new StringBuilder();\n"
         "for (int i = 0; i < x.Length; ++i){ char c = x[i];\n")
_LDAP = ('\n}\nstring v = sb.ToString(); string q = "(&(objectClass=person)(sn=" + v + "))";'
         ' var s = new DirectorySearcher(null, q);\n} }\n')
_SQL = ('\n}\nstring v = sb.ToString(); var cmd = new MySqlCommand();'
        ' cmd.CommandText = "SELECT * FROM t WHERE n=\'" + v + "\'"; cmd.ExecuteReader();\n} }\n')


def _switch(cases: str, default: str = "sb.Append(c);") -> str:
    return "switch (c){ " + cases + " default: " + default + " break; }"


# 역슬래시·따옴표는 chr() 로 조립한다 — 원문에 겹쳐 쓰면 편집 경로에서 접혀
# `case '\'` 가 깨진 C# 이 된다(이 테스트가 처음에 그렇게 공짜로 실패했다).
_BS, _Q, _D = chr(92), chr(39), chr(34)


def _case(label: str, repl: str) -> str:
    return "case " + _Q + label + _Q + ": sb.Append(@" + _D + _BS + repl + _D + "); break; "


_FULL = (_case(_BS + _BS, "5c") + _case("*", "2a") + _case("(", "28") + _case(")", "29")
         + _case(_BS + "u0000", "00"))
_NO_PAREN = _FULL.replace(_case("(", "28"), "")
_RAW_CASE = _FULL.replace(_case("*", "2a"), "case " + _Q + "*" + _Q + ": sb.Append(c); break; ")

CASES = [
    ("full-escaper", "csharp.ldap-injection", "안전", _switch(_FULL), _LDAP),
    ("missing-required-char", "csharp.ldap-injection", "취약", _switch(_NO_PAREN), _LDAP),
    ("case-appends-raw", "csharp.ldap-injection", "취약", _switch(_RAW_CASE), _LDAP),
    ("plain-copy-no-switch", "csharp.ldap-injection", "취약", "sb.Append(c);", _LDAP),
    ("ldap-escaper-is-not-sql-sanitizer", "csharp.sqli", "취약", _switch(_FULL), _SQL),
    # 아래 넷은 "인식이 느슨하면 오염을 잘못 지운다"는 보안 리뷰 지적의 재현이다.
    # 원문이 switch 밖의 중첩 문으로 빌더에 들어간다 — 얕게만 훑으면 못 본다.
    ("raw-append-in-nested-if", "csharp.ldap-injection", "취약",
     "if (i == 0) { sb.Append(c); } " + _switch(_FULL), _LDAP),
    # 루프 안에서 빌더가 오염값으로 다시 만들어진다.
    ("builder-reassigned-in-loop", "csharp.ldap-injection", "취약",
     "sb = new StringBuilder(x); " + _switch(_FULL), _LDAP),
    # 치환값이 그 문자 자신이다 — 상수이긴 하지만 아무것도 탈출시키지 않는다.
    ("identity-replacement", "csharp.ldap-injection", "취약",
     _switch(_FULL.replace(_case("*", "2a"), "case " + _Q + "*" + _Q + ": sb.Append(" + _D + "*" + _D + "); break; ")), _LDAP),
    # 역슬래시를 앞에 붙이는 것은 LDAP 탈출이 아니다(RFC 4515 는 16진 두 자리) — 괄호가 그대로 남는다.
    ("backslash-prefix-is-not-hex-escape", "csharp.ldap-injection", "취약",
     _switch(_FULL.replace(_case("(", "28"), "case " + _Q + "(" + _Q + ": sb.Append(@" + _D + _BS + "(" + _D + "); break; ")), _LDAP),
]


# 필터용 인코더는 필터 싱크에서만 정제다. 같은 값이 DN·경로 싱크(DirectoryEntry)로 가면
# DN 규칙이 그대로 잡아야 한다 — 탈출해야 하는 문자가 다르기 때문이다(RFC 4514 대 4515).
_DN = ('\n}\nstring v = sb.ToString();'
       ' var e = new DirectoryEntry("LDAP://CN=" + v + ",DC=corp");\n} }\n')
CASES += [
    ("filter-escaper-does-not-clean-dn-sink", "csharp.ldap-dn-injection", "취약", _switch(_FULL), _DN),
    ("dn-sink-is-not-a-filter-finding", "csharp.ldap-injection", "안전", _switch(_FULL), _DN),
]


@pytest.mark.parametrize("name,rule_id,want,body,tail", CASES, ids=[c[0] for c in CASES])
def test_charwise_escaper(tmp_path, name, rule_id, want, body, tail):
    f = tmp_path / "t.cs"
    f.write_text(_HEAD + body + tail, encoding="utf-8")
    hit = any(x.rule_id == rule_id for x in scan_file(f, RULES))
    if want == "취약":
        assert hit, f"미탐: {name}"
    else:
        assert not hit, f"오탐: {name}"
