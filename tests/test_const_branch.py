"""상수 조건 — 실행되는 가지만 취한다.

    v = x;                                   // 오염
    if ((1 == 1)) { v = "safe"; }            // 항상 실행된다
    sink(v);                                 // v 는 "safe"

constfold 는 죽은 가지를 비우기만 했고, 엔진은 비워진 가지도 가능한 경로로 합류시켜
if 앞에서 이미 오염이던 v 가 되살아났다(SARD C# 의 정제를 상수 조건으로 감싼 변형이
버킷마다 2/3 — 명령 주입·LDAP 각 102건, XPath 204건). 루프 조건은 아예 접지 않았다.
반대쪽도 같이 고정한다: 상수 거짓 조건 안의 정제는 죽은 코드라 오염이 남아야 하고,
조건을 모르는 분기는 지금처럼 양쪽을 합류해야 한다.
"""
import pytest

from cpguard.scanner import scan_file
from cpguard.taint.spec import load_rules

RULES = load_rules()
_HEAD = ("using System; using MySql.Data.MySqlClient;\n"
         "class C { static void Main(string[] args){\n"
         "string x = args[1]; string v = x; int n = args.Length;\n")
_TAIL = ('\nstring q = "SELECT * FROM t WHERE id=\'" + v + "\'";'
         ' var cmd = new MySqlCommand(); cmd.CommandText = q; cmd.ExecuteReader();\n} }\n')
_SAFE = 'v = "safe";'

CASES = [
    ("control-no-branch", "취약", ""),                                   # 양성 대조군
    ("if-true", "안전", "if ((1 == 1)) { " + _SAFE + " }"),
    ("if-true-arith", "안전", "if ((4 + 2 <= 42)) { " + _SAFE + " }"),
    ("if-false-dead-filter", "취약", "if ((1 == 0)) { " + _SAFE + " }"),
    ("if-false-else-runs", "안전", "if ((1 == 0)) { n = 1; } else { " + _SAFE + " }"),
    ("if-true-else-dead", "취약", "if ((1 == 1)) { n = 1; } else { " + _SAFE + " }"),
    ("if-unknown", "취약", "if (n > 3) { " + _SAFE + " }"),
    ("while-true-arith", "안전", "while ((4 + 2 <= 42)) { " + _SAFE + " break; }"),
    ("while-false-dead", "취약", "while ((4 + 2 >= 42)) { " + _SAFE + " break; }"),
    ("while-unknown", "취약", "while (n > 3) { " + _SAFE + " break; }"),
    # 리터럴 인자의 순수 수학 함수도 상수다(SARD 의 조건 절반이 이 형태).
    ("if-math-sqrt-true", "안전", "if ((Math.Sqrt(42) <= 42)) { " + _SAFE + " }"),
    ("if-math-pow-false-dead", "취약", "if ((Math.Pow(4, 2) >= 42)) { " + _SAFE + " }"),
    ("while-math-pow-true", "안전", "while ((Math.Pow(4, 2) <= 42)) { " + _SAFE + " break; }"),
    ("math-with-variable-arg-unknown", "취약", "if ((Math.Sqrt(n) <= 42)) { " + _SAFE + " }"),
    # 증감(k++)은 대입이다. "한 번만 대입된 이름"으로 세어 k 를 0 으로 믿으면 실제로 실행되는
    # 가지(k == 1)를 죽은 코드로 지워 그 안의 오염을 놓친다 — 기존 constfold 의 구멍이었다.
    ("increment-is-an-assignment", "취약",
     _SAFE + " int k = 0; k++; if (k == 1) { v = x; }"),
    ("decrement-is-an-assignment", "취약",
     _SAFE + " int k = 1; --k; if (k == 0) { v = x; }"),
    # 한 번만 대입된 진짜 상수는 지금처럼 접힌다(리터럴 전용 판정과는 별개의 기존 동작).
    ("single-assignment-const-still-folds", "안전",
     "int k = 5; if (k == 5) { n = 1; } else { v = x; } " + _SAFE),
]


@pytest.mark.parametrize("name,want,body", CASES, ids=[c[0] for c in CASES])
def test_const_branch(tmp_path, name, want, body):
    f = tmp_path / "t.cs"
    f.write_text(_HEAD + body + _TAIL, encoding="utf-8")
    hit = any(x.rule_id == "csharp.sqli" for x in scan_file(f, RULES))
    if want == "취약":
        assert hit, f"미탐: {name}"
    else:
        assert not hit, f"오탐: {name}"
