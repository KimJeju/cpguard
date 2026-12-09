"""CST -> IR 정규화.

tree-sitter가 만든 언어별 CST를 ir.py의 언어중립 IR로 변환한다.
이 모듈이 "언어 의존성을 흡수하는 방화벽"이다 — 이 위(CPG·taint)는 JS 문법을 모른다.
나중에 Java를 붙일 때(SP2)도 이 파일에 대응하는 normalize_java.py만 새로 쓰면 되고,
CPG·taint 엔진은 그대로 재사용한다.

--------------------------------------------------------------------------
tree-sitter JavaScript 노드 타입 → IR 매핑
--------------------------------------------------------------------------
  program                          → ir.Module(body=[...])
  function_declaration             → ir.Function
      field 'name' / 'parameters' / 'body'
  arrow_function / function_expression → ir.Function(name=None)
      화살표의 축약 본문 (x => x+1) 은 암묵적 return 으로 펼친다
  statement_block                  → 문 리스트로 평탄화
  expression_statement             → 안의 표현식 하나를 문으로
  lexical_declaration / variable_declaration
      → 안의 variable_declarator 각각 → ir.Assign(operator='declare')
        (선언 하나에 declarator 여러 개일 수 있어 list 반환 → _block에서 평탄화)
  assignment_expression            → ir.Assign(operator=원본 연산자)
  member_expression                → ir.Member(obj=재귀, prop=문자열)
  subscript_expression a[b]        → ir.Member(computed=True, prop="")
  call_expression                  → ir.Call(callee=재귀, args=[재귀...])
  identifier / property_identifier → ir.Ident
  string/number/true/false/null    → ir.Literal
  return_statement                 → ir.Return
  if_statement                     → ir.If      (CFG 구축은 M2에서 사용)
  while/for/do                     → ir.Loop    (동상)
  그 외 모르는 노드                 → ir.Opaque(kind, children)  ← 예외 대신 접는다

원칙: 모르는 문법을 만나도 죽지 않는다. Opaque로 접어서 taint 합집합 전파만 유지.
"""
from __future__ import annotations

from tree_sitter import Node as TSNode, Tree

from .. import ir


# ---------- 위치/텍스트 헬퍼 ----------

def loc_of(node: TSNode, file: str) -> ir.Loc:
    sr, sc = node.start_point
    er, ec = node.end_point
    return ir.Loc(
        file=file,
        start_line=sr + 1, start_col=sc,
        end_line=er + 1, end_col=ec,
        start_byte=node.start_byte, end_byte=node.end_byte,
    )


def text_of(node: TSNode) -> str:
    return node.text.decode("utf-8")


def child_by_field(node: TSNode, field: str) -> TSNode | None:
    return node.child_by_field_name(field)


# ---------- 진입점 ----------

def normalize(tree: Tree, file: str = "<memory>", language: str = "javascript") -> ir.Module:
    """CST -> ir.Module. 언어에 맞는 정규화기로 보낸다.

    분석 코어는 이 함수 위쪽만 보므로, 언어가 늘어도 여기서만 갈래가 생긴다.
    마지막에 상수 전파를 한 번 돌려 컴파일 시점에 죽는 분기를 접는다(오탐 감소).
    """
    from .constfold import fold

    if language == "php":
        from .normalize_php import normalize_php
        return fold(normalize_php(tree, file))
    if language == "python":
        from .normalize_py import normalize_py
        return fold(normalize_py(tree, file))
    if language in ("java", "kotlin", "go", "ruby", "cpp", "c", "swift", "csharp"):
        from .normalize_cfam import normalize_cfam
        return fold(normalize_cfam(tree, file, language))
    root = tree.root_node
    return fold(ir.Module(loc=loc_of(root, file), body=_block(root.named_children, file),
                          bindings=_bindings(root)))


_FUNC_DECLS = frozenset({"function_declaration", "generator_function_declaration", "function_expression",
                         "function", "class_declaration", "abstract_class_declaration", "class"})


def _pattern_names(node: TSNode | None) -> list[str]:
    """선언 패턴 안의 이름들(구조 분해 · 기본값 · 나머지 포함)."""
    out: list[str] = []
    stack = [node] if node is not None else []
    while stack:
        n = stack.pop()
        if n.type in ("identifier", "shorthand_property_identifier_pattern"):
            out.append(text_of(n))
        else:
            stack.extend(n.named_children)
    return out


def _module_of(node: TSNode | None) -> str | None:
    """`require("m")` 호출이면 m."""
    if node is None or node.type != "call_expression":
        return None
    fn, args = child_by_field(node, "function"), child_by_field(node, "arguments")
    if fn is None or text_of(fn) != "require" or args is None or not args.named_children:
        return None
    first = args.named_children[0]
    return text_of(first)[1:-1] if first.type == "string" else None


def _bindings(root: TSNode) -> dict[str, str | None]:
    """이 파일에서 모듈에 묶인 이름들 — **구문 트리에서** 읽는다.

    원문을 정규식으로 훑으면 주석·문자열 속의 `require('dompurify')` 도 바인딩이 되고, 같은
    이름이 두 번 나오면 어느 것인지 가를 수 없다. 여기서는 `const x = require("m")` ·
    `import x from "m"` · `import * as x` · `import { a as x }` · `import x = require("m")` 만
    바인딩으로 보고, 그 이름이 파일 안의 **다른 자리에서도** 선언·대입되면(다른 모듈, 지역 객체,
    파라미터, 재대입) 값을 None 으로 둔다 — 무엇에 묶였는지 모르는 이름은 믿지 않는다.
    선언이 전혀 없는 이름(브라우저 전역 등)은 키 자체가 없다.
    """
    mods: dict[str, set[str]] = {}
    declared: dict[str, int] = {}
    clean: dict[str, int] = {}

    def decl(name: str, module: str | None = None) -> None:
        declared[name] = declared.get(name, 0) + 1
        if module is not None:
            mods.setdefault(name, set()).add(module)
            clean[name] = clean.get(name, 0) + 1

    stack = [root]
    while stack:
        n = stack.pop()
        t = n.type
        if t == "import_statement":
            src = child_by_field(n, "source")
            module = text_of(src)[1:-1] if src is not None else None
            for c in n.named_children:
                if c.type == "import_clause":
                    for k in c.named_children:
                        if k.type == "identifier":
                            decl(text_of(k), module)
                        elif k.type == "namespace_import":
                            for name in _pattern_names(k):
                                decl(name, module)
                        elif k.type == "named_imports":
                            for spec in k.named_children:
                                who = child_by_field(spec, "alias") or child_by_field(spec, "name")
                                if who is not None:
                                    decl(text_of(who), module)
                elif c.type == "import_require_clause":
                    ids = [k for k in c.named_children if k.type == "identifier"]
                    s = child_by_field(c, "source")
                    if ids:
                        decl(text_of(ids[0]), text_of(s)[1:-1] if s is not None else None)
            continue
        if t == "variable_declarator":
            name, value = child_by_field(n, "name"), child_by_field(n, "value")
            module = _module_of(value)
            if name is not None and name.type == "identifier" and module is not None:
                decl(text_of(name), module)
            else:
                for who in _pattern_names(name):
                    decl(who)
        elif t in _FUNC_DECLS:
            name = child_by_field(n, "name")
            if name is not None:
                decl(text_of(name))
        elif t in ("required_parameter", "optional_parameter"):
            for who in _pattern_names(child_by_field(n, "pattern")):
                decl(who)
        elif t == "formal_parameters":
            for c in n.named_children:
                if c.type not in ("required_parameter", "optional_parameter"):
                    for who in _pattern_names(child_by_field(c, "left") if c.type == "assignment_pattern" else c):
                        decl(who)
        elif t == "arrow_function":
            for who in _pattern_names(child_by_field(n, "parameter")):
                decl(who)
        elif t == "catch_clause":
            for who in _pattern_names(child_by_field(n, "parameter")):
                decl(who)
        elif t in ("assignment_expression", "augmented_assignment_expression"):
            left = child_by_field(n, "left")
            if left is not None and left.type == "identifier":
                decl(text_of(left))
        stack.extend(n.named_children)
    return {name: (next(iter(mods[name]))
                   if len(mods.get(name, ())) == 1 and clean.get(name) == count else None)
            for name, count in declared.items()}


def _block(nodes, file: str) -> list[ir.Node]:
    """문 노드들을 IR로 변환해 평탄한 리스트로 만든다.

    _decl 은 `const a=1, b=2;` 처럼 여러 Assign 을 낼 수 있으므로 여기서 평탄화한다.
    """
    out: list[ir.Node] = []
    for n in nodes:
        r = _stmt(n, file)
        if r is None:
            continue
        if isinstance(r, list):
            out.extend(r)
        else:
            out.append(r)
    return out


# ---------- 문(statement) ----------

def _stmt(node: TSNode, file: str):
    """문 레벨 디스패치. ir.Node 또는 list[ir.Node] 반환."""
    t = node.type

    if t == "expression_statement":
        kids = node.named_children
        return _expr(kids[0], file) if kids else None

    if t in ("lexical_declaration", "variable_declaration"):
        return _decl(node, file)

    if t in ("function_declaration", "generator_function_declaration",
             "method_definition"):
        return _function(node, file)

    if t in ("export_statement", "ambient_declaration"):
        # export function f(){} — 감싸는 노드를 접으면 안의 선언이 통째로 사라진다.
        return _block(node.named_children, file)

    if t in ("internal_module", "module"):
        # namespace N { ... } — 이름공간은 흐름 대상이 아니고 안의 선언만 분석한다.
        body = child_by_field(node, "body")
        return _block(body.named_children, file) if body is not None else None

    if t in ("class_declaration", "class", "abstract_class_declaration"):
        # 클래스 선언 자체는 흐름 대상이 아니고 안의 메서드만 분석한다. 접지 않으면
        # 메서드가 통째로 사라져 호출부에서 정의를 찾지 못한다.
        body = child_by_field(node, "body")
        if body is None:
            return None
        stmts = _block(body.named_children, file)
        cls = child_by_field(node, "name")
        if cls is not None:
            # `constructor` 라는 이름으로는 `new Svc(x)` 가 정의를 못 찾는다.
            # 클래스 이름으로 바꿔 달고 생성자 표시를 남긴다.
            for s in stmts:
                if isinstance(s, ir.Function) and s.name == "constructor":
                    s.name, s.is_ctor = text_of(cls), True
        return stmts

    if t == "return_statement":
        return _return(node, file)

    if t == "if_statement":
        return _if(node, file)

    if t in ("while_statement", "for_statement", "for_in_statement", "do_statement"):
        return _loop(node, file)

    if t == "switch_statement":
        return _switch(node, file)

    if t == "statement_block":
        return _block(node.named_children, file)

    if t == "try_statement":
        return _try(node, file)

    # 문인지 표현식인지 애매하면 표현식으로 시도 (최종적으로 Opaque 로 접힘)
    return _expr(node, file)


def _decl(node: TSNode, file: str) -> list[ir.Node]:
    """const/let/var 선언 → ir.Assign(operator='declare') 리스트.

    declarator 의 name 이 구조분해(object_pattern 등)면 target 은 Opaque 가 된다.
    (구조분해 taint 는 후속 과제 — 지금은 죽지 않고 넘어가는 것이 목표)
    """
    out: list[ir.Node] = []
    for d in node.named_children:
        if d.type != "variable_declarator":
            continue
        name_node = child_by_field(d, "name")
        value_node = child_by_field(d, "value")
        if name_node is None:
            continue
        if value_node is not None:
            value = _expr(value_node, file)
        else:
            # 초기화 없는 선언(let x;) — undefined 리터럴로 둔다
            value = ir.Literal(loc=loc_of(d, file), value=None, raw="undefined")
        if name_node.type in ("object_pattern", "array_pattern"):
            # const { x } = req.query — 패턴을 통째로 Opaque 로 두면 x 가 어디에도
            # 묶이지 않아 이후가 통째로 미탐이다. 이름 하나하나를 대입으로 편다.
            out.extend(_destructure(name_node, value, d, file))
            continue
        out.append(ir.Assign(loc=loc_of(d, file), target=_expr(name_node, file),
                             value=value, operator="declare"))
    return out


def _destructure(pat: TSNode, value: ir.Node, d: TSNode, file: str) -> list[ir.Node]:
    """구조분해 패턴 → 이름별 Assign.

    객체 패턴은 키를 알 수 있으므로 `x = 원본.x` 로 슬롯을 특정하고, 배열 패턴과
    rest 는 원소를 특정할 수 없으므로 컨테이너 전체를 잇는다(과대근사).
    """
    out: list[ir.Node] = []

    def bind(name: TSNode, val: ir.Node) -> None:
        out.append(ir.Assign(loc=loc_of(name, file), target=_expr(name, file),
                             value=val, operator="declare"))

    def whole(node: TSNode) -> ir.Node:
        return ir.Member(loc=loc_of(node, file), obj=value, prop="", computed=True)

    for c in pat.named_children:
        t = c.type
        if t == "object_assignment_pattern":       # { x = '기본값' }
            c = child_by_field(c, "left") or c
            t = c.type
        if t in ("shorthand_property_identifier_pattern", "identifier"):
            key = text_of(c)
            bind(c, ir.Member(loc=loc_of(c, file), obj=value, prop=key)
                 if pat.type == "object_pattern" else whole(c))
        elif t == "pair_pattern":                  # { a: b }
            k, v = child_by_field(c, "key"), child_by_field(c, "value")
            if k is not None and v is not None:
                inner = ir.Member(loc=loc_of(c, file), obj=value, prop=text_of(k))
                if v.type in ("object_pattern", "array_pattern"):
                    out.extend(_destructure(v, inner, d, file))
                else:
                    bind(v, inner)
        elif t == "rest_pattern":                  # { ...r } / [ ...r ]
            kids = c.named_children
            if kids:
                bind(kids[0], value)
        elif t in ("object_pattern", "array_pattern"):
            out.extend(_destructure(c, whole(c), d, file))
    return out


def _function(node: TSNode, file: str) -> ir.Function:
    """함수 선언/표현식/화살표 → ir.Function."""
    name_node = child_by_field(node, "name")
    name = text_of(name_node) if name_node is not None else None

    params: list[ir.Param] = []
    params_node = child_by_field(node, "parameters")
    if params_node is not None:
        for p in params_node.named_children:
            params.append(_param(p, file))
    else:
        # 화살표 단일 파라미터: x => ...  (parameters 필드 없이 identifier 하나)
        single = child_by_field(node, "parameter")
        if single is not None:
            params.append(ir.Param(loc=loc_of(single, file), name=text_of(single)))

    body_node = child_by_field(node, "body")
    if body_node is None:
        body: list[ir.Node] = []
    elif body_node.type == "statement_block":
        body = _block(body_node.named_children, file)
        # TS 의 `constructor(private readonly cmd: string) {}` 는 본문이 비어 있어도
        # this.cmd = cmd 를 수행한다. 펴 두지 않으면 필드로 들어간 오염이 사라진다.
        if name == "constructor" and params_node is not None:
            for p in params_node.named_children:
                if p.type in _PARAM_WRAPPERS and any(
                        c.type in ("accessibility_modifier", "override_modifier")
                        or text_of(c) == "readonly" for c in p.children):
                    who = _param(p, file).name
                    body.insert(0, ir.Assign(
                        loc=loc_of(p, file), operator="=",
                        target=ir.Member(loc=loc_of(p, file), prop=who,
                                         obj=ir.Ident(loc=loc_of(p, file), name="this")),
                        value=ir.Ident(loc=loc_of(p, file), name=who)))
    else:
        # 화살표 축약 본문: x => x + 1  →  암묵적 return 으로 펼친다
        body = [ir.Return(loc=loc_of(body_node, file), value=_expr(body_node, file))]

    return ir.Function(loc=loc_of(node, file), name=name, params=params, body=body,
                       decorators=_decorators(node) + _leading_decorators(node))


#: 타입 표기·접근제어자를 감싼 파라미터 노드(TS). 안의 pattern 이 진짜 이름이다.
_PARAM_WRAPPERS = ("required_parameter", "optional_parameter")


def _param(node: TSNode, file: str) -> ir.Param:
    """파라미터 하나 → ir.Param.

    TS 는 `v: string` 이 required_parameter 로 감싸여 온다. 노드 텍스트를 그대로
    이름으로 쓰면 'v: string' 이 되어 인자 전파(요약)가 영영 안 걸린다 — 타입을 쓴
    코드가 통째로 미탐이었다. pattern 필드가 진짜 이름이다.
    """
    name_node = node
    if node.type in _PARAM_WRAPPERS:
        name_node = child_by_field(node, "pattern") or node
    elif node.type == "assignment_pattern":       # (v = 1)
        name_node = child_by_field(node, "left") or node
    elif node.type == "rest_pattern":             # (...rest)
        kids = node.named_children
        name_node = kids[0] if kids else node
    return ir.Param(loc=loc_of(name_node, file), name=text_of(name_node),
                    annotations=_decorators(node))


def _try(node: TSNode, file: str) -> list[ir.Node]:
    """try { A } catch (e) { B } finally { C }  →  [A…, If(예외) { B }, C…]

    접어 두면(Opaque) 안의 대입이 통째로 사라진다 — try 안에서 시작한 오염을 놓치고,
    `try { host = new URL(x).hostname } catch { 거부 }` 뒤의 검증도 host 와 x 의 유래가
    끊겨 듣지 않는다. 본문은 그대로 펼친다. catch 는 돌 수도 안 돌 수도 있는 가지(If)로
    둔다 — 이어 붙이면 `catch { x = '' }` 가 항상 실행되는 것처럼 보여 오염을 지운다.
    # ponytail: catch 는 try 본문이 끝난 상태에서 시작한다고 본다. 본문 중간에서 던져진
    # 경우(앞의 대입만 실행됨)는 구분하지 않는다 — 문제가 되면 본문 전 상태와 합류시킨다.
    """
    out: list[ir.Node] = []
    body = child_by_field(node, "body")
    if body is not None:
        out += _block(body.named_children, file)
    handler = child_by_field(node, "handler")
    if handler is not None:
        hbody = child_by_field(handler, "body")
        param = child_by_field(handler, "parameter")
        test = ir.Opaque(loc=loc_of(param if param is not None else handler, file),
                         kind="catch_clause", children=[])
        out.append(ir.If(loc=loc_of(handler, file), test=test,
                         then=_block(hbody.named_children, file) if hbody is not None else [],
                         orelse=[]))
    fin = child_by_field(node, "finalizer")
    if fin is not None:
        fbody = child_by_field(fin, "body")
        out += _block((fbody if fbody is not None else fin).named_children, file)
    return out


def _decorator_name(dec: TSNode) -> str | None:
    """@Query('n') → 'Query', @a.b() → 'b'."""
    inner = dec.named_children[0] if dec.named_children else None
    if inner is None:
        return None
    if inner.type == "call_expression":
        inner = child_by_field(inner, "function") or inner
    return text_of(inner).rpartition(".")[2]


def _decorators(node: TSNode) -> list[str]:
    """@Query('n') → 'Query'. NestJS 계열은 요청 값을 파라미터로 주입하므로,
    이 표시를 못 보면 컨트롤러 진입점이 통째로 사라진다."""
    return [n for c in node.named_children if c.type == "decorator"
            if (n := _decorator_name(c))]


def _leading_decorators(node: TSNode) -> list[str]:
    """메서드 앞에 붙은 데코레이터. 문법상 메서드의 자식이 아니라 class_body 안의 **앞선 형제**
    로 온다 — 자식만 보면 `@Post('x') handler() {…}` 의 @Post 를 못 본다(파라미터의 @Body 는
    자식이라 보였다). 라우트 데코레이터를 못 보면 핸들러 리턴이 응답이라는 사실도 못 본다."""
    out: list[str] = []
    sib = node.prev_named_sibling
    while sib is not None and sib.type == "decorator":
        if (n := _decorator_name(sib)):
            out.append(n)
        sib = sib.prev_named_sibling
    return out[::-1]


def _return(node: TSNode, file: str) -> ir.Return:
    kids = node.named_children
    value = _expr(kids[0], file) if kids else None
    return ir.Return(loc=loc_of(node, file), value=value)


def _if(node: TSNode, file: str) -> ir.If:
    """조건문 → ir.If. 분기 조건은 taint 전파 대상이 아니지만 CFG(M2)에 필요."""
    test_node = child_by_field(node, "condition")
    test = _expr(test_node, file) if test_node is not None else ir.Opaque(
        loc=loc_of(node, file), kind="missing_condition", children=[]
    )
    cons = child_by_field(node, "consequence")
    alt = child_by_field(node, "alternative")
    return ir.If(
        loc=loc_of(node, file),
        test=test,
        then=_branch(cons, file),
        orelse=_branch(alt, file),
    )


def _loop(node: TSNode, file: str) -> ir.Loop:
    """while/for/do → ir.Loop (조건 유무는 문법마다 다름)."""
    test_node = child_by_field(node, "condition")
    body = _branch(child_by_field(node, "body"), file)
    # for (const x of 오염) — 반복 변수를 대상에 묶지 않으면 본문이 통째로 미탐이다.
    # 원소를 구분하지 않는 과대근사로, 컨테이너를 통째로 오염으로 보는 모델과 같은 기준.
    tgt, src = child_by_field(node, "left"), child_by_field(node, "right")
    if tgt is not None and src is not None:
        body.insert(0, ir.Assign(loc=loc_of(tgt, file), target=_expr(tgt, file),
                                 value=_expr(src, file)))
    test = _expr(test_node, file) if test_node is not None else None
    return ir.Loop(loc=loc_of(node, file), test=test, body=body,
                   at_least_once=(node.type == "do_statement"))


def _switch(node: TSNode, file: str) -> list[ir.Node]:
    """switch → if/else 사슬.

    case 본문을 순서대로 이어 붙이면 서로 배타적인 분기가 순차 실행처럼 보여,
    뒤 분기의 안전한 대입이 앞 분기에서 담긴 오염을 지운다. 조건을 `대상 == 라벨`
    로 만들어 두면 선택자가 상수일 때 constfold 가 죽은 가지도 지운다.
    """
    subj = child_by_field(node, "value")
    body = child_by_field(node, "body")
    groups = [c for c in (body.named_children if body is not None else [])
              if c.type in ("switch_case", "switch_default")]
    if not groups:
        return _branch(body, file)

    default: list[ir.Node] = []
    cases: list[tuple[ir.Node, list[ir.Node]]] = []
    pending: list[TSNode] = []       # 라벨만 있고 본문이 없는 그룹(fall-through)
    for g in groups:
        val = child_by_field(g, "value")
        stmts = _block([c for c in g.named_children
                        if val is None or c.start_byte != val.start_byte], file)
        if not stmts:
            if val is not None:
                pending.append(val)
            continue
        if g.type == "switch_default":
            default = stmts
            pending = []
            continue
        cases.append((_case_test(subj, pending + [val] if val is not None else pending,
                                 node, file), stmts))
        pending = []

    chain: list[ir.Node] = default
    for test, stmts in reversed(cases):
        chain = [ir.If(loc=loc_of(node, file), test=test, then=stmts, orelse=chain)]
    return chain


def _case_test(subj: TSNode | None, vals: list[TSNode], node: TSNode, file: str) -> ir.Node:
    """`대상 == 라벨1 || 대상 == 라벨2 ...`. 대상이 없으면 접을 수 없는 값을 둔다."""
    if subj is None or not vals:
        return ir.Opaque(loc=loc_of(node, file), kind="switch_case_test", children=[])
    out: ir.Node | None = None
    for v in vals:
        cmp_ = ir.Binary(loc=loc_of(v, file), op="==",
                         children=[_expr(subj, file), _expr(v, file)])
        out = cmp_ if out is None else ir.Binary(
            loc=loc_of(v, file), op="||", children=[out, cmp_])
    return out


def _branch(node: TSNode | None, file: str) -> list[ir.Node]:
    """if/loop 의 본문 자리 — 블록이면 펼치고, 단일 문이면 리스트로 감싼다."""
    if node is None:
        return []
    if node.type == "statement_block":
        return _block(node.named_children, file)
    if node.type == "else_clause":
        kids = node.named_children
        return _branch(kids[0], file) if kids else []
    r = _stmt(node, file)
    if r is None:
        return []
    return r if isinstance(r, list) else [r]


# ---------- 표현식 ----------

def _expr(node: TSNode, file: str) -> ir.Node:
    """표현식 레벨 디스패치."""
    t = node.type

    if t in ("this", "super"):
        # Opaque 로 접으면 this.cmd 의 경로가 만들어지지 않아 필드에 담긴 오염을
        # 추적할 수 없다(생성자 → 필드 → 메서드 흐름이 통째로 미탐).
        return ir.Ident(loc=loc_of(node, file), name=text_of(node))

    if t in ("identifier", "property_identifier", "shorthand_property_identifier",
             "shorthand_property_identifier_pattern"):
        return ir.Ident(loc=loc_of(node, file), name=text_of(node))

    if t == "member_expression":
        # a.b : object 는 재귀, property 는 문자열로 흡수
        obj = _expr(child_by_field(node, "object"), file)
        prop_node = child_by_field(node, "property")
        prop = text_of(prop_node) if prop_node is not None else ""
        return ir.Member(loc=loc_of(node, file), obj=obj, prop=prop)

    if t == "subscript_expression":
        # a[expr] : prop 을 특정할 수 없어 computed. 인덱스가 상수면 엔진이 슬롯을
        # 구분할 수 있으므로 버리지 않고 실어 보낸다.
        obj = _expr(child_by_field(node, "object"), file)
        idx = child_by_field(node, "index")
        return ir.Member(loc=loc_of(node, file), obj=obj, prop="", computed=True,
                         index=_expr(idx, file) if idx is not None else None)

    if t == "object":
        # { a: 오염, b: '안전' } — 통째로 Opaque 로 접으면 o.b 를 읽어도 o.a 의 오염이
        # 딸려 나온다. 키를 아는 항목은 pair 대입으로 남겨 슬롯을 구분할 수 있게 한다.
        # 키를 모르는 항목(전개·계산된 키)이 하나라도 있으면 통째로 취급한다.
        pairs: list[ir.Node] = []
        exact = True
        for c in node.named_children:
            key = child_by_field(c, "key") if c.type == "pair" else None
            val = child_by_field(c, "value") if c.type == "pair" else None
            if key is not None and val is not None and key.type != "computed_property_name":
                pairs.append(ir.Assign(loc=loc_of(c, file), operator="pair",
                                       target=ir.Ident(loc=loc_of(key, file),
                                                       name=text_of(key).strip("'\"")),
                                       value=_expr(val, file)))
            elif c.type == "shorthand_property_identifier":
                pairs.append(ir.Assign(loc=loc_of(c, file), operator="pair",
                                       target=_expr(c, file), value=_expr(c, file)))
            else:
                exact = False
                pairs.append(_expr(c, file))
        return ir.Opaque(loc=loc_of(node, file),
                         kind="object_literal" if exact else "object", children=pairs)

    if t == "new_expression":
        # new X(a) — Opaque 로 접으면 `new X().m()` 의 수신자 경로가 사라져 m 의 정의를
        # 찾지 못한다. 다른 언어 정규화기와 같게 Call 로 둔다.
        ctor = child_by_field(node, "constructor")
        arg_list = child_by_field(node, "arguments")
        return ir.Call(
            loc=loc_of(node, file),
            callee=_expr(ctor, file) if ctor is not None else _opaque(node, file),
            args=[_expr(a, file) for a in arg_list.named_children]
            if arg_list is not None else [])

    if t == "call_expression":
        # f(a, b) : function=callee(재귀), arguments 의 named children=args(각각 재귀)
        callee = _expr(child_by_field(node, "function"), file)
        arg_list = child_by_field(node, "arguments")
        args = [_expr(a, file) for a in arg_list.named_children] if arg_list is not None else []
        return ir.Call(loc=loc_of(node, file), callee=callee, args=args)

    if t in ("assignment_expression", "augmented_assignment_expression"):
        left = child_by_field(node, "left")
        right = child_by_field(node, "right")
        op_node = child_by_field(node, "operator")
        return ir.Assign(
            loc=loc_of(node, file),
            target=_expr(left, file),
            value=_expr(right, file),
            operator=text_of(op_node) if op_node is not None else "=",
        )

    if t in ("arrow_function", "function_expression", "generator_function"):
        return _function(node, file)

    if t == "template_string" and any(c.type == "template_substitution"
                                     for c in node.named_children):
        # `x${p}` — 보간이 든 템플릿은 상수가 아니다. 리터럴로 접으면 안에 담긴
        # 오염이 밖으로 나오지 못한다(파이썬 f-string 과 같은 계열의 미탐).
        return _opaque(node, file)

    if t in ("string", "template_string", "number", "true", "false", "null", "undefined", "regex"):
        return ir.Literal(loc=loc_of(node, file), value=None, raw=text_of(node))

    if t == "binary_expression":
        left, right = child_by_field(node, "left"), child_by_field(node, "right")
        op = child_by_field(node, "operator")
        if left is not None and right is not None:
            return ir.Binary(loc=loc_of(node, file),
                             op=text_of(op) if op is not None else "",
                             children=[_expr(left, file), _expr(right, file)])

    if t == "unary_expression":
        arg = child_by_field(node, "argument")
        op = child_by_field(node, "operator")
        if arg is not None:
            return ir.Unary(loc=loc_of(node, file),
                            op=text_of(op) if op is not None else "!",
                            children=[_expr(arg, file)])

    if t == "ternary_expression":
        cond = child_by_field(node, "condition")
        con = child_by_field(node, "consequence")
        alt = child_by_field(node, "alternative")
        if cond is not None and con is not None and alt is not None:
            return ir.Ternary(loc=loc_of(node, file),
                              children=[_expr(cond, file), _expr(con, file),
                                        _expr(alt, file)])

    if t == "parenthesized_expression":
        kids = node.named_children
        return _expr(kids[0], file) if kids else _opaque(node, file)

    # 모르는 노드 → Opaque (자식 표현식들을 담아 taint 합집합 전파만 가능하게)
    return _opaque(node, file)


def _opaque(node: TSNode, file: str) -> ir.Opaque:
    return ir.Opaque(
        loc=loc_of(node, file),
        kind=node.type,
        children=[_expr(c, file) for c in node.named_children],
    )
