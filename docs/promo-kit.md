# CPGuard 홍보 키트

채널별 소개 글 초안입니다. 그대로 복붙하거나 다듬어 쓰면 됩니다. 수치의 정본은
[README](../README.ko.md#정확도)와 [bench/README.md](../bench/README.md)이므로, 올리기 전에 거기와 맞는지 확인하세요.
repo: https://github.com/KimJeju/cpguard

## 한 줄 포지셔닝

> **CPGuard · CPG 기반 taint 분석 + LLM 트리아지를 결합한 오픈소스 SAST.**
> 정규식 패턴이 아니라 코드 속성 그래프로 Source→Sink 흐름을 추적해 오탐을 줄이고,
> Ghidra/Fortify 결의 3분할 감사 작업대에서 조사·판정까지 연결한다. 완전 오프라인 동작.

한 줄 영어:
> An open-source SAST that combines **CPG-based taint analysis with LLM triage** · traces
> real Source→Sink data flow (not regex), triages false positives with Claude/Gemini/GPT,
> and ships a Ghidra-style audit workbench. Runs fully offline.

## 차별점 (talking points)

- **CPG + interprocedural taint** · AST·CFG·def-use·call 그래프로 함수 간 흐름 추적. 패턴 매칭보다 정확.
- **LLM 트리아지** · Claude / Gemini / GPT 로 각 이슈 도달 가능성 재검증 → 오탐 감소.
- **감사 작업대** · 코드 뷰어 위 Source→Sink 흐름 강조 + 인스펙터 + 사람 판정/메모.
- **완전 오프라인** · 파이썬·인터넷·관리자 권한 없이 단일 설치본. 에어갭 환경 OK.
- **대형 코드베이스** · 26,049 파일 / 2.3GB 프로젝트를 ~5분에 4,857건 탐지(실측).
- **정확도(측정치)** · 라벨링 정답지 **7개 언어 4개 코퍼스 96,573건(채점 45,042건)**. C# **0.941** · Ruby **0.882** · 자바 **0.826**(F1 0.921) · JS **0.815** · C++ **0.79** · TS **0.76** · 파이썬 **0.717** · Go **0.66** · C **0.52**. 언어 편차가 크다는 사실을, 그리고 **C·C++ 의 오탐 0 이 작은 코퍼스의 생성 규칙을 맞힌 결과에 가깝다는 것**도 그대로 공개한다. 측정 코드·정답지·제외 기준 전부 공개(`bench/`).
- **CI 연동** · GitHub Action + SARIF → Code Scanning. `fail-on` 게이트.
- **MCP 서버 (신규)** · AI 코딩 에이전트(Claude Code·Cursor)가 CPGuard 를 붙여 스캔·근거·설명을 받고, **SAST 취약점을 동적으로 실증**한다. CPGuard 가 `source→sink` 를 아니까 "무엇을 어디에 넣으면 터지고, 무엇을 관찰하면 실증인지(오라클)"를 탐침으로 내주고, 실제 발사는 에이전트가 자기 web 도구로 한다 · 코어는 소켓을 열지 않는다(오라클 일치이지 IAST 아님). `pip install "cpguard[mcp]"`.
- **언어** · JS/TS · Python · Java · Kotlin · Go · Ruby · C/C++ · Swift · C#.
- 오픈소스(졸업작품에서 출발).

---

## Show HN (Hacker News)

**Title:**
`Show HN: CPGuard – open-source SAST that traces source-to-sink with a code property graph`

대안(MCP·실증 각도, 오늘 후크): `Show HN: CPGuard – SAST over MCP; an AI agent can dynamically validate the findings`
대안(더 짧게): `Show HN: CPGuard – code property graph SAST with LLM triage, runs offline`

**Body:**
```
CPGuard is an open-source static analyzer for finding security bugs in source code.

It parses with tree-sitter into a language-neutral IR, builds a code property graph
(AST + CFG + def-use + call), and runs interprocedural taint analysis using function
summaries, so it follows user input from a source to a dangerous sink across files
rather than matching a regex at one line. Optionally it sends each finding to an LLM
(Claude/Gemini/GPT) to judge reachability, which removes some false positives.

Numbers, so you can calibrate. Measured against labelled ground truth in seven
languages (four corpora, 45,042 scored cases), score = recall minus false-positive rate:
C# 0.941, Ruby 0.882, Java 0.826 (F1 0.921), JavaScript 0.815, C++ 0.79, TypeScript 0.76,
Python 0.717, Go 0.66, C 0.52. The spread is the honest headline,
and so is this caveat: the C/C++ corpora are small and their safe variants use exactly
two guard idioms, so reading those two took false positives to zero in one step. That
is a measure of matching a generator, not of real-world C. Where a score is low it is
usually recall (C recalls 52.0%), not noise. I exclude categories that are
API-misuse checks rather than data flow (weak crypto/hash/RNG, cookie flags, trust
boundary), and I report categories that *are* data-flow problems but that I have no
rule for separately from those, so coverage is not quietly inflated. The harness is
in bench/ if you want to re-run any of it.

New this week: an MCP server, so an AI coding agent (Claude Code, Cursor) can drive it
· scan, pull the source-to-sink evidence, explain a rule, and dynamically validate a
finding. The validation part is the one I tried hardest to keep honest. CPGuard does
not fire HTTP; because it knows the sink, it emits a probe plus an oracle · what to send
and, more importantly, what to observe that proves the sink fired (a time delay for a
command sink, an out-of-band callback for SSRF, a reflected marker for XSS). The agent
fires it with its own tools and hands back what it saw; CPGuard matches that against the
oracle and returns CONFIRMED / LIKELY / NOT_REPRODUCED / FALSE_POSITIVE. It is
oracle-match, not IAST · I don't instrument the running app, so I don't claim to have
observed the real execution path, only that the predicted signal appeared. NOT_REPRODUCED
is kept distinct from FALSE_POSITIVE on purpose.

Findings land in a three-pane audit workbench: issue list, a code viewer that draws
the source-to-sink flow inline, and an inspector where you mark true/false positive
and leave a note. It runs fully offline, single installer, no Python or admin rights;
only the optional LLM triage and the MCP server talk to a network.

Languages: JS/TS, Python, Java, Kotlin, Go, Ruby, C/C++, Swift, C#. Output is
SARIF (GitHub Code Scanning), plus PDF/xlsx reports for the audit paperwork Korean
clients expect. There is a GitHub Action with a severity gate.

It started as my graduation project and I am continuing it in the open. I would most
like feedback on the engine · especially where it produces false positives you would
not tolerate.

https://github.com/KimJeju/cpguard
```

**첫 댓글 (기술 설명 · 게시 직후 직접 달 것):**
```
Some detail on the engine, since that is the part worth criticising.

Each file becomes a language-neutral IR, so a normalizer per language is all a new
language needs; the taint rules are YAML (sources, sinks, sanitizers, propagators) and
are shared across languages where the shape matches. The CPG is deliberately small ·
AST, CFG, def-use, call · not a general-purpose graph database, because the only
queries I run are reachability ones.

Interprocedural analysis is function summaries rather than full IFDS: for each rule I
compute, per function, whether a parameter reaches a sink and whether the return value
is tainted, then propagate at call sites until fixpoint. It over-approximates on
purpose · an unknown callee passes taint through, container writes taint the whole
container · because for a security tool a missed flow costs more than a false one, and
the workbench plus LLM triage is where the noise gets filtered.

Known limits: no path sensitivity (a validated flow still reports), string keys are
tracked only for literal indexes, and reflection/dynamic dispatch is invisible. Those
are the top three sources of false positives in the benchmark run.
```

> HN 팁: 오전(미 동부 기준) 게시, 첫 댓글에 "how it works" 간단히. 과장 금지, 정직하게.

---

## X / Twitter (스레드)

1/ 오픈소스 SAST 를 만들었습니다 · **CPGuard**.
정규식 패턴 대신 **코드 속성 그래프(CPG)** 로 Source→Sink taint 흐름을 추적해 취약점을 찾습니다.
🔗 github.com/KimJeju/cpguard

2/ 핵심은 두 가지:
① CPG + 프로시저간 taint 분석 → 파일을 넘나드는 흐름 추적
② LLM 트리아지(Claude/Gemini/GPT) → 오탐 재검증
패턴 매칭 SAST 의 오탐 지옥을 줄이는 게 목표.

3/ Ghidra/Fortify 결의 **3분할 감사 작업대** · 코드 위에 흐름을 그려주고, 사람이 최종 판정.
완전 오프라인(파이썬·인터넷·관리자 권한 X). CI 는 GitHub Action + SARIF.
[스크린샷 첨부: docs/img/workbench.png]

4/ 실제 26k 파일 / 2.3GB 프로젝트로 검증 · 약 5분에 4,900여 건.
졸업작품에서 시작해 오픈소스로 잇는 중입니다. 피드백 환영 🙏

> 이미지: docs/img/workbench.png (히어로), docs/img/charts.png

---

## GeekNews (news.hada.io) / disquiet · 한국어

**제목:** CPGuard – SAST 취약점을 AI 에이전트가 동적으로 실증하는 오픈소스 (CPG taint + MCP)

**본문:**
```
정규식/패턴 위주 SAST 의 오탐 한계를 넘어보려고 만든 오픈소스 정적 보안 분석 도구입니다.
이번 주에 MCP 서버를 붙여, AI 코딩 에이전트가 CPGuard 를 도구로 불러 "찾은 취약점을
동적으로 실증"까지 하도록 만들었습니다.

- tree-sitter 파싱 → 언어중립 IR → CPG(AST·CFG·def-use·call) → 프로시저간 taint(함수 요약)
  로 사용자 입력(source)이 위험 지점(sink)까지 흐르는지 파일 넘나들며 추적합니다.
- MCP 서버(신규): Claude Code·Cursor 같은 에이전트가 스캔·근거(Source→Sink 경로)·조치
  설명을 받고, SAST 취약점을 동적으로 실증합니다. 핵심은 CPGuard 가 sink 를 아니까
  "무엇을 관찰하면 실증인지(오라클)"를 정확히 지정한다는 점입니다 · 명령 실행은 시간지연,
  SSRF 는 out-of-band 콜백, XSS 는 반사 마커. 실제 요청 발사는 에이전트가 자기 도구로
  하고(코어는 소켓을 안 엽니다), CPGuard 는 관찰결과를 오라클과 대조해
  CONFIRMED/LIKELY/NOT_REPRODUCED/FALSE_POSITIVE 로 판정합니다.
  정직하게 적자면 이건 오라클 일치이지 IAST(런타임 계측)가 아닙니다 · "실제 실행 경로를
  봤다"가 아니라 "예측한 신호가 나타났다"까지입니다. 재현 실패(NOT_REPRODUCED)를
  오탐(FALSE_POSITIVE)과 섞지 않습니다.
- LLM(Claude/Gemini/GPT) 트리아지로 각 이슈의 도달 가능성을 재검증해 오탐을 줄입니다.
- Ghidra/Fortify 결의 3분할 감사 작업대: 코드 뷰어에 Source→Sink 흐름을 강조하고,
  인스펙터에서 사람이 판정·메모합니다. 완전 오프라인(단일 설치본, 에어갭 대응).
- SARIF·GitHub Action 으로 CI 연동. 언어: JS/TS·Python·Java·Kotlin·Go·Ruby·C/C++·Swift·C#.
- 라벨링 정답지 7개 언어 45,042건(채점 기준)으로 측정. C# 0.941 · Ruby 0.882 · 자바 0.826 · JS 0.815 · C++ 0.79 · TS 0.76 · 파이썬 0.717 · Go 0.66 · C 0.52 · 언어 편차도, C·C++ 수치가 작은 코퍼스의 생성 규칙을 맞힌 결과에 가깝다는 한계도 그대로 공개합니다. 측정 스크립트·제외 기준 공개.

졸업작품에서 시작해 오픈소스로 이어가고 있습니다. 엔진·오탐률, 그리고 실증 루프 설계
(오라클 방식)에 대한 피드백 특히 환영합니다.

https://github.com/KimJeju/cpguard
```

---

## Reddit (r/netsec, r/opensource, r/devops)

> r/netsec 는 자기홍보 규칙이 엄격 · "how it works" 중심의 기술 글로. 아래는 r/opensource·r/devops 용.

**Title:** `CPGuard: open-source SAST with CPG taint analysis + LLM triage (offline, SARIF/CI)`

**Body:** (Show HN 본문 재사용 + 스크린샷 링크)

---

## LinkedIn (전문가/보안 대상)

```
정적 보안 분석(SAST) 도구 CPGuard 를 오픈소스로 공개했습니다.

패턴 매칭 위주 도구의 오탐 한계를 넘고자, 코드 속성 그래프(CPG) 기반 프로시저간 taint 분석에
LLM 트리아지를 결합했습니다. Source→Sink 흐름을 코드 위에 시각화하는 감사 작업대,
완전 오프라인 동작, SARIF/GitHub Action CI 연동을 갖췄습니다.

실제 26k 파일 / 2.3GB 규모 프로젝트로 검증했습니다. 보안·DevSecOps 하시는 분들의 피드백을 기다립니다.

#SAST #AppSec #DevSecOps #OpenSource #보안
https://github.com/KimJeju/cpguard
```

---

## 채널 체크리스트

- [ ] GitHub repo: About·topics·소셜 프리뷰 이미지 설정(Settings → Social preview 에 workbench.png)
- [ ] Show HN (Hacker News) · 오전 게시, 첫 댓글에 기술 설명
- [ ] GeekNews(news.hada.io) 제출
- [ ] disquiet.io / 커리어리 포스트
- [ ] X/Twitter 스레드 + 워크벤치 스크린샷
- [ ] LinkedIn 포스트
- [ ] Reddit: r/opensource, r/devops (r/netsec 은 규칙 확인 후)
- [ ] dev.to 런치 블로그(선택) · "How I built a CPG-based SAST"
- [ ] awesome-static-analysis 목록에 PR(선택)
- [ ] OWASP Slack / 로컬 보안 커뮤니티 공유

## 주의

- 과장 금지: "상용 대비 오탐 X%↓" 같은 수치는 **벤치마크(OWASP Benchmark) 공개 후** 사용.
- 아직 초기(졸업작품 출발) 임을 밝히면 오히려 신뢰↑. 피드백 요청형 톤이 반응 좋음.
- 각 커뮤니티 자기홍보 규칙 준수(특히 r/netsec, HN).
