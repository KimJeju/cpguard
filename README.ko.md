<p align="center">
  <img src="assets/icon.png" width="112" alt="CPGuard"/>
</p>
<h1 align="center">CPGuard</h1>

<p align="center">
  <b>소스코드를 올리면 진단 결과 보고서까지 나오는 오픈소스 SAST</b><br/>
  <sub>코드 속성 그래프 기반 taint 분석 · 사람이 판정하는 검토 화면 · 국내 점검 기준 산출물 · 완전 오프라인</sub>
</p>

<p align="center">
  <a href="README.md">English</a> · <b>한국어</b>
</p>

<p align="center">
  <a href="https://github.com/KimJeju/cpguard/actions/workflows/cpguard.yml"><img src="https://github.com/KimJeju/cpguard/actions/workflows/cpguard.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/license-Apache--2.0-blue" alt="Apache-2.0">
  <img src="https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white" alt="Python 3.11+">
  <img src="https://img.shields.io/badge/languages-10-4da3ff" alt="10개 언어">
  <img src="https://img.shields.io/badge/taint%20rules-72-4da3ff" alt="taint 규칙 72개">
  <img src="https://img.shields.io/badge/pattern%20rules-59-4da3ff" alt="패턴 규칙 59개">
</p>

<p align="center">
  <img src="docs/img/workbench.png" width="920" alt="취약점 검토 화면. 가운데 코드 위에 source 에서 sink 까지의 흐름이 단계로 표시되고, 오른쪽에 점검항목과 판정 버튼이 있다."/>
</p>

## CPGuard 는

정적 분석 도구가 탐지 목록을 내놓은 뒤에도 일은 남습니다. 오탐을 가려내고, 발주처가
요구하는 점검표에 맞춰 정리하고, 보고서로 옮겨 적는 일입니다. CPGuard 는 그 전 과정을
한 도구 안에서 끝내도록 만들었습니다.

- **흐름을 따라갑니다.** 패턴이 아니라 코드 속성 그래프(CPG) 위에서 사용자 입력이 위험
  지점까지 실제로 닿는지 추적합니다. 함수와 파일을 건너는 흐름도 봅니다.
- **사람이 판정하고, 그 판정이 보고서가 됩니다.** 검토 화면에서 오탐과 조치대상을 가르고
  의견을 적으면, 그 내용으로 진단 결과 보고서와 분석목록표가 만들어집니다.
- **밖으로 아무것도 보내지 않습니다.** 분석과 산출물 생성은 전부 로컬에서 돕니다. LLM
  트리아지와 오픈소스 취약점 조회는 켰을 때만 외부와 통신합니다.

이름은 **CPG**(Code Property Graph)와 **Guard** 를 합친 것입니다.

## 빠른 시작

Python 3.11 이상이 필요합니다.

```bash
git clone https://github.com/KimJeju/cpguard.git
cd cpguard
pip install .
cpguard scan samples/vulnerable-app
```

동봉한 예제 앱에서 이런 결과가 나옵니다.

```text
[1] ! HIGH  js.command-injection  (CWE-78, A03:2021-Injection)
    사용자 입력이 명령 실행 함수로 흘러 들어갑니다 (명령 주입).
      source       app.js:8                     req.query.host
      propagation  app.js:9                     cmd = "ping -c 1 " + host
      sink         app.js:10                    child_process.exec(cmd)
```

화면에서 보려면 대시보드를 띄웁니다. 브라우저가 열리면 프로젝트 zip 을 올리면 됩니다.

```bash
cpguard serve
```

**Windows 설치본.** 파이썬 없이 쓰려면 [Releases](https://github.com/KimJeju/cpguard/releases)
에서 `CPGuard-Setup-0.3.0.exe` 를 받습니다. 관리자 권한이 필요 없고 인터넷 없이 설치됩니다.

## 무엇을 찾나

탐지는 세 축입니다.

| 축 | 대상 | 규칙 |
|---|---|---:|
| **데이터 흐름(taint)** | 10개 언어의 소스코드 | 72 |
| **패턴** | 모든 텍스트 파일(`.env` · `.yml` · `.properties` · SQL 덤프 포함) | 59 |
| **오픈소스 컴포넌트(SCA)** | 잠금파일의 의존성 목록 | 선택 기능 |

### 데이터 흐름

| 언어 | 확장자 | 규칙 | 정답지 점수 |
|---|---|---:|---:|
| C# | `.cs` | 11 | 0.941 |
| Ruby | `.rb` `.rake` | 8 | 0.882 |
| Java | `.java` | 10 | 0.826 |
| JavaScript | `.js` `.jsx` `.mjs` `.cjs` | 6 | 0.815 |
| TypeScript | `.ts` `.tsx` | JS 와 공유 | 0.751 ~ 0.775 |
| C++ | `.cpp` `.cc` `.cxx` `.hpp` `.hh` `.hxx` | 7 | 0.770 ~ 0.800 |
| Python | `.py` `.pyw` | 6 | 0.717 |
| Go | `.go` | 7 | 0.652 ~ 0.658 |
| C | `.c` `.h` | C++ 와 공유 | 0.520 |
| Kotlin | `.kt` `.kts` | 9 | 정답지 없음 |
| Swift | `.swift` | 8 | 정답지 없음 |

점수는 재현율에서 오탐률을 뺀 값입니다. 읽는 법과 한계는 [정확도](#정확도)에 적었습니다.

찾는 유형은 SQL 주입(CWE-89), 명령 주입(78), 코드 주입(94), XSS(79), 경로 조작(22),
SSRF(918), 오픈 리다이렉트(601), 안전하지 않은 역직렬화(502), LDAP 주입(90), XPath 주입(643),
버퍼 오버플로(120), 포맷 스트링(134), Intent 리다이렉션(926), 라이브러리 주입(114)입니다.

DB 와 파일에서 읽은 값은 기본적으로 사용자 입력으로 봅니다. 2차 주입과 저장형 XSS 가 여기서
나옵니다. `--trust-stored-data` 로 끌 수 있습니다.

### 패턴

하드코딩된 비밀정보와 벤더 API 키(CWE-798), 한국형 개인정보(주민등록번호 등), TLS 검증
비활성(295), 취약한 해시와 암호(327), 예측 가능한 난수(338), 쿠키 보안 속성(1004), 남아 있는
디버그 코드를 찾습니다.

### 오픈소스 컴포넌트

잠금파일을 읽어 [OSV.dev](https://osv.dev) 의 알려진 취약점과 대조합니다. npm, PyPI, Maven,
Go, RubyGems, Packagist, NuGet 을 지원합니다. 패키지 이름과 버전이 밖으로 나가므로 기본은
꺼져 있습니다. 망분리 환경에서는 `cpguard osv-sync` 로 스냅샷을 미리 받아 옮기면 네트워크
없이 조회합니다.

## 진단 흐름

### 1. 올린다

<p align="center">
  <img src="docs/img/dashboard.png" width="820" alt="홈 화면. 위쪽에 zip 업로드 영역이 있고 아래에 위험도 분포와 상위 탐지 항목이 있다."/>
</p>

홈에서 프로젝트 zip 을 끌어다 놓습니다. zip 여러 개를 한 번에 올리거나 프로젝트 zip 들을
담은 zip 하나를 올리면 순서대로 진단합니다. 진행 중에는 단계와 로그가 보이고 언제든 중단할
수 있습니다.

### 2. 검토한다

맨 위 화면이 검토 화면입니다. 왼쪽에서 이슈를 고르면 가운데에 코드와 흐름이, 오른쪽에
규칙과 판정 버튼이 나옵니다.

- **흐름 단계 띠.** source 부터 sink 까지를 번호로 늘어놓고, 누르면 그 줄로 이동합니다.
- **키보드 판정.** `q` `w` `e` `r` 로 취약 확정, 오탐, 조치완료, 보류를 매깁니다. `j` `k` 로
  이슈를 넘기고 `?` 로 단축키 목록을 봅니다.
- **일괄 판정.** 필터로 좁힌 결과나 체크한 이슈를 한 번에 판정합니다.
- **흐름 내용 필터.** 추적 경로 안의 호출과 변수를 조건으로 겁니다. `sanitize` 를 거친 흐름만
  골라 한꺼번에 오탐 처리하는 식으로 씁니다.
- **불확실한 흐름 표시.** 분석 대상에 코드가 없는 함수를 지난 흐름은 따로 표시합니다.
  검토를 어디서 시작할지 알려 줍니다.
- **판정 승계.** 같은 프로젝트를 다시 진단하면 지문이 같은 이슈의 지난 판정과 의견을
  그대로 가져옵니다.
- **AI 분석 패널.** 선택한 이슈의 규칙, 흐름, 주변 코드를 붙여 LLM 에 질문합니다(선택 기능).

<details>
<summary>검토 화면의 나머지 기능</summary>

- 목록, 표, 소스 트리 세 가지 보기와 위험도, 규칙, 파일, 점검항목별 묶기
- 위험도 배지를 눌러 바로 거르기, 감사 진행률 표시
- 커맨드 팔레트(`Ctrl+P`)로 규칙, 파일, CWE 이동
- 판정 이력(무엇에서 무엇으로, 언제)과 감사자 의견
- 스캔 간 신규와 해결 비교
- 프로젝트별 제외 경로, 제외 규칙, 제외 사유 저장
- 다크, 라이트, VS Code, Ghidra 테마와 한국어, 영어 전환

</details>

### 3. 내보낸다

<p align="center">
  <img src="docs/img/reports.png" width="820" alt="리포트 화면. 점검 기준을 고르고 프로젝트를 선택해 합본 보고서를 Word 나 PDF 로 내려받는다."/>
</p>

| 산출물 | 형식 | 용도 |
|---|---|---|
| 진단 결과 보고서 | PDF, Word | 표지, 개정 이력, 진단 항목, 취약점별 상세, 종합 의견, 부록 |
| 합본 진단 결과 보고서 | PDF, Word | 여러 프로젝트를 한 건의 진단으로 묶은 제출용 문서 |
| 조치 가이드 | PDF | 유형별 조치 방안과 안전한 코드 예시 |
| 분석목록표 | xlsx | 국내 발주처가 요구하는 14컬럼 형식과 점검항목 결과 시트 |
| SARIF 2.1.0 | JSON | GitHub Code Scanning 등 도구 연동 |
| CSV | CSV | 직접 가공 |

Word 본은 편집 원본입니다. 발주처 양식에 얹고 현장 의견을 더해 최종본을 만들 수 있습니다.
보고서에 어떤 절을 실을지, 표지 제목과 로고는 양식으로 저장해 두고 내보낼 때 고릅니다.
산출물은 흑백 출력을 전제로 검은 글자와 옅은 회색만 씁니다.

## 점검 기준

진단을 시작할 때 기준을 고릅니다. 여러 개를 함께 고를 수 있습니다.

| ID | 기준 | 항목 |
|---|---|---:|
| `mois` | 행정안전부 소프트웨어 개발보안 가이드 | 49 |
| `mois-design` | 행정안전부 보안설계 기준(설계단계) | 20 |
| `mobile` | 모바일 대응 보안약점 진단 | 26 |
| `efs` | 전자금융감독규정 웹 취약점 | 28 |
| `owasp` | OWASP Top 10 (2021) | 10 |
| `cwe` | CWE | 30 |

- **스캔은 한 번입니다.** 규칙과 기준은 CWE 로 이어져 있어, 기준을 바꾸거나 더해도 다시
  스캔하지 않습니다. 내보낼 때 다른 기준을 고를 수도 있습니다.
- **화면도 그 기준의 말로 부릅니다.** 기준을 고르면 홈, 프로젝트 홈, 검토 화면이 규칙 ID
  대신 점검항목명으로 이슈를 보여 줍니다. `java.sqli` 가 `SQL 삽입` 이 됩니다.
- **하지 않은 점검을 했다고 쓰지 않습니다.** 규칙이 없는 항목은 '양호'가 아니라 '진단 대상
  아님'으로 적습니다. 걸리지 않은 항목은 '양호'로 표에 남아 무엇을 점검했는지의 증빙이 됩니다.
- 고른 기준에 매핑되지 않는 탐지는 숨기지 않고 따로 보고합니다.

## 명령줄

```bash
# 스캔하고 SARIF 와 분석목록표를 저장
cpguard scan ./project --sarif out.sarif --xlsx out.xlsx

# 점검 기준 적용(여러 번 지정 가능)
cpguard scan ./project --standard mois --standard efs --xlsx out.xlsx

# LLM 으로 오탐 재검증(claude | openai | gemini)
cpguard scan ./project --triage --provider gemini

# 오픈소스 컴포넌트 점검
cpguard scan ./project --sca

# 대형 프로젝트는 파싱을 병렬로
cpguard scan ./project -j 4

# 웹 대시보드 / 독립 데스크톱 창
cpguard serve
cpguard app
```

LLM 트리아지는 Claude, ChatGPT, Gemini 를 지원합니다. 키는 설정 화면에서 넣고, 프로바이더
SDK 는 `pip install ".[all-llm]"` 로 설치합니다.

## CI 에 붙이기

푸시와 PR 마다 스캔해 SARIF 를 GitHub Code Scanning 에 올립니다. 등급 게이트로 빌드를
실패시킬 수도 있습니다.

```yaml
# .github/workflows/cpguard.yml
permissions:
  contents: read
  security-events: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - id: cpguard
        uses: KimJeju/cpguard@v0.3.0
        with:
          path: '.'
          fail-on: 'high'      # high 이상이면 실패. none 이면 게이트하지 않음
      - if: always()
        uses: github/codeql-action/upload-sarif@v3
        with: { sarif_file: '${{ steps.cpguard.outputs.sarif }}' }
```

명령줄에서는 `cpguard scan . --sarif out.sarif --fail-on high` 가 같은 일을 합니다. 해당
등급 이상이 있으면 종료코드 1 을 냅니다. 이 저장소의
[워크플로](.github/workflows/cpguard.yml)가 실제로 도는 예시입니다.

## MCP 서버

AI 코딩 에이전트(Claude Code, Cursor 등)가 CPGuard 를 도구로 붙여 씁니다. 스캔 결과와 근거를
받는 데서 그치지 않고, 찾은 취약점이 실제로 동작하는지 확인하는 데까지 갑니다.

CPGuard 는 요청을 직접 보내지 않습니다. sink 를 알고 있으므로 무엇을 넣고 무엇을 관찰하면
되는지를 **탐침과 오라클**로 내줍니다. 발사는 에이전트가 자기 도구로 하고, 관찰 결과를
돌려주면 CPGuard 가 오라클과 대조해 판정합니다.

```text
① scan_file         → critical 1건, py.command-injection
② finding.evidence  → source os.environ.get → … → sink os.system('echo ' + user)
③ probe.get         → payload ";sleep 5 #", oracle time_delay
④ (에이전트가 발사) → 응답 5144ms
⑤ validation.submit → CONFIRMED, 지연 5144ms ≥ 5000ms
```

이것은 오라클 일치이지 계측이 아닙니다. "실행 경로를 봤다"가 아니라 "예측한 신호가
나타났다"까지입니다. 재현되지 않은 것(`NOT_REPRODUCED`)을 오탐(`FALSE_POSITIVE`)과 섞지
않습니다.

```bash
pip install ".[mcp]"
claude mcp add cpguard -s user "<env>/bin/cpguard-mcp"
```

도구는 9개입니다: `scan_file`, `scan_start`, `scan_status`, `finding.list`,
`finding.evidence`, `explain`, `probe.get`, `validation.submit`, `verify`.
설계와 도구 계약은 [docs/mcp-server-design.md](docs/mcp-server-design.md), 실행해 볼 수 있는
데모는 [examples/mcp_demo.py](examples/mcp_demo.py)에 있습니다.

## 정확도

라벨이 붙은 공개 코퍼스 4종으로 잽니다. 채점 대상은 45,042건이고, 점수는 재현율에서 오탐률을
뺀 값입니다(OWASP Benchmark 의 공식 지표이고 무작위 추측이 0 입니다).

| 코퍼스 | 언어 | 채점 대상 | 재현율 | 정밀도 | 점수 |
|---|---|---:|---:|---:|---:|
| C# Vulnerability Test Suite (SARD) | C# | 33,024 | 97.2% | 97.7% | **0.941** |
| BenchProctor | Ruby | 2,400 | 96.0% | 92.5% | **0.882** |
| OWASP Benchmark v1.2 | Java | 1,572 | 95.8% | 88.7% | **0.826** |
| BenchProctor | JavaScript | 2,200 | 90.9% | 90.6% | **0.815** |
| BenchProctor | C++ | 800 | 77.0 ~ 80.0% | 100% | **0.770 ~ 0.800** |
| BenchProctor | TypeScript | 2,200 | 83.1 ~ 86.4% | 90.6 ~ 91.2% | **0.751 ~ 0.775** |
| OWASP Benchmark for Python | Python | 346 | 82.1% | 83.3% | **0.717** |
| BenchProctor | Go | 2,000 | 79.0 ~ 81.4% | 83.9 ~ 85.1% | **0.652 ~ 0.658** |
| BenchProctor | C | 500 | 52.0% | 100% | **0.520** |

이 숫자를 읽을 때 알아야 할 것들입니다.

- **전부 합성 코퍼스입니다.** 실제 애플리케이션 기준 측정은 아직 없습니다.
- **C 와 C++ 의 정밀도 100% 는 그대로 믿을 숫자가 아닙니다.** 표본이 400 ~ 500건으로 작고,
  이 코퍼스의 안전한 변형이 두 가지 관용구로만 만들어져 있습니다. 재현율 52 ~ 80% 쪽이 더
  정직한 신호입니다.
- **C# 의 0.941 도 같은 주의가 필요합니다.** 생성 코퍼스라 형태 하나를 알아보면 수천 건이
  함께 움직입니다. 실제 C# 코드의 다양성을 잰 값이 아닙니다.
- **Kotlin 과 Swift 는 공개된 라벨 코퍼스가 없습니다.** 실제 코드에서 흔한 형태를 최소
  재현으로 만든 관용구 테스트로 대신합니다.
- **패턴 규칙 59개는 정답지가 없습니다.**
- 설정 점검 성격의 유형(약한 난수, 암호, 해시 등)은 흐름 문제가 아니므로 점수에서
  제외했습니다. 흐름 분석 대상인데 규칙이 없는 유형(NoSQL 주입, SSTI, XXE 등)은 그것과 따로
  보고합니다.

Java 는 0.137 에서 시작했습니다. 그 뒤의 상승은 모두 측정이 드러낸 엔진 결함을 고친
결과이고, 테스트케이스에 맞춘 수정은 하지 않았습니다. 단계별 기록, 유형별 표, 재현 방법은
[bench/README.md](bench/README.md)에 있습니다.

## 구조

<p align="center">
  <img src="docs/img/architecture.svg" width="820" alt="분석 파이프라인. tree-sitter 파싱, 언어중립 IR, CPG, 프로시저간 taint, LLM 트리아지 순서다."/>
</p>

```text
tree-sitter → 언어중립 IR → CPG(AST · CFG · def-use · call) → 프로시저간 taint(함수 요약)
                                                                  ↘ LLM 트리아지 → 검토 화면 · 산출물
패턴 축(비밀정보 · 개인정보 · 설정) ───────────────────────────────↗
```

- **건전한 쪽으로 과대근사합니다.** 분기는 양쪽을 합치고, 재귀는 요약 고정점으로 풀고, 모르는
  함수는 오염이 통과한다고 봅니다.
- **0건이 안전인지 못 읽은 것인지 구분합니다.** 파싱 실패, 크기 초과, 구문 오류를 기록하고
  화면과 보고서에 표시합니다.
- **언어 추가는 표 하나입니다.** 정규화기가 각 문법의 노드를 공통 IR 로 옮기므로 CPG 와
  taint 엔진은 그대로 씁니다.

Python 3.11 이상, tree-sitter, Django(서버 렌더링), reportlab, openpyxl, pytest 로 만들었습니다.

## 문서

| 문서 | 내용 |
|---|---|
| [사용 가이드](cpguard/web/guide.md) | 화면별 사용법. 앱 안에서는 `사용 가이드` 메뉴로 엽니다 |
| [bench/README.md](bench/README.md) | 정확도 측정 방법, 유형별 결과, 개선 기록, 한계 |
| [docs/mcp-server-design.md](docs/mcp-server-design.md) | MCP 서버 설계와 도구 계약 |
| [docs/large-scale.md](docs/large-scale.md) | 수십 GB 소스와 수만 건 탐지를 다루는 전략 |
| [docs/](docs/README.md) | 그 밖의 설계 노트 목록 |
| [worklog/](worklog) | 날짜별 작업 기록 |

## 로드맵

v0.3.0 에서 C#(0.245 → 0.941), Ruby(0.4 대 → 0.882), JavaScript 와 TypeScript(0.4 대 → 0.75 ~ 0.82)
분석을 고쳤고, 검토 화면을 개편했고, 점검 기준에 맞춰 이슈 이름을 부르게 했습니다. PHP 는
정답지 점수가 0.369 로 실무 수준에 못 미쳐 지원을 내렸습니다. 전체 내용은
[릴리스 노트](packaging/RELEASE_v0.3.0.md)에 있습니다.

다음 과제:

- 프레임워크를 아는 진입점(Spring, JPA)
- sanitizer 인식 강화
- C 재현율(현재 52%)과 Go 오탐
- 실제 애플리케이션 기준 측정

## 후원

CPGuard 는 한 사람이 오픈소스로 만들고 있습니다. 도움이 됐다면
[Fairy @cp-guard](https://fairy.hada.io/@cp-guard)에서 응원해 주세요.

## 라이선스

[Apache License 2.0](LICENSE). 상업적 이용을 포함해 자유롭게 사용, 수정, 재배포할 수 있고
저작권 고지와 라이선스 전문을 유지하면 됩니다.

동봉 서체 나눔고딕은 (c) NHN Corporation 이며
[SIL Open Font License 1.1](cpguard/report/fonts/OFL.txt)을 따릅니다. 한글 폰트가 없는
서버에서도 한글 보고서가 나오도록 패키지에 넣었습니다.
