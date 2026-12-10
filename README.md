<p align="center">
  <img src="assets/icon.png" width="112" alt="CPGuard"/>
</p>
<h1 align="center">CPGuard</h1>

<p align="center">
  <b>Open-source SAST that takes you from source code to a finished assessment report</b><br/>
  <sub>Taint analysis on a code property graph · a review workbench where a person decides · compliance-ready deliverables · fully offline</sub>
</p>

<p align="center">
  <b>English</b> · <a href="README.ko.md">한국어</a>
</p>

<p align="center">
  <a href="https://github.com/KimJeju/cpguard/actions/workflows/cpguard.yml"><img src="https://github.com/KimJeju/cpguard/actions/workflows/cpguard.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/license-Apache--2.0-blue" alt="Apache-2.0">
  <img src="https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white" alt="Python 3.11+">
  <img src="https://img.shields.io/badge/languages-10-4da3ff" alt="10 languages">
  <img src="https://img.shields.io/badge/taint%20rules-72-4da3ff" alt="72 taint rules">
  <img src="https://img.shields.io/badge/pattern%20rules-59-4da3ff" alt="59 pattern rules">
</p>

<p align="center">
  <img src="docs/img/workbench.png" width="920" alt="The review workbench. The code in the middle shows the flow from source to sink as numbered steps; the panel on the right shows the checklist item and the verdict buttons."/>
</p>

> The screenshots show the Korean UI. A toggle in the header switches the interface, rule
> messages, and every deliverable to English.

## What CPGuard is

A static analyzer's work is not done when it prints a list of findings. Someone still has to
weed out the false positives, map what is left onto the checklist the client asked for, and
write it all up. CPGuard is built to finish that whole job in one tool.

- **It follows the data.** Instead of matching patterns, it traces whether user input actually
  reaches a dangerous call, on a code property graph (CPG), across functions and files.
- **A person decides, and that decision becomes the report.** You mark findings as confirmed
  or false positive in the workbench and write down why. The assessment report and the
  findings sheet are generated from those verdicts.
- **Nothing leaves the machine.** Analysis and report generation run locally. Only LLM triage
  and the open-source vulnerability lookup talk to the network, and only when you turn them on.

The name is **CPG** (Code Property Graph) plus **Guard**.

## Quick start

You need Python 3.11 or newer.

```bash
git clone https://github.com/KimJeju/cpguard.git
cd cpguard
pip install .
cpguard scan samples/vulnerable-app
```

The bundled sample app produces findings like this one. Rule messages print in Korean on the
command line.

```text
[1] ! HIGH  js.command-injection  (CWE-78, A03:2021-Injection)
      source       app.js:8                     req.query.host
      propagation  app.js:9                     cmd = "ping -c 1 " + host
      sink         app.js:10                    child_process.exec(cmd)
```

To work in the UI, start the dashboard. A browser opens; drop a project zip onto the page.

```bash
cpguard serve
```

**Windows installer.** To run without Python, download `CPGuard-Setup-0.3.0.exe` from
[Releases](https://github.com/KimJeju/cpguard/releases). It needs no administrator rights and
installs without internet access.

## What it finds

Detection has three parts.

| Part | Looks at | Rules |
|---|---|---:|
| **Data flow (taint)** | Source code in 10 languages | 72 |
| **Patterns** | Every text file, including `.env`, `.yml`, `.properties` and SQL dumps | 59 |
| **Open-source components (SCA)** | Dependency lists in lockfiles | opt-in |

### Data flow

| Language | Extensions | Rules | Benchmark score |
|---|---|---:|---:|
| C# | `.cs` | 11 | 0.941 |
| Ruby | `.rb` `.rake` | 8 | 0.882 |
| Java | `.java` | 10 | 0.826 |
| JavaScript | `.js` `.jsx` `.mjs` `.cjs` | 6 | 0.815 |
| TypeScript | `.ts` `.tsx` | shared with JS | 0.751 to 0.775 |
| C++ | `.cpp` `.cc` `.cxx` `.hpp` `.hh` `.hxx` | 7 | 0.770 to 0.800 |
| Python | `.py` `.pyw` | 6 | 0.717 |
| Go | `.go` | 7 | 0.652 to 0.658 |
| C | `.c` `.h` | shared with C++ | 0.520 |
| Kotlin | `.kt` `.kts` | 9 | no labelled corpus |
| Swift | `.swift` | 8 | no labelled corpus |

The score is recall minus false-positive rate. [Accuracy](#accuracy) explains how to read it
and where it falls short.

The rules cover SQL injection (CWE-89), command injection (78), code injection (94), XSS (79),
path traversal (22), SSRF (918), open redirect (601), unsafe deserialization (502), LDAP
injection (90), XPath injection (643), buffer overflow (120), format string (134), intent
redirection (926) and library injection (114).

Values read from a database or a file count as user input by default. That is where
second-order injection and stored XSS come from. Turn it off with `--trust-stored-data`.

### Patterns

Hard-coded secrets and vendor API keys (CWE-798), Korean personal data such as resident
registration numbers, disabled TLS verification (295), weak hashes and ciphers (327),
predictable randomness (338), missing cookie flags (1004) and leftover debug code.

### Open-source components

CPGuard reads lockfiles and checks them against known vulnerabilities on
[OSV.dev](https://osv.dev). It supports npm, PyPI, Maven, Go, RubyGems, Packagist and NuGet.
Package names and versions leave the machine, so this is off by default. For air-gapped sites,
`cpguard osv-sync` downloads a snapshot you can carry in and query without a network.

## How an assessment goes

### 1. Upload

<p align="center">
  <img src="docs/img/dashboard.png" width="820" alt="The home screen. A zip upload area at the top, with severity distribution and the top checklist items below."/>
</p>

Drop a project zip onto the home page. Upload several zips at once, or one zip that contains
project zips, and they are scanned in order. While a scan runs you see its stages and log, and
you can stop it at any time.

### 2. Review

The screenshot at the top is the workbench. Pick a finding on the left; the code and its flow
appear in the middle, the rule and verdict buttons on the right.

- **Flow steps.** The path from source to sink is laid out as numbered steps. Click one to jump
  to that line.
- **Verdicts from the keyboard.** `q` `w` `e` `r` mark a finding confirmed, false positive,
  fixed or on hold. `j` `k` move between findings and `?` lists every shortcut.
- **Bulk verdicts.** Apply one verdict to everything a filter leaves, or to the findings you
  ticked.
- **Filter by flow content.** Filter on the calls and variables inside the traced path, for
  example to pick every flow that passes through `sanitize` and dismiss them together.
- **Uncertain flows are marked.** A flow that passes through a function whose code is not in
  the scan is flagged, which tells you where to start checking.
- **Verdicts carry over.** Rescan the same project and findings with the same fingerprint keep
  their earlier verdict and note.
- **AI panel.** Ask an LLM about the selected finding with its rule, flow and surrounding code
  attached (optional).

<details>
<summary>More in the workbench</summary>

- List, table and source-tree views, grouped by severity, rule, file or checklist item
- Click a severity badge to filter; audit progress is always visible
- Command palette (`Ctrl+P`) to jump to a rule, file or CWE
- Verdict history (from what, to what, when) and auditor notes
- New and resolved findings between scans
- Per-project excluded paths, excluded rules and the reasons for them
- Dark, light, VS Code and Ghidra themes; Korean and English

</details>

### 3. Export

<p align="center">
  <img src="docs/img/reports.png" width="820" alt="The reports screen. Choose the standards, tick the projects, and download a combined report as Word or PDF."/>
</p>

| Deliverable | Format | What it is for |
|---|---|---|
| Assessment report | PDF, Word | Cover, revision history, checklist, per-finding detail, overall opinion, appendices |
| Combined assessment report | PDF, Word | Several projects bound into one submission |
| Remediation guide | PDF | Fixes and safe code examples by vulnerability type |
| Findings sheet | xlsx | The fixed 14-column sheet Korean clients ask for, plus a checklist results sheet |
| SARIF 2.1.0 | JSON | GitHub Code Scanning and other tools |
| CSV | CSV | Your own processing |

The Word file is the editable master: put it on the client's template, add what you saw on
site, and finalize. Which sections a report carries, its cover title and its logo are saved as
a named template and chosen at export time. Deliverables use black text and light grey only,
because reports get printed and photocopied.

## Standards

You pick the standards when you start an assessment. Several can be combined.

| ID | Standard | Items |
|---|---|---:|
| `mois` | MOIS Secure Coding Guide (Korea) | 49 |
| `mois-design` | MOIS Secure Design Criteria (Korea, design phase) | 20 |
| `mobile` | Mobile Secure Coding Checklist (Korea) | 26 |
| `efs` | Electronic Financial Supervision web checklist (Korea) | 28 |
| `owasp` | OWASP Top 10 (2021) | 10 |
| `cwe` | CWE | 30 |

- **You scan once.** Rules and standards are linked through CWE, so changing or adding a
  standard never needs a rescan. You can also choose different standards at export time.
- **The UI speaks the standard's language.** With a standard selected, the home page, the
  project page and the workbench name findings by checklist item instead of rule ID.
- **It never claims a check it did not run.** An item with no rule behind it is reported as
  "not assessed", not as a pass. An item that was checked and came up clean stays in the table
  as a pass, which is the evidence of what was examined.
- Findings that map to none of the selected standards are reported separately, not hidden.

## Command line

```bash
# Scan and save SARIF plus the findings sheet
cpguard scan ./project --sarif out.sarif --xlsx out.xlsx

# Assess against standards (repeatable)
cpguard scan ./project --standard mois --standard efs --xlsx out.xlsx

# Re-verify findings with an LLM (claude | openai | gemini)
cpguard scan ./project --triage --provider gemini

# Check open-source components
cpguard scan ./project --sca

# Parse in parallel on large projects
cpguard scan ./project -j 4

# Web dashboard / standalone desktop window
cpguard serve
cpguard app
```

LLM triage works with Claude, ChatGPT and Gemini. Enter the key on the settings page and
install the provider SDKs with `pip install ".[all-llm]"`.

## CI

Scan on every push and pull request and upload the SARIF to GitHub Code Scanning. A severity
gate can fail the build.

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
          fail-on: 'high'      # fail on high or above; 'none' disables the gate
      - if: always()
        uses: github/codeql-action/upload-sarif@v3
        with: { sarif_file: '${{ steps.cpguard.outputs.sarif }}' }
```

On the command line, `cpguard scan . --sarif out.sarif --fail-on high` does the same and exits
with code 1 when a finding at that severity or above exists. This repository's own
[workflow](.github/workflows/cpguard.yml) is a working example.

## MCP server

AI coding agents (Claude Code, Cursor and others) can use CPGuard as a tool. They get the
findings and the evidence, and they can go one step further and check whether a finding
actually works at runtime.

CPGuard sends no requests itself. Because it knows the sink, it hands out a **probe and an
oracle**: what to send and what to observe. The agent fires the probe with its own tools and
returns what it saw, and CPGuard judges that against the oracle.

```text
① scan_file         → 1 critical, py.command-injection
② finding.evidence  → source os.environ.get → … → sink os.system('echo ' + user)
③ probe.get         → payload ";sleep 5 #", oracle time_delay
④ (the agent fires) → response took 5144ms
⑤ validation.submit → CONFIRMED, delay 5144ms ≥ 5000ms
```

This is oracle matching, not instrumentation. It says the predicted signal appeared, not that
the execution path was observed. A finding that was not reproduced (`NOT_REPRODUCED`) is never
reported as a false positive (`FALSE_POSITIVE`).

```bash
pip install ".[mcp]"
claude mcp add cpguard -s user "<env>/bin/cpguard-mcp"
```

There are nine tools: `scan_file`, `scan_start`, `scan_status`, `finding.list`,
`finding.evidence`, `explain`, `probe.get`, `validation.submit` and `verify`. The design and
tool contracts are in [docs/mcp-server-design.md](docs/mcp-server-design.md) (Korean), and
[examples/mcp_demo.py](examples/mcp_demo.py) is a runnable demo.

## Accuracy

CPGuard is measured on four public labelled corpora, 45,042 scored cases in all. The score is
recall minus false-positive rate, the official OWASP Benchmark metric, where random guessing
scores 0.

| Corpus | Language | Scored | Recall | Precision | Score |
|---|---|---:|---:|---:|---:|
| C# Vulnerability Test Suite (SARD) | C# | 33,024 | 97.2% | 97.7% | **0.941** |
| BenchProctor | Ruby | 2,400 | 96.0% | 92.5% | **0.882** |
| OWASP Benchmark v1.2 | Java | 1,572 | 95.8% | 88.7% | **0.826** |
| BenchProctor | JavaScript | 2,200 | 90.9% | 90.6% | **0.815** |
| BenchProctor | C++ | 800 | 77.0 to 80.0% | 100% | **0.770 to 0.800** |
| BenchProctor | TypeScript | 2,200 | 83.1 to 86.4% | 90.6 to 91.2% | **0.751 to 0.775** |
| OWASP Benchmark for Python | Python | 346 | 82.1% | 83.3% | **0.717** |
| BenchProctor | Go | 2,000 | 79.0 to 81.4% | 83.9 to 85.1% | **0.652 to 0.658** |
| BenchProctor | C | 500 | 52.0% | 100% | **0.520** |

What to keep in mind when reading these numbers:

- **Every corpus is synthetic.** There is no measurement on real applications yet.
- **Do not take the 100% precision on C and C++ at face value.** The samples are small (400 to
  500 cases) and the safe variants in that corpus are built from only two idioms. The 52 to
  80% recall is the more honest signal.
- **The 0.941 on C# needs the same caution.** It is a generated corpus, so recognizing one
  shape moves thousands of cases at once. It does not measure the variety of real C# code.
- **Kotlin and Swift have no public labelled corpus.** Idiom tests, minimal reproductions of
  shapes common in real code, stand in for one.
- **The 59 pattern rules have no ground truth at all.**
- Configuration-style categories (weak randomness, ciphers, hashes and the like) are not flow
  problems and are excluded from the score. Categories that are flow problems but have no rule
  yet (NoSQL injection, SSTI, XXE and others) are reported separately from those.

Java started at 0.137. Every gain since came from fixing an engine defect the measurement
exposed, never from fitting test cases. The step-by-step record, per-category tables and
reproduction steps are in [bench/README.md](bench/README.md) (Korean).

## How it works

<p align="center">
  <img src="docs/img/architecture.svg" width="820" alt="The analysis pipeline: tree-sitter parsing, a language-neutral IR, the CPG, interprocedural taint, then LLM triage."/>
</p>

```text
tree-sitter → language-neutral IR → CPG (AST · CFG · def-use · call) → interprocedural taint (function summaries)
                                                                          ↘ LLM triage → workbench · deliverables
pattern rules (secrets · personal data · configuration) ──────────────────↗
```

- **It over-approximates on the sound side.** Branches are merged, recursion is solved with a
  summary fixpoint, and an unknown function is assumed to pass taint through.
- **It tells "nothing found" apart from "could not read".** Parse failures, oversized files
  and syntax errors are recorded and shown in the UI and the report.
- **Adding a language is one table.** A normalizer maps each grammar's nodes onto the shared
  IR, so the CPG and the taint engine are reused as they are.

Built with Python 3.11+, tree-sitter, Django (server-rendered), reportlab, openpyxl and pytest.

## Documentation

| Document | Contents |
|---|---|
| [User guide](cpguard/web/guide.md) | Screen-by-screen usage (Korean). In the app, open it from the guide menu |
| [bench/README.md](bench/README.md) | How accuracy is measured, per-category results, the improvement record, limits (Korean) |
| [docs/mcp-server-design.md](docs/mcp-server-design.md) | MCP server design and tool contracts (Korean) |
| [docs/large-scale.md](docs/large-scale.md) | Handling tens of gigabytes of source and tens of thousands of findings (Korean) |
| [docs/](docs/README.md) | Index of the other design notes |
| [worklog/](worklog) | Dated work log (Korean) |

## Roadmap

v0.3.0 reworked the analysis for C# (0.245 to 0.941), Ruby (about 0.4 to 0.882) and JavaScript
and TypeScript (about 0.4 to 0.75 to 0.82), rebuilt the workbench, and named findings by the
selected standard. PHP support was dropped because its benchmark score of 0.369 was not good
enough for real use. The full list is in the [release notes](packaging/RELEASE_v0.3.0.md).

Next:

- Framework-aware entry points (Spring, JPA)
- Better sanitizer recognition
- C recall (52% today) and Go false positives
- Measurement on real applications

## Support

CPGuard is built by one person as open source. If it helps you, you can support development at
[Fairy @cp-guard](https://fairy.hada.io/@cp-guard).

## License

[Apache License 2.0](LICENSE). Free to use, modify and redistribute, including commercially,
as long as the copyright notice and the license text are kept.

The bundled typeface NanumGothic is (c) NHN Corporation under the
[SIL Open Font License 1.1](cpguard/report/fonts/OFL.txt). It ships with the package so Korean
reports render on servers that have no Korean font.
