More than 40 commits since v0.2.0. C#, Ruby, JavaScript and TypeScript analysis reached usable accuracy, the workbench was rebuilt, and a slowdown that shipped in v0.2.0 is fixed.

### Accuracy

Score = recall minus false-positive rate (the official OWASP Benchmark metric; random guessing scores 0).

| Language | Corpus | v0.2.0 | v0.3.0 |
|---|---|---:|---:|
| C# | C# Vulnerability Test Suite (SARD), 33,024 cases | 0.245 | **0.941** |
| Ruby | BenchProctor rails / sinatra | 0.455 / 0.400 | **0.882** |
| JavaScript | BenchProctor express / koa | 0.489 / 0.442 | **0.815** |
| TypeScript | BenchProctor express_ts / nestjs | 0.473 / 0.420 | **0.775 / 0.751** |

Java (0.826), Python (0.717), Go (0.65), C++ (0.77 to 0.80) and C (0.52) are unchanged.

What moved them, all general analysis work and none of it fitted to test cases:

- **C#**: command-line arguments as a source, `CommandText` assignment and `SQLiteCommand` as sinks, declaration-with-initializer copies, constant conditions (only the branch that runs is taken), forward `goto`, loops that run at least once, validation written as if/else assignment, hand-written character-escape loops, and sanitizers that clean their receiver in place. LDAP DN injection is now its own rule (11 C# rules).
- **Ruby**: implicit returns, scoped receivers, and the route's last expression as the response.
- **JavaScript and TypeScript**: flows inside `try`, guards whose result is stored in a variable, framework response sinks, and sanitizer recognition by module binding instead of by name.

Read the C# number with care. It is a generated corpus, so recognizing one shape moves thousands of cases at once. The caveats are in [bench/README.md](https://github.com/KimJeju/cpguard/blob/main/bench/README.md).

### Performance

v0.2.0 made the data-flow stage far slower on projects with many files, because function summaries were computed for rules of languages the project did not contain. That is fixed: on a 200-file Java sample the scan went from 83.6s to 18.3s with identical findings. The GUI now parses with one worker per core (up to 8) by default.

### Workbench and UI

- The filters fold away behind a single line that shows how many are active, with a reset.
- A step strip above the code lays out the flow from source to sink; click a step to jump.
- The verdict buttons stay pinned at the bottom of the inspector, each with its shortcut. `?` lists every shortcut.
- Click a severity badge to filter by it. Audit progress is always visible.
- **Findings are named by the standard you selected.** With the MOIS guide selected, `java.sqli` reads as "SQL 삽입" on the home page, the project page and the workbench. The rule ID stays visible next to it.
- The home page puts the upload first. The top menu is laid out inline on wide screens.

### Breaking changes

- **PHP support is removed.** It scored 0.369 on its labelled corpus, which is not good enough to ship. PHP is no longer a taint-analysis language. The pattern rules still read every text file, PHP included.
- Rule messages and deliverables no longer use the em dash; a middle dot takes its place. Text stored by earlier scans is converted when it is read.
- `GET /scan/<id>/api/summary` returns `top_rules` entries as `[rule, count, cwe]` (the CWE is new).

### Documentation

Both READMEs were rewritten around one path: what it is, quick start, what it finds, how an assessment goes. The install instructions now match reality (the package is not on PyPI; install from the repository). Screenshots show the current UI.

### Install

Windows installer attached below. From source:

```bash
git clone https://github.com/KimJeju/cpguard.git
cd cpguard
pip install .          # add ".[mcp]" for the MCP server
```

GitHub Action: `uses: KimJeju/cpguard@v0.3.0`.
