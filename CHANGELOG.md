# Changelog

All notable changes to LogLens AI are documented here.
This project adheres to [Semantic Versioning](https://semver.org).

## [1.0.0] - 2026-12-29

### Bug Fixes
- Fixed custom resource not found (159bb96)
- Add the missing script of the review page (b6c1e99)
- Search without a word, and context in loglens errors (763a534)
- Remove the packages with known vulnerabilities from the tools (4114b84)
- Brew install gives a command that starts; one script for Homebrew, Scoop and winget (7d3bab7)
- LogLens on Windows (bf9e44e)
- Describe every target so make help lists them; add lint and fmt rules (d6244b6)
- Show tail -F rotation notices as file events, not log lines (8191759)
- Handle input with no word tokens; report the real slice error instead of guessing OOM (a4821b3)
- Report the last line before a quiet period without waiting for the next line (cef936b)
- Print the summary on SIGTERM; stop the watched command's whole process group (dd5892a)
- Escape log text in Rich output; clip long messages in watch (de309a0)
- Read command output in chunks; cap lines at 1 MiB instead of hanging (5deaf8f)
- Reject invalid enum and time option values with a usage error (3675ec1)
- Bundled model only on BGL/HPC logs; INFO filter keeps rate/param/session findings (56cd8c2)
- Judge bursts per minute against each message's own history (7a7d3de)
- Stage 1 P0 — worker-independent results, 3.6x faster exact mode, GitHub Action injection, parameter-detector false positives (18cec68)
- Resolve partially-done issues (fixes #5, fixes #11, fixes #16, fixes #17, fixes #18, fixes #19, fixes #20) (024b12b)
- Resolve parallel scan type mismatch (e872753)
- Gh templates, release-attach-on-dispatch, install.ps1 lint, RELEASING, env-caps, model-mismatch warning (5963593)
- Make explain a standalone boolean flag (8a3f627)
- Clarify positional source support in analyze (8a7b505)
- Terminate Windows process trees (f10bec4)
- Add native Windows support for watch (37c0a7f)
- Add python -m loglens entry point (e7884a5)
- Windows installer falls back to PyPI; correct PyPI name to loglensai (cf42f7b)
- Windows installer falls back to PyPI; correct PyPI name to loglensai (064edc4)

### CI/Build
- Publish the Docker image to GitHub Packages too (55a6244)
- Installers without the neural model, 44 MB instead of 1.2 GB (da44e6f)
- Publish to PyPI without a stored password (f3434ed)
- Verify Windows process tree cleanup (6656742)
- Trigger workflow on feature branch (a3d01da)
- Strip 'v' from package version; Intel macOS non-blocking (5bc5f6d)
- Strip 'v' from package version; Intel macOS non-blocking (553ae60)
- Strip 'v' from package version; Intel macOS non-blocking (78e0916)

### Chores
- The owner may push to main; everybody else needs his approval (d8be0f2)
- The good Dependabot updates in one go; config reports typing mistakes (f32e70e)
- Update pytest requirement from >=8.0.0 to >=9.2.0 (7e9a6c1)
- Update aiofiles requirement from >=23.0.0 to >=25.1.0 (25d98d3)
- Update platformdirs requirement from >=4.0.0 to >=4.12.4 (ab181ae)
- Bump vscode-languageclient in /editors/vscode (75dca41)
- Update import-linter requirement from >=2.0 to >=2.15 (32c7ce7)
- Update scikit-learn requirement (dcde622)
- Bump the actions group with 14 updates (89fc3f9)
- Clean up Windows watch PR (63ef985)

### Documentation
- Label throughput by mode, add measured worker matrix; fix make test on paths with spaces (34f3516)
- Drop stale 0.8339 threshold from reproduce steps; turbo re-measured 0.946 (55349ab)
- Add issue forms and a PR template (5d66ca0)

### Features
- A public review page, and reviews without a GitHub account (d7eaa5c)
- Live detection that is right more often, with trained models and version comparison (e83a9ac)
- Ready for companies: agent, log store, trained models, source-available license (b46073e)
- Version 1 (30bc6d0)

### Other
- Removed traffic badge (41f37bd)
- Fixed windows checks (e9dbc78)
- Added repo visitors in readme.md (9935da0)
- Updated documentation (8993d81)
- Worked on bgl data pull integrity (08158bb)
- Merge pull request #57 from LoglensAI/engine

added security checks and increasedperformance (05ebceb)
- Fixed consistency and type issues (4c83bf6)
- Added codwQL security fix (4b4e7cd)
- Windows test cases pass fix (c06420c)
- Added security checks and increasedperformance (d3a05bd)
- Merge pull request #56 from LoglensAI/engine

Find outages that no line calls an error, and stay up when the disk i… (759f320)
- License hardening (bfc0706)
- Bug fixes (70ffad3)
- Find outages that no line calls an error, and stay up when the disk is full (e71582c)
- Merge pull request #55 from LoglensAI/engine

Engine (0cef7e6)
- Take broken input without an internal error, and let an Intel Mac stand in (8d0802a)
- Find file names in log lines without a pattern that CodeQL doubts (d88a84f)
- Do not hang up on a gRPC sender that still speaks & Tests on macOS no longer depend on one kind of Mac & A second server as a backup, and every line is looked at under load (9fe66fa)
- OpenTelemetry over gRPC, one alert for one crash, faster under load (49547ea)
- Fix what the first full run on Windows and macOS found (c672810)
- Run Windows and macOS tests in pull requests (8eab56c)
- Find more on 49 log formats, hold more load, move the VS Code extension and the Grafana app out (15f0ec5)
- Grafana app, alert rules, file and line of errors, stronger detection (807e869)
- Improve detection engine added auto training (dff9257)
- Tested in a real Kubernetes, one-key teaching, training that proves its effect (adb82d2)
- Merge pull request #54 from LoglensAI/engine

Stronger detection, reads JSON logs properly, learns without labels, … (321e17b)
- Stronger detection, reads JSON logs properly, learns without labels, several times faster (c7c2840)
- Merge pull request #53 from LoglensAI/stable

Stable (3b0b28f)
- Applied codeql fixes (d6f0829)
- Extension test: wait until the simulated page has loaded (120c3eb)
- VS Code: a demo without any setup, and a side bar with nothing in the way (0dd8a03)
- VS Code: one window for all tools, Premium on every page; package fixes (37298d9)
- Replay debugger, live app, load checks, and fixes from a full check (63a4b0c)
- Added issue template and fezture request forms (db44d81)
- Merge pull request #50 from LoglensAI/fix-alerts

fix: remove the packages with known vulnerabilities from the tools (9d4d2dc)
- Merge pull request #49 from LoglensAI/updates

chore: the good Dependabot updates in one go; config reports typing mistakes (6b492c0)
- Merge pull request #48 from LoglensAI/trusted-publishing

ci: publish to PyPI without a stored password (0b6bc08)
- Merge pull request #47 from LoglensAI/feature/run-blame

Adde rules to protect loglensai (21a77cd)
- Added repo protection (33c5528)
- Added name product scanning pipeline (6d09654)
- Adde rules to protect loglensai (e15c403)
- Merge pull request #38 from LoglensAI/feature/run-blame

Feature/run blame (fd70b80)
- Fixed codeql error (39ba252)
- Merge branch 'main' into feature/run-blame (2172334)
- Merge pull request #30 from LoglensAI/dependabot/pip/pytest-gte-9.2.0

chore(deps-dev): update pytest requirement from >=8.0.0 to >=9.2.0 (b992d6f)
- Merge pull request #31 from LoglensAI/dependabot/pip/aiofiles-gte-25.1.0

chore(deps): update aiofiles requirement from >=23.0.0 to >=25.1.0 (a39e3ab)
- Merge pull request #33 from LoglensAI/dependabot/pip/platformdirs-gte-4.12.4

chore(deps): update platformdirs requirement from >=4.0.0 to >=4.12.4 (cd79092)
- Merge pull request #34 from LoglensAI/dependabot/npm_and_yarn/editors/vscode/vscode-languageclient-12.0.0

chore(deps): bump vscode-languageclient from 9.0.1 to 12.0.0 in /editors/vscode (8ef84be)
- Merge pull request #35 from LoglensAI/dependabot/pip/import-linter-gte-2.15

chore(deps-dev): update import-linter requirement from >=2.0 to >=2.15 (97411d5)
- Merge pull request #36 from LoglensAI/dependabot/pip/scikit-learn-gte-1.7.2-and-lt-2.0

chore(deps): update scikit-learn requirement from <2.0,>=1.4 to >=1.7.2,<2.0 (4b4bb10)
- Merge pull request #37 from LoglensAI/dependabot/github_actions/actions-41d13684bc

chore(deps): bump the actions group with 14 updates (bf8b086)
- Merge pull request #29 from LoglensAI/feature/run-blame

Feature/run blame (22d062e)
- Updated documentation (1b8e085)
- Fixed the ci run issue (244d273)
- Added mcp integration and seam (383db3c)
- Added blame verict run command (dacfec5)
- Added loglens bugs patch (8da6c5c)
- Remove whitespace-only line left after docstring cleanup (9bfbc11)
- Added bug fixes and increased test coverage acorss services (5cdf013)
- Fixed testcli (1aee2ec)
- Merge pull request #27 from sayandebnath-creator/fix/explain-boolean-flag

fix: make explain a standalone boolean flag (c5a71bd)
- Merge branch 'main' into fix/explain-boolean-flag (2b1fbb0)
- Merge pull request #25 from qiaobochi040726-source/20261106-explain-flag

Make analyze --explain a boolean flag, add --explain-top (3e06d0f)
- Make analyze --explain a boolean flag, add --explain-top (97b79af)
- Merge pull request #26 from sayandebnath-creator/fix/analyze-positional-source

fix: clarify positional source support in analyze (1feb156)
- Merge pull request #22 from sayandebnath-creator/fix/native-windows-watch

fix: add native Windows support for watch (c8847cb)
- Format ingestion, transport and SDK tests (27b112b)
- Merge pull request #23 from Rustaman1280/fix/python-module-entrypoint

Fix `python -m loglens` entry point (25c46e9)
- Merge pull request #24 from qiaobochi040726-source/20261105-analyze-positional-path

analyze: accept the log path positionally (683964a)
- Accept the log path positionally (b917e8c)
- Ruff --fix + format (fix consistency gate) (8517a83)
- Ruff format transport.py (d2f1889)
- Fixed the GROQ key issue (6121e88)

### Testing
- Work in a folder with a space in its name (a20e3e5)

## [0.13.1] - 2026-10-09

### Other
- Release prep v0.13.1: engine/daemon/error fixes + WiX v5 pin + PyPI tag fix (1399bd2)
- Ruff check --fix + ruff format (f7f388a)
- Ruff --fix (trailing newlines, blank-line whitespace) (2513ead)
- Added autoscaling on supervised head (28d2d7a)
- Fixed the deamon mode (b7e310e)

## [0.13.0] - 2026-10-04

### Bug Fixes
- Fixed minor bugs add extended github ci gate features (6cbf098)
- Restore trailing newlines (transfer artifact) + lower BGL CI gate to realistic 0.38 (90e5e0b)

### Chores
- Remove stale report.json (now git-ignored) (0a00eb3)

### Features
- Self-tuning load distribution with CPU headroom (3b14dec)
- Incident grouping (D13) + origin/blame classifier (9db91ad)
- Finish loglens.v1 additions scores{N,B,P,R,C,S}, incident_id, flags (D12) (e60f272)
- Auto-diagnose trace-kind + blocking impact, non-tech cards (D11d) (927c943)
- Routineness R badge (D11) + recency display +  command (d0e5ded)

### Other
- Close P1.7 (synthetic micro-F1 gate) + sync backlogs to reality (8d13843)
- Interactive log-management explorer over saved results (a7cc911)
- Auto-distribute large files into anomaly families (02b4741)
- Opt-in --parallel — full detector on byte-range slices across cores (ae42568)
- Fixed broken sttest case (07de8fc)
- Added timer for requestes (da1b643)
- Added distributed parsing in other models (22b0751)
- Parallel multi-source analysis across cores (Phase 2) (7f34272)
- Guarded+cached masker, level cache, __slots__ (Phase 1a) (3f2dc97)
- Ephemeral bench-routineness --download (no disk footprint) (ba2ea75)
- Self-learning baseline: analyze remembers each source's normal and improves every run (zero training); daemon test uses --no-learn for cold equivalence (71bbae5)
- Add window-level + template-level metrics (--window) and supervised-head benchmarking (--supervised); BGL window F1 0.75, supervised 0.97 (3f8457d)
- Updated CI gate (457ef58)
- Precision pass: tighten rate + parameter detectors BGL F1 0.266 → 0.395, recall 1.0, synthetic 1.0 (05b2df2)
- LogHub adapter (bench-fetch) for BGL/HDFS real-data benchmarking; first BGL result F1 0.266 (95dfc53)
- Parameteranomaly detector (robust median/MAD per template slot) — catches value outliers, param_anomaly F1 0.0 → 1.0 (0a071fe)
- Session-sequence detector (Markov) flags broken event order, fixes HDFS gap (F1 0.05 → 1.0) (004dc3c)
- Added test folder in gitingor (8c974cf)
- Determinism — add --seed, make turbo ordered + total sort order so tied families never reshuffle (4ca9717)
- Format auto-detect + parser packs (generic/logfmt/k8s CRI) with file-level sniff to recover service (972877a)
- Rich loglens.v1 JSON — template_id, line_numbers[], first/last_seen, sample_lines, placeholders (568a873)
- Add loglens version --json with commit+build provenance; bake build info in CI (2966610)
- Updated documentation (a99e09a)
- Release 0.12.1; auto-derive build version from _version.py (aadccad)
- Release 0.12.1; auto-derive build version from _version.py (58eae9d)
- Release 0.12.1: correct version + full command descriptions (2b785e6)
- Bump to 0.12.0; ensure all command descriptions present (122e2e6)
- Point Cloudsmith publishing at loglensai/loglensai-363o (527f758)
- Allow Cloudsmith publish on manual dispatch (test without a release) (10143a1)
- Host apt/yum repo on Cloudsmith (handles large debs); drop reprepro/gh-pages (f6f5886)

### Testing
- Ship rate_burst + hdfs_sessions fixtures (testlogs/ is gitignored) (960bb00)

## [0.12.0] - 2026-09-25

### Other
- Drop Intel Mac from build matrix; Intel users install via pip (b63433b)
- Drop Intel Mac from build matrix; Intel users install via pip (4fccd2a)
- Upload binaries as artifacts on manual runs; gate release/apt/tap jobs to release events (e6e6e50)
- Fix installer build: absolute bundled-model path + CPU-only model download (5ce9d05)
- Fix release-binaries workflow: gate tap step on env, not secrets (264d215)
- Add daemon mode + cross-platform installers; bundle neural, fix help & warnings (6555599)

## [0.11.0] - 2026-09-23

### Bug Fixes
- Fixed issue #3 (1db23af)

### Chores
- Bump version to 0.10.0 (fc6abb6)

### Other
- Add GitHub Action (analyze-action) + BrokenPipe fix (b204229)
- Autofix trailing whitespace and newline (4315b95)
- Unified scoring: correct scoring.py + normalized formatting (47262c5)
- Unified scoring: correct scoring.py + normalized formatting (1346428)
- Fix trailing-whitespace/newline lint from file transfer (78c5880)
- Unify scoring across live/classic/turbo; de-saturated hard-flag; explainable output + progress (539c4f0)
- Updated ReadMe.md (db7844f)

## [0.9.0] - 2026-09-22

### Bug Fixes
- Platform-agnostic — UTF-8/CRLF handling, Windows resource guard, spawn fallback (b02a1f3)

### Chores
- Updated the readme. (4852f22)

### Documentation
- Tracking badges + reproducible benchmark links (15e0b1b)

### Other
- Added new logo image (8672fc8)
- Phase 7: enforce layer boundaries in CI (import-linter); move entry points to interface (2d75603)
- Phase 6: reorganize modules into layer packages (domain/detection/application/infrastructure/interface) (0fea529)
- Fix CI mypy: skip numpy 2.x PEP695 stubs; type LiveProgress.task_id (2ad3ab0)
- Phase 5: clear mypy to zero, enforce ruff/mypy + coverage gates in CI (b51e80f)
- Phase 4: LLM redaction, webhook SSRF guard, secret + thread-safety hardening (47e5afb)
- Phase 3: fix live api inversion, extract reporting service, alerter port (08f31ba)
- Added cloud.py (fa5c50a)
- Phase 2: SRP decomposition split detector.detect, extract cloud-JSON, typed LogEntry, dedup CLI (39881d3)
- Normalize trailing newlines + import order (e846906)
- Phase 1: single severity source of truth, one masker, drop dead code, tidy scripts (e4822fa)
- Removed the data folder (9244d4b)
- Phase 0: fix silent render bug, remove dead deps, add observability + tooling (6a496f1)
- Add file-type guard + LLM provider abstraction (Closes #2) (dc50f9d)
- Merge pull request #1 from Dibya12345/main

chore: Updated the readme. (90773c0)
- Added Ci gate check (933dda9)

## [0.8.1] - 2026-09-14

### Bug Fixes
- Correct scikit-learn version specifier (was invalid TOML) (9db0199)
- Pin sklearn, silence unpickle warning; split manual PyPI publish (4b95183)

### CI/Build
- Split PyPI publish into a manual, tag-selectable workflow (6663d9c)

## [0.8.0] - 2026-09-14

### Features
- Bundle default model with auto-load; compress models; cache features (d3431e7)
- Bundle default model with auto-load; compress models; cache features (502d5c4)
- Bundle default model with auto-load; compress models; cache features (4411d45)

### Other
- Merge branch 'main' of github.com:ParasRajput810/LogLens-AI (47f1ce6)

## [0.4.2] - 2026-09-13

### Other
- Merge branch 'main' of github.com:ParasRajput810/LogLens-AI (afdf74c)

### Performance
- Chunk embeddings; add bundled bgl model (6e829c3)

## [0.4.0] - 2026-09-12

### Features
- Add supervised train/analyze --model; fix stdin ingestion (f9fb1bc)

## [0.3.4] - 2026-09-07

### Chores
- Sync version to 0.3.3 to match latest tag (8b0725b)

### Documentation
- Add changelog and fix backfill range logic (295f19a)

### Other
- Updated documentation (82c4fe4)
- Added automated release pipeline and changelogs (40a80bb)
- Added the CI pipeline and benchmarking in the CI pipeline (56e83f7)
- Added docker configuration (292b354)

## [0.3.3] - 2026-07-12

### Other
- Updated ReadMe.md (b6d961b)

## [0.3.2] - 2026-07-12

### Other
- Updated dockerfile (3b871e5)
- Updated docker.md (74c1fae)

## [0.3.1] - 2026-07-12

### Bug Fixes
- Fixed assertion in test_cli.py (eb36064)

### CI/Build
- Bump to 0.3.0, drop unused hdbscan/umap deps, add [deep] extra (909c45b)

### Features
- Add turbo mode for parallel log scanning (4351d69)
- Add benchmark command for accuracy certification (407a790)
- Add Stage 4 validation harness (P/R/F1, grid-search, supervised head) + tests (3ea687d)
- Add Otsu unsupervised auto-threshold + tests (5414ace)
- Embeddings engine, synonym learner, deep mode, parser fix, accuracy & benchmark tests (d314ec0)
- Async worker pool with live progress bar (e744424)
- Log parser with auto-detection and normalization (ad25bec)
- Async ingestion pipeline (file, stdin, http) (73b45c2)

### Other
- Added docker configuration and docker workflows (5ebe5aa)
- Version bump to 0.3.1 (ff9840f)
- Updated readm.md (e0526c0)
- Added monitoring and monitoring channels (45c4f3d)
- Documentation.md (a10279e)
- Added sdk integration and watch mode (447f5e2)
- Bumped version 0.2.0 to poetry and updated readme.md (e2a1319)
- Unify pipeline with template grouping, recalibrated scoring, and high-performance benchmarking (fb86762)
- LLM tests passing, RCA + HTML report + turbo verified (7511a4e)
- Updated readm.md and bechmark.md (ca41f37)
- Detector model tuning (cb843ed)
- Performed bechmarking (c360930)
- Graded semantic outlier scoring, deep-mode weight boost, --explain flag (b9b017c)
- Improve anomaly accuracy; add eval harness + HTML report (e32ba1c)
- Updated Readme.md (67be79e)
- Added supervised head in benchmarking and READme.md (2947c49)
- Added benchmarking in CI pipeline (6933b9a)
- Refined the anomaly detctor model (72990e1)
- Update git ci pipeline (5424e66)
- Fixed git ci tests (dcef08b)
- Project scaffold and CLI skeleton (bcd0f6a)

### Testing
- Add detector/clustering unit tests (10 cases) (3a3f69e)
- Add cloud JSON mapping tests, fix embeddings shape (430) and synonym assertion (07754ef)


