# Changelog

All notable changes to **WinTrace** are documented in this file.

## [1.0.1] - 2026-12-15
### Improved
- Upgraded `assets/wintrace_demo.mp4` with full spoken neural voiceover narration (`en-US-AndrewNeural`, AAC 48kHz stereo) and synchronized burnt-in closed captions explaining both the beginner-friendly concept and C++20 technical implementation.

## [1.0.0] - 2026-12-15
### Added
- **Cross-Platform C++20 Telemetry Core (`wintrace_core`)** with zero external heavy dependencies (SQLite3 + STL).
- **Native Telemetry Collectors:** Win32 PDH/PSAPI live collector (`_WIN32`), Linux `/proc` live collector (`__linux__`), and realistic Windows 11 24H2 multi-device benchmark generator.
- **Native Windows ETW / WPR / WPA Automation:** Custom `profiles/WinTrace.wprp` recording profile plus PowerShell `collect_wpr_trace.ps1` and `export_wpa_metrics.ps1`.
- **SQLite3 WAL Storage Engine:** Transactional batch inserts with `(run_id, epoch_ms)` and `(run_id, process_name)` B-Tree indexes.
- **Bottleneck & Root-Cause Detection:** MAD Modified Z-score CPU spike detector, OLS linear regression ($R^2$) memory leak detector, P95 cold-start SLO checker, Disk I/O saturation detector, and temporal OS-event correlation engine.
- **Statistical Regression Engine:** Welch's unequal-variance t-test, regularized incomplete beta two-tailed $p$-value, Cohen's $d$ effect size, and P50/P95/P99 tail comparisons.
- **Delivery & DevOps:** Embedded HTTP/1.1 dashboard & REST server (`/`, `/api/runs`, `/api/compare`, `/api/health`), self-contained HTML5 dashboard, Markdown/JSON reports, automated CTest suite, multi-stage Dockerfile, `docker-compose.yml`, and Linux + Windows GitHub Actions CI.
