<div align="center">

# WinTrace — Windows Performance & Telemetry Intelligence Platform (C++20)

**Turn noisy Windows ETW, WPR/WPA, and Performance Counter traces into mathematically proven root causes, memory-leak detections, and regression verdicts.**

[![C++20](https://img.shields.io/badge/C%2B%2B-20-00599C?style=for-the-badge&logo=cplusplus&logoColor=white)](https://isocpp.org/)
[![CMake](https://img.shields.io/badge/Build-CMake%20%2B%20Ninja-064F8C?style=for-the-badge&logo=cmake&logoColor=white)](./CMakeLists.txt)
[![SQLite3](https://img.shields.io/badge/Storage-SQLite3%20WAL-003B57?style=for-the-badge&logo=sqlite&logoColor=white)](https://sqlite.org/)
[![Docker](https://img.shields.io/badge/Container-Docker-2496ED?style=for-the-badge&logo=docker&logoColor=white)](./Dockerfile)
[![CI](https://img.shields.io/badge/CI-Ubuntu%20%2B%20Windows%20MSVC-2088FF?style=for-the-badge&logo=githubactions&logoColor=white)](./ci/github-actions-ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-10B981?style=for-the-badge)](./LICENSE)

<br/>

![WinTrace Walkthrough Preview](assets/wintrace_preview.gif)

**[Watch Full Narrated HD Idea & Live Walkthrough Video — Voiceover + Captions (`assets/wintrace_demo.mp4`)](assets/wintrace_demo.mp4)** · **[Architecture Deep Dive](docs/architecture.md)** · **[Quick Start](#-quick-start)** · **[Engineering Timeline](#-engineering-timeline--build-roadmap)**

</div>

---

## Why WinTrace Exists — Explained for Everyone

### 1. In Plain English (Beginner-Friendly Guide)

Imagine your Windows laptop worked smoothly yesterday — Microsoft Teams opened in **1.4 seconds** and your fan was silent. Today, right after a Windows Update installs, Teams suddenly takes **2.4 seconds** to open, your RAM usage keeps climbing every minute, and your hard drive sounds busy nonstop.

**How do engineers at companies like Microsoft figure out *what* went wrong across millions of laptops?**

Think of **WinTrace** as an **airplane "black box" flight recorder + automated detective** for Windows computers:

1. **Record Everything (`Collector`):** Every few seconds, WinTrace records each running program's CPU usage, memory (RAM), disk activity, app launch time, and major Windows system events (like a background service starting or an update rebuilding the search index).
2. **Spot Abnormal Behavior (`Anomaly Detector`):** Instead of making humans scroll through thousands of spreadsheet rows, WinTrace automatically catches four classic performance bugs:
   - **CPU Spikes:** A background program suddenly pegs the processor (e.g., Defender scanning at 96% CPU).
   - **Memory Leaks:** An app keeps eating more RAM every minute without giving it back (e.g., `+28.5 MB/min`).
   - **Slow App Startups:** An application takes noticeably longer to launch than its target speed.
   - **Disk I/O Traffic Jams:** A background indexer saturates disk reads/writes, slowing down everything else.
3. **Connect Cause & Effect (`Root-Cause Correlator`):** WinTrace checks the timeline to see *what system event happened seconds before* the slowdown — e.g., *"11 seconds after `WinDiagTelemetrySvc` started, `Teams.exe` startup jumped to 2,454 ms."*
4. **Prove It with Math (`Regression Engine`):** Before an engineering team ships a Windows update (or claims a performance fix worked), WinTrace compares **Before vs. After** (or **Laptop A vs. Laptop B**) using statistical tests so teams never confuse random background noise with a real regression.

---

### 2. Under the Hood (Advanced Systems & Statistical Deep Dive)

For systems, OS fundamentals, and performance engineers, **WinTrace** is a zero-heavy-dependency **C++20** telemetry pipeline (`wintrace_core`) built with strict compiler hygiene (`-Wall -Wextra -Wpedantic` / MSVC `/W4`, 0 warnings):

| Subsystem | Engineering Design & Implementation |
|---|---|
| **Cross-Platform Capture** | Conditional compilation (`#ifdef _WIN32` / `#ifdef __linux__`): native **Win32 PDH (`PdhOpenQuery`, `PdhAddEnglishCounterA`) & PSAPI (`GlobalMemoryStatusEx`)** collector on Windows; `/proc/stat` + `/proc/meminfo` collector on Linux; plus custom **Windows Performance Recorder (`profiles/WinTrace.wprp`)** ETW profile and PowerShell `wpr.exe` / `wpaexporter.exe` automation scripts. |
| **Zero-Bloat Parsing & WAL Storage** | Custom strict JSONL & `wpaexporter` CSV normalizer (including WPA `Process.exe (PID)` extraction) persisting into **SQLite3 in WAL mode** (`PRAGMA journal_mode=WAL`) using single-transaction batch inserts and composite B-Tree indexes on `(run_id, epoch_ms)` and `(run_id, process_name)`. |
| **Robust Anomaly Detection** | • **CPU Spikes:** Median Absolute Deviation (**Modified Z-score** $M_i = 0.6745(x_i - \tilde{x})/\text{MAD}$) paired with an absolute utilization floor so spikes cannot distort their own baseline.<br>• **Memory Leaks:** **Ordinary Least Squares (OLS)** linear regression of Working Set MB over elapsed minutes with **$R^2 \ge 0.75$** goodness-of-fit filtering to reject transient cache bursts.<br>• **Startup & Disk SLOs:** Cold-start P95 tail latency checks and combined Read+Write MB/s saturation intervals. |
| **Statistical A/B Regression Gate** | Two-sample unequal-variance **Welch's t-test** with Welch–Satterthwaite degrees of freedom, exact two-tailed **$p$-value via Lentz's continued fraction** for the regularized incomplete beta function $I_x(\nu/2, 1/2)$, **Cohen's $d$** pooled effect size, and P50 / P95 / P99 tail percentiles. Requires both $p < 0.05$ and $\|d\| \ge 0.50$ to prevent alert fatigue. |
| **Temporal Root-Cause Correlator** | Aligns `system_event` triggers (`service_started`, `windows_update_index_rebuild`) against downstream anomaly timestamps within a configurable lookahead window, scoring confidence from temporal lag and process affinity and generating **Windows Performance Analyzer (WPA)** remediation playbooks. |
| **Embedded Delivery Layer** | Cross-platform POSIX/Winsock **HTTP/1.1 server** serving a live interactive HTML5 Canvas dashboard (`/`) and JSON REST API (`/api/runs`, `/api/compare`, `/api/health`) directly from the C++ binary — no Python runtime required. |

---

## System Architecture

![WinTrace End-to-End C++20 Architecture](assets/architecture_diagram.png)

### Component Data Flow (Interactive Mermaid Diagram)

```mermaid
flowchart LR
    subgraph Capture["1. Host Telemetry & ETW Capture"]
        A["Windows Native<br/>Win32 PDH / PSAPI<br/>WPR (.wprp) + PowerShell"]
        B["WPA Export<br/>wpaexporter.exe CSV"]
        C["Linux / CI<br/>/proc Collector &<br/>Benchmark Suite"]
    end

    subgraph Core["2. C++20 Ingestion & Storage"]
        D["Canonical Normalizer<br/>JSONL & WPA CSV"]
        E[("SQLite3 WAL Store<br/>Indexed Events & Runs")]
    end

    subgraph Engine["3. Statistical & Diagnostic Engine"]
        F["Anomaly Detector<br/>MAD Z · OLS R² · P95 · I/O"]
        G["Temporal Correlator<br/>System Events -> Spikes"]
        H["Regression Analyzer<br/>Welch t · p-val · Cohen d"]
    end

    subgraph Output["4. Dashboard & CI Delivery"]
        I["HTML5 Canvas Dashboard"]
        J["Embedded HTTP/1.1 API"]
        K["JSON / Markdown Reports"]
    end

    A --> D
    B --> D
    C --> D
    D --> E
    E --> F
    E --> H
    F --> G
    E --> G
    G --> H
    H --> I
    H --> J
    H --> K
```

> See [docs/architecture.md](docs/architecture.md) for the full sequence diagram, SQLite ER schema, and mathematical derivations.

---

## Live Telemetry Dashboard & Verified Benchmark Results

![WinTrace Interactive Telemetry Intelligence Dashboard](assets/dashboard_preview.png)

Running `./build/wintrace demo --out-dir ./reports` ingests **1,590 normalized telemetry events** across 5 runs (`baseline_kb5044`, `post_update_kb5048`, `optimized_kb5048_v2`, `device_b_oem_8gb`, and `wpa_etw_capture`) and verifies both regression detection and fix recovery:

### Scenario A: Baseline (`Win11-24H2-26100.2033`) vs. Post-Update Regression (`KB5048`)

| Process | Metric | Baseline Mean (P95) | Candidate Mean (P95) | Delta | Welch $t$ | $p$-value | Cohen's $d$ | Verdict |
|---|---|---:|---:|---:|---:|---:|---:|---|
| `MsMpEng.exe` | `cpu_percent` | 8.71% (10.85%) | 22.30% (91.07%) | **+156.0%** | 4.54 | `<0.0001` | 0.83 | **CRITICAL_REGRESSION** |
| `Teams.exe` | `cpu_percent` | 14.29% (16.35%) | 24.51% (32.05%) | **+71.5%** | 12.16 | `<0.0001` | 2.22 | **CRITICAL_REGRESSION** |
| `Teams.exe` | `startup_ms` | 1386.98 ms (1482.36) | 2348.24 ms (2633.88) | **+69.3%** | 15.66 | `<0.0001` | 6.39 | **CRITICAL_REGRESSION** |
| `OneDrive.exe` | `memory_mb` | 194.95 MB (200.84) | 265.02 MB (326.35) | **+35.9%** | 12.99 | `<0.0001` | 2.37 | **CRITICAL_REGRESSION** |
| `OneDrive.exe` | `startup_ms` | 922.80 ms (1043.43) | 1243.67 ms (1331.91) | **+34.8%** | 10.88 | `<0.0001` | 4.44 | **CRITICAL_REGRESSION** |
| `SearchIndexer.exe` | `disk_io_mb` | 16.89 MB/s (18.83) | 32.53 MB/s (153.91) | **+92.6%** | 2.74 | `0.0082` | 0.50 | **DISK_IO_BOTTLENECK** |

**Automated Root-Cause Findings:**
- `MEMORY_LEAK` — `OneDrive.exe`: sustained **+28.5 MB/min** Working Set growth (`+137.0 MB` over 4.9 min, **$R^2 = 1.00$**).
- `CPU_SPIKE` — `MsMpEng.exe`: **96.1% CPU peak** across 6 intervals (Modified Z-score = **36.44**).
- `CORRELATION (96% confidence, +15.0s lag)` — `windows_update_index_rebuild:KB5048` preceded `SearchIndexer.exe` Disk I/O saturation (`163.2 MB/s`).
- `CORRELATION (89% confidence, +11.0s lag)` — `service_started:WinDiagTelemetrySvc` preceded `Teams.exe` cold-start regression (`2454.4 ms`).

### Scenario B: Baseline vs. Optimized Build (`KB5048 v2`) — Verified Fix Recovery

- **0 Critical Regressions · 0 Warnings · 5 Statistically Verified Improvements ($p < 0.0001$):**
  - `Teams.exe` cold-start latency: **1387 ms -> 1041 ms (`-24.9%`, Cohen's $d = -5.27$)**
  - `Teams.exe` CPU usage: **14.29% -> 11.49% (`-19.6%`)**
  - `EdgeWebView2.exe` CPU usage: **11.33% -> 9.32% (`-17.8%`)** & Working Set RAM: **309.2 -> 266.1 MB (`-13.9%`)**

---

## Engineering Timeline & Build Roadmap

| Phase | Target Window | Key Milestones & Deliverables | Status |
|---|---|---|---|
| **Phase 1: Core Schema & Host Collectors** | Week 1 (Days 1–5) | Canonical JSONL/WPA-CSV event schema, CMake C++20 structure, Win32 PDH/PSAPI & Linux `/proc` collectors, SQLite3 WAL indexed store | **Completed** |
| **Phase 2: Windows ETW / WPR / WPA Pipeline** | Week 1–2 (Days 6–9) | Custom `profiles/WinTrace.wprp` ETW recording profile, PowerShell `collect_wpr_trace.ps1` & `export_wpa_metrics.ps1`, PID-aware WPA CSV ingestion | **Completed** |
| **Phase 3: Anomaly & Root-Cause Engines** | Week 2 (Days 10–14) | MAD Modified Z-score CPU detector, OLS $R^2$ memory leak detector, P95 startup SLO checker, Disk I/O saturation detector, temporal OS-event correlator | **Completed** |
| **Phase 4: Statistical Validation & Dashboard** | Week 3 (Days 15–18) | Welch's t-test + Lentz incomplete beta $p$-values, Cohen's $d$, P50/P95/P99 comparisons, self-contained HTML5 Canvas dashboard, embedded HTTP/1.1 REST API | **Completed** |
| **Phase 5: Verification, CI/CD & Packaging** | Week 3 (Days 19–21) | Automated CTest suite (`100% passing`), zero-warning GCC/MSVC builds, multi-stage Dockerfile + Compose, Linux + Windows GitHub Actions CI, HD walkthrough video | **Completed** |
| **Phase 6: Planned Extensions (v1.1+)** | Next Sprint | Windows Modern Standby (`S0ix`) & `powercfg /sleepstudy` battery drain parser, direct ETW `ProcessTrace` consumer, Prometheus exporter | **Planned** |

---

## Repository Structure

```text
WinTrace_Windows_Performance_Telemetry/
├── CMakeLists.txt                   # Modern C++20 CMake build (SQLite3, CTest, Win32 PDH/PSAPI)
├── Dockerfile                       # Multi-stage C++20 build, CTest gate & lightweight runtime
├── docker-compose.yml               # One-command containerized analytics + live HTTP dashboard
├── .env.example                     # Configurable statistical & anomaly thresholds
├── ci/github-actions-ci.yml         # Dual-OS GitHub Actions CI (ubuntu-latest + windows-latest)
├── include/wintrace/                # Clean modular public C++20 headers (10 components)
├── src/                             # C++20 implementation + CLI entrypoint (10 translation units)
├── tests/test_wintrace.cpp          # Automated unit & end-to-end integration CTest suite
├── profiles/WinTrace.wprp           # Custom Windows Performance Recorder (WPR) ETW profile
├── scripts/windows/                 # Native Windows WPR capture & wpaexporter PowerShell scripts
├── docs/architecture.md             # Mermaid architecture, sequence, ER schema & math proofs
├── assets/                          # Walkthrough MP4 video, README preview GIF & PNG diagrams
├── LICENSE                          # MIT License
├── CONTRIBUTING.md                  # Contributor guidelines & strict zero-warning standards
└── CHANGELOG.md                     # Versioned release notes
```

---

## Quick Start

### 1. Clone, Build & Run Automated Tests (Linux / macOS / WSL2)

```bash
git clone https://github.com/Pranavee-GP/WinTrace_Windows_Performance_Telemetry.git
cd WinTrace_Windows_Performance_Telemetry

# Prerequisites: g++ or clang++ (C++20), cmake >= 3.20, ninja, libsqlite3-dev
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

### 2. Run the Full End-to-End Demo Pipeline (1 Command)

```bash
./build/wintrace demo --out-dir ./reports
```

Generates multi-device Windows 11 24H2 traces, ingests them into SQLite WAL, detects bottlenecks & root causes, runs Welch's t-test comparisons, and exports JSON, Markdown, and `./reports/wintrace_dashboard.html`.

### 3. Launch Live Interactive Dashboard & REST API

```bash
./build/wintrace serve --db ./reports/wintrace_demo.db --port 8080 \
  --baseline baseline_kb5044 --candidate post_update_kb5048
```

- `GET /` — Interactive HTML5 Dashboard with live run-comparison selector
- `GET /api/runs` — List all stored runs & device builds (JSON)
- `GET /api/compare?baseline=baseline_kb5044&candidate=post_update_kb5048` — On-demand regression analysis JSON
- `GET /api/health` — Engine status & indexed telemetry event count

### 4. Native Windows ETW / WPR Collection Workflow

On Windows 10/11 with the Windows Performance Toolkit (ADK):

```powershell
# Capture native ETW trace (.etl) + Performance Counters (.jsonl)
.\scripts\windows\collect_wpr_trace.ps1 -RunId "before_update" -DurationSec 60

# Export WPA tables and ingest directly into WinTrace C++ SQLite store
.\scripts\windows\export_wpa_metrics.ps1 -EtlPath ".\captures\before_update.etl" -RunId "before_update_etw"

# Compare before vs after Windows update with statistical gating
.\build\Release\wintrace.exe compare --baseline before_update --candidate after_update --md report.md
```

### 5. Run with Docker

```bash
docker compose up --build
```

---

## Configuration (`.env.example`)

| Environment Variable | Default | Purpose |
|---|---|---|
| `WINTRACE_CPU_SPIKE_THRESHOLD_PCT` | `75.0` | Minimum CPU % to qualify as a spike |
| `WINTRACE_CPU_ZSCORE_THRESHOLD` | `3.0` | Modified Z-score (MAD) anomaly threshold |
| `WINTRACE_MEMORY_LEAK_SLOPE_MB_PER_MIN` | `8.0` | Sustained Working Set OLS growth cutoff |
| `WINTRACE_MEMORY_LEAK_MIN_R2` | `0.75` | Linearity $R^2$ threshold to filter transient caches |
| `WINTRACE_DISK_BOTTLENECK_MB_PER_SEC` | `85.0` | Combined Read+Write MB/s saturation threshold |
| `WINTRACE_ALPHA_PVALUE` | `0.05` | Welch's t-test significance level ($\alpha$) |
| `WINTRACE_MIN_COHENS_D` | `0.50` | Practical effect-size cutoff ($\|d\|$) |
| `WINTRACE_CORRELATION_WINDOW_SEC` | `15` | Lookahead window linking OS events to regressions |

---

## Enterprise & Hiring-Manager Engineering Alignment

Built directly around the core responsibilities of OS & Device Fundamentals engineering teams (e.g., **Microsoft Windows + Devices Fundamentals**):

- **Telemetry & Trace Investigation at Scale:** Unified schema across Win32 PDH, WPR `.wprp` ETW captures, `wpaexporter` CSVs, and Linux `/proc`.
- **Systems-Level Modern C++20:** Modular static library (`wintrace_core`), zero-warning builds, RAII resource management, embedded SQLite3 WAL, and cross-platform socket HTTP server.
- **Data-Driven Decision Validation:** Prevents false-positive regression noise by combining Welch's t-test ($p$-value), Cohen's $d$, and P95/P99 tail analysis.
- **Production Engineering Hygiene:** Automated CTest unit & integration tests, Docker multi-stage packaging, and cross-OS GitHub Actions CI (`ubuntu-latest` + `windows-latest`).

---

## Author

**Pranavee GP** — Integrated M.Tech in Artificial Intelligence (VIT)  
[GitHub](https://github.com/Pranavee-GP) · [LinkedIn](https://linkedin.com/in/pranaveegp)
