# WinTrace Technical Architecture & Statistical Methodology

This document explains WinTrace's internal architecture from system data-flow and database schema down to the exact statistical algorithms implemented in C++20.

---

## 1. End-to-End System Architecture

```mermaid
flowchart LR
    subgraph L1["1. Host Telemetry & ETW Capture"]
        W1["Windows Host<br/>Win32 PDH / PSAPI<br/>WPR (.wprp) + PowerShell"]
        W2["WPA Export<br/>wpaexporter.exe CSV"]
        Lnx["Linux / CI Host<br/>/proc Collector &<br/>Multi-Device Simulator"]
    end

    subgraph L2["2. Ingestion & Storage (C++20)"]
        Norm["JSONL & WPA-CSV<br/>Event Normalizer"]
        DB[("SQLite3 WAL Store<br/>Indexed by run_id,<br/>epoch_ms, process")]
    end

    subgraph L3["3. Diagnostic Intelligence Engine (C++20)"]
        Anom["Anomaly Detector<br/>MAD Z-Score CPU<br/>OLS R² Memory Leak<br/>P95 Startup & Disk I/O"]
        Corr["Temporal Correlator<br/>Links OS System Events<br/>to Downstream Spikes"]
        Reg["Regression Analyzer<br/>Welch's t-test, p-value<br/>Cohen's d, P50/P95/P99"]
    end

    subgraph L4["4. Visualization & CI Delivery"]
        Dash["Interactive HTML5<br/>Canvas Dashboard"]
        API["Embedded C++ HTTP/1.1<br/>REST API (/api/*)"]
        Rep["JSON & Markdown<br/>CI Regression Reports"]
    end

    W1 --> Norm
    W2 --> Norm
    Lnx --> Norm
    Norm --> DB
    DB --> Anom
    DB --> Reg
    Anom --> Corr
    DB --> Corr
    Corr --> Reg
    Reg --> Dash
    Reg --> API
    Reg --> Rep
```

---

## 2. Diagnostic Investigation Sequence (How a Regression Is Traced)

```mermaid
sequenceDiagram
    participant Host as Windows Device / WPR
    participant CLI as wintrace CLI (C++20)
    participant DB as SQLite3 WAL Store
    participant Det as Anomaly & Correlation Engine
    participant Stat as Welch Regression Analyzer
    participant UI as HTML5 Dashboard / CI Report

    Host->>CLI: Capture Baseline (KB5044) & Candidate (KB5048) traces
    CLI->>DB: Normalize JSONL/CSV & batch-insert inside transaction
    CLI->>Det: Analyze Candidate run event stream
    Det-->>Det: Flag CPU spikes (MAD Z), Memory leak (OLS R²), Disk I/O, Startup P95
    Det-->>Det: Correlate OS system_events within correlation window (+lag s)
    CLI->>Stat: Compare Baseline vs Candidate metric distributions
    Stat-->>Stat: Compute Welch's t, Student-t p-value, Cohen's d, P95 delta
    Stat->>UI: Render HTML5 Dashboard, Markdown Playbook & JSON API payload
```

---

## 3. Relational Telemetry Data Model (SQLite3 WAL)

```mermaid
erDiagram
    RUNS ||--o{ TELEMETRY_EVENTS : contains
    RUNS ||--o{ ANOMALIES : triggers

    RUNS {
        TEXT run_id PK
        TEXT device_id
        TEXT os_build
        TEXT label
        DATETIME created_at
    }

    TELEMETRY_EVENTS {
        INTEGER id PK
        TEXT timestamp
        INTEGER epoch_ms
        TEXT run_id FK
        TEXT device_id
        TEXT os_build
        TEXT process_name
        INTEGER pid
        REAL cpu_percent
        REAL memory_mb
        REAL disk_read_mb
        REAL disk_write_mb
        REAL startup_ms
        REAL power_mw
        TEXT event_type
        TEXT detail
    }

    ANOMALIES {
        INTEGER id PK
        TEXT run_id FK
        TEXT device_id
        TEXT process_name
        TEXT category
        TEXT severity
        TEXT timestamp
        REAL metric_value
        REAL threshold
        REAL score
        TEXT summary
        TEXT recommendation
    }
```

---

## 4. Statistical & Algorithmic Design

### 4.1 CPU Spike Detection — Robust Modified Z-Score (MAD)
Classical Z-scores break down when extreme spikes inflate the sample mean and standard deviation. WinTrace uses the Median Absolute Deviation (MAD) per process:

$$M_i = \frac{0.6745 \cdot (x_i - \tilde{x})}{\max(\text{MAD}, 1.5)}$$

A process is flagged as `CPU_SPIKE` only when **both** an absolute load floor (`cpu_percent >= 75%`) and a statistical spike score (`M_i >= 3.0`) are exceeded.

### 4.2 Sustained Memory Leak Detection — OLS Linear Regression & $R^2$
Short-lived caches temporarily raise Working Set memory and then release it. To separate genuine leaks from normal workload spikes, WinTrace fits Working Set memory $y(t)$ over elapsed minutes $t$:

$$\hat{\beta}_1 = \frac{\sum (t_i - \bar{t})(y_i - \bar{y})}{\sum (t_i - \bar{t})^2}, \qquad R^2 = 1 - \frac{\sum (y_i - \hat{y}_i)^2}{\sum (y_i - \bar{y})^2}$$

A `MEMORY_LEAK` alert fires only when growth rate $\hat{\beta}_1 \ge 8.0\text{ MB/min}$ **and** linearity $R^2 \ge 0.75$.

### 4.3 Cross-Build & Cross-Device Validation — Welch's t-test & Cohen's $d$
Telemetry samples across Windows builds or OEM hardware configurations often have unequal variances and sample sizes. WinTrace computes:
1. **Welch's $t$-statistic** and **Welch–Satterthwaite degrees of freedom ($\nu$)**.
2. **Exact two-tailed $p$-value** via the regularized incomplete beta function $I_x(\nu/2, 1/2)$ evaluated using Lentz's continued fraction algorithm (zero external math libraries required).
3. **Cohen's $d$ effect size** (standardized mean difference) so tiny, practically irrelevant shifts on large sample sizes do not generate alert fatigue.
4. **Verdict Gate:** Requires $p < 0.05$ **and** $|d| \ge 0.50$ before classifying a shift as `CRITICAL_REGRESSION`, `WARNING_REGRESSION`, or `IMPROVEMENT`.

### 4.4 Temporal Root-Cause Correlation
OS lifecycle events (`event_type == "system_event"`, e.g., `service_started:WinDiagTelemetrySvc` or `windows_update_index_rebuild:KB5048`) are temporally joined against downstream anomalies and cold-start spikes within a configurable lookahead window (`WINTRACE_CORRELATION_WINDOW_SEC`). Confidence scores weigh temporal proximity and process affinity, emitting actionable WPA investigation playbooks.
