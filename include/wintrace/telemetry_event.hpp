#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace wintrace {

/// Normalized Windows / cross-platform performance telemetry event.
/// Matches the canonical WinTrace ETW / PerfCounter JSONL schema.
struct TelemetryEvent {
    std::string timestamp;          // ISO-8601 UTC, e.g. "2026-12-15T10:00:00Z"
    int64_t epoch_ms{0};            // Parsed UTC epoch milliseconds for fast correlation
    std::string run_id;             // Logical capture run (e.g. "baseline_kb5044")
    std::string device_id;          // Device identifier (e.g. "SURFACE_PRO11_001")
    std::string os_build;           // e.g. "Win11-24H2-26100.2033"
    std::string process_name;       // e.g. "Teams.exe", "MsMpEng.exe"
    uint32_t pid{0};                // Process ID
    double cpu_percent{0.0};        // Process/system CPU utilization [0..100]
    double memory_mb{0.0};          // Working set / private bytes in MB
    double disk_read_mb{0.0};       // Disk read throughput / delta MB
    double disk_write_mb{0.0};      // Disk write throughput / delta MB
    double startup_ms{0.0};         // App startup duration (ms) when event_type == "app_startup"
    double power_mw{0.0};           // Estimated power draw / energy telemetry (mW)
    std::string event_type;         // "process_snapshot" | "app_startup" | "system_event" | "etw_trace"
    std::string detail;             // Optional system event detail (e.g. "service_started:WinDiagSvc")
};

struct RunSummary {
    std::string run_id;
    std::string device_id;
    std::string os_build;
    std::string label;              // e.g. "Baseline (Pre-Update)", "Post-Update KB5048"
    int64_t event_count{0};
    int64_t start_epoch_ms{0};
    int64_t end_epoch_ms{0};
};

enum class Severity {
    Info,
    Warning,
    Critical
};

inline std::string severity_to_string(Severity s) {
    switch (s) {
        case Severity::Critical: return "CRITICAL";
        case Severity::Warning:  return "WARNING";
        case Severity::Info:     return "INFO";
    }
    return "INFO";
}

struct AnomalyFinding {
    std::string run_id;
    std::string device_id;
    std::string process_name;
    std::string category;           // "CPU_SPIKE" | "MEMORY_LEAK" | "STARTUP_REGRESSION" | "DISK_IO_BOTTLENECK"
    Severity severity{Severity::Info};
    std::string timestamp;
    double metric_value{0.0};
    double threshold{0.0};
    double score{0.0};              // Z-score, R^2, or ratio depending on detector
    std::string summary;
    std::string recommendation;
};

struct CorrelationFinding {
    std::string trigger_timestamp;
    std::string trigger_event;      // e.g. "service_started:WinDiagSvc.exe"
    std::string impacted_process;
    std::string impact_category;    // e.g. "CPU_SPIKE", "STARTUP_LATENCY"
    double lag_seconds{0.0};
    double impact_magnitude{0.0};
    double confidence{0.0};         // [0..1]
    std::string explanation;
};

struct MetricStats {
    size_t count{0};
    double mean{0.0};
    double stddev{0.0};
    double min_val{0.0};
    double p50{0.0};
    double p95{0.0};
    double p99{0.0};
    double max_val{0.0};
};

enum class RegressionVerdict {
    CriticalRegression,
    WarningRegression,
    Neutral,
    Improvement
};

inline std::string verdict_to_string(RegressionVerdict v) {
    switch (v) {
        case RegressionVerdict::CriticalRegression: return "CRITICAL_REGRESSION";
        case RegressionVerdict::WarningRegression:  return "WARNING_REGRESSION";
        case RegressionVerdict::Neutral:            return "NEUTRAL";
        case RegressionVerdict::Improvement:        return "IMPROVEMENT";
    }
    return "NEUTRAL";
}

struct ProcessMetricRegression {
    std::string process_name;
    std::string metric_name;        // "cpu_percent" | "memory_mb" | "disk_io_mb" | "startup_ms"
    MetricStats baseline;
    MetricStats candidate;
    double delta_abs{0.0};
    double delta_pct{0.0};
    double welch_t{0.0};
    double p_value{1.0};
    double cohens_d{0.0};
    bool statistically_significant{false};
    RegressionVerdict verdict{RegressionVerdict::Neutral};
};

struct RegressionReport {
    std::string baseline_run_id;
    std::string candidate_run_id;
    std::string baseline_device;
    std::string candidate_device;
    std::string baseline_os_build;
    std::string candidate_os_build;
    std::string generated_at;
    int critical_regressions{0};
    int warning_regressions{0};
    int improvements{0};
    std::vector<ProcessMetricRegression> comparisons;
    std::vector<AnomalyFinding> candidate_anomalies;
    std::vector<CorrelationFinding> root_cause_correlations;
};

} // namespace wintrace
