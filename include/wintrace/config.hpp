#pragma once

#include <string>

namespace wintrace {

struct EngineConfig {
    std::string db_path{"./data/wintrace.db"};
    std::string http_host{"0.0.0.0"};
    int http_port{8080};

    // Anomaly detection thresholds
    double cpu_spike_threshold_pct{75.0};
    double cpu_zscore_threshold{3.0};
    double memory_leak_slope_mb_per_min{8.0};
    double memory_leak_min_r2{0.75};
    double startup_regression_pct{20.0};
    double startup_warning_ms{2000.0};
    double disk_bottleneck_mb_per_sec{85.0};

    // Statistical validation parameters
    double alpha_pvalue{0.05};
    double min_cohens_d{0.50};
    int correlation_window_sec{15};

    /// Load configuration from environment variables and optional .env file.
    static EngineConfig load(const std::string& dotenv_path = ".env");
};

} // namespace wintrace
