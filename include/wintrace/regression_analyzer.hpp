#pragma once

#include "wintrace/config.hpp"
#include "wintrace/telemetry_event.hpp"

#include <vector>

namespace wintrace {

/// Statistical A/B performance regression engine using Welch's t-test,
/// regularized incomplete beta p-value approximation, Cohen's d effect size,
/// and tail percentile (P50 / P95 / P99) comparison.
class RegressionAnalyzer {
public:
    explicit RegressionAnalyzer(const EngineConfig& config);

    /// Compute descriptive statistics including P50, P95, P99.
    static MetricStats compute_stats(const std::vector<double>& values);

    /// Two-sample Welch's t-test returning {t_stat, two_tailed_p_value}.
    static std::pair<double, double> welch_t_test(const std::vector<double>& baseline,
                                                  const std::vector<double>& candidate);

    /// Compute Cohen's d effect size (candidate - baseline) / pooled_sd.
    static double cohens_d(const std::vector<double>& baseline,
                           const std::vector<double>& candidate);

    /// Compare a baseline run against a candidate run (before/after update,
    /// device A vs B, or baseline vs optimized).
    RegressionReport compare(const std::vector<TelemetryEvent>& baseline_events,
                             const std::vector<TelemetryEvent>& candidate_events) const;

private:
    EngineConfig config_;

    static double student_t_two_tailed_p(double abs_t, double df);
};

} // namespace wintrace
