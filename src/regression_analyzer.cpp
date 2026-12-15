#include "wintrace/regression_analyzer.hpp"
#include "wintrace/anomaly_detector.hpp"
#include "wintrace/correlation_engine.hpp"
#include "wintrace/json_utils.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <map>
#include <numeric>
#include <set>

namespace wintrace {

namespace {

double percentile_sorted(const std::vector<double>& sorted, double p) {
    if (sorted.empty()) return 0.0;
    if (sorted.size() == 1) return sorted.front();
    const double idx = p * static_cast<double>(sorted.size() - 1);
    const size_t lo = static_cast<size_t>(std::floor(idx));
    const size_t hi = std::min(sorted.size() - 1, lo + 1);
    const double frac = idx - static_cast<double>(lo);
    return sorted[lo] * (1.0 - frac) + sorted[hi] * frac;
}

// Continued fraction evaluation for regularized incomplete beta I_x(a, b) (Numerical Recipes / Lentz)
double betacf(double a, double b, double x) {
    constexpr int MAXIT = 200;
    constexpr double EPS = 3.0e-12;
    constexpr double FPMIN = 1.0e-30;

    double qab = a + b;
    double qap = a + 1.0;
    double qam = a - 1.0;
    double c = 1.0;
    double d = 1.0 - qab * x / qap;
    if (std::abs(d) < FPMIN) d = FPMIN;
    d = 1.0 / d;
    double h = d;

    for (int m = 1; m <= MAXIT; ++m) {
        int m2 = 2 * m;
        double aa = m * (b - m) * x / ((qam + m2) * (a + m2));
        d = 1.0 + aa * d;
        if (std::abs(d) < FPMIN) d = FPMIN;
        c = 1.0 + aa / c;
        if (std::abs(c) < FPMIN) c = FPMIN;
        d = 1.0 / d;
        h *= d * c;

        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2));
        d = 1.0 + aa * d;
        if (std::abs(d) < FPMIN) d = FPMIN;
        c = 1.0 + aa / c;
        if (std::abs(c) < FPMIN) c = FPMIN;
        d = 1.0 / d;
        double del = d * c;
        h *= del;
        if (std::abs(del - 1.0) < EPS) break;
    }
    return h;
}

double regularized_incomplete_beta(double a, double b, double x) {
    if (x <= 0.0) return 0.0;
    if (x >= 1.0) return 1.0;
    double bt = std::exp(std::lgamma(a + b) - std::lgamma(a) - std::lgamma(b) +
                         a * std::log(x) + b * std::log(1.0 - x));
    if (x < (a + 1.0) / (a + b + 2.0)) {
        return bt * betacf(a, b, x) / a;
    }
    return 1.0 - bt * betacf(b, a, 1.0 - x) / b;
}

double sample_variance(const std::vector<double>& v, double mean) {
    if (v.size() < 2) return 0.0;
    double acc = 0.0;
    for (double x : v) {
        double diff = x - mean;
        acc += diff * diff;
    }
    return acc / static_cast<double>(v.size() - 1);
}

} // namespace

RegressionAnalyzer::RegressionAnalyzer(const EngineConfig& config) : config_(config) {}

MetricStats RegressionAnalyzer::compute_stats(const std::vector<double>& values) {
    MetricStats s;
    if (values.empty()) return s;
    s.count = values.size();
    double sum = std::accumulate(values.begin(), values.end(), 0.0);
    s.mean = sum / static_cast<double>(s.count);
    s.stddev = std::sqrt(sample_variance(values, s.mean));

    std::vector<double> sorted = values;
    std::sort(sorted.begin(), sorted.end());
    s.min_val = sorted.front();
    s.max_val = sorted.back();
    s.p50 = percentile_sorted(sorted, 0.50);
    s.p95 = percentile_sorted(sorted, 0.95);
    s.p99 = percentile_sorted(sorted, 0.99);
    return s;
}

double RegressionAnalyzer::student_t_two_tailed_p(double abs_t, double df) {
    if (df <= 0.0 || !std::isfinite(abs_t)) return 1.0;
    if (abs_t == 0.0) return 1.0;
    const double x = df / (df + abs_t * abs_t);
    const double p = regularized_incomplete_beta(0.5 * df, 0.5, x);
    return std::clamp(p, 0.0, 1.0);
}

std::pair<double, double> RegressionAnalyzer::welch_t_test(const std::vector<double>& baseline,
                                                           const std::vector<double>& candidate) {
    if (baseline.size() < 2 || candidate.size() < 2) return {0.0, 1.0};

    const double n1 = static_cast<double>(baseline.size());
    const double n2 = static_cast<double>(candidate.size());
    const double m1 = std::accumulate(baseline.begin(), baseline.end(), 0.0) / n1;
    const double m2 = std::accumulate(candidate.begin(), candidate.end(), 0.0) / n2;
    const double v1 = sample_variance(baseline, m1);
    const double v2 = sample_variance(candidate, m2);

    const double se2 = (v1 / n1) + (v2 / n2);
    if (se2 <= 1e-12) {
        if (std::abs(m2 - m1) <= 1e-12) return {0.0, 1.0};
        return {m2 > m1 ? 100.0 : -100.0, 0.0};
    }

    const double t = (m2 - m1) / std::sqrt(se2);
    const double num = se2 * se2;
    const double den = ((v1 / n1) * (v1 / n1)) / (n1 - 1.0) +
                       ((v2 / n2) * (v2 / n2)) / (n2 - 1.0);
    const double df = (den > 1e-12) ? (num / den) : (n1 + n2 - 2.0);
    const double p = student_t_two_tailed_p(std::abs(t), df);
    return {t, p};
}

double RegressionAnalyzer::cohens_d(const std::vector<double>& baseline,
                                    const std::vector<double>& candidate) {
    if (baseline.size() < 2 || candidate.size() < 2) return 0.0;
    const double n1 = static_cast<double>(baseline.size());
    const double n2 = static_cast<double>(candidate.size());
    const double m1 = std::accumulate(baseline.begin(), baseline.end(), 0.0) / n1;
    const double m2 = std::accumulate(candidate.begin(), candidate.end(), 0.0) / n2;
    const double v1 = sample_variance(baseline, m1);
    const double v2 = sample_variance(candidate, m2);
    const double pooled = std::sqrt(((n1 - 1.0) * v1 + (n2 - 1.0) * v2) / (n1 + n2 - 2.0));
    if (pooled <= 1e-12) return 0.0;
    return (m2 - m1) / pooled;
}

RegressionReport RegressionAnalyzer::compare(const std::vector<TelemetryEvent>& baseline_events,
                                             const std::vector<TelemetryEvent>& candidate_events) const {
    RegressionReport report;
    const auto now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                            std::chrono::system_clock::now().time_since_epoch())
                            .count();
    report.generated_at = format_iso8601_utc_ms(now_ms);

    if (!baseline_events.empty()) {
        report.baseline_run_id = baseline_events.front().run_id;
        report.baseline_device = baseline_events.front().device_id;
        report.baseline_os_build = baseline_events.front().os_build;
    }
    if (!candidate_events.empty()) {
        report.candidate_run_id = candidate_events.front().run_id;
        report.candidate_device = candidate_events.front().device_id;
        report.candidate_os_build = candidate_events.front().os_build;
    }

    // Collect metric series per (process, metric)
    using SeriesKey = std::pair<std::string, std::string>;
    auto extract_series = [](const std::vector<TelemetryEvent>& evs) {
        std::map<SeriesKey, std::vector<double>> m;
        for (const auto& ev : evs) {
            if (ev.event_type == "system_event") continue;
            if (ev.event_type == "app_startup") {
                if (ev.startup_ms > 0.0) {
                    m[{ev.process_name, "startup_ms"}].push_back(ev.startup_ms);
                }
            } else {
                m[{ev.process_name, "cpu_percent"}].push_back(ev.cpu_percent);
                m[{ev.process_name, "memory_mb"}].push_back(ev.memory_mb);
                m[{ev.process_name, "disk_io_mb"}].push_back(ev.disk_read_mb + ev.disk_write_mb);
            }
        }
        return m;
    };

    const auto base_map = extract_series(baseline_events);
    const auto cand_map = extract_series(candidate_events);

    std::set<SeriesKey> keys;
    for (const auto& [k, _] : base_map) {
        if (cand_map.find(k) != cand_map.end()) keys.insert(k);
    }

    for (const auto& key : keys) {
        const auto& b_vals = base_map.at(key);
        const auto& c_vals = cand_map.at(key);
        if (b_vals.size() < 2 || c_vals.size() < 2) continue;

        ProcessMetricRegression cmp;
        cmp.process_name = key.first;
        cmp.metric_name = key.second;
        cmp.baseline = compute_stats(b_vals);
        cmp.candidate = compute_stats(c_vals);
        cmp.delta_abs = cmp.candidate.mean - cmp.baseline.mean;
        cmp.delta_pct = (std::abs(cmp.baseline.mean) > 1e-6)
                            ? (100.0 * cmp.delta_abs / cmp.baseline.mean)
                            : 0.0;

        auto [t_stat, p_val] = welch_t_test(b_vals, c_vals);
        cmp.welch_t = t_stat;
        cmp.p_value = p_val;
        cmp.cohens_d = cohens_d(b_vals, c_vals);
        cmp.statistically_significant =
            (cmp.p_value < config_.alpha_pvalue && std::abs(cmp.cohens_d) >= config_.min_cohens_d);

        // Classify verdict (higher CPU/Memory/Disk/Startup is worse)
        if (cmp.statistically_significant) {
            if (cmp.delta_pct >= 25.0 || (cmp.metric_name == "startup_ms" && cmp.delta_pct >= config_.startup_regression_pct)) {
                cmp.verdict = RegressionVerdict::CriticalRegression;
                ++report.critical_regressions;
            } else if (cmp.delta_pct >= 10.0) {
                cmp.verdict = RegressionVerdict::WarningRegression;
                ++report.warning_regressions;
            } else if (cmp.delta_pct <= -10.0) {
                cmp.verdict = RegressionVerdict::Improvement;
                ++report.improvements;
            } else {
                cmp.verdict = RegressionVerdict::Neutral;
            }
        } else {
            cmp.verdict = RegressionVerdict::Neutral;
        }
        report.comparisons.push_back(std::move(cmp));
    }

    // Sort regressions with most severe first
    std::sort(report.comparisons.begin(), report.comparisons.end(),
              [](const ProcessMetricRegression& a, const ProcessMetricRegression& b) {
                  auto rank = [](RegressionVerdict v) {
                      switch (v) {
                          case RegressionVerdict::CriticalRegression: return 0;
                          case RegressionVerdict::WarningRegression:  return 1;
                          case RegressionVerdict::Improvement:        return 2;
                          case RegressionVerdict::Neutral:            return 3;
                      }
                      return 4;
                  };
                  if (rank(a.verdict) != rank(b.verdict)) return rank(a.verdict) < rank(b.verdict);
                  return std::abs(a.delta_pct) > std::abs(b.delta_pct);
              });

    AnomalyDetector detector(config_);
    report.candidate_anomalies = detector.analyze(candidate_events);

    CorrelationEngine correlator(config_);
    report.root_cause_correlations = correlator.correlate(candidate_events, report.candidate_anomalies);

    return report;
}

} // namespace wintrace
