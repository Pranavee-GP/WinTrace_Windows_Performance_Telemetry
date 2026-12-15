#include "wintrace/anomaly_detector.hpp"

#include <algorithm>
#include <cmath>
#include <iomanip>
#include <map>
#include <numeric>
#include <sstream>

namespace wintrace {

namespace {

double compute_median(std::vector<double> v) {
    if (v.empty()) return 0.0;
    std::sort(v.begin(), v.end());
    const size_t n = v.size();
    return (n % 2 == 1) ? v[n / 2] : 0.5 * (v[n / 2 - 1] + v[n / 2]);
}

std::string fmt1(double v) {
    std::ostringstream oss;
    oss << std::fixed << std::setprecision(1) << v;
    return oss.str();
}

std::string fmt2(double v) {
    std::ostringstream oss;
    oss << std::fixed << std::setprecision(2) << v;
    return oss.str();
}

} // namespace

AnomalyDetector::AnomalyDetector(const EngineConfig& config) : config_(config) {}

std::vector<AnomalyFinding> AnomalyDetector::analyze(const std::vector<TelemetryEvent>& events) const {
    std::map<std::string, std::vector<const TelemetryEvent*>> by_process;
    for (const auto& ev : events) {
        if (ev.event_type == "system_event") continue;
        by_process[ev.process_name].push_back(&ev);
    }

    std::vector<AnomalyFinding> findings;
    for (auto& [proc, series] : by_process) {
        std::sort(series.begin(), series.end(),
                  [](const TelemetryEvent* a, const TelemetryEvent* b) { return a->epoch_ms < b->epoch_ms; });
        detect_cpu_spikes(proc, series, findings);
        detect_memory_leaks(proc, series, findings);
        detect_startup_anomalies(proc, series, findings);
        detect_disk_bottlenecks(proc, series, findings);
    }

    // Sort by severity descending (Critical -> Warning -> Info), then process name
    std::sort(findings.begin(), findings.end(), [](const AnomalyFinding& a, const AnomalyFinding& b) {
        if (a.severity != b.severity) return static_cast<int>(a.severity) > static_cast<int>(b.severity);
        return a.process_name < b.process_name;
    });
    return findings;
}

void AnomalyDetector::detect_cpu_spikes(const std::string& process_name,
                                        const std::vector<const TelemetryEvent*>& series,
                                        std::vector<AnomalyFinding>& out) const {
    std::vector<const TelemetryEvent*> snaps;
    std::vector<double> cpu_vals;
    for (const auto* ev : series) {
        if (ev->event_type == "process_snapshot" || ev->event_type == "etw_trace") {
            snaps.push_back(ev);
            cpu_vals.push_back(ev->cpu_percent);
        }
    }
    if (snaps.size() < 4) return;

    const double med = compute_median(cpu_vals);
    std::vector<double> abs_dev;
    abs_dev.reserve(cpu_vals.size());
    for (double v : cpu_vals) abs_dev.push_back(std::abs(v - med));
    const double mad = std::max(compute_median(abs_dev), 1.5);

    const TelemetryEvent* worst = nullptr;
    double worst_z = 0.0;
    int spike_count = 0;

    for (const auto* ev : snaps) {
        const double mod_z = 0.6745 * (ev->cpu_percent - med) / mad;
        if (ev->cpu_percent >= config_.cpu_spike_threshold_pct && mod_z >= config_.cpu_zscore_threshold) {
            ++spike_count;
            if (!worst || ev->cpu_percent > worst->cpu_percent) {
                worst = ev;
                worst_z = mod_z;
            }
        }
    }

    if (worst != nullptr) {
        AnomalyFinding f;
        f.run_id = worst->run_id;
        f.device_id = worst->device_id;
        f.process_name = process_name;
        f.category = "CPU_SPIKE";
        f.severity = (worst->cpu_percent >= 85.0 || spike_count >= 3) ? Severity::Critical : Severity::Warning;
        f.timestamp = worst->timestamp;
        f.metric_value = worst->cpu_percent;
        f.threshold = config_.cpu_spike_threshold_pct;
        f.score = worst_z;
        f.summary = process_name + " hit " + fmt1(worst->cpu_percent) + "% CPU (" +
                    std::to_string(spike_count) + " spike samples vs " + fmt1(med) +
                    "% median; Modified Z=" + fmt2(worst_z) + ")";
        f.recommendation = "Inspect ETW CPU Usage (Sampled) flame graph in WPA for " + process_name +
                           " around " + worst->timestamp + "; check thread contention or background scan triggers.";
        out.push_back(std::move(f));
    }
}

void AnomalyDetector::detect_memory_leaks(const std::string& process_name,
                                          const std::vector<const TelemetryEvent*>& series,
                                          std::vector<AnomalyFinding>& out) const {
    std::vector<const TelemetryEvent*> snaps;
    for (const auto* ev : series) {
        if (ev->event_type == "process_snapshot" && ev->memory_mb > 0.0) {
            snaps.push_back(ev);
        }
    }
    if (snaps.size() < 8) return;

    const int64_t t0 = snaps.front()->epoch_ms;
    const double span_min = static_cast<double>(snaps.back()->epoch_ms - t0) / 60000.0;
    if (span_min < 0.5) return;

    // Ordinary Least Squares linear regression: memory_mb = a + slope * minutes
    const size_t n = snaps.size();
    double sum_x = 0.0, sum_y = 0.0, sum_xx = 0.0, sum_xy = 0.0;
    for (const auto* ev : snaps) {
        const double x = static_cast<double>(ev->epoch_ms - t0) / 60000.0;
        const double y = ev->memory_mb;
        sum_x += x;
        sum_y += y;
        sum_xx += x * x;
        sum_xy += x * y;
    }

    const double mean_x = sum_x / static_cast<double>(n);
    const double mean_y = sum_y / static_cast<double>(n);
    const double denom = sum_xx - static_cast<double>(n) * mean_x * mean_x;
    if (denom <= 1e-9) return;

    const double slope = (sum_xy - static_cast<double>(n) * mean_x * mean_y) / denom;
    const double intercept = mean_y - slope * mean_x;

    double ss_tot = 0.0, ss_res = 0.0;
    for (const auto* ev : snaps) {
        const double x = static_cast<double>(ev->epoch_ms - t0) / 60000.0;
        const double pred = intercept + slope * x;
        ss_tot += (ev->memory_mb - mean_y) * (ev->memory_mb - mean_y);
        ss_res += (ev->memory_mb - pred) * (ev->memory_mb - pred);
    }
    const double r2 = (ss_tot > 1e-9) ? std::max(0.0, 1.0 - ss_res / ss_tot) : 0.0;

    if (slope >= config_.memory_leak_slope_mb_per_min && r2 >= config_.memory_leak_min_r2) {
        const auto* last = snaps.back();
        const double growth_mb = last->memory_mb - snaps.front()->memory_mb;

        AnomalyFinding f;
        f.run_id = last->run_id;
        f.device_id = last->device_id;
        f.process_name = process_name;
        f.category = "MEMORY_LEAK";
        f.severity = (slope >= config_.memory_leak_slope_mb_per_min * 2.0) ? Severity::Critical : Severity::Warning;
        f.timestamp = last->timestamp;
        f.metric_value = slope;
        f.threshold = config_.memory_leak_slope_mb_per_min;
        f.score = r2;
        f.summary = process_name + " exhibits sustained memory growth of +" + fmt1(slope) +
                    " MB/min (+" + fmt1(growth_mb) + " MB over " + fmt1(span_min) +
                    " min; R^2=" + fmt2(r2) + ")";
        f.recommendation = "Capture ETW VirtualAlloc / Heap allocation stacks via WPR Heap profile for " +
                           process_name + " to isolate unreleased allocations or handle leaks.";
        out.push_back(std::move(f));
    }
}

void AnomalyDetector::detect_startup_anomalies(const std::string& process_name,
                                               const std::vector<const TelemetryEvent*>& series,
                                               std::vector<AnomalyFinding>& out) const {
    std::vector<const TelemetryEvent*> startups;
    std::vector<double> durs;
    for (const auto* ev : series) {
        if (ev->event_type == "app_startup" && ev->startup_ms > 0.0) {
            startups.push_back(ev);
            durs.push_back(ev->startup_ms);
        }
    }
    if (startups.empty()) return;

    std::sort(durs.begin(), durs.end());
    const double p95 = durs[std::min(durs.size() - 1, static_cast<size_t>(std::ceil(0.95 * durs.size())) - 1)];
    const TelemetryEvent* slowest = *std::max_element(
        startups.begin(), startups.end(),
        [](const TelemetryEvent* a, const TelemetryEvent* b) { return a->startup_ms < b->startup_ms; });

    if (p95 >= config_.startup_warning_ms) {
        AnomalyFinding f;
        f.run_id = slowest->run_id;
        f.device_id = slowest->device_id;
        f.process_name = process_name;
        f.category = "STARTUP_REGRESSION";
        f.severity = (p95 >= config_.startup_warning_ms * 1.2) ? Severity::Critical : Severity::Warning;
        f.timestamp = slowest->timestamp;
        f.metric_value = p95;
        f.threshold = config_.startup_warning_ms;
        f.score = p95 / config_.startup_warning_ms;
        f.summary = process_name + " P95 startup latency reached " + fmt1(p95) +
                    " ms (max " + fmt1(slowest->startup_ms) + " ms vs " +
                    fmt1(config_.startup_warning_ms) + " ms SLO)";
        f.recommendation = "Audit Win32 CreateProcess / DLL load critical path and synchronous I/O during " +
                           process_name + " cold start using WPA Generic Events & Image Load views.";
        out.push_back(std::move(f));
    }
}

void AnomalyDetector::detect_disk_bottlenecks(const std::string& process_name,
                                              const std::vector<const TelemetryEvent*>& series,
                                              std::vector<AnomalyFinding>& out) const {
    const TelemetryEvent* worst = nullptr;
    double worst_total = 0.0;
    int saturated_count = 0;

    for (const auto* ev : series) {
        if (ev->event_type != "process_snapshot" && ev->event_type != "etw_trace") continue;
        const double total_io = ev->disk_read_mb + ev->disk_write_mb;
        if (total_io >= config_.disk_bottleneck_mb_per_sec) {
            ++saturated_count;
            if (total_io > worst_total) {
                worst_total = total_io;
                worst = ev;
            }
        }
    }

    if (worst != nullptr) {
        AnomalyFinding f;
        f.run_id = worst->run_id;
        f.device_id = worst->device_id;
        f.process_name = process_name;
        f.category = "DISK_IO_BOTTLENECK";
        f.severity = (worst_total >= config_.disk_bottleneck_mb_per_sec * 1.4 || saturated_count >= 4)
                         ? Severity::Critical
                         : Severity::Warning;
        f.timestamp = worst->timestamp;
        f.metric_value = worst_total;
        f.threshold = config_.disk_bottleneck_mb_per_sec;
        f.score = worst_total / config_.disk_bottleneck_mb_per_sec;
        f.summary = process_name + " saturated Disk I/O at " + fmt1(worst_total) +
                    " MB/s (R:" + fmt1(worst->disk_read_mb) + " / W:" + fmt1(worst->disk_write_mb) +
                    " MB/s across " + std::to_string(saturated_count) + " intervals)";
        f.recommendation = "Profile Disk Usage (IO Time & Queue Depth) in WPA for " + process_name +
                           "; throttle background indexing or lower I/O priority (IoPriorityVeryLow).";
        out.push_back(std::move(f));
    }
}

} // namespace wintrace
