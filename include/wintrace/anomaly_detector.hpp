#pragma once

#include "wintrace/config.hpp"
#include "wintrace/telemetry_event.hpp"

#include <vector>

namespace wintrace {

/// Detects performance bottlenecks across process telemetry streams:
/// - CPU spikes (Modified Z-Score via MAD + absolute threshold)
/// - Sustained memory growth / leaks (Ordinary Least Squares slope + R^2)
/// - Abnormal application startup duration (P95/IQR + threshold)
/// - Disk I/O saturation bottlenecks
class AnomalyDetector {
public:
    explicit AnomalyDetector(const EngineConfig& config);

    std::vector<AnomalyFinding> analyze(const std::vector<TelemetryEvent>& events) const;

private:
    EngineConfig config_;

    void detect_cpu_spikes(const std::string& process_name,
                           const std::vector<const TelemetryEvent*>& series,
                           std::vector<AnomalyFinding>& out) const;

    void detect_memory_leaks(const std::string& process_name,
                             const std::vector<const TelemetryEvent*>& series,
                             std::vector<AnomalyFinding>& out) const;

    void detect_startup_anomalies(const std::string& process_name,
                                  const std::vector<const TelemetryEvent*>& series,
                                  std::vector<AnomalyFinding>& out) const;

    void detect_disk_bottlenecks(const std::string& process_name,
                                 const std::vector<const TelemetryEvent*>& series,
                                 std::vector<AnomalyFinding>& out) const;
};

} // namespace wintrace
