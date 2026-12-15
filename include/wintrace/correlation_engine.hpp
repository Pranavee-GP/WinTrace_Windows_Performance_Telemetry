#pragma once

#include "wintrace/config.hpp"
#include "wintrace/telemetry_event.hpp"

#include <vector>

namespace wintrace {

/// Correlates OS system events (service starts, Windows Updates, power transitions)
/// with downstream process CPU spikes, startup regressions, and I/O bottlenecks.
class CorrelationEngine {
public:
    explicit CorrelationEngine(const EngineConfig& config);

    std::vector<CorrelationFinding> correlate(
        const std::vector<TelemetryEvent>& events,
        const std::vector<AnomalyFinding>& anomalies) const;

private:
    EngineConfig config_;
};

} // namespace wintrace
