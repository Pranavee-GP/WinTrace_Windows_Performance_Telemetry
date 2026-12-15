#include "wintrace/correlation_engine.hpp"
#include "wintrace/json_utils.hpp"

#include <algorithm>
#include <cmath>
#include <iomanip>
#include <sstream>

namespace wintrace {

namespace {

std::string fmt1(double v) {
    std::ostringstream oss;
    oss << std::fixed << std::setprecision(1) << v;
    return oss.str();
}

} // namespace

CorrelationEngine::CorrelationEngine(const EngineConfig& config) : config_(config) {}

std::vector<CorrelationFinding> CorrelationEngine::correlate(
    const std::vector<TelemetryEvent>& events,
    const std::vector<AnomalyFinding>& anomalies) const {

    std::vector<const TelemetryEvent*> sys_events;
    for (const auto& ev : events) {
        if (ev.event_type == "system_event") {
            sys_events.push_back(&ev);
        }
    }
    if (sys_events.empty()) return {};

    const int64_t window_ms = static_cast<int64_t>(config_.correlation_window_sec) * 1000LL;
    std::vector<CorrelationFinding> findings;

    // 1. Correlate system events against detected anomaly peaks
    for (const auto* sev : sys_events) {
        for (const auto& anom : anomalies) {
            const int64_t anom_ms = parse_iso8601_utc_ms(anom.timestamp);
            const int64_t delta_ms = anom_ms - sev->epoch_ms;
            if (delta_ms >= 0 && delta_ms <= window_ms * 3) {
                CorrelationFinding cf;
                cf.trigger_timestamp = sev->timestamp;
                cf.trigger_event = sev->detail.empty() ? ("system_event:" + sev->process_name) : sev->detail;
                cf.impacted_process = anom.process_name;
                cf.impact_category = anom.category;
                cf.lag_seconds = static_cast<double>(delta_ms) / 1000.0;
                cf.impact_magnitude = anom.metric_value;
                // Closer temporal proximity & matching process raise root-cause confidence
                double proximity = 1.0 - std::min(1.0, cf.lag_seconds / (3.0 * config_.correlation_window_sec));
                double proc_bonus = (sev->process_name == anom.process_name) ? 0.18 : 0.0;
                cf.confidence = std::clamp(0.55 + 0.35 * proximity + proc_bonus, 0.50, 0.98);

                cf.explanation = "System event '" + cf.trigger_event + "' at " + sev->timestamp +
                                 " preceded " + anom.process_name + " " + anom.category +
                                 " by " + fmt1(cf.lag_seconds) + "s (value=" + fmt1(anom.metric_value) + ").";
                findings.push_back(std::move(cf));
            }
        }

        // 2. Also detect immediate post-trigger CPU/startup shifts directly from raw stream
        for (const auto& ev : events) {
            if (ev.event_type != "app_startup") continue;
            const int64_t delta_ms = ev.epoch_ms - sev->epoch_ms;
            if (delta_ms >= 0 && delta_ms <= window_ms && ev.startup_ms >= config_.startup_warning_ms) {
                bool dup = false;
                for (const auto& existing : findings) {
                    if (existing.trigger_timestamp == sev->timestamp &&
                        existing.impacted_process == ev.process_name &&
                        existing.impact_category == "STARTUP_REGRESSION") {
                        dup = true;
                        break;
                    }
                }
                if (!dup) {
                    CorrelationFinding cf;
                    cf.trigger_timestamp = sev->timestamp;
                    cf.trigger_event = sev->detail.empty() ? ("system_event:" + sev->process_name) : sev->detail;
                    cf.impacted_process = ev.process_name;
                    cf.impact_category = "STARTUP_REGRESSION";
                    cf.lag_seconds = static_cast<double>(delta_ms) / 1000.0;
                    cf.impact_magnitude = ev.startup_ms;
                    cf.confidence = 0.89;
                    cf.explanation = "System event '" + cf.trigger_event + "' triggered elevated cold-start latency (" +
                                     fmt1(ev.startup_ms) + " ms) in " + ev.process_name + " after " +
                                     fmt1(cf.lag_seconds) + "s.";
                    findings.push_back(std::move(cf));
                }
            }
        }
    }

    std::sort(findings.begin(), findings.end(),
              [](const CorrelationFinding& a, const CorrelationFinding& b) {
                  return a.confidence > b.confidence;
              });
    return findings;
}

} // namespace wintrace
