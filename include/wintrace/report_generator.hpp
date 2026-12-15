#pragma once

#include "wintrace/telemetry_event.hpp"

#include <string>
#include <vector>

namespace wintrace {

class ReportGenerator {
public:
    /// Render a concise Markdown executive telemetry report.
    static std::string render_markdown(const RegressionReport& report);

    /// Render a self-contained, interactive HTML5 Telemetry Intelligence Dashboard
    /// with time-series SVG/Canvas charts, baseline vs candidate comparison tables,
    /// anomaly drill-down cards, and root-cause correlation timeline.
    static std::string render_html_dashboard(
        const RegressionReport& report,
        const std::vector<TelemetryEvent>& baseline_events,
        const std::vector<TelemetryEvent>& candidate_events,
        const std::vector<RunSummary>& all_runs = {});

    /// Write text content to disk, creating parent directories if needed.
    static void write_file(const std::string& path, const std::string& content);
};

} // namespace wintrace
