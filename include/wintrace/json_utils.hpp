#pragma once

#include "wintrace/telemetry_event.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace wintrace {

/// Parse ISO-8601 UTC timestamp ("YYYY-MM-DDTHH:MM:SSZ" or with ".mmmZ") into epoch ms.
int64_t parse_iso8601_utc_ms(const std::string& iso);

/// Format epoch ms into ISO-8601 UTC string ("YYYY-MM-DDTHH:MM:SSZ").
std::string format_iso8601_utc_ms(int64_t epoch_ms);

/// Escape a string for safe JSON emission.
std::string json_escape(const std::string& input);

/// Serialize a TelemetryEvent into one compact JSON line.
std::string telemetry_event_to_json(const TelemetryEvent& ev);

/// Parse one JSONL line into a TelemetryEvent (returns std::nullopt on malformed line).
std::optional<TelemetryEvent> parse_telemetry_event_json(const std::string& line,
                                                         const std::string& default_run_id = "");

/// Load telemetry events from a JSONL file.
std::vector<TelemetryEvent> load_jsonl_file(const std::string& path,
                                            const std::string& default_run_id = "");

/// Load telemetry events exported from Windows Performance Analyzer (wpaexporter CSV).
std::vector<TelemetryEvent> load_wpa_csv_file(const std::string& path,
                                              const std::string& run_id,
                                              const std::string& device_id = "WINDOWS_HOST",
                                              const std::string& os_build = "Win11-24H2");

/// Serialize findings and regression report to pretty JSON.
std::string anomalies_to_json(const std::vector<AnomalyFinding>& anomalies,
                              const std::vector<CorrelationFinding>& correlations);
std::string regression_report_to_json(const RegressionReport& report);

} // namespace wintrace
