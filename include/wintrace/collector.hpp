#pragma once

#include "wintrace/telemetry_event.hpp"

#include <string>
#include <vector>

namespace wintrace {

struct SampleScenarioPaths {
    std::string baseline_jsonl;
    std::string post_update_jsonl;
    std::string optimized_jsonl;
    std::string device_b_jsonl;
    std::string wpa_export_csv;
};

class TelemetryCollector {
public:
    /// Collect live host telemetry using native Win32 PDH/PSAPI APIs on Windows
    /// or /proc telemetry on Linux for `duration_sec` seconds.
    static std::vector<TelemetryEvent> collect_live(const std::string& run_id,
                                                    const std::string& device_id,
                                                    int duration_sec,
                                                    int interval_ms = 1000);

    /// Generate realistic multi-device Windows ETW/PerfCounter benchmark scenarios:
    /// 1) baseline_kb5044.jsonl      (Healthy Windows 11 24H2 baseline on Surface Laptop)
    /// 2) post_update_kb5048.jsonl   (Post-update regression: MsMpEng CPU spike, OneDrive leak, Teams +68% startup regression after WinDiagSvc start, SearchIndexer Disk I/O saturation)
    /// 3) optimized_kb5048_v2.jsonl  (Optimized build showing measurable latency & memory recovery)
    /// 4) device_b_oem_8gb.jsonl     (Cross-device comparison: OEM 8GB laptop under memory pressure)
    /// 5) wpa_cpu_disk_sample.csv    (WPA wpaexporter CSV format sample)
    static SampleScenarioPaths generate_windows_benchmark_suite(const std::string& output_dir);

    /// Write events to a JSONL file.
    static void write_jsonl(const std::string& path, const std::vector<TelemetryEvent>& events);
};

} // namespace wintrace
