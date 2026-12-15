#include "wintrace/anomaly_detector.hpp"
#include "wintrace/collector.hpp"
#include "wintrace/config.hpp"
#include "wintrace/correlation_engine.hpp"
#include "wintrace/json_utils.hpp"
#include "wintrace/regression_analyzer.hpp"
#include "wintrace/report_generator.hpp"
#include "wintrace/storage_engine.hpp"

#include <cmath>
#include <filesystem>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

int g_passed = 0;
int g_failed = 0;

void expect(bool cond, const std::string& msg) {
    if (!cond) {
        throw std::runtime_error("Assertion failed: " + msg);
    }
}

template <typename Fn>
void run_test(const std::string& name, Fn fn) {
    try {
        fn();
        ++g_passed;
        std::cout << "  [PASS] " << name << "\n";
    } catch (const std::exception& ex) {
        ++g_failed;
        std::cerr << "  [FAIL] " << name << " -> " << ex.what() << "\n";
    }
}

void test_iso8601_and_jsonl_roundtrip() {
    const std::string sample =
        R"({"timestamp":"2026-12-15T10:00:00Z","device_id":"DEVICE_001","process_name":"example.exe","cpu_percent":24.5,"memory_mb":380,"disk_read_mb":12.4,"disk_write_mb":3.2,"event_type":"process_snapshot"})";

    auto parsed = wintrace::parse_telemetry_event_json(sample, "unit_run");
    expect(parsed.has_value(), "JSONL line must parse");
    expect(parsed->device_id == "DEVICE_001", "device_id match");
    expect(parsed->process_name == "example.exe", "process_name match");
    expect(std::abs(parsed->cpu_percent - 24.5) < 1e-6, "cpu_percent match");
    expect(std::abs(parsed->memory_mb - 380.0) < 1e-6, "memory_mb match");
    expect(parsed->epoch_ms > 0, "epoch_ms parsed");
    expect(wintrace::format_iso8601_utc_ms(parsed->epoch_ms) == "2026-12-15T10:00:00Z", "ISO roundtrip");

    std::string serialized = wintrace::telemetry_event_to_json(*parsed);
    auto reparsed = wintrace::parse_telemetry_event_json(serialized);
    expect(reparsed.has_value(), "reparse serialized event");
    expect(reparsed->process_name == "example.exe", "reparsed process_name");
}

void test_sqlite_storage_engine() {
    wintrace::StorageEngine db(":memory:");
    db.initialize_schema();

    std::vector<wintrace::TelemetryEvent> evs;
    for (int i = 0; i < 10; ++i) {
        wintrace::TelemetryEvent e;
        e.epoch_ms = 1797328800000LL + i * 5000LL;
        e.timestamp = wintrace::format_iso8601_utc_ms(e.epoch_ms);
        e.run_id = "test_run_1";
        e.device_id = "SURFACE_01";
        e.os_build = "Win11-24H2";
        e.process_name = "Teams.exe";
        e.cpu_percent = 15.0 + i;
        e.memory_mb = 400.0 + i * 2.0;
        e.event_type = "process_snapshot";
        evs.push_back(e);
    }

    size_t inserted = db.insert_events(evs, "Unit Test Run");
    expect(inserted == 10, "inserted 10 events");
    expect(db.total_event_count() == 10, "total_event_count == 10");

    auto queried = db.query_events_by_run("test_run_1");
    expect(queried.size() == 10, "queried 10 events");
    expect(queried.front().process_name == "Teams.exe", "process_name persisted");

    auto runs = db.list_runs();
    expect(runs.size() == 1 && runs.front().run_id == "test_run_1", "run metadata listed");
}

void test_welch_t_test_and_cohens_d() {
    std::vector<double> baseline = {10.1, 10.4, 9.8, 10.2, 9.9, 10.3, 10.0, 9.7, 10.2, 10.1};
    std::vector<double> regressed = {18.2, 18.9, 17.6, 18.4, 18.1, 19.0, 17.8, 18.5, 18.3, 18.7};
    std::vector<double> similar = {10.0, 10.5, 9.9, 10.1, 9.8, 10.2, 10.1, 9.9, 10.3, 10.0};

    auto [t_reg, p_reg] = wintrace::RegressionAnalyzer::welch_t_test(baseline, regressed);
    double d_reg = wintrace::RegressionAnalyzer::cohens_d(baseline, regressed);
    expect(t_reg > 20.0, "strong positive Welch t-stat on regression");
    expect(p_reg < 1e-6, "p-value < 1e-6 on clear regression");
    expect(d_reg > 5.0, "large Cohen's d on clear regression");

    auto [t_sim, p_sim] = wintrace::RegressionAnalyzer::welch_t_test(baseline, similar);
    expect(std::abs(t_sim) < 1.5 && p_sim > 0.2, "non-significant p-value on similar series");

    auto stats = wintrace::RegressionAnalyzer::compute_stats(baseline);
    expect(stats.count == 10, "stats count");
    expect(stats.p95 >= stats.p50 && stats.p99 >= stats.p95, "percentile monotonicity");
}

void test_memory_leak_and_cpu_spike_detection() {
    wintrace::EngineConfig cfg;
    wintrace::AnomalyDetector detector(cfg);

    std::vector<wintrace::TelemetryEvent> evs;
    const int64_t t0 = wintrace::parse_iso8601_utc_ms("2026-12-15T10:00:00Z");
    for (int i = 0; i < 30; ++i) {
        wintrace::TelemetryEvent leak;
        leak.epoch_ms = t0 + i * 10000LL; // every 10s -> 5 min span
        leak.timestamp = wintrace::format_iso8601_utc_ms(leak.epoch_ms);
        leak.run_id = "anom_run";
        leak.device_id = "DEV1";
        leak.process_name = "LeakyApp.exe";
        leak.cpu_percent = 5.0;
        leak.memory_mb = 200.0 + (i * 10.0 / 60.0) * 30.0; // +30 MB/min exact leak
        leak.event_type = "process_snapshot";
        evs.push_back(leak);

        wintrace::TelemetryEvent spike;
        spike.epoch_ms = t0 + i * 10000LL;
        spike.timestamp = wintrace::format_iso8601_utc_ms(spike.epoch_ms);
        spike.run_id = "anom_run";
        spike.device_id = "DEV1";
        spike.process_name = "Scanner.exe";
        spike.cpu_percent = (i == 15 || i == 16) ? 92.5 : 7.0;
        spike.memory_mb = 180.0;
        spike.event_type = "process_snapshot";
        evs.push_back(spike);
    }

    auto findings = detector.analyze(evs);
    bool found_leak = false;
    bool found_cpu = false;
    for (const auto& f : findings) {
        if (f.process_name == "LeakyApp.exe" && f.category == "MEMORY_LEAK") {
            found_leak = true;
            expect(f.score > 0.99, "OLS R^2 near 1.0 for linear memory leak");
        }
        if (f.process_name == "Scanner.exe" && f.category == "CPU_SPIKE") {
            found_cpu = true;
            expect(f.severity == wintrace::Severity::Critical, "92.5% CPU spike is CRITICAL");
        }
    }
    expect(found_leak, "detected LeakyApp.exe MEMORY_LEAK");
    expect(found_cpu, "detected Scanner.exe CPU_SPIKE");
}

void test_end_to_end_windows_benchmark_pipeline() {
    const std::string tmp_dir = (std::filesystem::temp_directory_path() / "wintrace_test_suite").string();
    auto paths = wintrace::TelemetryCollector::generate_windows_benchmark_suite(tmp_dir);

    wintrace::StorageEngine db(":memory:");
    db.initialize_schema();
    auto base_evs = wintrace::load_jsonl_file(paths.baseline_jsonl);
    auto upd_evs = wintrace::load_jsonl_file(paths.post_update_jsonl);
    auto opt_evs = wintrace::load_jsonl_file(paths.optimized_jsonl);
    auto wpa_evs = wintrace::load_wpa_csv_file(paths.wpa_export_csv, "wpa_csv_test");

    expect(wpa_evs.size() == 4, "parsed 4 WPA CSV rows");
    expect(wpa_evs.front().process_name == "Teams.exe" && wpa_evs.front().pid == 4120, "stripped WPA PID");

    db.insert_events(base_evs, "Baseline");
    db.insert_events(upd_evs, "Post-Update");
    db.insert_events(opt_evs, "Optimized");

    wintrace::EngineConfig cfg;
    wintrace::RegressionAnalyzer analyzer(cfg);

    auto reg = analyzer.compare(db.query_events_by_run("baseline_kb5044"),
                                db.query_events_by_run("post_update_kb5048"));
    expect(reg.critical_regressions >= 3, "detected >=3 critical regressions in KB5048");
    expect(reg.candidate_anomalies.size() >= 3, "detected CPU, memory leak, disk, startup anomalies");
    expect(!reg.root_cause_correlations.empty(), "correlated WinDiagTelemetrySvc / KB5048 root causes");

    auto opt = analyzer.compare(db.query_events_by_run("baseline_kb5044"),
                                db.query_events_by_run("optimized_kb5048_v2"));
    expect(opt.improvements >= 2, "verified measurable improvements in optimized build");
    expect(opt.critical_regressions == 0, "zero critical regressions in optimized build");

    std::string html = wintrace::ReportGenerator::render_html_dashboard(reg, base_evs, upd_evs);
    expect(html.find("WinTrace") != std::string::npos, "HTML dashboard rendered");
    std::string md = wintrace::ReportGenerator::render_markdown(reg);
    expect(md.find("Statistical Regression Matrix") != std::string::npos, "Markdown report rendered");

    std::filesystem::remove_all(tmp_dir);
}

} // namespace

int main() {
    std::cout << "Running WinTrace C++20 Test Suite...\n";
    run_test("ISO-8601 & JSONL Roundtrip", test_iso8601_and_jsonl_roundtrip);
    run_test("SQLite3 Storage Engine", test_sqlite_storage_engine);
    run_test("Welch's t-test & Cohen's d", test_welch_t_test_and_cohens_d);
    run_test("Memory Leak OLS & CPU Spike MAD Detection", test_memory_leak_and_cpu_spike_detection);
    run_test("End-to-End Windows Benchmark & WPA CSV Pipeline", test_end_to_end_windows_benchmark_pipeline);

    std::cout << "\nSummary: " << g_passed << " passed, " << g_failed << " failed.\n";
    return g_failed == 0 ? 0 : 1;
}
