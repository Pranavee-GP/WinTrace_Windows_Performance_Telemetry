#include "wintrace/anomaly_detector.hpp"
#include "wintrace/collector.hpp"
#include "wintrace/config.hpp"
#include "wintrace/correlation_engine.hpp"
#include "wintrace/http_server.hpp"
#include "wintrace/json_utils.hpp"
#include "wintrace/regression_analyzer.hpp"
#include "wintrace/report_generator.hpp"
#include "wintrace/storage_engine.hpp"

#include <iomanip>
#include <iostream>
#include <string>
#include <unordered_map>
#include <vector>

namespace {

void print_usage() {
    std::cout << R"(
WinTrace v1.0.0 — Windows Performance & Telemetry Intelligence Platform (C++20)
================================================================================
Usage: wintrace <command> [options]

Commands:
  demo [--out-dir <dir>]
      Run complete end-to-end Windows telemetry pipeline:
      generate multi-device traces -> ingest into SQLite -> detect anomalies ->
      correlate root causes -> run Welch t-test regression analysis -> export
      Markdown, JSON, and interactive HTML5 dashboards.

  generate-sample --out <dir>
      Generate realistic Windows 11 24H2 benchmark JSONL & WPA CSV datasets.

  collect --out <file.jsonl> [--duration <sec>] [--interval-ms <ms>] [--run-id <id>] [--device <id>]
      Collect live OS telemetry via Win32 PDH/PSAPI (Windows) or /proc (Linux).

  ingest --input <file.jsonl|file.csv> --run-id <id> [--db <path>] [--label <text>]
      Normalize and batch-ingest JSONL or WPA-exported CSV telemetry into SQLite.

  analyze --run-id <id> [--db <path>] [--out <report.json>]
      Run bottleneck anomaly detection & OS event correlation on a stored run.

  compare --baseline <runA> --candidate <runB> [--db <path>] [--out <report.json>] [--md <report.md>]
      Statistically compare two runs (Welch's t-test, p-value, Cohen's d, P95).

  dashboard --baseline <runA> --candidate <runB> --out <dashboard.html> [--db <path>]
      Render a self-contained interactive HTML5 Telemetry Intelligence Dashboard.

  serve [--db <path>] [--port <port>] [--baseline <runA>] [--candidate <runB>]
      Launch embedded HTTP server for live dashboard & REST API (/api/runs, /api/compare).
)" << std::endl;
}

std::unordered_map<std::string, std::string> parse_flags(int argc, char** argv, int start_idx) {
    std::unordered_map<std::string, std::string> flags;
    for (int i = start_idx; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg.rfind("--", 0) == 0) {
            if (i + 1 < argc && std::string(argv[i + 1]).rfind("--", 0) != 0) {
                flags[arg] = argv[++i];
            } else {
                flags[arg] = "true";
            }
        }
    }
    return flags;
}

std::string get_flag(const std::unordered_map<std::string, std::string>& flags,
                     const std::string& key,
                     const std::string& def = "") {
    auto it = flags.find(key);
    return it != flags.end() ? it->second : def;
}

bool ends_with(const std::string& s, const std::string& suffix) {
    return s.size() >= suffix.size() &&
           s.compare(s.size() - suffix.size(), suffix.size(), suffix) == 0;
}

void print_regression_summary(const wintrace::RegressionReport& r) {
    std::cout << "\n====================================================================\n"
              << " WinTrace Regression Summary: " << r.baseline_run_id
              << "  vs  " << r.candidate_run_id << "\n"
              << " Devices: " << r.baseline_device << " vs " << r.candidate_device << "\n"
              << " Critical Regressions: " << r.critical_regressions
              << " | Warnings: " << r.warning_regressions
              << " | Improvements: " << r.improvements << "\n"
              << "====================================================================\n";

    std::cout << std::left << std::setw(19) << "Process"
              << std::setw(13) << "Metric"
              << std::right << std::setw(10) << "BaseMean"
              << std::setw(10) << "CandMean"
              << std::setw(10) << "Delta%"
              << std::setw(10) << "p-val"
              << std::setw(9) << "CohenD"
              << "  Verdict\n"
              << std::string(96, '-') << "\n";

    for (const auto& c : r.comparisons) {
        if (c.verdict == wintrace::RegressionVerdict::Neutral && std::abs(c.delta_pct) < 5.0) continue;
        std::cout << std::left << std::setw(19) << c.process_name
                  << std::setw(13) << c.metric_name
                  << std::right << std::fixed << std::setprecision(2)
                  << std::setw(10) << c.baseline.mean
                  << std::setw(10) << c.candidate.mean
                  << std::setw(9) << std::showpos << c.delta_pct << std::noshowpos << "%"
                  << std::setw(10) << std::setprecision(4) << c.p_value
                  << std::setw(9) << std::setprecision(2) << c.cohens_d
                  << "  " << wintrace::verdict_to_string(c.verdict) << "\n";
    }

    if (!r.candidate_anomalies.empty()) {
        std::cout << "\n[Detected Bottlenecks in " << r.candidate_run_id << "]\n";
        for (const auto& a : r.candidate_anomalies) {
            std::cout << "  * [" << wintrace::severity_to_string(a.severity) << "] "
                      << a.category << " (" << a.process_name << "): " << a.summary << "\n";
        }
    }

    if (!r.root_cause_correlations.empty()) {
        std::cout << "\n[Root-Cause Event Correlations]\n";
        for (const auto& cf : r.root_cause_correlations) {
            std::cout << "  -> " << cf.explanation
                      << " [conf=" << std::fixed << std::setprecision(0)
                      << (cf.confidence * 100.0) << "%]\n";
        }
    }
    std::cout << std::endl;
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        print_usage();
        return 1;
    }

    const std::string cmd = argv[1];
    if (cmd == "-h" || cmd == "--help" || cmd == "help") {
        print_usage();
        return 0;
    }

    try {
        auto cfg = wintrace::EngineConfig::load();
        const auto flags = parse_flags(argc, argv, 2);
        const std::string db_path = get_flag(flags, "--db", cfg.db_path);

        if (cmd == "generate-sample") {
            const std::string out_dir = get_flag(flags, "--out", "./data/generated");
            auto paths = wintrace::TelemetryCollector::generate_windows_benchmark_suite(out_dir);
            std::cout << "[WinTrace] Generated Windows ETW/PerfCounter benchmark suite in " << out_dir << ":\n"
                      << "  - " << paths.baseline_jsonl << "\n"
                      << "  - " << paths.post_update_jsonl << "\n"
                      << "  - " << paths.optimized_jsonl << "\n"
                      << "  - " << paths.device_b_jsonl << "\n"
                      << "  - " << paths.wpa_export_csv << "\n";
            return 0;
        }

        if (cmd == "collect") {
            const std::string out_file = get_flag(flags, "--out", "./data/live_capture.jsonl");
            const int duration = std::stoi(get_flag(flags, "--duration", "5"));
            const int interval = std::stoi(get_flag(flags, "--interval-ms", "1000"));
            const std::string run_id = get_flag(flags, "--run-id", "live_capture");
            const std::string device_id = get_flag(flags, "--device", "HOST_WORKSTATION");
            auto evs = wintrace::TelemetryCollector::collect_live(run_id, device_id, duration, interval);
            wintrace::TelemetryCollector::write_jsonl(out_file, evs);
            std::cout << "[WinTrace] Captured " << evs.size() << " live telemetry snapshots -> " << out_file << "\n";
            return 0;
        }

        if (cmd == "ingest") {
            const std::string input = get_flag(flags, "--input");
            const std::string run_id = get_flag(flags, "--run-id", "ingested_run");
            const std::string label = get_flag(flags, "--label", run_id);
            if (input.empty()) {
                std::cerr << "Error: --input <file.jsonl|file.csv> is required.\n";
                return 1;
            }
            wintrace::StorageEngine storage(db_path);
            storage.initialize_schema();
            std::vector<wintrace::TelemetryEvent> evs = ends_with(input, ".csv")
                ? wintrace::load_wpa_csv_file(input, run_id)
                : wintrace::load_jsonl_file(input, run_id);
            size_t n = storage.insert_events(evs, label);
            std::cout << "[WinTrace] Ingested " << n << " events into " << db_path
                      << " (run_id=" << run_id << ")\n";
            return 0;
        }

        if (cmd == "analyze") {
            const std::string run_id = get_flag(flags, "--run-id");
            if (run_id.empty()) {
                std::cerr << "Error: --run-id <id> is required.\n";
                return 1;
            }
            wintrace::StorageEngine storage(db_path);
            storage.initialize_schema();
            auto evs = storage.query_events_by_run(run_id);
            wintrace::AnomalyDetector detector(cfg);
            auto anomalies = detector.analyze(evs);
            storage.save_anomalies(run_id, anomalies);
            wintrace::CorrelationEngine correlator(cfg);
            auto correlations = correlator.correlate(evs, anomalies);

            const std::string json_out = wintrace::anomalies_to_json(anomalies, correlations);
            const std::string out_path = get_flag(flags, "--out");
            if (!out_path.empty()) {
                wintrace::ReportGenerator::write_file(out_path, json_out);
                std::cout << "[WinTrace] Wrote anomaly & correlation report -> " << out_path << "\n";
            } else {
                std::cout << json_out;
            }
            return 0;
        }

        if (cmd == "compare") {
            const std::string base_id = get_flag(flags, "--baseline");
            const std::string cand_id = get_flag(flags, "--candidate");
            if (base_id.empty() || cand_id.empty()) {
                std::cerr << "Error: --baseline <runA> and --candidate <runB> are required.\n";
                return 1;
            }
            wintrace::StorageEngine storage(db_path);
            storage.initialize_schema();
            auto base_evs = storage.query_events_by_run(base_id);
            auto cand_evs = storage.query_events_by_run(cand_id);

            wintrace::RegressionAnalyzer analyzer(cfg);
            auto report = analyzer.compare(base_evs, cand_evs);
            storage.save_anomalies(cand_id, report.candidate_anomalies);
            print_regression_summary(report);

            if (const std::string out_json = get_flag(flags, "--out"); !out_json.empty()) {
                wintrace::ReportGenerator::write_file(out_json, wintrace::regression_report_to_json(report));
                std::cout << "[WinTrace] Saved JSON regression report -> " << out_json << "\n";
            }
            if (const std::string out_md = get_flag(flags, "--md"); !out_md.empty()) {
                wintrace::ReportGenerator::write_file(out_md, wintrace::ReportGenerator::render_markdown(report));
                std::cout << "[WinTrace] Saved Markdown report -> " << out_md << "\n";
            }
            return 0;
        }

        if (cmd == "dashboard") {
            const std::string base_id = get_flag(flags, "--baseline");
            const std::string cand_id = get_flag(flags, "--candidate");
            const std::string out_html = get_flag(flags, "--out", "./reports/wintrace_dashboard.html");
            if (base_id.empty() || cand_id.empty()) {
                std::cerr << "Error: --baseline <runA> and --candidate <runB> are required.\n";
                return 1;
            }
            wintrace::StorageEngine storage(db_path);
            storage.initialize_schema();
            auto base_evs = storage.query_events_by_run(base_id);
            auto cand_evs = storage.query_events_by_run(cand_id);
            wintrace::RegressionAnalyzer analyzer(cfg);
            auto report = analyzer.compare(base_evs, cand_evs);
            auto html = wintrace::ReportGenerator::render_html_dashboard(report, base_evs, cand_evs);
            wintrace::ReportGenerator::write_file(out_html, html);
            std::cout << "[WinTrace] Generated interactive HTML5 dashboard -> " << out_html << "\n";
            return 0;
        }

        if (cmd == "serve") {
            if (const std::string port_str = get_flag(flags, "--port"); !port_str.empty()) {
                cfg.http_port = std::stoi(port_str);
            }
            wintrace::StorageEngine storage(db_path);
            storage.initialize_schema();
            wintrace::HttpServer server(storage, cfg);
            server.serve(get_flag(flags, "--baseline"), get_flag(flags, "--candidate"));
            return 0;
        }

        if (cmd == "demo") {
            const std::string out_dir = get_flag(flags, "--out-dir", "./reports");
            const std::string sample_dir = out_dir + "/samples";
            const std::string demo_db = out_dir + "/wintrace_demo.db";

            std::cout << "[1/5] Generating Windows 11 24H2 ETW/PerfCounter benchmark suite...\n";
            auto paths = wintrace::TelemetryCollector::generate_windows_benchmark_suite(sample_dir);

            std::cout << "[2/5] Initializing SQLite WAL Telemetry Store (" << demo_db << ")...\n";
            wintrace::StorageEngine storage(demo_db);
            storage.initialize_schema();
            size_t n1 = storage.insert_events(wintrace::load_jsonl_file(paths.baseline_jsonl), "Baseline KB5044");
            size_t n2 = storage.insert_events(wintrace::load_jsonl_file(paths.post_update_jsonl), "Post-Update KB5048");
            size_t n3 = storage.insert_events(wintrace::load_jsonl_file(paths.optimized_jsonl), "Optimized KB5048 v2");
            size_t n4 = storage.insert_events(wintrace::load_jsonl_file(paths.device_b_jsonl), "OEM ThinkPad 8GB");
            size_t n5 = storage.insert_events(wintrace::load_wpa_csv_file(paths.wpa_export_csv, "wpa_etw_capture"), "WPA ETW CSV");
            std::cout << "      Ingested " << (n1 + n2 + n3 + n4 + n5) << " normalized telemetry events across 5 runs.\n";

            std::cout << "[3/5] Running Statistical Regression & Root-Cause Analysis (Baseline vs Post-Update KB5048)...\n";
            auto base_evs = storage.query_events_by_run("baseline_kb5044");
            auto upd_evs = storage.query_events_by_run("post_update_kb5048");
            auto opt_evs = storage.query_events_by_run("optimized_kb5048_v2");

            wintrace::RegressionAnalyzer analyzer(cfg);
            auto reg_report = analyzer.compare(base_evs, upd_evs);
            storage.save_anomalies("post_update_kb5048", reg_report.candidate_anomalies);
            print_regression_summary(reg_report);

            std::cout << "[4/5] Validating Optimized Build Recovery (Baseline vs Optimized KB5048 v2)...\n";
            auto opt_report = analyzer.compare(base_evs, opt_evs);
            print_regression_summary(opt_report);

            std::cout << "[5/5] Exporting JSON, Markdown, and Interactive HTML5 Dashboards...\n";
            wintrace::ReportGenerator::write_file(out_dir + "/regression_kb5048.json",
                                                  wintrace::regression_report_to_json(reg_report));
            wintrace::ReportGenerator::write_file(out_dir + "/regression_kb5048.md",
                                                  wintrace::ReportGenerator::render_markdown(reg_report));
            wintrace::ReportGenerator::write_file(out_dir + "/wintrace_dashboard.html",
                                                  wintrace::ReportGenerator::render_html_dashboard(reg_report, base_evs, upd_evs));
            wintrace::ReportGenerator::write_file(out_dir + "/wintrace_optimized_dashboard.html",
                                                  wintrace::ReportGenerator::render_html_dashboard(opt_report, base_evs, opt_evs));

            std::cout << "[WinTrace] Demo completed successfully! Artifacts written to " << out_dir << "/\n";
            return 0;
        }

        std::cerr << "Unknown command: " << cmd << "\n";
        print_usage();
        return 1;
    } catch (const std::exception& ex) {
        std::cerr << "[WinTrace ERROR] " << ex.what() << "\n";
        return 1;
    }
}
