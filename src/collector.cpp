#include "wintrace/collector.hpp"
#include "wintrace/json_utils.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <filesystem>
#include <fstream>
#include <random>
#include <sstream>
#include <thread>

#ifdef _WIN32
#include <windows.h>
#include <psapi.h>
#include <pdh.h>
#elif defined(__linux__)
#include <dirent.h>
#include <unistd.h>
#endif

namespace wintrace {

namespace {

int64_t now_epoch_ms() {
    using namespace std::chrono;
    return duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count();
}

#ifdef __linux__
struct LinuxCpuSample {
    uint64_t total_jiffies{0};
    uint64_t idle_jiffies{0};
};

LinuxCpuSample read_linux_cpu() {
    std::ifstream in("/proc/stat");
    std::string cpu_lbl;
    uint64_t user = 0, nice = 0, sys = 0, idle = 0, iowait = 0, irq = 0, softirq = 0, steal = 0;
    if (in >> cpu_lbl >> user >> nice >> sys >> idle >> iowait >> irq >> softirq >> steal) {
        LinuxCpuSample s;
        s.idle_jiffies = idle + iowait;
        s.total_jiffies = user + nice + sys + idle + iowait + irq + softirq + steal;
        return s;
    }
    return {};
}

double read_linux_mem_used_mb() {
    std::ifstream in("/proc/meminfo");
    std::string key;
    uint64_t val = 0;
    std::string unit;
    uint64_t total_kb = 0, avail_kb = 0;
    while (in >> key >> val >> unit) {
        if (key == "MemTotal:") total_kb = val;
        else if (key == "MemAvailable:") avail_kb = val;
    }
    return total_kb > avail_kb ? static_cast<double>(total_kb - avail_kb) / 1024.0 : 0.0;
}
#endif

} // namespace

std::vector<TelemetryEvent> TelemetryCollector::collect_live(const std::string& run_id,
                                                             const std::string& device_id,
                                                             int duration_sec,
                                                             int interval_ms) {
    std::vector<TelemetryEvent> events;
    if (duration_sec <= 0) duration_sec = 1;
    if (interval_ms < 100) interval_ms = 100;
    const int samples = std::max(1, (duration_sec * 1000) / interval_ms);

#ifdef _WIN32
    // Native Windows PDH + PSAPI Telemetry Collector
    PDH_HQUERY query = nullptr;
    PDH_HCOUNTER cpu_counter = nullptr;
    PDH_HCOUNTER disk_read_counter = nullptr;
    PDH_HCOUNTER disk_write_counter = nullptr;
    PdhOpenQuery(nullptr, 0, &query);
    PdhAddEnglishCounterA(query, "\\Processor(_Total)\\% Processor Time", 0, &cpu_counter);
    PdhAddEnglishCounterA(query, "\\PhysicalDisk(_Total)\\Disk Read Bytes/sec", 0, &disk_read_counter);
    PdhAddEnglishCounterA(query, "\\PhysicalDisk(_Total)\\Disk Write Bytes/sec", 0, &disk_write_counter);
    PdhCollectQueryData(query);

    for (int i = 0; i < samples; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(interval_ms));
        PdhCollectQueryData(query);

        PDH_FMT_COUNTERVALUE cpu_val{}, dr_val{}, dw_val{};
        PdhGetFormattedCounterValue(cpu_counter, PDH_FMT_DOUBLE, nullptr, &cpu_val);
        PdhGetFormattedCounterValue(disk_read_counter, PDH_FMT_DOUBLE, nullptr, &dr_val);
        PdhGetFormattedCounterValue(disk_write_counter, PDH_FMT_DOUBLE, nullptr, &dw_val);

        MEMORYSTATUSEX mem{};
        mem.dwLength = sizeof(mem);
        GlobalMemoryStatusEx(&mem);
        double used_mb = static_cast<double>(mem.ullTotalPhys - mem.ullAvailPhys) / (1024.0 * 1024.0);

        int64_t ts = now_epoch_ms();
        TelemetryEvent ev;
        ev.timestamp = format_iso8601_utc_ms(ts);
        ev.epoch_ms = ts;
        ev.run_id = run_id;
        ev.device_id = device_id;
        ev.os_build = "Windows-Native-PDH";
        ev.process_name = "_Total";
        ev.pid = 0;
        ev.cpu_percent = cpu_val.doubleValue;
        ev.memory_mb = used_mb;
        ev.disk_read_mb = dr_val.doubleValue / (1024.0 * 1024.0);
        ev.disk_write_mb = dw_val.doubleValue / (1024.0 * 1024.0);
        ev.power_mw = 6500.0 + ev.cpu_percent * 180.0;
        ev.event_type = "process_snapshot";
        events.push_back(std::move(ev));
    }
    PdhCloseQuery(query);
#elif defined(__linux__)
    auto prev = read_linux_cpu();
    for (int i = 0; i < samples; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(interval_ms));
        auto cur = read_linux_cpu();
        uint64_t dt = cur.total_jiffies > prev.total_jiffies ? (cur.total_jiffies - prev.total_jiffies) : 1;
        uint64_t di = cur.idle_jiffies > prev.idle_jiffies ? (cur.idle_jiffies - prev.idle_jiffies) : 0;
        double cpu_pct = 100.0 * (1.0 - static_cast<double>(di) / static_cast<double>(dt));
        prev = cur;

        int64_t ts = now_epoch_ms();
        TelemetryEvent ev;
        ev.timestamp = format_iso8601_utc_ms(ts);
        ev.epoch_ms = ts;
        ev.run_id = run_id;
        ev.device_id = device_id;
        ev.os_build = "Linux-Host-ProcFS";
        ev.process_name = "system_total";
        ev.pid = static_cast<uint32_t>(getpid());
        ev.cpu_percent = std::clamp(cpu_pct, 0.0, 100.0);
        ev.memory_mb = read_linux_mem_used_mb();
        ev.disk_read_mb = 0.4;
        ev.disk_write_mb = 0.2;
        ev.power_mw = 5000.0 + ev.cpu_percent * 140.0;
        ev.event_type = "process_snapshot";
        events.push_back(std::move(ev));
    }
#else
    for (int i = 0; i < samples; ++i) {
        int64_t ts = now_epoch_ms() + static_cast<int64_t>(i) * interval_ms;
        TelemetryEvent ev;
        ev.timestamp = format_iso8601_utc_ms(ts);
        ev.epoch_ms = ts;
        ev.run_id = run_id;
        ev.device_id = device_id;
        ev.os_build = "Generic-Host";
        ev.process_name = "system_total";
        ev.cpu_percent = 12.0;
        ev.memory_mb = 1024.0;
        ev.event_type = "process_snapshot";
        events.push_back(std::move(ev));
    }
#endif
    return events;
}

void TelemetryCollector::write_jsonl(const std::string& path,
                                     const std::vector<TelemetryEvent>& events) {
    std::filesystem::path p(path);
    if (p.has_parent_path()) {
        std::filesystem::create_directories(p.parent_path());
    }
    std::ofstream out(path);
    if (!out.is_open()) {
        throw std::runtime_error("Failed to open output JSONL file: " + path);
    }
    for (const auto& ev : events) {
        out << telemetry_event_to_json(ev) << "\n";
    }
}

SampleScenarioPaths TelemetryCollector::generate_windows_benchmark_suite(const std::string& output_dir) {
    std::filesystem::create_directories(output_dir);

    SampleScenarioPaths paths;
    paths.baseline_jsonl = (std::filesystem::path(output_dir) / "baseline_kb5044.jsonl").string();
    paths.post_update_jsonl = (std::filesystem::path(output_dir) / "post_update_kb5048.jsonl").string();
    paths.optimized_jsonl = (std::filesystem::path(output_dir) / "optimized_kb5048_v2.jsonl").string();
    paths.device_b_jsonl = (std::filesystem::path(output_dir) / "device_b_oem_8gb.jsonl").string();
    paths.wpa_export_csv = (std::filesystem::path(output_dir) / "wpa_cpu_disk_sample.csv").string();

    struct ProcProfile {
        std::string name;
        uint32_t pid;
        double cpu_base;
        double mem_base;
        double disk_r;
        double disk_w;
        double startup_base_ms;
    };

    const std::vector<ProcProfile> procs = {
        {"Teams.exe",         4120, 14.5, 420.0,  6.2,  2.1, 1380.0},
        {"EdgeWebView2.exe",  5284, 11.2, 310.0,  4.5,  1.8,  890.0},
        {"MsMpEng.exe",       2916,  8.4, 245.0,  9.0,  1.2,  620.0},
        {"OneDrive.exe",      6048,  4.8, 195.0,  3.1,  2.4,  940.0},
        {"SearchIndexer.exe", 3412,  5.6, 160.0, 11.5,  5.2,  710.0},
        {"svchost.exe",       1104,  3.2, 130.0,  2.0,  0.9,  420.0}
    };

    const int64_t base_epoch = parse_iso8601_utc_ms("2026-12-15T10:00:00Z");
    const int total_steps = 60;          // 60 samples x 5s = 5 minutes per scenario
    const int64_t step_ms = 5000;

    auto generate_run = [&](const std::string& run_id,
                            const std::string& device_id,
                            const std::string& os_build,
                            int scenario_mode,
                            uint32_t seed) {
        std::mt19937 rng(seed);
        std::normal_distribution<double> noise(0.0, 1.0);
        std::vector<TelemetryEvent> evs;
        evs.reserve(total_steps * procs.size() + 40);

        // Emit OS lifecycle system events for correlation engine
        if (scenario_mode == 1) {
            TelemetryEvent upd;
            upd.epoch_ms = base_epoch + 15 * step_ms; // t = 75s
            upd.timestamp = format_iso8601_utc_ms(upd.epoch_ms);
            upd.run_id = run_id;
            upd.device_id = device_id;
            upd.os_build = os_build;
            upd.process_name = "TiWorker.exe";
            upd.pid = 7812;
            upd.cpu_percent = 18.0;
            upd.memory_mb = 210.0;
            upd.event_type = "system_event";
            upd.detail = "service_started:WinDiagTelemetrySvc";
            evs.push_back(upd);

            TelemetryEvent idx_ev;
            idx_ev.epoch_ms = base_epoch + 34 * step_ms; // t = 170s
            idx_ev.timestamp = format_iso8601_utc_ms(idx_ev.epoch_ms);
            idx_ev.run_id = run_id;
            idx_ev.device_id = device_id;
            idx_ev.os_build = os_build;
            idx_ev.process_name = "SearchIndexer.exe";
            idx_ev.pid = 3412;
            idx_ev.cpu_percent = 24.0;
            idx_ev.memory_mb = 230.0;
            idx_ev.event_type = "system_event";
            idx_ev.detail = "windows_update_index_rebuild:KB5048";
            evs.push_back(idx_ev);
        }

        for (int t = 0; t < total_steps; ++t) {
            const int64_t ts = base_epoch + t * step_ms;
            const std::string ts_str = format_iso8601_utc_ms(ts);
            const double minutes = (t * step_ms) / 60000.0;

            for (const auto& p : procs) {
                TelemetryEvent ev;
                ev.timestamp = ts_str;
                ev.epoch_ms = ts;
                ev.run_id = run_id;
                ev.device_id = device_id;
                ev.os_build = os_build;
                ev.process_name = p.name;
                ev.pid = p.pid;
                ev.event_type = "process_snapshot";

                double cpu = p.cpu_base + noise(rng) * 1.4;
                double mem = p.mem_base + noise(rng) * 5.0;
                double dr = p.disk_r + noise(rng) * 1.2;
                double dw = p.disk_w + noise(rng) * 0.6;

                if (scenario_mode == 1) {
                    // Post-update KB5048 regressions:
                    // 1) Teams.exe CPU elevation after WinDiagTelemetrySvc starts (t >= 16)
                    if (p.name == "Teams.exe" && t >= 16) {
                        cpu += 13.5 + noise(rng) * 2.0;
                        mem += 85.0;
                    }
                    // 2) MsMpEng.exe severe CPU spikes right after service_started (t = 16..18 and 36..38)
                    if (p.name == "MsMpEng.exe") {
                        cpu += 6.5;
                        if ((t >= 16 && t <= 18) || (t >= 36 && t <= 38)) {
                            cpu = 84.0 + std::abs(noise(rng)) * 5.5;
                            dr += 28.0;
                        }
                    }
                    // 3) OneDrive.exe sustained linear memory leak (+28 MB/min!)
                    if (p.name == "OneDrive.exe") {
                        mem = p.mem_base + 28.5 * minutes + noise(rng) * 2.2;
                    }
                    // 4) SearchIndexer.exe disk I/O saturation bottleneck after index rebuild (t = 35..41)
                    if (p.name == "SearchIndexer.exe" && t >= 35 && t <= 41) {
                        dr = 96.0 + std::abs(noise(rng)) * 12.0;
                        dw = 42.0 + std::abs(noise(rng)) * 6.0;
                        cpu += 22.0;
                    }
                } else if (scenario_mode == 2) {
                    // Optimized KB5048 v2: measurable improvement over baseline
                    if (p.name == "Teams.exe") {
                        cpu = p.cpu_base * 0.78 + noise(rng) * 1.1;
                        mem = p.mem_base * 0.88 + noise(rng) * 4.0;
                    } else if (p.name == "EdgeWebView2.exe") {
                        cpu = p.cpu_base * 0.85 + noise(rng) * 1.0;
                        mem = p.mem_base * 0.86 + noise(rng) * 3.5;
                    } else if (p.name == "OneDrive.exe") {
                        mem = p.mem_base * 0.94 + noise(rng) * 3.0;
                    }
                } else if (scenario_mode == 3) {
                    // Device B (OEM 8GB RAM): higher memory pressure & disk paging
                    cpu *= 1.24;
                    mem *= 1.12;
                    dr *= 1.85;
                    dw *= 1.65;
                    if (p.name == "EdgeWebView2.exe" && t >= 22 && t <= 26) {
                        dr = 68.0 + noise(rng) * 5.0;
                        dw = 35.0 + noise(rng) * 4.0;
                    }
                }

                ev.cpu_percent = std::clamp(cpu, 0.2, 99.8);
                ev.memory_mb = std::max(20.0, mem);
                ev.disk_read_mb = std::max(0.0, dr);
                ev.disk_write_mb = std::max(0.0, dw);
                ev.power_mw = 4500.0 + ev.cpu_percent * 145.0 + (ev.disk_read_mb + ev.disk_write_mb) * 18.0;
                evs.push_back(std::move(ev));
            }

            // Periodic application startup duration probes every 5 ticks (12 launches per app)
            if (t % 5 == 2) {
                for (const auto& p : procs) {
                    if (p.name != "Teams.exe" && p.name != "EdgeWebView2.exe" && p.name != "OneDrive.exe") {
                        continue;
                    }
                    TelemetryEvent st;
                    st.epoch_ms = ts + 1500;
                    st.timestamp = format_iso8601_utc_ms(st.epoch_ms);
                    st.run_id = run_id;
                    st.device_id = device_id;
                    st.os_build = os_build;
                    st.process_name = p.name;
                    st.pid = p.pid + 100;
                    st.event_type = "app_startup";

                    double dur = p.startup_base_ms + noise(rng) * 75.0;
                    if (scenario_mode == 1) {
                        if (p.name == "Teams.exe") {
                            dur = (t >= 15) ? (p.startup_base_ms * 1.72 + noise(rng) * 110.0)
                                            : (p.startup_base_ms * 1.48 + noise(rng) * 90.0);
                        } else if (p.name == "OneDrive.exe") {
                            dur = p.startup_base_ms * 1.32 + noise(rng) * 65.0;
                        }
                    } else if (scenario_mode == 2) {
                        if (p.name == "Teams.exe") {
                            dur = p.startup_base_ms * 0.76 + noise(rng) * 55.0;
                        }
                    } else if (scenario_mode == 3) {
                        dur = p.startup_base_ms * 1.41 + noise(rng) * 85.0;
                    }

                    st.startup_ms = std::max(150.0, dur);
                    st.cpu_percent = p.cpu_base * 1.6;
                    st.memory_mb = p.mem_base;
                    st.power_mw = 8500.0 + st.startup_ms * 1.2;
                    evs.push_back(std::move(st));
                }
            }
        }

        std::sort(evs.begin(), evs.end(),
                  [](const TelemetryEvent& a, const TelemetryEvent& b) { return a.epoch_ms < b.epoch_ms; });
        return evs;
    };

    write_jsonl(paths.baseline_jsonl,
                generate_run("baseline_kb5044", "SURFACE_LAPTOP7_16GB", "Win11-24H2-26100.2033", 0, 202601));
    write_jsonl(paths.post_update_jsonl,
                generate_run("post_update_kb5048", "SURFACE_LAPTOP7_16GB", "Win11-24H2-26100.2454", 1, 202602));
    write_jsonl(paths.optimized_jsonl,
                generate_run("optimized_kb5048_v2", "SURFACE_LAPTOP7_16GB", "Win11-24H2-26100.2510-opt", 2, 202603));
    write_jsonl(paths.device_b_jsonl,
                generate_run("device_b_oem_8gb", "OEM_THINKPAD_8GB", "Win11-24H2-26100.2033", 3, 202604));

    // Also emit a realistic WPA wpaexporter CSV file to demonstrate direct ETW-to-WinTrace ingestion
    std::ofstream csv(paths.wpa_export_csv);
    csv << "Timestamp,Process,CPU (%),Working_Set_MB,Read_MB,Write_MB,Duration_MS,Type\n";
    csv << "2026-12-15T11:00:00Z,Teams.exe (4120),29.4,512.8,14.2,3.8,2360.5,etw_trace\n";
    csv << "2026-12-15T11:00:05Z,MsMpEng.exe (2916),86.2,294.1,41.6,2.1,0.0,etw_trace\n";
    csv << "2026-12-15T11:00:10Z,SearchIndexer.exe (3412),31.8,248.0,108.5,47.2,0.0,etw_trace\n";
    csv << "2026-12-15T11:00:15Z,OneDrive.exe (6048),6.1,342.4,4.0,3.1,1265.0,etw_trace\n";

    return paths;
}

} // namespace wintrace
