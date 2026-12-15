#include "wintrace/json_utils.hpp"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <ctime>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <stdexcept>
#include <unordered_map>

namespace wintrace {

namespace {

int64_t timegm_portable(std::tm* tm_utc) {
#ifdef _WIN32
    return static_cast<int64_t>(_mkgmtime(tm_utc));
#else
    return static_cast<int64_t>(timegm(tm_utc));
#endif
}

std::tm gmtime_portable(std::time_t t) {
    std::tm out{};
#ifdef _WIN32
    gmtime_s(&out, &t);
#else
    gmtime_r(&t, &out);
#endif
    return out;
}

void skip_ws(const std::string& s, size_t& i) {
    while (i < s.size() && std::isspace(static_cast<unsigned char>(s[i]))) ++i;
}

std::optional<std::string> parse_json_string(const std::string& s, size_t& i) {
    skip_ws(s, i);
    if (i >= s.size() || s[i] != '"') return std::nullopt;
    ++i;
    std::string out;
    while (i < s.size()) {
        char c = s[i++];
        if (c == '"') return out;
        if (c == '\\' && i < s.size()) {
            char esc = s[i++];
            switch (esc) {
                case '"':  out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                case '/':  out.push_back('/'); break;
                case 'n':  out.push_back('\n'); break;
                case 'r':  out.push_back('\r'); break;
                case 't':  out.push_back('\t'); break;
                default:   out.push_back(esc); break;
            }
        } else {
            out.push_back(c);
        }
    }
    return std::nullopt;
}

std::optional<std::string> parse_json_raw_value(const std::string& s, size_t& i) {
    skip_ws(s, i);
    if (i >= s.size()) return std::nullopt;
    if (s[i] == '"') {
        return parse_json_string(s, i);
    }
    size_t start = i;
    while (i < s.size() && s[i] != ',' && s[i] != '}' && !std::isspace(static_cast<unsigned char>(s[i]))) {
        ++i;
    }
    if (start == i) return std::nullopt;
    return s.substr(start, i - start);
}

std::vector<std::string> split_csv_line(const std::string& line) {
    std::vector<std::string> cols;
    std::string cur;
    bool in_quotes = false;
    for (size_t i = 0; i < line.size(); ++i) {
        char c = line[i];
        if (c == '"') {
            in_quotes = !in_quotes;
        } else if (c == ',' && !in_quotes) {
            cols.push_back(cur);
            cur.clear();
        } else if (c != '\r') {
            cur.push_back(c);
        }
    }
    cols.push_back(cur);
    return cols;
}

std::string to_lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

std::string fmt_num(double v, int prec = 2) {
    if (!std::isfinite(v)) return "0.0";
    std::ostringstream oss;
    oss << std::fixed << std::setprecision(prec) << v;
    return oss.str();
}

} // namespace

int64_t parse_iso8601_utc_ms(const std::string& iso) {
    if (iso.size() < 19) return 0;
    std::tm tm_utc{};
    int year = 0, mon = 0, day = 0, hour = 0, min = 0, sec = 0;
    if (std::sscanf(iso.c_str(), "%d-%d-%dT%d:%d:%d",
                    &year, &mon, &day, &hour, &min, &sec) != 6) {
        return 0;
    }
    tm_utc.tm_year = year - 1900;
    tm_utc.tm_mon = mon - 1;
    tm_utc.tm_mday = day;
    tm_utc.tm_hour = hour;
    tm_utc.tm_min = min;
    tm_utc.tm_sec = sec;

    int64_t ms = 0;
    auto dot = iso.find('.');
    if (dot != std::string::npos) {
        size_t p = dot + 1;
        std::string frac;
        while (p < iso.size() && std::isdigit(static_cast<unsigned char>(iso[p])) && frac.size() < 3) {
            frac.push_back(iso[p++]);
        }
        while (frac.size() < 3) frac.push_back('0');
        ms = std::stoll(frac);
    }
    return timegm_portable(&tm_utc) * 1000LL + ms;
}

std::string format_iso8601_utc_ms(int64_t epoch_ms) {
    std::time_t secs = static_cast<std::time_t>(epoch_ms / 1000LL);
    std::tm tm_utc = gmtime_portable(secs);
    char buf[80];
    std::snprintf(buf, sizeof(buf), "%04d-%02d-%02dT%02d:%02d:%02dZ",
                  tm_utc.tm_year + 1900, tm_utc.tm_mon + 1, tm_utc.tm_mday,
                  tm_utc.tm_hour, tm_utc.tm_min, tm_utc.tm_sec);
    return std::string(buf);
}

std::string json_escape(const std::string& input) {
    std::string out;
    out.reserve(input.size() + 8);
    for (char c : input) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:   out.push_back(c); break;
        }
    }
    return out;
}

std::string telemetry_event_to_json(const TelemetryEvent& ev) {
    std::ostringstream oss;
    oss << "{"
        << "\"timestamp\":\"" << json_escape(ev.timestamp) << "\","
        << "\"run_id\":\"" << json_escape(ev.run_id) << "\","
        << "\"device_id\":\"" << json_escape(ev.device_id) << "\","
        << "\"os_build\":\"" << json_escape(ev.os_build) << "\","
        << "\"process_name\":\"" << json_escape(ev.process_name) << "\","
        << "\"pid\":" << ev.pid << ","
        << "\"cpu_percent\":" << fmt_num(ev.cpu_percent, 2) << ","
        << "\"memory_mb\":" << fmt_num(ev.memory_mb, 2) << ","
        << "\"disk_read_mb\":" << fmt_num(ev.disk_read_mb, 2) << ","
        << "\"disk_write_mb\":" << fmt_num(ev.disk_write_mb, 2) << ","
        << "\"startup_ms\":" << fmt_num(ev.startup_ms, 2) << ","
        << "\"power_mw\":" << fmt_num(ev.power_mw, 2) << ","
        << "\"event_type\":\"" << json_escape(ev.event_type) << "\"";
    if (!ev.detail.empty()) {
        oss << ",\"detail\":\"" << json_escape(ev.detail) << "\"";
    }
    oss << "}";
    return oss.str();
}

std::optional<TelemetryEvent> parse_telemetry_event_json(const std::string& line,
                                                         const std::string& default_run_id) {
    size_t i = 0;
    skip_ws(line, i);
    if (i >= line.size() || line[i] != '{') return std::nullopt;
    ++i;

    std::unordered_map<std::string, std::string> fields;
    while (i < line.size()) {
        skip_ws(line, i);
        if (i < line.size() && line[i] == '}') break;
        auto key = parse_json_string(line, i);
        if (!key) return std::nullopt;
        skip_ws(line, i);
        if (i >= line.size() || line[i] != ':') return std::nullopt;
        ++i;
        auto val = parse_json_raw_value(line, i);
        if (!val) return std::nullopt;
        fields[*key] = *val;
        skip_ws(line, i);
        if (i < line.size() && line[i] == ',') ++i;
    }

    if (fields.find("timestamp") == fields.end() || fields.find("process_name") == fields.end()) {
        return std::nullopt;
    }

    auto get_str = [&](const std::string& k, const std::string& def = "") {
        auto it = fields.find(k);
        return (it != fields.end() && it->second != "null") ? it->second : def;
    };
    auto get_dbl = [&](const std::string& k) {
        auto it = fields.find(k);
        if (it == fields.end() || it->second == "null") return 0.0;
        try { return std::stod(it->second); } catch (...) { return 0.0; }
    };
    auto get_u32 = [&](const std::string& k) -> uint32_t {
        auto it = fields.find(k);
        if (it == fields.end() || it->second == "null") return 0;
        try { return static_cast<uint32_t>(std::stoul(it->second)); } catch (...) { return 0; }
    };

    TelemetryEvent ev;
    ev.timestamp = get_str("timestamp");
    ev.epoch_ms = parse_iso8601_utc_ms(ev.timestamp);
    ev.run_id = get_str("run_id", default_run_id);
    if (ev.run_id.empty()) ev.run_id = default_run_id.empty() ? "default_run" : default_run_id;
    ev.device_id = get_str("device_id", "DEVICE_001");
    ev.os_build = get_str("os_build", "Win11-24H2");
    ev.process_name = get_str("process_name");
    ev.pid = get_u32("pid");
    ev.cpu_percent = get_dbl("cpu_percent");
    ev.memory_mb = get_dbl("memory_mb");
    ev.disk_read_mb = get_dbl("disk_read_mb");
    ev.disk_write_mb = get_dbl("disk_write_mb");
    ev.startup_ms = get_dbl("startup_ms");
    ev.power_mw = get_dbl("power_mw");
    ev.event_type = get_str("event_type", "process_snapshot");
    ev.detail = get_str("detail");
    return ev;
}

std::vector<TelemetryEvent> load_jsonl_file(const std::string& path,
                                            const std::string& default_run_id) {
    std::ifstream in(path);
    if (!in.is_open()) {
        throw std::runtime_error("Failed to open JSONL file: " + path);
    }
    std::vector<TelemetryEvent> events;
    std::string line;
    while (std::getline(in, line)) {
        if (line.empty()) continue;
        if (auto ev = parse_telemetry_event_json(line, default_run_id); ev.has_value()) {
            events.push_back(std::move(*ev));
        }
    }
    return events;
}

std::vector<TelemetryEvent> load_wpa_csv_file(const std::string& path,
                                              const std::string& run_id,
                                              const std::string& device_id,
                                              const std::string& os_build) {
    std::ifstream in(path);
    if (!in.is_open()) {
        throw std::runtime_error("Failed to open WPA CSV file: " + path);
    }
    std::string header_line;
    if (!std::getline(in, header_line)) return {};
    auto headers = split_csv_line(header_line);
    std::unordered_map<std::string, size_t> col_idx;
    for (size_t i = 0; i < headers.size(); ++i) {
        col_idx[to_lower(headers[i])] = i;
    }

    auto find_col = [&](std::initializer_list<const char*> candidates) -> std::optional<size_t> {
        for (const char* name : candidates) {
            auto it = col_idx.find(name);
            if (it != col_idx.end()) return it->second;
        }
        return std::nullopt;
    };

    const auto ts_col = find_col({"timestamp", "time", "datetime"});
    const auto proc_col = find_col({"process_name", "process", "image"});
    const auto cpu_col = find_col({"cpu_percent", "cpu (%)", "weight (%)", "cpu_usage"});
    const auto mem_col = find_col({"memory_mb", "working_set_mb", "commit_mb"});
    const auto dr_col = find_col({"disk_read_mb", "read_mb"});
    const auto dw_col = find_col({"disk_write_mb", "write_mb"});
    const auto st_col = find_col({"startup_ms", "duration_ms"});
    const auto type_col = find_col({"event_type", "type"});

    std::vector<TelemetryEvent> events;
    std::string line;
    while (std::getline(in, line)) {
        if (line.empty()) continue;
        auto cols = split_csv_line(line);
        auto get_s = [&](std::optional<size_t> idx, const std::string& def = "") {
            return (idx && *idx < cols.size()) ? cols[*idx] : def;
        };
        auto get_d = [&](std::optional<size_t> idx) {
            if (!idx || *idx >= cols.size() || cols[*idx].empty()) return 0.0;
            try { return std::stod(cols[*idx]); } catch (...) { return 0.0; }
        };

        TelemetryEvent ev;
        ev.timestamp = get_s(ts_col, "2026-12-15T10:00:00Z");
        ev.epoch_ms = parse_iso8601_utc_ms(ev.timestamp);
        ev.run_id = run_id;
        ev.device_id = device_id;
        ev.os_build = os_build;
        ev.process_name = get_s(proc_col, "unknown.exe");
        // Strip WPA "Process.exe (1234)" PID suffix if present
        if (auto lp = ev.process_name.find(" ("); lp != std::string::npos) {
            try {
                ev.pid = static_cast<uint32_t>(std::stoul(ev.process_name.substr(lp + 2)));
            } catch (...) {}
            ev.process_name = ev.process_name.substr(0, lp);
        }
        ev.cpu_percent = get_d(cpu_col);
        ev.memory_mb = get_d(mem_col);
        ev.disk_read_mb = get_d(dr_col);
        ev.disk_write_mb = get_d(dw_col);
        ev.startup_ms = get_d(st_col);
        ev.event_type = get_s(type_col, "etw_trace");
        events.push_back(std::move(ev));
    }
    return events;
}

std::string anomalies_to_json(const std::vector<AnomalyFinding>& anomalies,
                              const std::vector<CorrelationFinding>& correlations) {
    std::ostringstream oss;
    oss << "{\n  \"anomalies\": [\n";
    for (size_t i = 0; i < anomalies.size(); ++i) {
        const auto& a = anomalies[i];
        oss << "    {\n"
            << "      \"run_id\": \"" << json_escape(a.run_id) << "\",\n"
            << "      \"device_id\": \"" << json_escape(a.device_id) << "\",\n"
            << "      \"process_name\": \"" << json_escape(a.process_name) << "\",\n"
            << "      \"category\": \"" << json_escape(a.category) << "\",\n"
            << "      \"severity\": \"" << severity_to_string(a.severity) << "\",\n"
            << "      \"timestamp\": \"" << json_escape(a.timestamp) << "\",\n"
            << "      \"metric_value\": " << fmt_num(a.metric_value, 2) << ",\n"
            << "      \"threshold\": " << fmt_num(a.threshold, 2) << ",\n"
            << "      \"score\": " << fmt_num(a.score, 3) << ",\n"
            << "      \"summary\": \"" << json_escape(a.summary) << "\",\n"
            << "      \"recommendation\": \"" << json_escape(a.recommendation) << "\"\n"
            << "    }" << (i + 1 < anomalies.size() ? "," : "") << "\n";
    }
    oss << "  ],\n  \"correlations\": [\n";
    for (size_t i = 0; i < correlations.size(); ++i) {
        const auto& c = correlations[i];
        oss << "    {\n"
            << "      \"trigger_timestamp\": \"" << json_escape(c.trigger_timestamp) << "\",\n"
            << "      \"trigger_event\": \"" << json_escape(c.trigger_event) << "\",\n"
            << "      \"impacted_process\": \"" << json_escape(c.impacted_process) << "\",\n"
            << "      \"impact_category\": \"" << json_escape(c.impact_category) << "\",\n"
            << "      \"lag_seconds\": " << fmt_num(c.lag_seconds, 2) << ",\n"
            << "      \"confidence\": " << fmt_num(c.confidence, 2) << ",\n"
            << "      \"explanation\": \"" << json_escape(c.explanation) << "\"\n"
            << "    }" << (i + 1 < correlations.size() ? "," : "") << "\n";
    }
    oss << "  ]\n}\n";
    return oss.str();
}

std::string regression_report_to_json(const RegressionReport& r) {
    std::ostringstream oss;
    oss << "{\n"
        << "  \"baseline_run_id\": \"" << json_escape(r.baseline_run_id) << "\",\n"
        << "  \"candidate_run_id\": \"" << json_escape(r.candidate_run_id) << "\",\n"
        << "  \"baseline_device\": \"" << json_escape(r.baseline_device) << "\",\n"
        << "  \"candidate_device\": \"" << json_escape(r.candidate_device) << "\",\n"
        << "  \"baseline_os_build\": \"" << json_escape(r.baseline_os_build) << "\",\n"
        << "  \"candidate_os_build\": \"" << json_escape(r.candidate_os_build) << "\",\n"
        << "  \"generated_at\": \"" << json_escape(r.generated_at) << "\",\n"
        << "  \"summary\": {\n"
        << "    \"critical_regressions\": " << r.critical_regressions << ",\n"
        << "    \"warning_regressions\": " << r.warning_regressions << ",\n"
        << "    \"improvements\": " << r.improvements << ",\n"
        << "    \"candidate_anomalies\": " << r.candidate_anomalies.size() << ",\n"
        << "    \"root_cause_correlations\": " << r.root_cause_correlations.size() << "\n"
        << "  },\n"
        << "  \"comparisons\": [\n";
    for (size_t i = 0; i < r.comparisons.size(); ++i) {
        const auto& c = r.comparisons[i];
        oss << "    {\n"
            << "      \"process_name\": \"" << json_escape(c.process_name) << "\",\n"
            << "      \"metric_name\": \"" << json_escape(c.metric_name) << "\",\n"
            << "      \"baseline_mean\": " << fmt_num(c.baseline.mean, 2) << ",\n"
            << "      \"baseline_p95\": " << fmt_num(c.baseline.p95, 2) << ",\n"
            << "      \"candidate_mean\": " << fmt_num(c.candidate.mean, 2) << ",\n"
            << "      \"candidate_p95\": " << fmt_num(c.candidate.p95, 2) << ",\n"
            << "      \"delta_abs\": " << fmt_num(c.delta_abs, 2) << ",\n"
            << "      \"delta_pct\": " << fmt_num(c.delta_pct, 2) << ",\n"
            << "      \"welch_t\": " << fmt_num(c.welch_t, 3) << ",\n"
            << "      \"p_value\": " << fmt_num(c.p_value, 6) << ",\n"
            << "      \"cohens_d\": " << fmt_num(c.cohens_d, 3) << ",\n"
            << "      \"statistically_significant\": " << (c.statistically_significant ? "true" : "false") << ",\n"
            << "      \"verdict\": \"" << verdict_to_string(c.verdict) << "\"\n"
            << "    }" << (i + 1 < r.comparisons.size() ? "," : "") << "\n";
    }
    oss << "  ],\n"
        << "  \"anomalies\": [\n";
    for (size_t i = 0; i < r.candidate_anomalies.size(); ++i) {
        const auto& a = r.candidate_anomalies[i];
        oss << "    {\n"
            << "      \"process_name\": \"" << json_escape(a.process_name) << "\",\n"
            << "      \"category\": \"" << json_escape(a.category) << "\",\n"
            << "      \"severity\": \"" << severity_to_string(a.severity) << "\",\n"
            << "      \"timestamp\": \"" << json_escape(a.timestamp) << "\",\n"
            << "      \"metric_value\": " << fmt_num(a.metric_value, 2) << ",\n"
            << "      \"summary\": \"" << json_escape(a.summary) << "\",\n"
            << "      \"recommendation\": \"" << json_escape(a.recommendation) << "\"\n"
            << "    }" << (i + 1 < r.candidate_anomalies.size() ? "," : "") << "\n";
    }
    oss << "  ],\n"
        << "  \"correlations\": [\n";
    for (size_t i = 0; i < r.root_cause_correlations.size(); ++i) {
        const auto& c = r.root_cause_correlations[i];
        oss << "    {\n"
            << "      \"trigger_timestamp\": \"" << json_escape(c.trigger_timestamp) << "\",\n"
            << "      \"trigger_event\": \"" << json_escape(c.trigger_event) << "\",\n"
            << "      \"impacted_process\": \"" << json_escape(c.impacted_process) << "\",\n"
            << "      \"impact_category\": \"" << json_escape(c.impact_category) << "\",\n"
            << "      \"lag_seconds\": " << fmt_num(c.lag_seconds, 2) << ",\n"
            << "      \"confidence\": " << fmt_num(c.confidence, 2) << ",\n"
            << "      \"explanation\": \"" << json_escape(c.explanation) << "\"\n"
            << "    }" << (i + 1 < r.root_cause_correlations.size() ? "," : "") << "\n";
    }
    oss << "  ]\n}\n";
    return oss.str();
}

} // namespace wintrace
