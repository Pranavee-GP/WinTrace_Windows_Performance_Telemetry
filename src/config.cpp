#include "wintrace/config.hpp"

#include <cstdlib>
#include <fstream>
#include <sstream>
#include <unordered_map>

namespace wintrace {

namespace {

std::string trim(const std::string& s) {
    const auto first = s.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) return "";
    const auto last = s.find_last_not_of(" \t\r\n");
    return s.substr(first, last - first + 1);
}

std::unordered_map<std::string, std::string> parse_dotenv(const std::string& path) {
    std::unordered_map<std::string, std::string> kv;
    std::ifstream in(path);
    if (!in.is_open()) return kv;

    std::string line;
    while (std::getline(in, line)) {
        line = trim(line);
        if (line.empty() || line[0] == '#') continue;
        auto eq = line.find('=');
        if (eq == std::string::npos) continue;
        std::string key = trim(line.substr(0, eq));
        std::string val = trim(line.substr(eq + 1));
        if (val.size() >= 2 && ((val.front() == '"' && val.back() == '"') ||
                                (val.front() == '\'' && val.back() == '\''))) {
            val = val.substr(1, val.size() - 2);
        }
        kv[key] = val;
    }
    return kv;
}

std::string get_setting(const std::unordered_map<std::string, std::string>& dotenv,
                        const char* key,
                        const std::string& fallback) {
    if (const char* env_val = std::getenv(key); env_val != nullptr && env_val[0] != '\0') {
        return std::string(env_val);
    }
    if (auto it = dotenv.find(key); it != dotenv.end() && !it->second.empty()) {
        return it->second;
    }
    return fallback;
}

double get_double_setting(const std::unordered_map<std::string, std::string>& dotenv,
                          const char* key,
                          double fallback) {
    try {
        return std::stod(get_setting(dotenv, key, std::to_string(fallback)));
    } catch (...) {
        return fallback;
    }
}

int get_int_setting(const std::unordered_map<std::string, std::string>& dotenv,
                    const char* key,
                    int fallback) {
    try {
        return std::stoi(get_setting(dotenv, key, std::to_string(fallback)));
    } catch (...) {
        return fallback;
    }
}

} // namespace

EngineConfig EngineConfig::load(const std::string& dotenv_path) {
    EngineConfig cfg;
    const auto kv = parse_dotenv(dotenv_path);

    cfg.db_path = get_setting(kv, "WINTRACE_DB_PATH", cfg.db_path);
    cfg.http_host = get_setting(kv, "WINTRACE_HTTP_HOST", cfg.http_host);
    cfg.http_port = get_int_setting(kv, "WINTRACE_HTTP_PORT", cfg.http_port);

    cfg.cpu_spike_threshold_pct = get_double_setting(kv, "WINTRACE_CPU_SPIKE_THRESHOLD_PCT", cfg.cpu_spike_threshold_pct);
    cfg.cpu_zscore_threshold = get_double_setting(kv, "WINTRACE_CPU_ZSCORE_THRESHOLD", cfg.cpu_zscore_threshold);
    cfg.memory_leak_slope_mb_per_min = get_double_setting(kv, "WINTRACE_MEMORY_LEAK_SLOPE_MB_PER_MIN", cfg.memory_leak_slope_mb_per_min);
    cfg.memory_leak_min_r2 = get_double_setting(kv, "WINTRACE_MEMORY_LEAK_MIN_R2", cfg.memory_leak_min_r2);
    cfg.startup_regression_pct = get_double_setting(kv, "WINTRACE_STARTUP_REGRESSION_PCT", cfg.startup_regression_pct);
    cfg.startup_warning_ms = get_double_setting(kv, "WINTRACE_STARTUP_WARNING_MS", cfg.startup_warning_ms);
    cfg.disk_bottleneck_mb_per_sec = get_double_setting(kv, "WINTRACE_DISK_BOTTLENECK_MB_PER_SEC", cfg.disk_bottleneck_mb_per_sec);

    cfg.alpha_pvalue = get_double_setting(kv, "WINTRACE_ALPHA_PVALUE", cfg.alpha_pvalue);
    cfg.min_cohens_d = get_double_setting(kv, "WINTRACE_MIN_COHENS_D", cfg.min_cohens_d);
    cfg.correlation_window_sec = get_int_setting(kv, "WINTRACE_CORRELATION_WINDOW_SEC", cfg.correlation_window_sec);

    return cfg;
}

} // namespace wintrace
