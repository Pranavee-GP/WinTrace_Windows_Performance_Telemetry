#include "wintrace/storage_engine.hpp"

#include <filesystem>
#include <stdexcept>

namespace wintrace {

namespace {

std::string col_text(sqlite3_stmt* stmt, int idx) {
    const unsigned char* txt = sqlite3_column_text(stmt, idx);
    return txt ? reinterpret_cast<const char*>(txt) : "";
}

Severity parse_severity(const std::string& s) {
    if (s == "CRITICAL") return Severity::Critical;
    if (s == "WARNING") return Severity::Warning;
    return Severity::Info;
}

} // namespace

StorageEngine::StorageEngine(const std::string& db_path) : db_path_(db_path) {
    if (db_path != ":memory:") {
        std::filesystem::path p(db_path);
        if (p.has_parent_path()) {
            std::filesystem::create_directories(p.parent_path());
        }
    }
    if (sqlite3_open(db_path.c_str(), &db_) != SQLITE_OK) {
        std::string err = db_ ? sqlite3_errmsg(db_) : "unknown error";
        if (db_) sqlite3_close(db_);
        db_ = nullptr;
        throw std::runtime_error("Failed to open SQLite database '" + db_path + "': " + err);
    }
    exec_sql("PRAGMA journal_mode=WAL;");
    exec_sql("PRAGMA synchronous=NORMAL;");
    exec_sql("PRAGMA foreign_keys=ON;");
}

StorageEngine::~StorageEngine() {
    if (db_) {
        sqlite3_close(db_);
        db_ = nullptr;
    }
}

void StorageEngine::exec_sql(const std::string& sql) const {
    char* errmsg = nullptr;
    if (sqlite3_exec(db_, sql.c_str(), nullptr, nullptr, &errmsg) != SQLITE_OK) {
        std::string err = errmsg ? errmsg : "sqlite3_exec failed";
        sqlite3_free(errmsg);
        throw std::runtime_error("SQLite error: " + err);
    }
}

void StorageEngine::initialize_schema() {
    const char* ddl = R"SQL(
        CREATE TABLE IF NOT EXISTS runs (
            run_id TEXT PRIMARY KEY,
            device_id TEXT NOT NULL,
            os_build TEXT NOT NULL,
            label TEXT NOT NULL DEFAULT '',
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS telemetry_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            epoch_ms INTEGER NOT NULL,
            run_id TEXT NOT NULL,
            device_id TEXT NOT NULL,
            os_build TEXT NOT NULL,
            process_name TEXT NOT NULL,
            pid INTEGER NOT NULL DEFAULT 0,
            cpu_percent REAL NOT NULL DEFAULT 0.0,
            memory_mb REAL NOT NULL DEFAULT 0.0,
            disk_read_mb REAL NOT NULL DEFAULT 0.0,
            disk_write_mb REAL NOT NULL DEFAULT 0.0,
            startup_ms REAL NOT NULL DEFAULT 0.0,
            power_mw REAL NOT NULL DEFAULT 0.0,
            event_type TEXT NOT NULL DEFAULT 'process_snapshot',
            detail TEXT NOT NULL DEFAULT ''
        );

        CREATE INDEX IF NOT EXISTS idx_events_run_time
            ON telemetry_events(run_id, epoch_ms);
        CREATE INDEX IF NOT EXISTS idx_events_run_proc
            ON telemetry_events(run_id, process_name);

        CREATE TABLE IF NOT EXISTS anomalies (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id TEXT NOT NULL,
            device_id TEXT NOT NULL,
            process_name TEXT NOT NULL,
            category TEXT NOT NULL,
            severity TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            metric_value REAL NOT NULL,
            threshold REAL NOT NULL,
            score REAL NOT NULL,
            summary TEXT NOT NULL,
            recommendation TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_anomalies_run
            ON anomalies(run_id);
    )SQL";
    exec_sql(ddl);
}

size_t StorageEngine::insert_events(const std::vector<TelemetryEvent>& events,
                                    const std::string& run_label) {
    if (events.empty()) return 0;

    exec_sql("BEGIN TRANSACTION;");
    try {
        // Upsert run metadata
        {
            const char* run_sql =
                "INSERT INTO runs(run_id, device_id, os_build, label) VALUES(?, ?, ?, ?) "
                "ON CONFLICT(run_id) DO UPDATE SET device_id=excluded.device_id, "
                "os_build=excluded.os_build, label=CASE WHEN excluded.label != '' THEN excluded.label ELSE runs.label END;";
            sqlite3_stmt* run_stmt = nullptr;
            if (sqlite3_prepare_v2(db_, run_sql, -1, &run_stmt, nullptr) != SQLITE_OK) {
                throw std::runtime_error(sqlite3_errmsg(db_));
            }
            const auto& first = events.front();
            sqlite3_bind_text(run_stmt, 1, first.run_id.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(run_stmt, 2, first.device_id.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(run_stmt, 3, first.os_build.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(run_stmt, 4, run_label.empty() ? first.run_id.c_str() : run_label.c_str(),
                              -1, SQLITE_TRANSIENT);
            sqlite3_step(run_stmt);
            sqlite3_finalize(run_stmt);
        }

        const char* ins_sql =
            "INSERT INTO telemetry_events("
            "timestamp, epoch_ms, run_id, device_id, os_build, process_name, pid, "
            "cpu_percent, memory_mb, disk_read_mb, disk_write_mb, startup_ms, power_mw, event_type, detail"
            ") VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);";

        sqlite3_stmt* stmt = nullptr;
        if (sqlite3_prepare_v2(db_, ins_sql, -1, &stmt, nullptr) != SQLITE_OK) {
            throw std::runtime_error(sqlite3_errmsg(db_));
        }

        size_t inserted = 0;
        for (const auto& ev : events) {
            sqlite3_reset(stmt);
            sqlite3_clear_bindings(stmt);
            sqlite3_bind_text(stmt, 1, ev.timestamp.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_int64(stmt, 2, ev.epoch_ms);
            sqlite3_bind_text(stmt, 3, ev.run_id.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(stmt, 4, ev.device_id.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(stmt, 5, ev.os_build.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(stmt, 6, ev.process_name.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_int64(stmt, 7, static_cast<sqlite3_int64>(ev.pid));
            sqlite3_bind_double(stmt, 8, ev.cpu_percent);
            sqlite3_bind_double(stmt, 9, ev.memory_mb);
            sqlite3_bind_double(stmt, 10, ev.disk_read_mb);
            sqlite3_bind_double(stmt, 11, ev.disk_write_mb);
            sqlite3_bind_double(stmt, 12, ev.startup_ms);
            sqlite3_bind_double(stmt, 13, ev.power_mw);
            sqlite3_bind_text(stmt, 14, ev.event_type.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(stmt, 15, ev.detail.c_str(), -1, SQLITE_TRANSIENT);

            if (sqlite3_step(stmt) != SQLITE_DONE) {
                sqlite3_finalize(stmt);
                throw std::runtime_error(sqlite3_errmsg(db_));
            }
            ++inserted;
        }
        sqlite3_finalize(stmt);
        exec_sql("COMMIT;");
        return inserted;
    } catch (...) {
        exec_sql("ROLLBACK;");
        throw;
    }
}

void StorageEngine::save_anomalies(const std::string& run_id,
                                   const std::vector<AnomalyFinding>& anomalies) {
    exec_sql("BEGIN TRANSACTION;");
    try {
        {
            sqlite3_stmt* del_stmt = nullptr;
            sqlite3_prepare_v2(db_, "DELETE FROM anomalies WHERE run_id = ?;", -1, &del_stmt, nullptr);
            sqlite3_bind_text(del_stmt, 1, run_id.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_step(del_stmt);
            sqlite3_finalize(del_stmt);
        }

        const char* ins_sql =
            "INSERT INTO anomalies(run_id, device_id, process_name, category, severity, "
            "timestamp, metric_value, threshold, score, summary, recommendation) "
            "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);";
        sqlite3_stmt* stmt = nullptr;
        if (sqlite3_prepare_v2(db_, ins_sql, -1, &stmt, nullptr) != SQLITE_OK) {
            throw std::runtime_error(sqlite3_errmsg(db_));
        }

        for (const auto& a : anomalies) {
            sqlite3_reset(stmt);
            sqlite3_clear_bindings(stmt);
            const std::string sev = severity_to_string(a.severity);
            sqlite3_bind_text(stmt, 1, a.run_id.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(stmt, 2, a.device_id.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(stmt, 3, a.process_name.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(stmt, 4, a.category.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(stmt, 5, sev.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(stmt, 6, a.timestamp.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_double(stmt, 7, a.metric_value);
            sqlite3_bind_double(stmt, 8, a.threshold);
            sqlite3_bind_double(stmt, 9, a.score);
            sqlite3_bind_text(stmt, 10, a.summary.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(stmt, 11, a.recommendation.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_step(stmt);
        }
        sqlite3_finalize(stmt);
        exec_sql("COMMIT;");
    } catch (...) {
        exec_sql("ROLLBACK;");
        throw;
    }
}

std::vector<TelemetryEvent> StorageEngine::query_events_by_run(const std::string& run_id) const {
    const char* sql =
        "SELECT timestamp, epoch_ms, run_id, device_id, os_build, process_name, pid, "
        "cpu_percent, memory_mb, disk_read_mb, disk_write_mb, startup_ms, power_mw, event_type, detail "
        "FROM telemetry_events WHERE run_id = ? ORDER BY epoch_ms ASC, id ASC;";

    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) {
        throw std::runtime_error(sqlite3_errmsg(db_));
    }
    sqlite3_bind_text(stmt, 1, run_id.c_str(), -1, SQLITE_TRANSIENT);

    std::vector<TelemetryEvent> out;
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        TelemetryEvent ev;
        ev.timestamp = col_text(stmt, 0);
        ev.epoch_ms = sqlite3_column_int64(stmt, 1);
        ev.run_id = col_text(stmt, 2);
        ev.device_id = col_text(stmt, 3);
        ev.os_build = col_text(stmt, 4);
        ev.process_name = col_text(stmt, 5);
        ev.pid = static_cast<uint32_t>(sqlite3_column_int64(stmt, 6));
        ev.cpu_percent = sqlite3_column_double(stmt, 7);
        ev.memory_mb = sqlite3_column_double(stmt, 8);
        ev.disk_read_mb = sqlite3_column_double(stmt, 9);
        ev.disk_write_mb = sqlite3_column_double(stmt, 10);
        ev.startup_ms = sqlite3_column_double(stmt, 11);
        ev.power_mw = sqlite3_column_double(stmt, 12);
        ev.event_type = col_text(stmt, 13);
        ev.detail = col_text(stmt, 14);
        out.push_back(std::move(ev));
    }
    sqlite3_finalize(stmt);
    return out;
}

std::vector<RunSummary> StorageEngine::list_runs() const {
    const char* sql =
        "SELECT r.run_id, r.device_id, r.os_build, r.label, "
        "COUNT(e.id), COALESCE(MIN(e.epoch_ms), 0), COALESCE(MAX(e.epoch_ms), 0) "
        "FROM runs r LEFT JOIN telemetry_events e ON r.run_id = e.run_id "
        "GROUP BY r.run_id ORDER BY r.created_at ASC, r.run_id ASC;";

    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) {
        throw std::runtime_error(sqlite3_errmsg(db_));
    }

    std::vector<RunSummary> runs;
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        RunSummary rs;
        rs.run_id = col_text(stmt, 0);
        rs.device_id = col_text(stmt, 1);
        rs.os_build = col_text(stmt, 2);
        rs.label = col_text(stmt, 3);
        rs.event_count = sqlite3_column_int64(stmt, 4);
        rs.start_epoch_ms = sqlite3_column_int64(stmt, 5);
        rs.end_epoch_ms = sqlite3_column_int64(stmt, 6);
        runs.push_back(std::move(rs));
    }
    sqlite3_finalize(stmt);
    return runs;
}

std::vector<AnomalyFinding> StorageEngine::query_anomalies_by_run(const std::string& run_id) const {
    const char* sql =
        "SELECT run_id, device_id, process_name, category, severity, timestamp, "
        "metric_value, threshold, score, summary, recommendation "
        "FROM anomalies WHERE run_id = ? ORDER BY id ASC;";

    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) {
        throw std::runtime_error(sqlite3_errmsg(db_));
    }
    sqlite3_bind_text(stmt, 1, run_id.c_str(), -1, SQLITE_TRANSIENT);

    std::vector<AnomalyFinding> out;
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        AnomalyFinding a;
        a.run_id = col_text(stmt, 0);
        a.device_id = col_text(stmt, 1);
        a.process_name = col_text(stmt, 2);
        a.category = col_text(stmt, 3);
        a.severity = parse_severity(col_text(stmt, 4));
        a.timestamp = col_text(stmt, 5);
        a.metric_value = sqlite3_column_double(stmt, 6);
        a.threshold = sqlite3_column_double(stmt, 7);
        a.score = sqlite3_column_double(stmt, 8);
        a.summary = col_text(stmt, 9);
        a.recommendation = col_text(stmt, 10);
        out.push_back(std::move(a));
    }
    sqlite3_finalize(stmt);
    return out;
}

int64_t StorageEngine::total_event_count() const {
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, "SELECT COUNT(*) FROM telemetry_events;", -1, &stmt, nullptr) != SQLITE_OK) {
        return 0;
    }
    int64_t cnt = 0;
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        cnt = sqlite3_column_int64(stmt, 0);
    }
    sqlite3_finalize(stmt);
    return cnt;
}

} // namespace wintrace
