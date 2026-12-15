#pragma once

#include "wintrace/telemetry_event.hpp"

#include <sqlite3.h>
#include <string>
#include <vector>

namespace wintrace {

/// High-throughput SQLite3 telemetry store with WAL mode and indexed queries.
class StorageEngine {
public:
    explicit StorageEngine(const std::string& db_path);
    ~StorageEngine();

    StorageEngine(const StorageEngine&) = delete;
    StorageEngine& operator=(const StorageEngine&) = delete;

    /// Initialize database tables and indexes.
    void initialize_schema();

    /// Batch-insert telemetry events inside a single SQLite transaction.
    size_t insert_events(const std::vector<TelemetryEvent>& events,
                         const std::string& run_label = "");

    /// Persist detected anomalies for a run (replaces previous findings for that run).
    void save_anomalies(const std::string& run_id,
                        const std::vector<AnomalyFinding>& anomalies);

    /// Query all events belonging to a run, ordered chronologically.
    std::vector<TelemetryEvent> query_events_by_run(const std::string& run_id) const;

    /// Query distinct runs stored in the database.
    std::vector<RunSummary> list_runs() const;

    /// Query stored anomalies for a run.
    std::vector<AnomalyFinding> query_anomalies_by_run(const std::string& run_id) const;

    /// Return total event count in the database.
    int64_t total_event_count() const;

private:
    sqlite3* db_{nullptr};
    std::string db_path_;

    void exec_sql(const std::string& sql) const;
};

} // namespace wintrace
