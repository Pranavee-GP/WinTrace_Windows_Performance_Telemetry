#pragma once

#include "wintrace/config.hpp"
#include "wintrace/storage_engine.hpp"

#include <string>

namespace wintrace {

/// Embedded zero-dependency HTTP server serving the live WinTrace HTML5 dashboard
/// and JSON REST API (`/api/runs`, `/api/compare`, `/api/health`).
class HttpServer {
public:
    HttpServer(StorageEngine& storage, const EngineConfig& config);

    /// Start blocking HTTP server on configured host and port.
    void serve(const std::string& default_baseline = "",
               const std::string& default_candidate = "");

private:
    StorageEngine& storage_;
    EngineConfig config_;
};

} // namespace wintrace
