#include "wintrace/http_server.hpp"
#include "wintrace/json_utils.hpp"
#include "wintrace/regression_analyzer.hpp"
#include "wintrace/report_generator.hpp"

#include <cstring>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <unordered_map>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
using socket_t = SOCKET;
#define CLOSE_SOCKET closesocket
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
using socket_t = int;
constexpr socket_t INVALID_SOCKET = -1;
#define CLOSE_SOCKET close
#endif

namespace wintrace {

namespace {

std::unordered_map<std::string, std::string> parse_query(const std::string& qs) {
    std::unordered_map<std::string, std::string> out;
    std::istringstream iss(qs);
    std::string pair;
    while (std::getline(iss, pair, '&')) {
        auto eq = pair.find('=');
        if (eq != std::string::npos) {
            out[pair.substr(0, eq)] = pair.substr(eq + 1);
        }
    }
    return out;
}

void send_http_response(socket_t client,
                        int status_code,
                        const std::string& status_text,
                        const std::string& content_type,
                        const std::string& body) {
    std::ostringstream res;
    res << "HTTP/1.1 " << status_code << " " << status_text << "\r\n"
        << "Content-Type: " << content_type << "; charset=utf-8\r\n"
        << "Content-Length: " << body.size() << "\r\n"
        << "Connection: close\r\n\r\n"
        << body;
    const std::string raw = res.str();
#ifdef _WIN32
    send(client, raw.data(), static_cast<int>(raw.size()), 0);
#else
    (void)send(client, raw.data(), raw.size(), 0);
#endif
}

} // namespace

HttpServer::HttpServer(StorageEngine& storage, const EngineConfig& config)
    : storage_(storage), config_(config) {}

void HttpServer::serve(const std::string& default_baseline,
                       const std::string& default_candidate) {
#ifdef _WIN32
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        throw std::runtime_error("WSAStartup failed");
    }
#endif

    socket_t srv = socket(AF_INET, SOCK_STREAM, 0);
    if (srv == INVALID_SOCKET) {
        throw std::runtime_error("Failed to create HTTP server socket");
    }

    int opt = 1;
#ifdef _WIN32
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&opt), sizeof(opt));
#else
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
#endif

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(static_cast<uint16_t>(config_.http_port));
    addr.sin_addr.s_addr = INADDR_ANY;

    if (bind(srv, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
        CLOSE_SOCKET(srv);
        throw std::runtime_error("Failed to bind port " + std::to_string(config_.http_port));
    }
    if (listen(srv, 16) < 0) {
        CLOSE_SOCKET(srv);
        throw std::runtime_error("Failed to listen on port " + std::to_string(config_.http_port));
    }

    std::cout << "[WinTrace] Live Dashboard & REST API listening on http://"
              << config_.http_host << ":" << config_.http_port << "\n"
              << "  GET /                                -> Interactive Dashboard\n"
              << "  GET /api/runs                        -> Stored Telemetry Runs (JSON)\n"
              << "  GET /api/compare?baseline=A&candidate=B -> Statistical Regression JSON\n"
              << "  GET /api/health                      -> Health Check\n"
              << std::flush;

    while (true) {
        socket_t client = accept(srv, nullptr, nullptr);
        if (client == INVALID_SOCKET) continue;

        char buf[4096];
        std::memset(buf, 0, sizeof(buf));
#ifdef _WIN32
        int n = recv(client, buf, sizeof(buf) - 1, 0);
#else
        ssize_t n = recv(client, buf, sizeof(buf) - 1, 0);
#endif
        if (n <= 0) {
            CLOSE_SOCKET(client);
            continue;
        }

        std::istringstream req_stream(std::string(buf, static_cast<size_t>(n)));
        std::string method, target;
        req_stream >> method >> target;

        std::string path = target;
        std::string query_str;
        if (auto qpos = target.find('?'); qpos != std::string::npos) {
            path = target.substr(0, qpos);
            query_str = target.substr(qpos + 1);
        }
        auto q = parse_query(query_str);

        try {
            if (path == "/api/health") {
                std::string body = "{\"status\":\"ok\",\"total_events\":" +
                                   std::to_string(storage_.total_event_count()) + "}\n";
                send_http_response(client, 200, "OK", "application/json", body);
            } else if (path == "/api/runs") {
                auto runs = storage_.list_runs();
                std::ostringstream oss;
                oss << "{\"runs\":[";
                for (size_t i = 0; i < runs.size(); ++i) {
                    oss << "{\"run_id\":\"" << json_escape(runs[i].run_id) << "\","
                        << "\"device_id\":\"" << json_escape(runs[i].device_id) << "\","
                        << "\"os_build\":\"" << json_escape(runs[i].os_build) << "\","
                        << "\"label\":\"" << json_escape(runs[i].label) << "\","
                        << "\"event_count\":" << runs[i].event_count << "}";
                    if (i + 1 < runs.size()) oss << ",";
                }
                oss << "]}\n";
                send_http_response(client, 200, "OK", "application/json", oss.str());
            } else if (path == "/api/compare" || path == "/") {
                auto runs = storage_.list_runs();
                std::string b_id = q.count("baseline") ? q["baseline"] : default_baseline;
                std::string c_id = q.count("candidate") ? q["candidate"] : default_candidate;
                if (b_id.empty() && !runs.empty()) b_id = runs.front().run_id;
                if (c_id.empty() && runs.size() >= 2) c_id = runs[1].run_id;
                if (c_id.empty()) c_id = b_id;

                auto b_evs = storage_.query_events_by_run(b_id);
                auto c_evs = storage_.query_events_by_run(c_id);
                RegressionAnalyzer analyzer(config_);
                auto report = analyzer.compare(b_evs, c_evs);

                if (path == "/api/compare") {
                    send_http_response(client, 200, "OK", "application/json",
                                       regression_report_to_json(report));
                } else {
                    send_http_response(client, 200, "OK", "text/html",
                                       ReportGenerator::render_html_dashboard(report, b_evs, c_evs, runs));
                }
            } else {
                send_http_response(client, 404, "Not Found", "application/json",
                                   "{\"error\":\"Not found\"}\n");
            }
        } catch (const std::exception& ex) {
            send_http_response(client, 500, "Internal Server Error", "application/json",
                               "{\"error\":\"" + json_escape(ex.what()) + "\"}\n");
        }
        CLOSE_SOCKET(client);
    }

    CLOSE_SOCKET(srv);
#ifdef _WIN32
    WSACleanup();
#endif
}

} // namespace wintrace
