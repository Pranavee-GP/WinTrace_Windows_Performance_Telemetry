# Multi-stage C++20 build for WinTrace Telemetry & Regression Engine
FROM ubuntu:24.04 AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential cmake ninja-build libsqlite3-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY CMakeLists.txt ./
COPY include/ ./include/
COPY src/ ./src/
COPY tests/ ./tests/

RUN cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release \
    && cmake --build build --parallel \
    && ctest --test-dir build --output-on-failure

FROM ubuntu:24.04 AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends \
    libsqlite3-0 ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY --from=builder /src/build/wintrace /usr/local/bin/wintrace
COPY .env.example /app/.env.example

RUN mkdir -p /app/data /app/reports
EXPOSE 8080

# Generate sample telemetry suite on startup and serve live interactive dashboard
ENTRYPOINT ["/bin/sh", "-c", "wintrace demo --out-dir /app/reports && exec wintrace serve --db /app/reports/wintrace_demo.db --port ${WINTRACE_HTTP_PORT:-8080} --baseline baseline_kb5044 --candidate post_update_kb5048"]
