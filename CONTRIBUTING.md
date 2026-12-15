# Contributing to WinTrace

Thank you for your interest in contributing to **WinTrace**! This project follows disciplined systems engineering practices inspired by OS fundamentals and performance tooling teams.

## Development Workflow

1. **Fork & Branch:** Create a feature branch from `main` (e.g., `feat/power-s0ix-analyzer` or `fix/wpa-csv-quoting`).
2. **Build Cleanly with Strict Warnings:**
   ```bash
   cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
   cmake --build build --parallel
   ```
   All C++20 code must compile with **zero warnings** under `-Wall -Wextra -Wpedantic` (GCC/Clang) and `/W4` (MSVC).
3. **Run the Full CTest Suite:**
   ```bash
   ctest --test-dir build --output-on-failure
   ```
4. **Add Tests for Every Change:** Any new detector, statistical method, or parser should include deterministic unit and integration assertions in `tests/test_wintrace.cpp`.
5. **Keep Platform Portability Intact:** Wrap OS-specific APIs cleanly behind `#ifdef _WIN32` / `#ifdef __linux__` guards so both `ubuntu-latest` and `windows-latest` CI jobs stay green.

## High-Impact Contribution Ideas
- Windows Modern Standby (`S0ix`) & `powercfg /sleepstudy` battery drain parser
- ETW direct consumer (`OpenTrace` / `ProcessTrace`) for zero-intermediate-CSV Windows ingestion
- Multi-device fleet aggregation views (comparing OEM SKUs, RAM tiers, and CPU generations)
- Prometheus / OpenTelemetry metrics exporter for continuous CI regression gating
