cmake_minimum_required(VERSION 3.20)
project(wintrace
    VERSION 1.0.0
    DESCRIPTION "WinTrace: Windows Performance & Telemetry Intelligence Platform (C++20)"
    LANGUAGES CXX
)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(WINTRACE_BUILD_TESTS "Build WinTrace automated test suite" ON)

find_package(SQLite3 REQUIRED)
find_package(Threads REQUIRED)

add_library(wintrace_core STATIC
    src/config.cpp
    src/json_utils.cpp
    src/storage_engine.cpp
    src/collector.cpp
    src/correlation_engine.cpp
    src/anomaly_detector.cpp
    src/regression_analyzer.cpp
    src/report_generator.cpp
    src/http_server.cpp
)

target_include_directories(wintrace_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(wintrace_core PUBLIC
    SQLite::SQLite3
    Threads::Threads
)

if(WIN32)
    target_link_libraries(wintrace_core PUBLIC pdh psapi ws2_32)
    target_compile_definitions(wintrace_core PUBLIC WIN32_LEAN_AND_MEAN NOMINMAX)
endif()

if(MSVC)
    target_compile_options(wintrace_core PRIVATE /W4 /permissive-)
else()
    target_compile_options(wintrace_core PRIVATE -Wall -Wextra -Wpedantic)
endif()

add_executable(wintrace src/main.cpp)
target_link_libraries(wintrace PRIVATE wintrace_core)

if(WINTRACE_BUILD_TESTS)
    enable_testing()
    add_executable(wintrace_tests tests/test_wintrace.cpp)
    target_link_libraries(wintrace_tests PRIVATE wintrace_core)
    add_test(NAME WinTraceUnitAndIntegrationTests COMMAND wintrace_tests)
endif()
