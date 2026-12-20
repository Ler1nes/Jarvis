#pragma once

#include "event_bus.h"

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace jarvis::sensors {

using core::EventBus;
using core::Logger;

enum class EndpointEventType {
    ProcessStart,
    ProcessStop,
    FileCreate,
    FileModify,
    FileDelete,
    FileRename,
    RegistryCreate,
    RegistrySet,
    RegistryDelete,
    NetworkConnection,
    Unknown
};

const char* to_string(EndpointEventType type);

struct ProcessInfo {
    std::uint32_t pid = 0;
    std::uint32_t parent_pid = 0;
    std::string name;
    std::string path;
    std::string command_line;
    std::string user;
    std::string sha256;
    std::optional<bool> signed_binary;
};

struct FileInfo {
    std::string path;
    std::string old_path;
    std::string operation;
    std::string sha256;
    std::uint32_t pid = 0;
    std::string process_name;
    std::uint64_t size = 0;
};

struct RegistryInfo {
    std::string key;
    std::string value_name;
    std::string operation;
    std::string data;
    std::uint32_t value_type = 0;
};

struct NetworkInfo {
    std::string protocol;
    std::string local_address;
    std::uint16_t local_port = 0;
    std::string remote_address;
    std::uint16_t remote_port = 0;
    std::string state;
    std::uint32_t pid = 0;
    std::string process_name;
};

struct EndpointEvent {
    EndpointEventType type = EndpointEventType::Unknown;
    std::chrono::system_clock::time_point timestamp = std::chrono::system_clock::now();
    ProcessInfo process;
    FileInfo file;
    RegistryInfo registry;
    NetworkInfo network;
    std::string source = "endpoint_sensor";
    std::string summary() const;
};

class EndpointSensor {
public:
    struct Options {
        std::chrono::milliseconds process_interval{500};
        std::chrono::milliseconds network_interval{5000};
        std::chrono::milliseconds registry_interval{5000};
        bool hash_files = true;
        bool verify_signatures = true;
        bool debug_logging = false;
        std::size_t max_hash_size = 64ull * 1024ull * 1024ull;
        bool monitor_processes = true;
        bool monitor_files = false;
        bool monitor_registry = false;
        bool monitor_network = true;
        std::vector<std::string> file_paths;
    };

    struct Stats {
        std::uint64_t process_events = 0;
        std::uint64_t file_events = 0;
        std::uint64_t registry_events = 0;
        std::uint64_t network_events = 0;
        std::uint64_t errors = 0;
    };

    explicit EndpointSensor(EventBus* bus, Logger* logger = nullptr);
    EndpointSensor(EventBus* bus, Logger* logger, Options options);
    ~EndpointSensor();

    EndpointSensor(const EndpointSensor&) = delete;
    EndpointSensor& operator=(const EndpointSensor&) = delete;

    bool start();
    void stop();
    bool running() const noexcept;

    void monitor_processes(bool enabled);
    void monitor_files(bool enabled, const std::vector<std::string>& paths = {});
    void monitor_registry(bool enabled);
    void monitor_network(bool enabled);

    bool scan_processes();
    bool scan_network();
    bool scan_registry();

    Stats stats() const;
    void reset_stats();

    static std::vector<ProcessInfo> list_processes();
    static std::optional<ProcessInfo> process_info(std::uint32_t pid);
    static std::string hash_file(const std::string& path, std::size_t max_size = 64ull * 1024ull * 1024ull);

private:
    void process_loop();
    void network_loop();
    void registry_loop();
    void file_loop(std::string path);
    void start_file_watch(const std::string& path);
    void publish(EndpointEvent event);
    void seed_state();
    std::string resolve_process_name(std::uint32_t pid) const;

    EventBus* bus_;
    Logger* logger_;
    Options options_;

    mutable std::mutex options_mutex_;
    mutable std::mutex lifecycle_mutex_;
    mutable std::mutex state_mutex_;
    mutable std::mutex stats_mutex_;

    std::atomic<bool> running_{false};
    std::vector<std::thread> threads_;
    std::vector<std::thread> file_threads_;

    std::unordered_map<std::uint32_t, ProcessInfo> known_processes_;
    std::unordered_set<std::string> known_connections_;
    std::map<std::string, std::string> known_registry_;

    std::vector<std::uintptr_t> file_handles_;
    std::vector<std::string> file_watch_paths_;
    mutable std::mutex file_handles_mutex_;

    Stats stats_;
};

} // namespace jarvis::sensors
