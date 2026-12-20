#pragma once

#include "event_bus.h"

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace jarvis::sensors {

using core::EventBus;
using core::Logger;

enum class LogSourceType {
    Syslog,
    WindowsEvent,
    File,
    Api
};

enum class LogFormat {
    Auto,
    Syslog,
    Json,
    Xml,
    Cef,
    Leef
};

enum class LogProtocol {
    Udp,
    Tcp
};

const char* to_string(LogSourceType type);
const char* to_string(LogFormat format);
const char* to_string(LogProtocol protocol);

std::optional<LogSourceType> parse_source_type(const std::string& text);
std::optional<LogFormat> parse_log_format(const std::string& text);
std::optional<LogProtocol> parse_log_protocol(const std::string& text);

struct LogFilter {
    std::string facility;
    std::string severity;
    std::string host;
    std::string application;
    std::string pattern;
    bool invert_pattern = false;

    bool matches(const struct LogEntry& entry) const;
    bool empty() const;
};

struct LogSource {
    std::string id;
    std::string name;
    LogSourceType type = LogSourceType::File;
    LogFormat format = LogFormat::Auto;
    std::string path;
    std::string url;
    std::string host = "0.0.0.0";
    std::uint16_t port = 514;
    LogProtocol protocol = LogProtocol::Udp;
    std::string channel = "Security";
    std::string query = "*";
    std::map<std::string, std::string> headers;
    std::chrono::milliseconds poll_interval{5000};
    std::chrono::milliseconds max_backoff{60000};
    LogFilter filter;
    bool enabled = true;
};

struct LogEntry {
    std::string id;
    std::chrono::system_clock::time_point timestamp = std::chrono::system_clock::now();
    std::string source_id;
    std::string source_name;
    LogSourceType source_type = LogSourceType::File;
    std::string host;
    std::string application;
    std::string process;
    std::uint32_t pid = 0;
    std::string facility;
    std::string severity;
    std::string message;
    std::string raw;
    std::string format;
    std::map<std::string, std::string> fields;

    std::string summary() const;
    std::string json() const;
};

class LogSensor {
public:
    struct Options {
        bool debug_logging = false;
        std::size_t max_entry_size = 256 * 1024;
        std::size_t max_sources = 128;
        std::chrono::milliseconds shutdown_timeout{2000};
    };

    struct Stats {
        std::uint64_t received = 0;
        std::uint64_t parsed = 0;
        std::uint64_t unparsed = 0;
        std::uint64_t filtered = 0;
        std::uint64_t published = 0;
        std::uint64_t errors = 0;
    };

    explicit LogSensor(EventBus* bus, Logger* logger = nullptr);
    LogSensor(EventBus* bus, Logger* logger, Options options);
    ~LogSensor();

    LogSensor(const LogSensor&) = delete;
    LogSensor& operator=(const LogSensor&) = delete;

    bool start();
    void stop();
    bool running() const noexcept;

    bool add_source(const LogSource& source);
    bool remove_source(const std::string& id);
    std::vector<LogSource> sources() const;
    std::optional<LogSource> source(const std::string& id) const;

    Stats stats() const;
    void reset_stats();

    static std::optional<LogEntry> parse_syslog(const std::string& text);
    static bool parse_json(const std::string& text, LogEntry& entry, std::string& error);
    static bool parse_xml(const std::string& text, LogEntry& entry, std::string& error);
    static bool parse_cef(const std::string& text, LogEntry& entry, std::string& error);
    static bool parse_leef(const std::string& text, LogEntry& entry, std::string& error);
    static bool parse_entry(const std::string& text, LogFormat format, LogEntry& entry,
                            std::string& error);
    static LogFormat detect_format(const std::string& text);

private:
    struct SourceState {
        std::atomic<bool> active{false};
        std::thread worker;
        std::uint64_t file_offset = 0;
        std::uint64_t file_id = 0;
        std::chrono::milliseconds backoff{0};
        std::string etag;
    };

    void run_source(std::string id, std::shared_ptr<SourceState> state);
    void syslog_loop(const LogSource& source, SourceState& state);
    void file_loop(const LogSource& source, SourceState& state);
    void windows_loop(const LogSource& source, SourceState& state);
    void api_loop(const LogSource& source, SourceState& state);

    void ingest(const LogSource& source, const std::string& raw, const std::string& host = {});
    void publish(LogEntry entry);
    std::shared_ptr<SourceState> spawn(const LogSource& source);
    void stop_source(const std::string& id);

    EventBus* bus_;
    Logger* logger_;
    Options options_;

    mutable std::mutex lifecycle_mutex_;
    mutable std::mutex sources_mutex_;
    mutable std::mutex stats_mutex_;
    mutable std::mutex callback_mutex_;

    std::unordered_map<std::string, LogSource> sources_;
    std::unordered_map<std::string, std::shared_ptr<SourceState>> states_;

    std::atomic<bool> running_{false};
    Stats stats_;
};

} // namespace jarvis::sensors
