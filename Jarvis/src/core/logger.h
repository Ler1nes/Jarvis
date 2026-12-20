#pragma once

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <fstream>
#include <initializer_list>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace jarvis::core {

enum class LogLevel : std::uint8_t {
    Trace = 0,
    Debug = 1,
    Info = 2,
    Warn = 3,
    Error = 4,
    Critical = 5,
    Security = 6,
    Audit = 7
};

const char* to_string(LogLevel level);
bool parse_log_level(const std::string& text, LogLevel& out);
std::string format_timestamp_utc(std::chrono::system_clock::time_point tp);
std::string json_escape(const std::string& input);

struct LogRecord {
    std::chrono::system_clock::time_point timestamp;
    LogLevel level = LogLevel::Info;
    std::string module;
    std::string message;
    std::string context = "{}";
    std::uint64_t thread_id = 0;
    std::string request_id;
    std::string host;
};

std::string format_log_record_json(const LogRecord& record);

class Sink {
public:
    virtual ~Sink() = default;
    virtual void write(const LogRecord& record) = 0;
    virtual void flush() {}
    virtual const char* name() const = 0;
};

class ConsoleSink : public Sink {
public:
    explicit ConsoleSink(bool colors = true);
    void write(const LogRecord& record) override;
    void flush() override;
    const char* name() const override { return "console"; }

private:
    bool colors_;
    std::mutex write_mutex_;
};

class FileSink : public Sink {
public:
    struct Options {
        std::string path = "logs/jarvis.log";
        std::size_t max_size_bytes = 100ull * 1024ull * 1024ull;
        std::chrono::seconds rotate_interval{24 * 60 * 60};
        int retention_days = 30;
        bool gzip_archive = true;
        std::size_t max_total_bytes = 0;
    };

    explicit FileSink(Options options);
    ~FileSink() override;
    void write(const LogRecord& record) override;
    void flush() override;
    const char* name() const override { return "file"; }
    void rotate();

protected:
    virtual bool accepts(LogLevel level) const {
        (void)level;
        return true;
    }
    virtual std::string format(const LogRecord& record) const;
    void write_line(const std::string& line);
    void open_current();
    void close_current();
    void rotate_locked();
    void cleanup_locked();
    static bool gzip_file(const std::string& source, const std::string& target);

    Options options_;
    std::mutex mutex_;
    std::ofstream file_;
    std::size_t current_size_ = 0;
    std::chrono::system_clock::time_point opened_at_;
};

class SecuritySink : public FileSink {
public:
    explicit SecuritySink(Options options);
    const char* name() const override { return "security"; }

protected:
    bool accepts(LogLevel level) const override { return level == LogLevel::Security; }
    std::string format(const LogRecord& record) const override;
};

class AuditSink : public FileSink {
public:
    AuditSink(Options options, std::vector<std::uint8_t> signing_key = {});
    const char* name() const override { return "audit"; }

protected:
    bool accepts(LogLevel level) const override { return level == LogLevel::Audit; }
    std::string format(const LogRecord& record) const override;

private:
    std::vector<std::uint8_t> signing_key_;
    mutable std::string prev_hash_;
};

class SyslogSink : public Sink {
public:
    struct Options {
        std::string host = "127.0.0.1";
        std::uint16_t port = 514;
        int facility = 13;
        bool tcp = false;
        std::chrono::milliseconds timeout{1000};
    };

    explicit SyslogSink(Options options);
    ~SyslogSink() override;
    void write(const LogRecord& record) override;
    const char* name() const override { return "syslog"; }

private:
    bool ensure_connected();
    void close_socket();

    Options options_;
    std::mutex mutex_;
    std::uintptr_t socket_ = static_cast<std::uintptr_t>(-1);
};

class SIEMSink : public Sink {
public:
    struct Options {
        std::string url;
        std::string token;
        std::size_t batch_size = 100;
        std::chrono::milliseconds flush_interval{2000};
        std::size_t max_buffer = 10000;
        std::chrono::milliseconds timeout{3000};
    };

    explicit SIEMSink(Options options);
    ~SIEMSink() override;
    void write(const LogRecord& record) override;
    void flush() override;
    const char* name() const override { return "siem"; }

private:
    void worker_loop();
    bool send_batch(const std::vector<std::string>& lines);

    Options options_;
    std::mutex mutex_;
    std::condition_variable cv_;
    std::condition_variable done_cv_;
    std::deque<std::string> buffer_;
    std::thread worker_;
    bool stop_ = false;
    bool flush_requested_ = false;
    bool send_finished_ = false;
};

class Logger {
public:
    struct Options {
        LogLevel level = LogLevel::Info;
        std::string module = "jarvis";
        std::string host;
        std::size_t buffer_size = 1000;
        std::chrono::milliseconds flush_interval{1000};
        bool async = true;
    };

    Logger();
    explicit Logger(Options options);
    ~Logger();
    Logger(const Logger&) = delete;
    Logger& operator=(const Logger&) = delete;

    static Logger& instance();

    void log(LogLevel level, const std::string& message, const std::string& context = "");
    void trace(const std::string& message, const std::string& context = "");
    void debug(const std::string& message, const std::string& context = "");
    void info(const std::string& message, const std::string& context = "");
    void warn(const std::string& message, const std::string& context = "");
    void error(const std::string& message, const std::string& context = "");
    void critical(const std::string& message, const std::string& context = "");
    void security(const std::string& event_type, const std::string& details = "");
    void audit(const std::string& action, const std::string& user, const std::string& details = "");

    void set_level(LogLevel level);
    LogLevel level() const;
    bool should_log(LogLevel level) const;
    void set_module(const std::string& module);
    std::string module() const;

    void add_sink(std::shared_ptr<Sink> sink);
    void clear_sinks();
    void flush();
    void shutdown();

    static void set_request_id(const std::string& request_id);
    static std::string request_id();
    static void clear_request_id();

    static std::string make_context(std::initializer_list<std::pair<std::string, std::string>> fields);
    static std::string make_context(const std::vector<std::pair<std::string, std::string>>& fields);

private:
    struct BufferedRecord {
        LogRecord record;
        std::uint64_t seq;
    };

    void write_batch(std::deque<BufferedRecord>& batch);
    void write_one(const LogRecord& record);
    void worker_loop();
    std::vector<std::shared_ptr<Sink>> snapshot_sinks() const;

    Options options_;
    mutable std::mutex state_mutex_;
    std::atomic<LogLevel> level_;

    mutable std::shared_mutex sinks_mutex_;
    std::vector<std::shared_ptr<Sink>> sinks_;
    std::mutex write_mutex_;

    std::mutex queue_mutex_;
    std::condition_variable queue_cv_;
    std::condition_variable flush_cv_;
    std::deque<BufferedRecord> buffer_;
    std::uint64_t enqueued_seq_ = 0;
    std::uint64_t written_seq_ = 0;
    bool flush_requested_ = false;
    bool busy_ = false;
    bool stop_ = false;
    std::thread worker_;
};

} // namespace jarvis::core
