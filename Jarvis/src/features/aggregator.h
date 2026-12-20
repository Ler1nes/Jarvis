#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

namespace jarvis::features {

enum class WindowType {
    Tumbling,
    Sliding,
    Session
};

const char* to_string(WindowType type);
std::optional<WindowType> parse_window_type(const std::string& text);

struct WindowConfig {
    WindowType type = WindowType::Tumbling;
    std::chrono::milliseconds size{5 * 60 * 1000};
    std::chrono::milliseconds slide{60 * 1000};
    std::chrono::milliseconds session_gap{30 * 60 * 1000};
};

struct AggregationEvent {
    std::chrono::system_clock::time_point timestamp = std::chrono::system_clock::now();
    std::string group;
    std::string category;
    double value = 1.0;
    std::map<std::string, std::string> fields;
};

struct AggregatedStats {
    std::string group;
    std::string category;
    std::string window_id;
    std::chrono::system_clock::time_point window_start{};
    std::chrono::system_clock::time_point window_end{};
    std::uint64_t count = 0;
    double sum = 0.0;
    double mean = 0.0;
    double min = 0.0;
    double max = 0.0;
    double stddev = 0.0;

    std::string json() const;
};

class Aggregator {
public:
    Aggregator();
    explicit Aggregator(WindowConfig config);
    Aggregator(WindowConfig config, std::size_t max_events);

    void configure(WindowConfig config);
    WindowConfig config() const;

    std::vector<AggregatedStats> aggregate(const std::vector<AggregationEvent>& events,
                                           std::chrono::milliseconds time_window,
                                           const std::string& group_by = {}) const;
    void add_event(const AggregationEvent& event);
    std::vector<AggregatedStats> get_aggregated_stats(std::chrono::milliseconds time_window) const;

    std::size_t event_count() const;
    void clear();
    void prune();

private:
    struct Accumulator {
        std::string group;
        std::string category;
        std::chrono::system_clock::time_point start{};
        std::chrono::system_clock::time_point end{};
        std::uint64_t count = 0;
        double sum = 0.0;
        double sum_squares = 0.0;
        double min = 0.0;
        double max = 0.0;
    };

    static std::string resolve_group(const AggregationEvent& event, const std::string& group_by);
    static void add_value(Accumulator& accumulator, double value);
    static AggregatedStats finish(const Accumulator& accumulator);
    void prune_locked();

    mutable std::mutex mutex_;
    WindowConfig config_;
    std::size_t max_events_ = 1000000;
    std::deque<AggregationEvent> events_;
};

} // namespace jarvis::features
