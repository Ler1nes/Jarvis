#include "aggregator.h"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <ctime>
#include <iomanip>
#include <sstream>
#include <utility>

namespace jarvis::features {

namespace {

using Clock = std::chrono::system_clock;

std::int64_t to_ms(Clock::time_point point) {
    return std::chrono::duration_cast<std::chrono::milliseconds>(point.time_since_epoch()).count();
}

Clock::time_point from_ms(std::int64_t milliseconds) {
    return Clock::time_point(std::chrono::milliseconds(milliseconds));
}

std::int64_t floor_div(std::int64_t value, std::int64_t divisor) {
    std::int64_t quotient = value / divisor;
    const std::int64_t remainder = value % divisor;
    if (remainder != 0 && ((remainder < 0) != (divisor < 0))) {
        --quotient;
    }
    return quotient;
}

std::string format_number(double value) {
    if (!std::isfinite(value)) {
        value = 0.0;
    }
    if (std::fabs(value) < 1e-12) {
        value = 0.0;
    }
    std::ostringstream out;
    out << std::setprecision(12) << value;
    return out.str();
}

std::string json_escape(const std::string& text) {
    std::string result;
    result.reserve(text.size() + 8);
    for (unsigned char ch : text) {
        switch (ch) {
            case '"': result += "\\\""; break;
            case '\\': result += "\\\\"; break;
            case '\b': result += "\\b"; break;
            case '\f': result += "\\f"; break;
            case '\n': result += "\\n"; break;
            case '\r': result += "\\r"; break;
            case '\t': result += "\\t"; break;
            default:
                if (ch < 0x20) {
                    char buffer[8]{};
                    std::snprintf(buffer, sizeof(buffer), "\\u%04x", ch);
                    result += buffer;
                } else {
                    result.push_back(static_cast<char>(ch));
                }
                break;
        }
    }
    return result;
}

std::string iso_time(Clock::time_point point) {
    const std::time_t seconds = Clock::to_time_t(point);
    std::tm utc{};
#ifdef _WIN32
    gmtime_s(&utc, &seconds);
#else
    gmtime_r(&seconds, &utc);
#endif
    char buffer[32]{};
    std::snprintf(buffer, sizeof(buffer), "%04d-%02d-%02dT%02d:%02d:%02dZ", utc.tm_year + 1900,
                  utc.tm_mon + 1, utc.tm_mday, utc.tm_hour, utc.tm_min, utc.tm_sec);
    return buffer;
}

} // namespace

const char* to_string(WindowType type) {
    switch (type) {
        case WindowType::Tumbling: return "tumbling";
        case WindowType::Sliding: return "sliding";
        case WindowType::Session: return "session";
    }
    return "tumbling";
}

std::optional<WindowType> parse_window_type(const std::string& text) {
    std::string value = text;
    std::transform(value.begin(), value.end(), value.begin(), [](unsigned char ch) {
        return static_cast<char>(std::tolower(ch));
    });
    if (value == "tumbling" || value == "fixed") return WindowType::Tumbling;
    if (value == "sliding" || value == "rolling") return WindowType::Sliding;
    if (value == "session" || value == "sessions") return WindowType::Session;
    return std::nullopt;
}

std::string AggregatedStats::json() const {
    std::ostringstream out;
    out << "{\"group\":\"" << json_escape(group) << "\",\"category\":\"" << json_escape(category)
        << "\",\"window_id\":\"" << json_escape(window_id) << "\""
        << ",\"window_start\":\"" << iso_time(window_start) << "\""
        << ",\"window_end\":\"" << iso_time(window_end) << "\""
        << ",\"window_start_ms\":" << to_ms(window_start)
        << ",\"window_end_ms\":" << to_ms(window_end) << ",\"count\":" << count
        << ",\"sum\":" << format_number(sum) << ",\"mean\":" << format_number(mean)
        << ",\"min\":" << format_number(min) << ",\"max\":" << format_number(max)
        << ",\"std\":" << format_number(stddev) << '}';
    return out.str();
}

Aggregator::Aggregator() = default;

Aggregator::Aggregator(WindowConfig config) : config_(config) {}

Aggregator::Aggregator(WindowConfig config, std::size_t max_events)
    : config_(config), max_events_(max_events) {}

void Aggregator::configure(WindowConfig config) {
    std::lock_guard<std::mutex> lock(mutex_);
    config_ = config;
    prune_locked();
}

WindowConfig Aggregator::config() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return config_;
}

std::string Aggregator::resolve_group(const AggregationEvent& event, const std::string& group_by) {
    if (group_by.empty() || group_by == "group") {
        return event.group;
    }
    if (group_by == "category") {
        return event.category;
    }
    const auto found = event.fields.find(group_by);
    if (found != event.fields.end()) {
        return found->second;
    }
    return event.group;
}

void Aggregator::add_value(Accumulator& accumulator, double value) {
    if (!std::isfinite(value)) {
        value = 0.0;
    }
    if (accumulator.count == 0) {
        accumulator.min = value;
        accumulator.max = value;
    } else {
        accumulator.min = std::min(accumulator.min, value);
        accumulator.max = std::max(accumulator.max, value);
    }
    ++accumulator.count;
    accumulator.sum += value;
    accumulator.sum_squares += value * value;
}

AggregatedStats Aggregator::finish(const Accumulator& accumulator) {
    AggregatedStats stats;
    stats.group = accumulator.group;
    stats.category = accumulator.category;
    stats.window_start = accumulator.start;
    stats.window_end = accumulator.end;
    stats.count = accumulator.count;
    stats.sum = accumulator.sum;
    if (accumulator.count > 0) {
        stats.mean = accumulator.sum / static_cast<double>(accumulator.count);
        const double variance =
            accumulator.sum_squares / static_cast<double>(accumulator.count) - stats.mean * stats.mean;
        stats.stddev = std::sqrt(std::max(0.0, variance));
        stats.min = accumulator.min;
        stats.max = accumulator.max;
    }
    return stats;
}

std::vector<AggregatedStats> Aggregator::aggregate(const std::vector<AggregationEvent>& events,
                                                   std::chrono::milliseconds time_window,
                                                   const std::string& group_by) const {
    std::vector<AggregatedStats> result;
    if (events.empty() || time_window.count() <= 0) {
        return result;
    }
    WindowConfig config;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        config = config_;
    }
    const std::string key_field = group_by.empty() ? "group" : group_by;
    const std::int64_t size = std::max<std::int64_t>(time_window.count(), 1);
    std::int64_t slide = config.slide.count();
    if (config.type == WindowType::Tumbling || slide <= 0) {
        slide = size;
    }
    slide = std::min(slide, size);
    slide = std::max<std::int64_t>(slide, 1);
    constexpr std::int64_t max_windows_per_event = 10000;
    if (size / slide > max_windows_per_event) {
        slide = std::max<std::int64_t>(size / max_windows_per_event, 1);
    }

    using Key = std::pair<std::int64_t, std::string>;
    std::map<Key, Accumulator> windows;
    auto category_for = [&](const AggregationEvent& event) {
        return key_field == "category" ? event.category : std::string();
    };
    auto ensure = [&](const Key& key, const std::string& group,
                      std::chrono::system_clock::time_point start,
                      std::chrono::system_clock::time_point end) -> Accumulator& {
        Accumulator& accumulator = windows[key];
        if (accumulator.count == 0) {
            accumulator.group = group;
            accumulator.start = start;
            accumulator.end = end;
        }
        return accumulator;
    };

    if (config.type == WindowType::Session) {
        std::vector<AggregationEvent> sorted = events;
        std::sort(sorted.begin(), sorted.end(), [&](const AggregationEvent& left,
                                                    const AggregationEvent& right) {
            const std::string left_group = resolve_group(left, key_field);
            const std::string right_group = resolve_group(right, key_field);
            if (left_group != right_group) {
                return left_group < right_group;
            }
            return left.timestamp < right.timestamp;
        });
        const std::int64_t gap_ms =
            config.session_gap.count() > 0 ? config.session_gap.count() : size;
        const auto gap = std::chrono::milliseconds(gap_ms);
        bool active = false;
        std::string current_group;
        Clock::time_point previous{};
        std::int64_t session_index = 0;
        Key key{};
        for (const auto& event : sorted) {
            const std::string group = resolve_group(event, key_field);
            const bool new_session =
                !active || group != current_group || event.timestamp - previous > gap;
            if (new_session) {
                ++session_index;
                current_group = group;
                key = {to_ms(event.timestamp), group + "#" + std::to_string(session_index)};
                Accumulator& accumulator = windows[key];
                accumulator.group = group;
                accumulator.category = category_for(event);
                accumulator.start = event.timestamp;
                accumulator.end = event.timestamp;
                add_value(accumulator, event.value);
            } else {
                Accumulator& accumulator = windows[key];
                accumulator.end = event.timestamp;
                add_value(accumulator, event.value);
            }
            previous = event.timestamp;
            active = true;
        }
        for (const auto& [key_value, accumulator] : windows) {
            (void)key_value;
            AggregatedStats stats = finish(accumulator);
            stats.window_end = accumulator.end + gap;
            stats.window_id = "session:" + accumulator.group + ":" + std::to_string(to_ms(accumulator.start));
            result.push_back(std::move(stats));
        }
        return result;
    }

    for (const auto& event : events) {
        const std::string group = resolve_group(event, key_field);
        const std::int64_t timestamp = to_ms(event.timestamp);
        if (config.type == WindowType::Tumbling) {
            const std::int64_t bucket = floor_div(timestamp, size);
            const std::int64_t start_ms = bucket * size;
            Accumulator& accumulator =
                ensure({start_ms, group}, group, from_ms(start_ms), from_ms(start_ms + size));
            accumulator.category = category_for(event);
            add_value(accumulator, event.value);
            continue;
        }
        const std::int64_t first = floor_div(timestamp - size, slide) + 1;
        const std::int64_t last = floor_div(timestamp, slide);
        for (std::int64_t index = first; index <= last; ++index) {
            const std::int64_t start_ms = index * slide;
            Accumulator& accumulator =
                ensure({start_ms, group}, group, from_ms(start_ms), from_ms(start_ms + size));
            accumulator.category = category_for(event);
            add_value(accumulator, event.value);
        }
    }
    result.reserve(windows.size());
    for (const auto& [key_value, accumulator] : windows) {
        (void)key_value;
        AggregatedStats stats = finish(accumulator);
        const std::string prefix =
            config.type == WindowType::Tumbling ? "tumbling:" : "sliding:";
        stats.window_id = prefix + std::to_string(to_ms(accumulator.start)) + ":" + accumulator.group;
        result.push_back(std::move(stats));
    }
    return result;
}

void Aggregator::add_event(const AggregationEvent& event) {
    std::lock_guard<std::mutex> lock(mutex_);
    events_.push_back(event);
    prune_locked();
}

void Aggregator::prune_locked() {
    if (events_.empty()) {
        return;
    }
    std::chrono::milliseconds retention =
        std::max({config_.size, config_.slide, config_.session_gap});
    if (retention.count() <= 0) {
        retention = std::chrono::hours(1);
    }
    const auto cutoff = events_.back().timestamp - retention;
    while (!events_.empty() && events_.front().timestamp < cutoff) {
        events_.pop_front();
    }
    while (max_events_ > 0 && events_.size() > max_events_) {
        events_.pop_front();
    }
}

void Aggregator::prune() {
    std::lock_guard<std::mutex> lock(mutex_);
    prune_locked();
}

std::vector<AggregatedStats> Aggregator::get_aggregated_stats(
    std::chrono::milliseconds time_window) const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<AggregatedStats> result;
    if (events_.empty() || time_window.count() <= 0) {
        return result;
    }
    const auto end = events_.back().timestamp;
    const auto start = end - time_window;
    std::map<std::string, Accumulator> groups;
    for (const auto& event : events_) {
        if (event.timestamp < start || event.timestamp > end) {
            continue;
        }
        Accumulator& accumulator = groups[event.group];
        if (accumulator.count == 0) {
            accumulator.group = event.group;
        }
        add_value(accumulator, event.value);
    }
    result.reserve(groups.size());
    for (auto& [group, accumulator] : groups) {
        (void)group;
        accumulator.start = start;
        accumulator.end = end;
        AggregatedStats stats = finish(accumulator);
        stats.window_id = "last:" + std::to_string(time_window.count());
        result.push_back(std::move(stats));
    }
    return result;
}

std::size_t Aggregator::event_count() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return events_.size();
}

void Aggregator::clear() {
    std::lock_guard<std::mutex> lock(mutex_);
    events_.clear();
}

} // namespace jarvis::features
