#include "feature_store.h"

#include <algorithm>
#include <cmath>
#include <iomanip>
#include <sstream>

namespace jarvis::ml {

namespace {

std::string format_number(double value) {
    if (!std::isfinite(value)) {
        value = 0.0;
    }
    if (std::fabs(value) < 1e-12) {
        value = 0.0;
    }
    std::ostringstream out;
    out << std::setprecision(10) << value;
    return out.str();
}

std::string json_escape(const std::string& text) {
    std::string result;
    result.reserve(text.size() + 8);
    for (unsigned char ch : text) {
        switch (ch) {
            case '"': result += "\\\""; break;
            case '\\': result += "\\\\"; break;
            case '\n': result += "\\n"; break;
            case '\r': result += "\\r"; break;
            case '\t': result += "\\t"; break;
            default:
                if (ch < 0x20) {
                    result.push_back(' ');
                } else {
                    result.push_back(static_cast<char>(ch));
                }
                break;
        }
    }
    return result;
}

long long to_epoch_millis(std::chrono::system_clock::time_point tp) {
    return static_cast<long long>(
        std::chrono::duration_cast<std::chrono::milliseconds>(tp.time_since_epoch()).count());
}

std::string json_string_array(const std::vector<std::string>& values) {
    std::ostringstream out;
    out << '[';
    for (std::size_t i = 0; i < values.size(); ++i) {
        if (i != 0) out << ',';
        out << '"' << json_escape(values[i]) << '"';
    }
    out << ']';
    return out.str();
}

} // namespace

std::string FeatureLineage::json() const {
    std::ostringstream out;
    out << "{\"entity_id\":\"" << json_escape(entity_id) << "\",\"source\":\""
        << json_escape(source) << "\",\"producer\":\"" << json_escape(producer)
        << "\",\"pipeline\":\"" << json_escape(pipeline) << "\",\"transformation\":\""
        << json_escape(transformation) << "\",\"version\":\"" << json_escape(version)
        << "\",\"created_at_ms\":" << to_epoch_millis(created_at) << ",\"parents\":"
        << json_string_array(parents) << ",\"tags\":" << json_string_array(tags) << '}';
    return out.str();
}

std::string FeatureRecord::json() const {
    std::ostringstream out;
    out << "{\"entity_id\":\"" << json_escape(entity_id) << "\",\"timestamp_ms\":"
        << to_epoch_millis(timestamp) << ",\"has_expiry\":" << (has_expiry ? "true" : "false")
        << ",\"expires_at_ms\":" << (has_expiry ? to_epoch_millis(expires_at) : 0)
        << ",\"features\":" << features.json() << ",\"lineage\":" << lineage.json() << '}';
    return out.str();
}

std::string FeatureStoreStats::json() const {
    std::ostringstream out;
    out << "{\"puts\":" << puts << ",\"batch_puts\":" << batch_puts << ",\"gets\":" << gets
        << ",\"hits\":" << hits << ",\"misses\":" << misses
        << ",\"expirations\":" << expirations << ",\"evictions\":" << evictions
        << ",\"deletes\":" << deletes << ",\"historical_queries\":" << historical_queries
        << ",\"history_records_added\":" << history_records_added
        << ",\"history_records_pruned\":" << history_records_pruned
        << ",\"history_entities_evicted\":" << history_entities_evicted << '}';
    return out.str();
}

FeatureStore::FeatureStore() : FeatureStore(nullptr, Options{}) {}

FeatureStore::FeatureStore(Logger* logger) : FeatureStore(logger, Options{}) {}

FeatureStore::FeatureStore(Logger* logger, Options options)
    : logger_(logger), options_(std::move(options)) {}

FeatureStore::~FeatureStore() = default;

void FeatureStore::set_logger(Logger* logger) {
    std::lock_guard<std::mutex> lock(mutex_);
    logger_ = logger;
}

void FeatureStore::set_options(Options options) {
    std::lock_guard<std::mutex> lock(mutex_);
    options_ = std::move(options);
}

FeatureStore::Options FeatureStore::options() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return options_;
}

void FeatureStore::log_slow_locked(const char* operation, double elapsed_ms) const {
    if (logger_ != nullptr && options_.slow_operation_ms > 0.0 &&
        elapsed_ms > options_.slow_operation_ms) {
        logger_->warn("slow feature store operation",
                      Logger::make_context({{"operation", operation},
                                            {"latency_ms", format_number(elapsed_ms)},
                                            {"threshold_ms", format_number(options_.slow_operation_ms)}}));
    }
}

void FeatureStore::prune_expired_locked(std::chrono::steady_clock::time_point steady_now,
                                        std::chrono::system_clock::time_point system_now) {
    for (auto it = online_lru_.begin(); it != online_lru_.end();) {
        const bool steady_expired = it->has_expiry && steady_now >= it->expires_at;
        const bool wall_expired = it->record.expired(system_now);
        if (steady_expired || wall_expired) {
            online_index_.erase(it->record.entity_id);
            it = online_lru_.erase(it);
            ++stats_.expirations;
        } else {
            ++it;
        }
    }
}

void FeatureStore::evict_online_locked() {
    while (options_.max_online_entries > 0 && online_lru_.size() > options_.max_online_entries) {
        auto last = std::prev(online_lru_.end());
        online_index_.erase(last->record.entity_id);
        online_lru_.erase(last);
        ++stats_.evictions;
    }
}

void FeatureStore::store_history_locked(const FeatureRecord& record,
                                        std::chrono::system_clock::time_point now) {
    if (options_.max_history_per_entity == 0 || options_.max_history_entities == 0) {
        return;
    }
    const bool has_age_limit = options_.max_history_age.count() > 0;
    const auto cutoff = has_age_limit
                            ? now - options_.max_history_age
                            : std::chrono::system_clock::time_point::min();
    if (has_age_limit && record.timestamp < cutoff) {
        ++stats_.history_records_pruned;
        return;
    }
    auto found = history_.find(record.entity_id);
    if (found == history_.end()) {
        while (history_.size() >= options_.max_history_entities && !history_lru_.empty()) {
            const std::string victim = history_lru_.back();
            history_lru_.pop_back();
            if (history_.erase(victim) > 0) {
                ++stats_.history_entities_evicted;
            }
        }
        history_lru_.push_front(record.entity_id);
        HistoryBucket bucket;
        bucket.lru = history_lru_.begin();
        bucket.records.push_back(record);
        history_.emplace(record.entity_id, std::move(bucket));
        ++stats_.history_records_added;
        return;
    }
    HistoryBucket& bucket = found->second;
    history_lru_.splice(history_lru_.begin(), history_lru_, bucket.lru);
    bucket.lru = history_lru_.begin();

    auto position = std::upper_bound(
        bucket.records.begin(), bucket.records.end(), record.timestamp,
        [](const std::chrono::system_clock::time_point& value, const FeatureRecord& existing) {
            return value < existing.timestamp;
        });
    bucket.records.insert(position, record);
    ++stats_.history_records_added;

    while (!bucket.records.empty() && has_age_limit && bucket.records.front().timestamp < cutoff) {
        bucket.records.pop_front();
        ++stats_.history_records_pruned;
    }
    while (bucket.records.size() > options_.max_history_per_entity) {
        bucket.records.pop_front();
        ++stats_.history_records_pruned;
    }
}

bool FeatureStore::put_locked(FeatureRecord record, std::chrono::milliseconds ttl,
                              bool explicit_ttl) {
    if (record.entity_id.empty()) {
        return false;
    }
    const auto steady_now = std::chrono::steady_clock::now();
    const auto system_now = std::chrono::system_clock::now();
    if (record.timestamp.time_since_epoch().count() == 0) {
        record.timestamp = system_now;
    }
    if (record.lineage.entity_id.empty()) {
        record.lineage.entity_id = record.entity_id;
    }
    if (record.lineage.created_at.time_since_epoch().count() == 0) {
        record.lineage.created_at = system_now;
    }
    if (record.lineage.producer.empty()) {
        record.lineage.producer = options_.default_producer;
    }
    if (record.lineage.pipeline.empty()) {
        record.lineage.pipeline = options_.default_pipeline;
    }
    if (record.lineage.transformation.empty()) {
        record.lineage.transformation = options_.default_transformation;
    }
    if (record.lineage.version.empty()) {
        record.lineage.version = options_.default_version;
    }
    if (record.lineage.source.empty()) {
        record.lineage.source = record.features.source;
    }

    OnlineEntry entry;
    entry.record = record;
    const bool wall_expiry = record.has_expiry && !explicit_ttl;
    if (explicit_ttl) {
        if (ttl.count() >= 0) {
            entry.has_expiry = true;
            entry.expires_at = steady_now + ttl;
            entry.record.has_expiry = true;
            entry.record.expires_at = system_now + ttl;
        }
    } else if (wall_expiry) {
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
            record.expires_at - system_now);
        entry.has_expiry = true;
        entry.expires_at = steady_now + remaining;
    } else if (options_.default_ttl.count() > 0) {
        entry.has_expiry = true;
        entry.expires_at = steady_now + options_.default_ttl;
        entry.record.has_expiry = true;
        entry.record.expires_at = system_now + options_.default_ttl;
    }

    auto existing = online_index_.find(record.entity_id);
    if (existing != online_index_.end()) {
        online_lru_.erase(existing->second);
        online_index_.erase(existing);
    }
    online_lru_.push_front(std::move(entry));
    online_index_[record.entity_id] = online_lru_.begin();
    evict_online_locked();

    const auto steady_after = std::chrono::steady_clock::now();
    const auto system_after = std::chrono::system_clock::now();
    (void)steady_after;
    const bool online_immediately_expired =
        online_lru_.front().has_expiry && system_now >= online_lru_.front().record.expires_at;
    if (!online_immediately_expired) {
        store_history_locked(record, system_after);
    }
    prune_expired_locked(steady_after, system_after);
    return true;
}

bool FeatureStore::put(const std::string& entity_id, const Features& features) {
    FeatureLineage lineage;
    lineage.entity_id = entity_id;
    lineage.source = features.source;
    lineage.created_at = std::chrono::system_clock::now();
    FeatureRecord record;
    record.entity_id = entity_id;
    record.features = features;
    record.lineage = lineage;
    record.timestamp = features.timestamp.time_since_epoch().count() == 0
                           ? std::chrono::system_clock::now()
                           : features.timestamp;
    return put(record);
}

bool FeatureStore::put(const std::string& entity_id, const Features& features,
                       std::chrono::milliseconds ttl) {
    const auto started = std::chrono::steady_clock::now();
    FeatureLineage lineage;
    lineage.entity_id = entity_id;
    lineage.source = features.source;
    lineage.created_at = std::chrono::system_clock::now();
    FeatureRecord record;
    record.entity_id = entity_id;
    record.features = features;
    record.lineage = lineage;
    record.timestamp = features.timestamp.time_since_epoch().count() == 0
                           ? std::chrono::system_clock::now()
                           : features.timestamp;
    bool ok = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        ok = put_locked(record, ttl, true);
        if (ok) {
            ++stats_.puts;
        }
        const double elapsed = std::chrono::duration<double, std::milli>(
                                   std::chrono::steady_clock::now() - started)
                                   .count();
        log_slow_locked("put", elapsed);
    }
    return ok;
}

bool FeatureStore::put(const std::string& entity_id, const Features& features,
                       const FeatureLineage& lineage) {
    const auto started = std::chrono::steady_clock::now();
    FeatureRecord record;
    record.entity_id = entity_id;
    record.features = features;
    record.lineage = lineage;
    record.lineage.entity_id = entity_id;
    if (record.lineage.source.empty()) {
        record.lineage.source = features.source;
    }
    if (record.lineage.created_at.time_since_epoch().count() == 0) {
        record.lineage.created_at = std::chrono::system_clock::now();
    }
    record.timestamp = features.timestamp.time_since_epoch().count() == 0
                           ? std::chrono::system_clock::now()
                           : features.timestamp;
    bool ok = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        ok = put_locked(record, std::chrono::milliseconds{0}, false);
        if (ok) {
            ++stats_.puts;
        }
        const double elapsed = std::chrono::duration<double, std::milli>(
                                   std::chrono::steady_clock::now() - started)
                                   .count();
        log_slow_locked("put", elapsed);
    }
    return ok;
}

bool FeatureStore::put(const std::string& entity_id, const Features& features,
                       const FeatureLineage& lineage, std::chrono::milliseconds ttl) {
    const auto started = std::chrono::steady_clock::now();
    FeatureRecord record;
    record.entity_id = entity_id;
    record.features = features;
    record.lineage = lineage;
    record.lineage.entity_id = entity_id;
    if (record.lineage.source.empty()) {
        record.lineage.source = features.source;
    }
    if (record.lineage.created_at.time_since_epoch().count() == 0) {
        record.lineage.created_at = std::chrono::system_clock::now();
    }
    record.timestamp = features.timestamp.time_since_epoch().count() == 0
                           ? std::chrono::system_clock::now()
                           : features.timestamp;
    bool ok = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        ok = put_locked(record, ttl, true);
        if (ok) {
            ++stats_.puts;
        }
        const double elapsed = std::chrono::duration<double, std::milli>(
                                   std::chrono::steady_clock::now() - started)
                                   .count();
        log_slow_locked("put", elapsed);
    }
    return ok;
}

bool FeatureStore::put(const FeatureRecord& record) {
    const auto started = std::chrono::steady_clock::now();
    bool ok = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        ok = put_locked(record, std::chrono::milliseconds{0}, false);
        if (ok) {
            ++stats_.puts;
        }
        const double elapsed = std::chrono::duration<double, std::milli>(
                                   std::chrono::steady_clock::now() - started)
                                   .count();
        log_slow_locked("put", elapsed);
    }
    return ok;
}

std::optional<FeatureRecord> FeatureStore::get_record_locked(const std::string& entity_id,
                                                             bool update_lru) {
    const auto steady_now = std::chrono::steady_clock::now();
    const auto system_now = std::chrono::system_clock::now();
    auto found = online_index_.find(entity_id);
    if (found == online_index_.end()) {
        return std::nullopt;
    }
    auto entry_it = found->second;
    const bool steady_expired = entry_it->has_expiry && steady_now >= entry_it->expires_at;
    const bool wall_expired = entry_it->record.expired(system_now);
    if (steady_expired || wall_expired) {
        online_index_.erase(found);
        online_lru_.erase(entry_it);
        ++stats_.expirations;
        return std::nullopt;
    }
    if (update_lru) {
        online_lru_.splice(online_lru_.begin(), online_lru_, entry_it);
        online_index_[entity_id] = online_lru_.begin();
    }
    return entry_it->record;
}

std::optional<Features> FeatureStore::get(const std::string& entity_id) {
    const auto started = std::chrono::steady_clock::now();
    std::optional<Features> result;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        ++stats_.gets;
        auto record = get_record_locked(entity_id, true);
        if (record.has_value()) {
            ++stats_.hits;
            result = std::move(record->features);
        } else {
            ++stats_.misses;
        }
        const double elapsed = std::chrono::duration<double, std::milli>(
                                   std::chrono::steady_clock::now() - started)
                                   .count();
        log_slow_locked("get", elapsed);
    }
    return result;
}

std::optional<FeatureRecord> FeatureStore::get_record(const std::string& entity_id) {
    std::lock_guard<std::mutex> lock(mutex_);
    ++stats_.gets;
    auto record = get_record_locked(entity_id, true);
    if (record.has_value()) {
        ++stats_.hits;
    } else {
        ++stats_.misses;
    }
    return record;
}

bool FeatureStore::contains(const std::string& entity_id) {
    std::lock_guard<std::mutex> lock(mutex_);
    return get_record_locked(entity_id, false).has_value();
}

bool FeatureStore::touch(const std::string& entity_id) {
    std::lock_guard<std::mutex> lock(mutex_);
    return get_record_locked(entity_id, true).has_value();
}

std::vector<FeatureRecord> FeatureStore::get_historical(const std::string& entity_id,
                                                        const TimeRange& time_range) const {
    std::vector<FeatureRecord> result;
    if (entity_id.empty() || time_range.empty()) {
        return result;
    }
    const auto started = std::chrono::steady_clock::now();
    {
        std::lock_guard<std::mutex> lock(mutex_);
        ++stats_.historical_queries;
        const auto found = history_.find(entity_id);
        if (found != history_.end()) {
            const auto now = std::chrono::system_clock::now();
            const auto& records = found->second.records;
            auto it = std::lower_bound(
                records.begin(), records.end(), time_range.start,
                [](const FeatureRecord& record, const std::chrono::system_clock::time_point& value) {
                    return record.timestamp < value;
                });
            for (; it != records.end(); ++it) {
                if (it->timestamp > time_range.end) {
                    break;
                }
                if (it->expired(now)) {
                    continue;
                }
                result.push_back(*it);
            }
        }
        const double elapsed = std::chrono::duration<double, std::milli>(
                                   std::chrono::steady_clock::now() - started)
                                   .count();
        log_slow_locked("get_historical", elapsed);
    }
    return result;
}

std::vector<FeatureRecord> FeatureStore::get_historical(
    const std::string& entity_id, std::chrono::system_clock::time_point from,
    std::chrono::system_clock::time_point to) const {
    return get_historical(entity_id, TimeRange(from, to));
}

std::size_t FeatureStore::history_size(const std::string& entity_id) const {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto found = history_.find(entity_id);
    return found == history_.end() ? 0 : found->second.records.size();
}

std::vector<std::string> FeatureStore::entities() const {
    std::vector<std::string> result;
    std::lock_guard<std::mutex> lock(mutex_);
    result.reserve(online_lru_.size());
    for (const auto& entry : online_lru_) {
        result.push_back(entry.record.entity_id);
    }
    return result;
}

std::vector<std::string> FeatureStore::history_entities() const {
    std::vector<std::string> result;
    std::lock_guard<std::mutex> lock(mutex_);
    result.reserve(history_lru_.size());
    for (const auto& entity : history_lru_) {
        result.push_back(entity);
    }
    return result;
}

bool FeatureStore::remove(const std::string& entity_id) {
    std::lock_guard<std::mutex> lock(mutex_);
    bool removed = false;
    auto found = online_index_.find(entity_id);
    if (found != online_index_.end()) {
        online_lru_.erase(found->second);
        online_index_.erase(found);
        removed = true;
    }
    auto history_found = history_.find(entity_id);
    if (history_found != history_.end()) {
        history_lru_.erase(history_found->second.lru);
        history_.erase(history_found);
        removed = true;
    }
    if (removed) {
        ++stats_.deletes;
    }
    return removed;
}

bool FeatureStore::remove_history(const std::string& entity_id) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto history_found = history_.find(entity_id);
    if (history_found == history_.end()) {
        return false;
    }
    history_lru_.erase(history_found->second.lru);
    history_.erase(history_found);
    return true;
}

std::size_t FeatureStore::purge_expired() {
    std::lock_guard<std::mutex> lock(mutex_);
    const std::uint64_t before = stats_.expirations;
    const auto steady_now = std::chrono::steady_clock::now();
    const auto system_now = std::chrono::system_clock::now();
    prune_expired_locked(steady_now, system_now);
    std::size_t removed_history = 0;
    for (auto it = history_.begin(); it != history_.end();) {
        auto& records = it->second.records;
        const std::size_t old_size = records.size();
        records.erase(std::remove_if(records.begin(), records.end(),
                                     [system_now](const FeatureRecord& record) {
                                         return record.expired(system_now);
                                     }),
                      records.end());
        const std::size_t removed = old_size - records.size();
        removed_history += removed;
        stats_.history_records_pruned += removed;
        if (records.empty()) {
            history_lru_.erase(it->second.lru);
            it = history_.erase(it);
        } else {
            ++it;
        }
    }
    return static_cast<std::size_t>(stats_.expirations - before) + removed_history;
}

std::size_t FeatureStore::batch_put(const std::map<std::string, Features>& entities) {
    const auto started = std::chrono::steady_clock::now();
    std::size_t count = 0;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        ++stats_.batch_puts;
        for (const auto& [entity_id, features] : entities) {
            FeatureRecord record;
            record.entity_id = entity_id;
            record.features = features;
            record.lineage.entity_id = entity_id;
            record.lineage.source = features.source;
            record.timestamp = features.timestamp.time_since_epoch().count() == 0
                                   ? std::chrono::system_clock::now()
                                   : features.timestamp;
            if (put_locked(record, std::chrono::milliseconds{0}, false)) {
                ++stats_.puts;
                ++count;
            }
        }
        const double elapsed = std::chrono::duration<double, std::milli>(
                                   std::chrono::steady_clock::now() - started)
                                   .count();
        log_slow_locked("batch_put", elapsed);
    }
    return count;
}

std::size_t FeatureStore::batch_put(
    const std::vector<std::pair<std::string, Features>>& entities) {
    const auto started = std::chrono::steady_clock::now();
    std::size_t count = 0;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        ++stats_.batch_puts;
        for (const auto& [entity_id, features] : entities) {
            FeatureRecord record;
            record.entity_id = entity_id;
            record.features = features;
            record.lineage.entity_id = entity_id;
            record.lineage.source = features.source;
            record.timestamp = features.timestamp.time_since_epoch().count() == 0
                                   ? std::chrono::system_clock::now()
                                   : features.timestamp;
            if (put_locked(record, std::chrono::milliseconds{0}, false)) {
                ++stats_.puts;
                ++count;
            }
        }
        const double elapsed = std::chrono::duration<double, std::milli>(
                                   std::chrono::steady_clock::now() - started)
                                   .count();
        log_slow_locked("batch_put", elapsed);
    }
    return count;
}

std::size_t FeatureStore::batch_put(const std::vector<FeatureRecord>& records) {
    const auto started = std::chrono::steady_clock::now();
    std::size_t count = 0;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        ++stats_.batch_puts;
        for (const auto& record : records) {
            if (put_locked(record, std::chrono::milliseconds{0}, false)) {
                ++stats_.puts;
                ++count;
            }
        }
        const double elapsed = std::chrono::duration<double, std::milli>(
                                   std::chrono::steady_clock::now() - started)
                                   .count();
        log_slow_locked("batch_put", elapsed);
    }
    return count;
}

std::size_t FeatureStore::batch_get(const std::vector<std::string>& entity_ids,
                                    std::vector<std::optional<Features>>& out) {
    out.clear();
    out.reserve(entity_ids.size());
    std::size_t found_count = 0;
    std::lock_guard<std::mutex> lock(mutex_);
    for (const auto& entity_id : entity_ids) {
        ++stats_.gets;
        auto record = get_record_locked(entity_id, true);
        if (record.has_value()) {
            ++stats_.hits;
            ++found_count;
            out.push_back(std::move(record->features));
        } else {
            ++stats_.misses;
            out.emplace_back(std::nullopt);
        }
    }
    return found_count;
}

void FeatureStore::clear() {
    std::lock_guard<std::mutex> lock(mutex_);
    online_lru_.clear();
    online_index_.clear();
    history_.clear();
    history_lru_.clear();
    stats_ = FeatureStoreStats{};
}

std::size_t FeatureStore::online_size() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return online_lru_.size();
}

std::size_t FeatureStore::total_history_size() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::size_t total = 0;
    for (const auto& [entity_id, bucket] : history_) {
        (void)entity_id;
        total += bucket.records.size();
    }
    return total;
}

FeatureStoreStats FeatureStore::stats() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return stats_;
}

std::string FeatureStore::json() const {
    FeatureStoreStats snapshot;
    std::size_t online_count = 0;
    std::size_t history_records = 0;
    std::size_t history_entities_count = 0;
    std::vector<std::string> online_ids;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        snapshot = stats_;
        online_count = online_lru_.size();
        history_entities_count = history_.size();
        for (const auto& entry : online_lru_) {
            online_ids.push_back(entry.record.entity_id);
        }
        for (const auto& [entity_id, bucket] : history_) {
            (void)entity_id;
            history_records += bucket.records.size();
        }
    }
    std::ostringstream out;
    out << "{\"online_entries\":" << online_count << ",\"history_entities\":"
        << history_entities_count << ",\"history_records\":" << history_records
        << ",\"stats\":" << snapshot.json() << ",\"online_entities\":" << json_string_array(online_ids)
        << '}';
    return out.str();
}

} // namespace jarvis::ml
