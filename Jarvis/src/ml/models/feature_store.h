#pragma once

#include "../inference_engine.h"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace jarvis::ml {

using core::Logger;
using features::Features;

struct FeatureLineage {
    std::string entity_id;
    std::string source;
    std::string producer = "FeatureStore";
    std::string pipeline;
    std::string transformation;
    std::string version = "1";
    std::vector<std::string> parents;
    std::vector<std::string> tags;
    std::chrono::system_clock::time_point created_at = std::chrono::system_clock::now();

    std::string json() const;
};

struct FeatureRecord {
    std::string entity_id;
    Features features;
    FeatureLineage lineage;
    std::chrono::system_clock::time_point timestamp = std::chrono::system_clock::now();
    bool has_expiry = false;
    std::chrono::system_clock::time_point expires_at{};

    bool expired(std::chrono::system_clock::time_point now) const {
        return has_expiry && now >= expires_at;
    }

    std::string json() const;
};

struct TimeRange {
    std::chrono::system_clock::time_point start =
        std::chrono::system_clock::time_point::min();
    std::chrono::system_clock::time_point end =
        std::chrono::system_clock::time_point::max();

    TimeRange() = default;
    TimeRange(std::chrono::system_clock::time_point from,
              std::chrono::system_clock::time_point to)
        : start(from), end(to) {}

    static TimeRange all() { return TimeRange{}; }

    static TimeRange last(std::chrono::milliseconds duration) {
        const auto now = std::chrono::system_clock::now();
        return TimeRange(now - duration, now);
    }

    static TimeRange last(std::chrono::seconds duration) {
        return last(std::chrono::duration_cast<std::chrono::milliseconds>(duration));
    }

    static TimeRange last(std::chrono::minutes duration) {
        return last(std::chrono::duration_cast<std::chrono::milliseconds>(duration));
    }

    static TimeRange last(std::chrono::hours duration) {
        return last(std::chrono::duration_cast<std::chrono::milliseconds>(duration));
    }

    bool empty() const { return end < start; }
};

struct FeatureStoreStats {
    std::uint64_t puts = 0;
    std::uint64_t batch_puts = 0;
    std::uint64_t gets = 0;
    std::uint64_t hits = 0;
    std::uint64_t misses = 0;
    std::uint64_t expirations = 0;
    std::uint64_t evictions = 0;
    std::uint64_t deletes = 0;
    std::uint64_t historical_queries = 0;
    std::uint64_t history_records_added = 0;
    std::uint64_t history_records_pruned = 0;
    std::uint64_t history_entities_evicted = 0;

    std::string json() const;
};

class FeatureStore {
public:
    struct Options {
        std::size_t max_online_entries = 100000;
        std::chrono::milliseconds default_ttl{15 * 60 * 1000};
        std::size_t max_history_per_entity = 10000;
        std::chrono::milliseconds max_history_age{30 * 24 * 60 * 60 * 1000LL};
        std::size_t max_history_entities = 100000;
        std::string default_producer = "FeatureStore";
        std::string default_pipeline = "default";
        std::string default_transformation = "raw";
        std::string default_version = "1";
        double slow_operation_ms = 100.0;
    };

    FeatureStore();
    explicit FeatureStore(Logger* logger);
    FeatureStore(Logger* logger, Options options);
    ~FeatureStore();

    FeatureStore(const FeatureStore&) = delete;
    FeatureStore& operator=(const FeatureStore&) = delete;

    void set_logger(Logger* logger);
    void set_options(Options options);
    Options options() const;

    bool put(const std::string& entity_id, const Features& features);
    bool put(const std::string& entity_id, const Features& features,
             std::chrono::milliseconds ttl);
    bool put(const std::string& entity_id, const Features& features,
             const FeatureLineage& lineage);
    bool put(const std::string& entity_id, const Features& features,
             const FeatureLineage& lineage, std::chrono::milliseconds ttl);
    bool put(const FeatureRecord& record);

    std::optional<Features> get(const std::string& entity_id);
    std::optional<FeatureRecord> get_record(const std::string& entity_id);
    bool contains(const std::string& entity_id);
    bool touch(const std::string& entity_id);

    std::vector<FeatureRecord> get_historical(const std::string& entity_id,
                                              const TimeRange& time_range) const;
    std::vector<FeatureRecord> get_historical(
        const std::string& entity_id,
        std::chrono::system_clock::time_point from,
        std::chrono::system_clock::time_point to) const;
    std::size_t history_size(const std::string& entity_id) const;
    std::vector<std::string> entities() const;
    std::vector<std::string> history_entities() const;

    bool remove(const std::string& entity_id);
    bool erase(const std::string& entity_id) { return remove(entity_id); }
    bool remove_history(const std::string& entity_id);
    std::size_t purge_expired();
    std::size_t delete_entity(const std::string& entity_id) { return remove(entity_id) ? 1 : 0; }

    std::size_t batch_put(const std::map<std::string, Features>& entities);
    std::size_t batch_put(const std::vector<std::pair<std::string, Features>>& entities);
    std::size_t batch_put(const std::vector<FeatureRecord>& records);
    std::size_t batch_get(const std::vector<std::string>& entity_ids,
                          std::vector<std::optional<Features>>& out);

    void clear();
    std::size_t online_size() const;
    std::size_t total_history_size() const;
    FeatureStoreStats stats() const;
    std::string json() const;

private:
    struct OnlineEntry {
        FeatureRecord record;
        std::chrono::steady_clock::time_point expires_at;
        bool has_expiry = false;
    };
    struct HistoryBucket {
        std::deque<FeatureRecord> records;
        std::list<std::string>::iterator lru;
    };

    bool put_locked(FeatureRecord record, std::chrono::milliseconds ttl, bool explicit_ttl);
    std::optional<FeatureRecord> get_record_locked(const std::string& entity_id, bool update_lru);
    void prune_expired_locked(std::chrono::steady_clock::time_point steady_now,
                              std::chrono::system_clock::time_point system_now);
    void store_history_locked(const FeatureRecord& record,
                              std::chrono::system_clock::time_point now);
    void evict_online_locked();
    void log_slow_locked(const char* operation, double elapsed_ms) const;

    Logger* logger_ = nullptr;
    Options options_;
    mutable std::mutex mutex_;
    std::list<OnlineEntry> online_lru_;
    std::unordered_map<std::string, std::list<OnlineEntry>::iterator> online_index_;
    std::unordered_map<std::string, HistoryBucket> history_;
    std::list<std::string> history_lru_;
    mutable FeatureStoreStats stats_;
};

} // namespace jarvis::ml
