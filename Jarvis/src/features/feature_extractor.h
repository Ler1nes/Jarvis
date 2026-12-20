#pragma once

#include "endpoint_sensor.h"
#include "identity_sensor.h"
#include "log_sensor.h"
#include "network_sensor.h"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace jarvis::features {

using sensors::EndpointEvent;
using sensors::IdentityEvent;
using sensors::LogEntry;
using sensors::NetworkPacket;

struct Features {
    std::map<std::string, double> network;
    std::map<std::string, double> endpoint;
    std::map<std::string, double> user;
    std::map<std::string, double> temporal;
    std::map<std::string, double> log;

    std::string source;
    std::chrono::system_clock::time_point timestamp = std::chrono::system_clock::now();

    bool empty() const;
    std::size_t size() const;
    std::map<std::string, double> flattened() const;
    std::vector<double> to_vector(const std::vector<std::string>& names) const;
    std::vector<std::string> names() const;
    std::string json() const;
    void merge(const Features& other);
};

class FeatureExtractor {
public:
    struct Options {
        std::size_t max_payload = 4096;
        std::size_t max_history = 10000;
        std::chrono::milliseconds history_window{24 * 60 * 60 * 1000};
        bool include_text_features = true;
    };

    FeatureExtractor();
    explicit FeatureExtractor(Options options);

    Features extract_network_features(const NetworkPacket& packet) const;
    Features extract_endpoint_features(const EndpointEvent& event) const;
    Features extract_log_features(const LogEntry& entry) const;
    Features extract_user_features(const IdentityEvent& event);

    Features extract(const NetworkPacket& packet) const;
    Features extract(const EndpointEvent& event) const;
    Features extract(const LogEntry& entry) const;
    Features extract(const IdentityEvent& event);

    void reset_history();
    std::size_t history_size() const;

    static double entropy(const std::uint8_t* data, std::size_t size);
    static double entropy(const std::string& text);
    static double shannon_entropy(const std::string& text);
    static bool is_private_address(const std::string& address);
    static std::uint64_t hash_text(const std::string& text);

private:
    struct AuthRecord {
        std::chrono::system_clock::time_point timestamp;
        std::string ip;
        std::string device;
        std::string country;
        bool success = false;
        double latitude = 0.0;
        double longitude = 0.0;
        bool has_location = false;
    };

    void add_temporal(Features& features,
                      std::chrono::system_clock::time_point timestamp) const;
    void prune_history(std::deque<AuthRecord>& history) const;
    void add_user_aggregates(Features& features, const std::string& user,
                             const AuthRecord& current);

    Options options_;
    mutable std::mutex history_mutex_;
    std::unordered_map<std::string, std::deque<AuthRecord>> history_;
};

} // namespace jarvis::features
