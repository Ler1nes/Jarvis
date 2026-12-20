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

enum class CloudProviderType {
    Aws,
    Azure,
    Gcp,
    Yandex
};

enum class CloudServiceType {
    CloudTrail,
    GuardDuty,
    AwsConfig,
    VpcFlow,
    AzureMonitor,
    AzureDefender,
    AzureActivity,
    AzureNsg,
    GcpAudit,
    GcpSecurity,
    GcpVpcFlow,
    YandexAudit,
    YandexSecurity,
    Unknown
};

const char* to_string(CloudProviderType type);
const char* to_string(CloudServiceType type);
std::optional<CloudProviderType> parse_provider_type(const std::string& text);
CloudServiceType parse_service_type(const std::string& text);

struct CloudCredentials {
    std::string access_key;
    std::string secret_key;
    std::string session_token;
    std::string tenant_id;
    std::string client_id;
    std::string client_secret;
    std::string subscription_id;
    std::string project_id;
    std::string service_account;
    std::string private_key;
    std::string token;
    std::string folder_id;

    bool empty() const;
};

struct CloudProvider {
    std::string id;
    std::string name;
    CloudProviderType type = CloudProviderType::Aws;
    std::string region;
    std::vector<std::string> services;
    CloudCredentials credentials;
    std::chrono::milliseconds poll_interval{60000};
    std::chrono::milliseconds max_backoff{300000};
    std::string endpoint;
    bool enabled = true;
};

struct CloudEvent {
    std::string id;
    std::chrono::system_clock::time_point timestamp = std::chrono::system_clock::now();
    CloudProviderType provider = CloudProviderType::Aws;
    std::string provider_id;
    std::string service;
    std::string region;
    std::string event_type;
    std::string severity;
    std::string resource;
    std::string action;
    std::string message;
    std::string raw;
    std::map<std::string, std::string> fields;

    std::string topic() const;
    std::string summary() const;
    std::string json() const;
};

struct Misconfiguration {
    std::string provider_id;
    std::string severity;
    std::string check;
    std::string resource;
    std::string description;
    std::string recommendation;

    std::string json() const;
};

class CloudSensor {
public:
    struct Options {
        bool debug_logging = false;
        std::chrono::milliseconds request_timeout{15000};
        std::size_t max_events_per_poll = 500;
    };

    struct Stats {
        std::uint64_t polls = 0;
        std::uint64_t events = 0;
        std::uint64_t errors = 0;
        std::uint64_t auth_errors = 0;
        std::uint64_t throttled = 0;
    };

    explicit CloudSensor(EventBus* bus, Logger* logger = nullptr);
    CloudSensor(EventBus* bus, Logger* logger, Options options);
    ~CloudSensor();

    CloudSensor(const CloudSensor&) = delete;
    CloudSensor& operator=(const CloudSensor&) = delete;

    bool start();
    void stop();
    bool running() const noexcept;

    bool add_provider(const CloudProvider& provider);
    bool remove_provider(const std::string& id);
    std::vector<CloudProvider> providers() const;

    std::size_t poll_provider(const std::string& id);
    std::vector<Misconfiguration> check_misconfigurations() const;

    Stats stats() const;
    void reset_stats();

private:
    struct ProviderState {
        std::atomic<bool> active{false};
        std::thread worker;
        std::chrono::milliseconds backoff{0};
        std::chrono::milliseconds interval{0};
    };

    void run_provider(std::string id, std::shared_ptr<ProviderState> state);
    std::size_t poll_once(const CloudProvider& provider, ProviderState& state);
    void publish(CloudEvent event);
    void publish_misconfiguration(const Misconfiguration& issue) const;
    std::shared_ptr<ProviderState> spawn(const CloudProvider& provider);
    void stop_provider(const std::string& id);

    EventBus* bus_;
    Logger* logger_;
    Options options_;

    mutable std::mutex lifecycle_mutex_;
    mutable std::mutex providers_mutex_;
    mutable std::mutex stats_mutex_;

    std::unordered_map<std::string, CloudProvider> providers_;
    std::unordered_map<std::string, std::shared_ptr<ProviderState>> states_;

    std::atomic<bool> running_{false};
    mutable Stats stats_;
};

} // namespace jarvis::sensors
