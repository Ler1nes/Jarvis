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

enum class IdentityProviderType {
    ActiveDirectory,
    AzureAd,
    Okta
};

enum class IdentityEventType {
    LogonSuccess,
    LogonFailure,
    AccountLocked,
    SignInSuccess,
    SignInFailure,
    MfaChallenge,
    PasswordReset,
    SuspiciousActivity,
    Unknown
};

enum class IdentityResult {
    Success,
    Failure,
    Unknown
};

const char* to_string(IdentityProviderType type);
const char* to_string(IdentityEventType type);
const char* to_string(IdentityResult result);
std::optional<IdentityProviderType> parse_identity_provider(const std::string& text);

struct GeoLocation {
    bool resolved = false;
    std::string country;
    std::string region;
    std::string city;
    double latitude = 0.0;
    double longitude = 0.0;
    std::string isp;
    std::string asn;
};

struct DeviceInfo {
    std::string name;
    std::string id;
    std::string os;
    std::string browser;
    bool managed = false;
    bool compliant = false;
};

struct IdentityEvent {
    std::string id;
    IdentityEventType type = IdentityEventType::Unknown;
    std::chrono::system_clock::time_point timestamp = std::chrono::system_clock::now();
    IdentityProviderType provider = IdentityProviderType::ActiveDirectory;
    std::string provider_id;
    std::string user;
    std::string domain;
    std::string source_ip;
    GeoLocation location;
    DeviceInfo device;
    IdentityResult result = IdentityResult::Unknown;
    std::string failure_reason;
    std::string application;
    std::string session_id;
    std::string raw;
    std::map<std::string, std::string> fields;

    std::string topic() const;
    std::string summary() const;
    std::string json() const;
};

class GeoIpResolver {
public:
    GeoIpResolver() = default;

    void load_database(const std::string& path);
    bool add_entry(const std::string& address, const GeoLocation& location);
    GeoLocation resolve(const std::string& address) const;
    std::size_t size() const;

    static bool is_private_address(const std::string& address);

private:
    mutable std::mutex mutex_;
    mutable std::unordered_map<std::string, GeoLocation> cache_;
};

struct IdentityProvider {
    std::string id;
    std::string name;
    IdentityProviderType type = IdentityProviderType::ActiveDirectory;
    std::string tenant_id;
    std::string client_id;
    std::string client_secret;
    std::string token;
    std::string domain;
    std::string channel = "Security";
    std::string query;
    std::string url;
    std::uint16_t webhook_port = 0;
    std::string webhook_path = "/okta";
    std::map<std::string, std::string> headers;
    std::chrono::milliseconds poll_interval{30000};
    std::chrono::milliseconds max_backoff{300000};
    bool enabled = true;
};

class IdentitySensor {
public:
    struct Options {
        bool debug_logging = false;
        std::chrono::milliseconds request_timeout{15000};
        bool enable_geoip = true;
        std::string geoip_database;
        std::size_t max_events_per_poll = 1000;
    };

    struct Stats {
        std::uint64_t received = 0;
        std::uint64_t published = 0;
        std::uint64_t failures = 0;
        std::uint64_t errors = 0;
    };

    explicit IdentitySensor(EventBus* bus, Logger* logger = nullptr);
    IdentitySensor(EventBus* bus, Logger* logger, Options options);
    ~IdentitySensor();

    IdentitySensor(const IdentitySensor&) = delete;
    IdentitySensor& operator=(const IdentitySensor&) = delete;

    bool start();
    void stop();
    bool running() const noexcept;

    bool add_provider(const IdentityProvider& provider);
    bool remove_provider(const std::string& id);
    std::vector<IdentityProvider> providers() const;

    std::size_t poll_provider(const std::string& id);
    bool ingest_windows_event(const std::string& xml, const IdentityProvider& provider);
    bool ingest_json(const std::string& json, const IdentityProvider& provider);

    GeoIpResolver& geoip();
    const GeoIpResolver& geoip() const;

    Stats stats() const;
    void reset_stats();

    static std::optional<IdentityEvent> parse_windows_event(const std::string& xml);
    static std::vector<IdentityEvent> parse_json_events(const std::string& json,
                                                        IdentityProviderType type);

private:
    struct ProviderState {
        std::atomic<bool> active{false};
        std::thread worker;
        std::chrono::milliseconds backoff{0};
        std::uint64_t last_record_id = 0;
    };

    void run_provider(std::string id, std::shared_ptr<ProviderState> state);
    void ad_loop(const IdentityProvider& provider, ProviderState& state);
    void azure_loop(const IdentityProvider& provider, ProviderState& state);
    void okta_loop(const IdentityProvider& provider, ProviderState& state);
    void webhook_loop(const IdentityProvider& provider, ProviderState& state);

    void publish(IdentityEvent event);
    void apply_geoip(IdentityEvent& event);
    std::shared_ptr<ProviderState> spawn(const IdentityProvider& provider);
    void stop_provider(const std::string& id);

    EventBus* bus_;
    Logger* logger_;
    Options options_;
    GeoIpResolver geoip_;

    mutable std::mutex lifecycle_mutex_;
    mutable std::mutex providers_mutex_;
    mutable std::mutex stats_mutex_;

    std::unordered_map<std::string, IdentityProvider> providers_;
    std::unordered_map<std::string, std::shared_ptr<ProviderState>> states_;

    std::atomic<bool> running_{false};
    Stats stats_;
};

} // namespace jarvis::sensors
