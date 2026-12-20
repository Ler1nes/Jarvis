#pragma once

#include "../inference_engine.h"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

namespace jarvis::ml {

using core::Logger;
using features::Features;
using features::Normalizer;

struct BehaviorEvent {
    std::string user_id;
    std::chrono::system_clock::time_point timestamp = std::chrono::system_clock::now();
    std::string event_type = "login";
    bool success = true;
    bool mfa_used = false;
    std::string source_ip;
    std::string country;
    std::string city;
    double latitude = 0.0;
    double longitude = 0.0;
    bool has_location = false;
    std::string device;
    std::string device_type;
    std::string os;
    std::string resource;
    std::string action;
    std::string privilege;
    std::string recipient;
    std::string session_id;
    double bytes_transferred = 0.0;
    std::size_t file_count = 0;
    std::map<std::string, std::string> attributes;
};

struct UserProfile {
    std::string user_id;
    std::string display_name;
    std::string department;
    std::string email;
    std::string title;
    bool built = false;
    std::chrono::system_clock::time_point created_at;
    std::chrono::system_clock::time_point updated_at;
    std::chrono::system_clock::time_point last_event;
    std::chrono::system_clock::time_point last_login;

    std::uint64_t events_total = 0;
    std::uint64_t logins = 0;
    std::uint64_t successful_logins = 0;
    std::uint64_t failed_logins = 0;
    std::uint64_t alerts_total = 0;
    std::uint64_t days_observed = 0;

    double avg_events_per_day = 0.0;
    double stddev_events_per_day = 0.0;
    double avg_bytes_per_event = 0.0;
    double stddev_bytes = 0.0;
    double max_bytes_event = 0.0;
    double avg_files_per_event = 0.0;
    double max_files_event = 0.0;
    double avg_daily_bytes = 0.0;
    double risk_score = 0.0;

    std::map<int, double> active_hours;
    std::map<int, double> active_weekdays;
    double mean_login_hour = 12.0;
    double stddev_login_hour = 4.0;
    int working_hours_start = 8;
    int working_hours_end = 20;

    std::map<std::string, double> countries;
    std::map<std::string, double> cities;
    std::map<std::string, double> devices;
    std::map<std::string, double> device_types;
    std::map<std::string, double> source_ips;
    std::map<std::string, double> operating_systems;
    std::map<std::string, double> resources;
    std::map<std::string, double> actions;
    std::map<std::string, double> recipients;
    std::map<std::string, double> event_types;
    std::map<std::string, double> privileges;
    double home_latitude = 0.0;
    double home_longitude = 0.0;
    double geo_weight = 0.0;

    std::string json() const;
};

struct BehaviorAlert {
    bool is_alert = false;
    std::string user_id;
    std::string anomaly_type = "none";
    double risk_score = 0.0;
    double confidence = 0.0;
    std::vector<std::string> evidence;
    std::string recommended_action = "none";
    std::chrono::system_clock::time_point timestamp = std::chrono::system_clock::now();
    std::map<std::string, double> indicators;

    std::string json() const;
};

class UEBAModel {
public:
    struct Options {
        std::string model_path;
        double alert_threshold = 0.5;
        double insider_threshold = 0.6;
        double takeover_threshold = 0.6;
        double impossible_travel_speed_kmh = 900.0;
        double min_travel_distance_km = 300.0;
        double brute_force_failures_5m = 5.0;
        double brute_force_failures_1h = 10.0;
        double exfil_bytes_threshold = 100.0 * 1024.0 * 1024.0;
        double exfil_multiplier = 5.0;
        double exfil_files_threshold = 100.0;
        double risk_decay_hours = 24.0;
        double risk_alert_weight = 0.35;
        double time_anomaly_hours = 2.5;
        std::size_t max_history = 5000;
        std::size_t max_alerts = 200;
        std::size_t max_transfer_window = 1000;
        bool auto_build_profile = true;
    };

    UEBAModel();
    explicit UEBAModel(Logger* logger);
    UEBAModel(Logger* logger, Options options);
    ~UEBAModel();

    UEBAModel(const UEBAModel&) = delete;
    UEBAModel& operator=(const UEBAModel&) = delete;

    void set_logger(Logger* logger);
    void set_options(Options options);
    Options options() const;

    UserProfile build_user_profile(const std::string& user_id);
    bool has_profile(const std::string& user_id) const;
    std::optional<UserProfile> get_profile(const std::string& user_id) const;
    std::vector<std::string> list_users() const;
    bool remove_user(const std::string& user_id);
    void reset();

    void record_event(const BehaviorEvent& event);
    BehaviorAlert analyze_behavior(const std::string& user_id, const BehaviorEvent& event);
    BehaviorAlert detect_insider_threat(const std::string& user_id) const;
    BehaviorAlert detect_account_takeover(const std::string& user_id) const;
    double get_risk_score(const std::string& user_id) const;
    std::vector<BehaviorAlert> get_recent_alerts(const std::string& user_id,
                                                 std::size_t limit = 20) const;

    static Features extract_features(const BehaviorEvent& event);
    static double haversine_km(double lat1, double lon1, double lat2, double lon2);

private:
    struct UserState {
        UserProfile profile;
        std::vector<BehaviorEvent> history;
        std::vector<BehaviorAlert> alerts;
        std::vector<BehaviorEvent> login_history;
        std::chrono::system_clock::time_point last_failure;
        double risk = 0.0;
        double risk_updated = 0.0;
        double baseline_events_per_day = 0.0;
        double baseline_bytes_per_day = 0.0;
        double daily_bytes_ema = 0.0;
        double daily_files_ema = 0.0;
        std::chrono::system_clock::time_point daily_window_start;
    };

    UserState& state_for(const std::string& user_id);
    static void rebuild_profile(UserState& state, const Options& options);
    static void observe_into_profile(UserProfile& profile, const BehaviorEvent& event,
                                     const Options& options);
    static double hour_of(const std::chrono::system_clock::time_point& tp);
    static int weekday_of(const std::chrono::system_clock::time_point& tp);
    static double decayed_risk(double risk, double last_update, const BehaviorEvent& event,
                               const Options& options);
    void update_risk(UserState& state, const BehaviorAlert& alert,
                     const std::chrono::system_clock::time_point& now, const Options& options);
    void log_alert(const BehaviorAlert& alert) const;

    Logger* logger_ = nullptr;
    Options options_;
    mutable std::mutex mutex_;
    std::map<std::string, UserState> users_;
};

} // namespace jarvis::ml
