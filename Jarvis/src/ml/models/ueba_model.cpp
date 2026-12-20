#include "ueba_model.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <ctime>
#include <iomanip>
#include <set>
#include <sstream>

namespace jarvis::ml {

namespace {

constexpr double kPi = 3.14159265358979323846;

double clamp01(double value) {
    if (!std::isfinite(value)) {
        return 0.0;
    }
    return std::clamp(value, 0.0, 1.0);
}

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

std::string lower_copy(std::string text) {
    std::transform(text.begin(), text.end(), text.begin(), [](unsigned char ch) {
        return static_cast<char>(std::tolower(ch));
    });
    return text;
}

std::string iso_time(const std::chrono::system_clock::time_point& tp) {
    const std::time_t raw = std::chrono::system_clock::to_time_t(tp);
    std::tm utc{};
    gmtime_s(&utc, &raw);
    char buffer[32]{};
    std::strftime(buffer, sizeof(buffer), "%Y-%m-%dT%H:%M:%SZ", &utc);
    return buffer;
}

double epoch_seconds(const std::chrono::system_clock::time_point& tp) {
    return std::chrono::duration<double>(tp.time_since_epoch()).count();
}

std::int64_t epoch_day(const std::chrono::system_clock::time_point& tp) {
    return static_cast<std::int64_t>(
        std::chrono::duration_cast<std::chrono::hours>(tp.time_since_epoch()).count() / 24);
}

double hours_between(const std::chrono::system_clock::time_point& from,
                     const std::chrono::system_clock::time_point& to) {
    return std::chrono::duration<double, std::ratio<3600>>(to - from).count();
}

std::map<std::string, double> probabilities_from_counts(const std::map<std::string, double>& counts) {
    double total = 0.0;
    for (const auto& [name, count] : counts) {
        (void)name;
        total += count;
    }
    std::map<std::string, double> result;
    if (total <= 0.0) {
        return result;
    }
    for (const auto& [name, count] : counts) {
        result[name] = count / total;
    }
    return result;
}

template <typename Map>
double map_total(const Map& values) {
    double total = 0.0;
    for (const auto& [name, count] : values) {
        (void)name;
        total += count;
    }
    return total;
}

bool is_login_event(const BehaviorEvent& event) {
    return event.event_type == "login" || event.event_type == "logon" ||
           event.event_type == "signin" || event.event_type == "authentication";
}

bool is_failed_event(const BehaviorEvent& event) {
    return !event.success || event.event_type == "login_failed" ||
           event.event_type == "auth_failure" || event.event_type == "mfa_failure" ||
           event.event_type == "account_lock";
}

bool is_privilege_event(const BehaviorEvent& event) {
    const std::string type = lower_copy(event.event_type);
    return type.find("privilege") != std::string::npos || type.find("permission") != std::string::npos ||
           type.find("role_change") != std::string::npos || type.find("sudo") != std::string::npos ||
           type.find("admin") != std::string::npos;
}

bool is_transfer_event(const BehaviorEvent& event) {
    const std::string type = lower_copy(event.event_type);
    return type.find("upload") != std::string::npos || type.find("download") != std::string::npos ||
           type.find("file") != std::string::npos || type.find("email") != std::string::npos ||
           type.find("send") != std::string::npos || type.find("export") != std::string::npos ||
           type.find("copy") != std::string::npos || event.bytes_transferred > 0.0;
}

bool is_external_recipient(const std::string& recipient) {
    const std::string lower = lower_copy(recipient);
    const std::size_t at = lower.find('@');
    if (at == std::string::npos) {
        return false;
    }
    const std::string domain = lower.substr(at + 1);
    static const std::set<std::string> internal = {
        "corp.local", "company.local", "internal", "local", "jarvis.local"};
    return internal.count(domain) == 0 && domain.find(".local") == std::string::npos &&
           domain.find(".internal") == std::string::npos;
}

std::string map_key_for_hour(const std::map<int, double>& hours, int hour) {
    const auto found = hours.find(hour);
    return found == hours.end() ? "0" : format_number(found->second);
}

} // namespace

std::string UserProfile::json() const {
    std::ostringstream out;
    out << "{\"user_id\":\"" << json_escape(user_id) << "\",\"display_name\":\""
        << json_escape(display_name) << "\",\"department\":\"" << json_escape(department)
        << "\",\"built\":" << (built ? "true" : "false") << ",\"events_total\":" << events_total
        << ",\"logins\":" << logins << ",\"successful_logins\":" << successful_logins
        << ",\"failed_logins\":" << failed_logins << ",\"alerts_total\":" << alerts_total
        << ",\"days_observed\":" << days_observed << ",\"avg_events_per_day\":"
        << format_number(avg_events_per_day) << ",\"stddev_events_per_day\":"
        << format_number(stddev_events_per_day) << ",\"avg_bytes_per_event\":"
        << format_number(avg_bytes_per_event) << ",\"stddev_bytes\":" << format_number(stddev_bytes)
        << ",\"max_bytes_event\":" << format_number(max_bytes_event)
        << ",\"avg_files_per_event\":" << format_number(avg_files_per_event)
        << ",\"max_files_event\":" << format_number(max_files_event)
        << ",\"avg_daily_bytes\":" << format_number(avg_daily_bytes)
        << ",\"risk_score\":" << format_number(risk_score)
        << ",\"mean_login_hour\":" << format_number(mean_login_hour)
        << ",\"stddev_login_hour\":" << format_number(stddev_login_hour)
        << ",\"working_hours_start\":" << working_hours_start
        << ",\"working_hours_end\":" << working_hours_end << ",\"last_event\":\""
        << iso_time(last_event) << "\",\"last_login\":\"" << iso_time(last_login)
        << "\",\"active_hours\":{";
    bool first = true;
    for (const auto& [hour, weight] : active_hours) {
        if (!first) out << ',';
        first = false;
        out << '"' << hour << "\":" << format_number(weight);
    }
    out << "},\"active_weekdays\":{";
    first = true;
    for (const auto& [day, weight] : active_weekdays) {
        if (!first) out << ',';
        first = false;
        out << '"' << day << "\":" << format_number(weight);
    }
    auto dump_map = [&out](const char* name, const std::map<std::string, double>& values,
                           const std::map<std::string, double>* normalized = nullptr) {
        out << "},\"" << name << "\":{";
        bool local_first = true;
        for (const auto& [key, value] : values) {
            if (!local_first) out << ',';
            local_first = false;
            const double shown = normalized != nullptr && normalized->count(key)
                                     ? normalized->at(key)
                                     : value;
            out << '"' << json_escape(key) << "\":" << format_number(shown);
        }
    };
    const auto country_p = probabilities_from_counts(countries);
    const auto city_p = probabilities_from_counts(cities);
    const auto device_p = probabilities_from_counts(devices);
    const auto device_type_p = probabilities_from_counts(device_types);
    const auto ip_p = probabilities_from_counts(source_ips);
    const auto os_p = probabilities_from_counts(operating_systems);
    const auto resource_p = probabilities_from_counts(resources);
    const auto action_p = probabilities_from_counts(actions);
    const auto recipient_p = probabilities_from_counts(recipients);
    const auto event_p = probabilities_from_counts(event_types);
    const auto privilege_p = probabilities_from_counts(privileges);
    dump_map("countries_probability", country_p);
    dump_map("cities_probability", city_p);
    dump_map("devices_probability", device_p);
    dump_map("device_types_probability", device_type_p);
    dump_map("source_ips_probability", ip_p);
    dump_map("operating_systems_probability", os_p);
    dump_map("resources_probability", resource_p);
    dump_map("actions_probability", action_p);
    dump_map("recipients_probability", recipient_p);
    dump_map("event_types_probability", event_p);
    dump_map("privileges_probability", privilege_p);
    out << "},\"devices_count\":" << devices.size() << ",\"resources_count\":" << resources.size()
        << ",\"countries_count\":" << countries.size() << ",\"recipients_count\":"
        << recipients.size() << '}';
    return out.str();
}

std::string BehaviorAlert::json() const {
    std::ostringstream out;
    out << "{\"is_alert\":" << (is_alert ? "true" : "false") << ",\"user_id\":\""
        << json_escape(user_id) << "\",\"anomaly_type\":\"" << json_escape(anomaly_type)
        << "\",\"risk_score\":" << format_number(risk_score) << ",\"confidence\":"
        << format_number(confidence) << ",\"recommended_action\":\""
        << json_escape(recommended_action) << "\",\"timestamp\":\"" << iso_time(timestamp)
        << "\",\"evidence\":[";
    for (std::size_t i = 0; i < evidence.size(); ++i) {
        if (i != 0) out << ',';
        out << '"' << json_escape(evidence[i]) << '"';
    }
    out << "],\"indicators\":{";
    bool first = true;
    for (const auto& [name, value] : indicators) {
        if (!first) out << ',';
        first = false;
        out << '"' << json_escape(name) << "\":" << format_number(value);
    }
    out << "}}";
    return out.str();
}

UEBAModel::UEBAModel() : UEBAModel(nullptr, Options{}) {}

UEBAModel::UEBAModel(Logger* logger) : UEBAModel(logger, Options{}) {}

UEBAModel::UEBAModel(Logger* logger, Options options)
    : logger_(logger), options_(std::move(options)) {}

UEBAModel::~UEBAModel() = default;

void UEBAModel::set_logger(Logger* logger) {
    std::lock_guard<std::mutex> lock(mutex_);
    logger_ = logger;
}

void UEBAModel::set_options(Options options) {
    std::lock_guard<std::mutex> lock(mutex_);
    options_ = std::move(options);
}

UEBAModel::Options UEBAModel::options() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return options_;
}

void UEBAModel::log_alert(const BehaviorAlert& alert) const {
    if (logger_ != nullptr) {
        if (alert.confidence >= 0.8) {
            logger_->warn("ueba behavior alert", alert.json());
        } else {
            logger_->info("ueba behavior alert", alert.json());
        }
    }
}

double UEBAModel::haversine_km(double lat1, double lon1, double lat2, double lon2) {
    const double to_rad = kPi / 180.0;
    const double dlat = (lat2 - lat1) * to_rad;
    const double dlon = (lon2 - lon1) * to_rad;
    const double a = std::sin(dlat / 2.0) * std::sin(dlat / 2.0) +
                     std::cos(lat1 * to_rad) * std::cos(lat2 * to_rad) * std::sin(dlon / 2.0) *
                         std::sin(dlon / 2.0);
    return 6371.0088 * 2.0 * std::atan2(std::sqrt(a), std::sqrt(std::max(0.0, 1.0 - a)));
}

double UEBAModel::hour_of(const std::chrono::system_clock::time_point& tp) {
    const std::time_t raw = std::chrono::system_clock::to_time_t(tp);
    std::tm utc{};
    gmtime_s(&utc, &raw);
    return static_cast<double>(utc.tm_hour) + static_cast<double>(utc.tm_min) / 60.0;
}

int UEBAModel::weekday_of(const std::chrono::system_clock::time_point& tp) {
    const std::time_t raw = std::chrono::system_clock::to_time_t(tp);
    std::tm utc{};
    gmtime_s(&utc, &raw);
    return utc.tm_wday;
}

Features UEBAModel::extract_features(const BehaviorEvent& event) {
    Features features;
    features.source = "ueba";
    features.timestamp = event.timestamp;
    const double hour = hour_of(event.timestamp);
    const int weekday = weekday_of(event.timestamp);
    auto& f = features.user;
    f["event_is_login"] = is_login_event(event) ? 1.0 : 0.0;
    f["event_success"] = event.success ? 1.0 : 0.0;
    f["event_failure"] = is_failed_event(event) ? 1.0 : 0.0;
    f["event_is_privilege"] = is_privilege_event(event) ? 1.0 : 0.0;
    f["event_is_transfer"] = is_transfer_event(event) ? 1.0 : 0.0;
    f["event_mfa_used"] = event.mfa_used ? 1.0 : 0.0;
    f["bytes_transferred"] = event.bytes_transferred;
    f["file_count"] = static_cast<double>(event.file_count);
    f["has_location"] = event.has_location ? 1.0 : 0.0;
    f["latitude"] = event.latitude;
    f["longitude"] = event.longitude;
    f["hour"] = hour;
    auto& t = features.temporal;
    t["is_night"] = (hour < 6.0 || hour >= 22.0) ? 1.0 : 0.0;
    t["is_weekend"] = (weekday == 0 || weekday == 6) ? 1.0 : 0.0;
    t["is_business_hours"] = (hour >= 8.0 && hour < 20.0 && weekday >= 1 && weekday <= 5) ? 1.0 : 0.0;
    return features;
}

UEBAModel::UserState& UEBAModel::state_for(const std::string& user_id) {
    auto found = users_.find(user_id);
    if (found != users_.end()) {
        return found->second;
    }
    UserState state;
    state.profile.user_id = user_id;
    state.profile.created_at = std::chrono::system_clock::now();
    state.risk_updated = epoch_seconds(state.profile.created_at);
    auto [inserted, ok] = users_.emplace(user_id, std::move(state));
    (void)ok;
    return inserted->second;
}

void UEBAModel::observe_into_profile(UserProfile& profile, const BehaviorEvent& event,
                                     const Options& options) {
    (void)options;
    const double hour_value = hour_of(event.timestamp);
    const int hour = static_cast<int>(hour_value);
    const int weekday = weekday_of(event.timestamp);
    if (profile.events_total == 0) {
        profile.created_at = event.timestamp;
        profile.last_event = event.timestamp;
    }
    ++profile.events_total;
    profile.active_hours[hour] += 1.0;
    profile.active_weekdays[weekday] += 1.0;
    profile.event_types[event.event_type.empty() ? "unknown" : event.event_type] += 1.0;
    profile.last_event = std::max(profile.last_event, event.timestamp);
    if (is_login_event(event)) {
        ++profile.logins;
        profile.last_login = std::max(profile.last_login, event.timestamp);
        if (event.success) {
            ++profile.successful_logins;
        } else {
            ++profile.failed_logins;
        }
    } else if (is_failed_event(event)) {
        ++profile.failed_logins;
    }
    if (!event.country.empty()) {
        profile.countries[lower_copy(event.country)] += 1.0;
    }
    if (!event.city.empty()) {
        profile.cities[lower_copy(event.city)] += 1.0;
    }
    if (!event.device.empty()) {
        profile.devices[event.device] += 1.0;
    }
    if (!event.device_type.empty()) {
        profile.device_types[lower_copy(event.device_type)] += 1.0;
    }
    if (!event.source_ip.empty()) {
        profile.source_ips[event.source_ip] += 1.0;
    }
    if (!event.os.empty()) {
        profile.operating_systems[lower_copy(event.os)] += 1.0;
    }
    if (!event.resource.empty()) {
        profile.resources[event.resource] += 1.0;
    }
    if (!event.action.empty()) {
        profile.actions[lower_copy(event.action)] += 1.0;
    }
    if (!event.recipient.empty()) {
        profile.recipients[lower_copy(event.recipient)] += 1.0;
    }
    if (!event.privilege.empty()) {
        profile.privileges[lower_copy(event.privilege)] += 1.0;
    }
    if (event.has_location && std::isfinite(event.latitude) && std::isfinite(event.longitude) &&
        (event.latitude != 0.0 || event.longitude != 0.0)) {
        const double weight = profile.geo_weight + 1.0;
        profile.home_latitude =
            (profile.home_latitude * profile.geo_weight + event.latitude) / weight;
        profile.home_longitude =
            (profile.home_longitude * profile.geo_weight + event.longitude) / weight;
        profile.geo_weight = weight;
    }
    const double count = static_cast<double>(profile.events_total);
    const double old_mean_bytes = profile.avg_bytes_per_event;
    const double bytes = std::max(0.0, event.bytes_transferred);
    const double old_m2 = profile.stddev_bytes * profile.stddev_bytes * (count - 1.0);
    profile.avg_bytes_per_event = old_mean_bytes + (bytes - old_mean_bytes) / count;
    const double new_m2 = old_m2 + (bytes - old_mean_bytes) * (bytes - profile.avg_bytes_per_event);
    profile.stddev_bytes = count > 1.0 ? std::sqrt(std::max(0.0, new_m2 / (count - 1.0))) : 0.0;
    profile.max_bytes_event = std::max(profile.max_bytes_event, bytes);
    const double files = static_cast<double>(event.file_count);
    profile.avg_files_per_event = profile.avg_files_per_event + (files - profile.avg_files_per_event) / count;
    profile.max_files_event = std::max(profile.max_files_event, files);
    profile.updated_at = std::chrono::system_clock::now();
}

void UEBAModel::rebuild_profile(UserState& state, const Options& options) {
    UserProfile fresh;
    fresh.user_id = state.profile.user_id;
    fresh.display_name = state.profile.display_name;
    fresh.department = state.profile.department;
    fresh.email = state.profile.email;
    fresh.title = state.profile.title;
    fresh.created_at = std::chrono::system_clock::now();
    fresh.updated_at = fresh.created_at;
    std::map<std::int64_t, double> per_day;
    std::map<std::int64_t, double> bytes_per_day;
    std::vector<double> login_hours;
    for (const auto& event : state.history) {
        observe_into_profile(fresh, event, options);
        const std::int64_t day = epoch_day(event.timestamp);
        per_day[day] += 1.0;
        bytes_per_day[day] += std::max(0.0, event.bytes_transferred);
        if (is_login_event(event) && event.success) {
            login_hours.push_back(hour_of(event.timestamp));
        }
    }
    fresh.built = true;
    if (!per_day.empty()) {
        fresh.days_observed = static_cast<std::uint64_t>(per_day.size());
        double sum = 0.0;
        for (const auto& [day, count] : per_day) {
            (void)day;
            sum += count;
        }
        fresh.avg_events_per_day = sum / static_cast<double>(per_day.size());
        double m2 = 0.0;
        for (const auto& [day, count] : per_day) {
            (void)day;
            const double diff = count - fresh.avg_events_per_day;
            m2 += diff * diff;
        }
        fresh.stddev_events_per_day =
            per_day.size() > 1 ? std::sqrt(m2 / static_cast<double>(per_day.size() - 1)) : 0.0;
        double bytes_sum = 0.0;
        for (const auto& [day, value] : bytes_per_day) {
            (void)day;
            bytes_sum += value;
        }
        fresh.avg_daily_bytes = bytes_sum / static_cast<double>(bytes_per_day.size());
        state.daily_bytes_ema = fresh.avg_daily_bytes;
    }
    if (!login_hours.empty()) {
        double sum = 0.0;
        for (const double hour : login_hours) {
            sum += hour;
        }
        fresh.mean_login_hour = sum / static_cast<double>(login_hours.size());
        double m2 = 0.0;
        for (const double hour : login_hours) {
            const double diff = hour - fresh.mean_login_hour;
            m2 += diff * diff;
        }
        fresh.stddev_login_hour =
            login_hours.size() > 1 ? std::sqrt(m2 / static_cast<double>(login_hours.size() - 1)) : 3.0;
        fresh.stddev_login_hour = std::max(fresh.stddev_login_hour, 1.0);
        std::vector<double> sorted = login_hours;
        std::sort(sorted.begin(), sorted.end());
        const double low = sorted[static_cast<std::size_t>(0.05 * static_cast<double>(sorted.size() - 1))];
        const double high = sorted[static_cast<std::size_t>(0.95 * static_cast<double>(sorted.size() - 1))];
        fresh.working_hours_start = std::clamp(static_cast<int>(std::floor(low)) - 1, 0, 23);
        fresh.working_hours_end = std::clamp(static_cast<int>(std::ceil(high)) + 1, 1, 24);
        if (fresh.working_hours_end - fresh.working_hours_start < 4) {
            fresh.working_hours_start = 8;
            fresh.working_hours_end = 20;
        }
    }
    fresh.risk_score = state.risk;
    state.baseline_events_per_day = fresh.avg_events_per_day;
    state.baseline_bytes_per_day = fresh.avg_daily_bytes;
    state.profile = std::move(fresh);
}

UserProfile UEBAModel::build_user_profile(const std::string& user_id) {
    std::lock_guard<std::mutex> lock(mutex_);
    UserState& state = state_for(user_id);
    rebuild_profile(state, options_);
    if (logger_ != nullptr) {
        logger_->info("user behavior profile built",
                      Logger::make_context({{"user_id", user_id},
                                            {"events", std::to_string(state.profile.events_total)},
                                            {"days", std::to_string(state.profile.days_observed)}}));
    }
    return state.profile;
}

bool UEBAModel::has_profile(const std::string& user_id) const {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto found = users_.find(user_id);
    return found != users_.end() && found->second.profile.built;
}

std::optional<UserProfile> UEBAModel::get_profile(const std::string& user_id) const {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto found = users_.find(user_id);
    if (found == users_.end()) {
        return std::nullopt;
    }
    return found->second.profile;
}

std::vector<std::string> UEBAModel::list_users() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<std::string> result;
    result.reserve(users_.size());
    for (const auto& [user_id, state] : users_) {
        (void)state;
        result.push_back(user_id);
    }
    return result;
}

bool UEBAModel::remove_user(const std::string& user_id) {
    std::lock_guard<std::mutex> lock(mutex_);
    return users_.erase(user_id) > 0;
}

void UEBAModel::reset() {
    std::lock_guard<std::mutex> lock(mutex_);
    users_.clear();
}

void UEBAModel::record_event(const BehaviorEvent& event) {
    if (event.user_id.empty()) {
        return;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    UserState& state = state_for(event.user_id);
    state.history.push_back(event);
    if (state.history.size() > options_.max_history) {
        state.history.erase(state.history.begin(),
                            state.history.begin() +
                                static_cast<std::ptrdiff_t>(state.history.size() - options_.max_history));
    }
    observe_into_profile(state.profile, event, options_);
}

double UEBAModel::decayed_risk(double risk, double last_update, const BehaviorEvent& event,
                               const Options& options) {
    const double current = epoch_seconds(event.timestamp);
    double delta_hours = (current - last_update) / 3600.0;
    if (!std::isfinite(delta_hours) || delta_hours < 0.0) {
        delta_hours = 0.0;
    }
    const double half_life = std::max(0.1, options.risk_decay_hours);
    return clamp01(risk * std::exp(-std::log(2.0) * delta_hours / half_life));
}

void UEBAModel::update_risk(UserState& state, const BehaviorAlert& alert,
                            const std::chrono::system_clock::time_point& now,
                            const Options& options) {
    state.risk = clamp01(state.risk);
    if (alert.is_alert) {
        state.risk = clamp01(state.risk + options.risk_alert_weight * alert.risk_score);
        ++state.profile.alerts_total;
        state.alerts.push_back(alert);
        if (state.alerts.size() > options.max_alerts) {
            state.alerts.erase(state.alerts.begin(),
                               state.alerts.begin() +
                                   static_cast<std::ptrdiff_t>(state.alerts.size() - options.max_alerts));
        }
    }
    state.risk = clamp01(std::max(state.risk, alert.is_alert ? alert.risk_score * 0.6 : 0.0));
    state.profile.risk_score = state.risk;
    state.risk_updated = epoch_seconds(now);
    state.profile.updated_at = now;
}

BehaviorAlert UEBAModel::analyze_behavior(const std::string& user_id, const BehaviorEvent& raw_event) {
    BehaviorEvent event = raw_event;
    if (event.user_id.empty()) {
        event.user_id = user_id;
    }
    if (event.timestamp == std::chrono::system_clock::time_point{}) {
        event.timestamp = std::chrono::system_clock::now();
    }
    std::lock_guard<std::mutex> lock(mutex_);
    const Options options = options_;
    Logger* logger = logger_;
    UserState& state = state_for(user_id);
    if (!state.profile.built && options.auto_build_profile) {
        rebuild_profile(state, options);
    }
    UserProfile& profile = state.profile;
    const bool cold_start = profile.events_total < 10;
    BehaviorAlert alert;
    alert.user_id = user_id;
    alert.timestamp = event.timestamp;

    double previous_risk = state.risk;
    state.risk = decayed_risk(state.risk, state.risk_updated, event, options);

    std::vector<std::pair<std::string, double>> detections;
    auto add_detection = [&detections](const std::string& type, double score) {
        if (score > 0.0) {
            detections.emplace_back(type, clamp01(score));
        }
    };
    auto add_evidence = [&alert](const std::string& text) {
        if (alert.evidence.size() < 12) {
            alert.evidence.push_back(text);
        }
    };

    const double hour_value = hour_of(event.timestamp);
    const int weekday = weekday_of(event.timestamp);
    const bool business_hours = hour_value >= static_cast<double>(profile.working_hours_start) &&
                                hour_value < static_cast<double>(profile.working_hours_end) &&
                                weekday >= 1 && weekday <= 5;
    const bool login = is_login_event(event);
    const bool failed = is_failed_event(event);
    const bool privilege = is_privilege_event(event);
    const bool transfer = is_transfer_event(event);

    const double previous_activity = static_cast<double>(std::max<std::uint64_t>(1, profile.events_total));
    const double new_device_probability = event.device.empty()
                                              ? 0.0
                                              : (profile.devices.count(event.device)
                                                     ? profile.devices[event.device] / previous_activity
                                                     : 0.0);
    const bool known_device = event.device.empty() || profile.devices.count(event.device) > 0;
    const bool known_country = event.country.empty() || profile.countries.count(lower_copy(event.country)) > 0;

    if (!cold_start) {
        double time_score = 0.0;
        if (!business_hours) {
            const double working_span = static_cast<double>(std::max(1, profile.working_hours_end -
                                                                            profile.working_hours_start));
            const double distance = hour_value < static_cast<double>(profile.working_hours_start)
                                        ? static_cast<double>(profile.working_hours_start) - hour_value
                                        : hour_value - static_cast<double>(profile.working_hours_end - 1);
            const double ratio = std::clamp(distance / std::max(2.0, working_span * 0.5), 0.0, 1.0);
            const bool night = hour_value < 6.0 || hour_value >= 22.0;
            time_score = (weekday == 0 || weekday == 6 ? 0.25 : 0.0) + (night ? 0.4 : 0.22) +
                         0.2 * ratio;
            if (login && std::fabs(hour_value - profile.mean_login_hour) > options.time_anomaly_hours *
                                                                       std::max(1.0, profile.stddev_login_hour)) {
                time_score += 0.12;
            }
            if (event.success && (transfer || privilege)) {
                time_score += 0.15;
            }
            time_score = clamp01(time_score);
            if (time_score >= 0.3) {
                add_evidence("activity outside profile working hours (" + format_number(hour_value) +
                             "h vs " + std::to_string(profile.working_hours_start) + "-" +
                             std::to_string(profile.working_hours_end) + ")");
                add_detection("unusual_time", time_score);
                alert.indicators["unusual_time"] = time_score;
            }
        }
        if (event.has_location && profile.geo_weight > 0.0) {
            const double distance = haversine_km(profile.home_latitude, profile.home_longitude,
                                                 event.latitude, event.longitude);
            if (distance > 500.0) {
                const double base = std::clamp((distance - 500.0) / 4500.0, 0.0, 1.0);
                const double score = clamp01(0.3 + 0.5 * base + (known_country ? 0.0 : 0.25));
                add_evidence("geographic distance from usual location: " +
                             format_number(distance) + " km (" +
                             (event.country.empty() ? "unknown" : event.country) + ")");
                add_detection("unusual_geo", score);
                alert.indicators["unusual_geo"] = score;
            }
        } else if (event.has_location && !known_country && !cold_start) {
            const double score = 0.55;
            add_evidence("new country not seen in profile: " + event.country);
            add_detection("unusual_geo", score);
            alert.indicators["unusual_geo"] = score;
        }
        if (!event.device.empty() && !known_device) {
            const double score = profile.devices.empty() ? 0.35
                                                         : clamp01(0.55 + (1.0 - new_device_probability) * 0.25);
            add_evidence("new device for user: " + event.device);
            add_detection("unusual_device", score);
            alert.indicators["unusual_device"] = score;
        }
        if (!event.source_ip.empty() && !profile.source_ips.count(event.source_ip) &&
            !event.device.empty() && !known_device) {
            alert.indicators["new_source_ip"] = 0.4;
        }
        if (!event.resource.empty() && !profile.resources.count(event.resource) &&
            !profile.resources.empty() && event.file_count > 0 && event.action == "download") {
            const double score = 0.35;
            add_evidence("first access to resource: " + event.resource);
            add_detection("unusual_resource", score);
            alert.indicators["unusual_resource"] = score;
        }
    }

    if (failed) {
        std::size_t failures_5m = 0;
        std::size_t failures_1h = 0;
        for (const auto& past : state.history) {
            if (!is_failed_event(past)) {
                continue;
            }
            const double delta = std::chrono::duration<double>(event.timestamp - past.timestamp).count();
            if (delta < 0.0) {
                continue;
            }
            if (delta <= 300.0) ++failures_5m;
            if (delta <= 3600.0) ++failures_1h;
        }
        if (failed) {
            ++failures_5m;
            ++failures_1h;
        }
        const double score_5m = static_cast<double>(failures_5m) / std::max(1.0, options.brute_force_failures_5m);
        const double score_1h = static_cast<double>(failures_1h) / std::max(1.0, options.brute_force_failures_1h);
        const double score = clamp01(std::max(score_5m, score_1h * 0.9) * 0.85 +
                                     (event.event_type == "mfa_failure" ? 0.15 : 0.0));
        if (failures_5m >= static_cast<std::size_t>(options.brute_force_failures_5m) ||
            failures_1h >= static_cast<std::size_t>(options.brute_force_failures_1h) ||
            failures_5m >= 3) {
            add_evidence("repeated authentication failures: " + std::to_string(failures_5m) +
                         " within 5m, " + std::to_string(failures_1h) + " within 1h");
            add_detection("brute_force", score);
            alert.indicators["brute_force"] = score;
            alert.indicators["failed_logins_5m"] = static_cast<double>(failures_5m);
            alert.indicators["failed_logins_1h"] = static_cast<double>(failures_1h);
        }
    }

    if (login && event.success && event.has_location) {
        const BehaviorEvent* previous = nullptr;
        for (auto it = state.login_history.rbegin(); it != state.login_history.rend(); ++it) {
            if (it->success && it->has_location) {
                previous = &(*it);
                break;
            }
        }
        if (previous != nullptr) {
            const double delta_hours = hours_between(previous->timestamp, event.timestamp);
            const double distance = haversine_km(previous->latitude, previous->longitude,
                                                 event.latitude, event.longitude);
            if (delta_hours >= 0.0 && delta_hours <= 24.0 && distance >= options.min_travel_distance_km) {
                const double speed = delta_hours > 0.02 ? distance / delta_hours : distance * 50.0;
                if (speed > options.impossible_travel_speed_kmh ||
                    delta_hours < 1.0 && distance > options.min_travel_distance_km * 2.0) {
                    const double score = clamp01(0.7 + std::min(0.25, (speed - options.impossible_travel_speed_kmh) /
                                                                               (options.impossible_travel_speed_kmh * 4.0)));
                    add_evidence("impossible travel: " + format_number(distance) + " km in " +
                                 format_number(delta_hours) + " h (" + format_number(speed) + " km/h)");
                    add_detection("impossible_travel", score);
                    alert.indicators["impossible_travel"] = score;
                    alert.indicators["travel_distance_km"] = distance;
                    alert.indicators["travel_speed_kmh"] = speed;
                }
            }
        }
    }

    if (privilege) {
        const std::string type = lower_copy(event.event_type);
        const std::string action = lower_copy(event.action);
        const std::string privilege_value = lower_copy(event.privilege);
        const bool sensitive = privilege_value.find("admin") != std::string::npos ||
                               privilege_value.find("root") != std::string::npos ||
                               privilege_value.find("owner") != std::string::npos ||
                               privilege_value.find("domain") != std::string::npos ||
                               action.find("grant") != std::string::npos ||
                               action.find("add") != std::string::npos ||
                               type.find("grant") != std::string::npos || type.find("escalat") != std::string::npos;
        const bool known = !privilege_value.empty() && profile.privileges.count(privilege_value) > 0;
        if (sensitive || !known) {
            double score = sensitive ? 0.55 : 0.4;
            if (!business_hours) score += 0.2;
            if (!event.success) score = 0.0;
            if (event.privilege.empty() && event.action.empty() && event.resource.empty()) score *= 0.7;
            score = clamp01(score);
            if (score > 0.0) {
                add_evidence("sensitive privilege operation: " + event.event_type +
                             (event.privilege.empty() ? "" : " (" + event.privilege + ")") +
                             (event.resource.empty() ? "" : " on " + event.resource));
                add_detection("privilege_abuse", score);
                alert.indicators["privilege_abuse"] = score;
            }
        }
    }

    if (transfer && event.success) {
        const double bytes = std::max(0.0, event.bytes_transferred);
        const double files = static_cast<double>(event.file_count);
        const double baseline_bytes = std::max(profile.avg_bytes_per_event, 1024.0);
        const double effective_sigma = std::max(profile.stddev_bytes, baseline_bytes * 0.5);
        const double bytes_ratio = bytes / baseline_bytes;
        const double bytes_threshold = std::max(options.exfil_bytes_threshold,
                                                baseline_bytes * options.exfil_multiplier);
        double exfil_score = 0.0;
        if (bytes > 0.0) {
            const double absolute = bytes / options.exfil_bytes_threshold;
            const double relative = bytes / (effective_sigma * 6.0 + baseline_bytes);
            const double sigma_ratio = bytes / bytes_threshold;
            exfil_score = std::max({clamp01(absolute) * 0.7, clamp01(relative), clamp01(sigma_ratio) * 0.8});
        }
        if (files > 0.0) {
            const double file_ratio = files / std::max(1.0, options.exfil_files_threshold);
            const double file_relative = files / std::max(5.0, profile.avg_files_per_event * 8.0 + 10.0);
            exfil_score = std::max({exfil_score, clamp01(file_ratio) * 0.75, clamp01(file_relative) * 0.8});
        }
        if (exfil_score >= 0.35) {
            if (!business_hours) exfil_score += 0.12;
            if (is_external_recipient(event.recipient)) exfil_score += 0.18;
            const std::string type = lower_copy(event.event_type);
            if (type.find("upload") != std::string::npos || type.find("send") != std::string::npos ||
                type.find("export") != std::string::npos) {
                exfil_score += 0.1;
            }
            if (!known_device || !known_country) exfil_score += 0.08;
            exfil_score = clamp01(exfil_score);
            add_evidence("abnormal data transfer: " + format_number(bytes) + " bytes in " +
                         std::to_string(event.file_count) + " files (" +
                         format_number(bytes_ratio) + "x baseline)");
            add_detection("data_exfiltration", exfil_score);
            alert.indicators["data_exfiltration"] = exfil_score;
            alert.indicators["transfer_bytes"] = bytes;
            alert.indicators["transfer_files"] = files;
        }
        if (bytes > 0.0) {
            state.daily_bytes_ema = state.daily_bytes_ema * 0.95 + bytes * 0.05;
            state.daily_files_ema = state.daily_files_ema * 0.95 + files * 0.05;
        }
    }

    std::sort(detections.begin(), detections.end(),
              [](const auto& left, const auto& right) { return left.second > right.second; });
    double combined = 0.0;
    std::string primary = "none";
    if (!detections.empty()) {
        double remaining = 1.0;
        for (const auto& [type, score] : detections) {
            remaining *= (1.0 - 0.85 * score);
        }
        combined = clamp01(1.0 - remaining);
        primary = detections.front().first;
        if (detections.size() >= 2 && combined >= 0.55) {
            if ((primary == "impossible_travel" || primary == "unusual_device" || primary == "brute_force") &&
                (alert.indicators.count("impossible_travel") || alert.indicators.count("unusual_device") ||
                 alert.indicators.count("brute_force")) &&
                alert.indicators.count("unusual_geo")) {
                primary = "account_takeover";
            }
        }
    }
    alert.risk_score = combined;
    alert.confidence = clamp01(0.5 + std::fabs(combined - options.alert_threshold));
    alert.is_alert = combined >= options.alert_threshold;
    alert.anomaly_type = alert.is_alert ? primary : "none";
    if (alert.is_alert) {
        if (primary == "data_exfiltration" || primary == "privilege_abuse" || primary == "unusual_time") {
            alert.recommended_action = primary == "data_exfiltration" ? "block_transfer" : "investigate";
        } else if (primary == "impossible_travel" || primary == "unusual_geo" ||
                   primary == "unusual_device" || primary == "brute_force" ||
                   primary == "account_takeover") {
            alert.recommended_action = "require_mfa";
        } else {
            alert.recommended_action = "investigate";
        }
    } else {
        alert.recommended_action = combined >= options.alert_threshold * 0.6 ? "monitor" : "none";
    }

    state.history.push_back(event);
    if (state.history.size() > options.max_history) {
        state.history.erase(state.history.begin(),
                            state.history.begin() +
                                static_cast<std::ptrdiff_t>(state.history.size() - options.max_history));
    }
    observe_into_profile(profile, event, options);
    if (login) {
        state.login_history.push_back(event);
        if (state.login_history.size() > 500) {
            state.login_history.erase(state.login_history.begin());
        }
    }
    state.risk = clamp01(std::max(state.risk, combined * (alert.is_alert ? 1.0 : 0.5)));
    state.risk = clamp01(std::max(state.risk, previous_risk * 0.5 + state.risk * 0.5));
    update_risk(state, alert, event.timestamp, options);
    if (alert.is_alert) {
        if (logger != nullptr) {
            logger->warn("ueba anomaly detected", alert.json());
        }
    }
    return alert;
}

BehaviorAlert UEBAModel::detect_insider_threat(const std::string& user_id) const {
    std::lock_guard<std::mutex> lock(mutex_);
    BehaviorAlert alert;
    alert.user_id = user_id;
    alert.anomaly_type = "insider_threat";
    alert.timestamp = std::chrono::system_clock::now();
    const auto found = users_.find(user_id);
    if (found == users_.end()) {
        alert.recommended_action = "monitor";
        return alert;
    }
    const UserState& state = found->second;
    const UserProfile& profile = state.profile;
    const auto& history = state.history;
    const std::chrono::system_clock::time_point now = alert.timestamp;
    const std::chrono::system_clock::time_point window_start = now - std::chrono::hours(24 * 7);

    double bytes_window = 0.0;
    double files_window = 0.0;
    std::size_t off_hours = 0;
    std::size_t total_recent = 0;
    std::size_t privilege_events = 0;
    std::size_t failed_privileges = 0;
    std::size_t usb_events = 0;
    std::size_t external_transfers = 0;
    double max_single_bytes = 0.0;
    std::size_t sensitive_downloads = 0;
    for (const auto& event : history) {
        if (event.timestamp < window_start) {
            continue;
        }
        ++total_recent;
        const double hour_value = hour_of(event.timestamp);
        const int weekday = weekday_of(event.timestamp);
        const bool business = hour_value >= static_cast<double>(profile.working_hours_start) &&
                              hour_value < static_cast<double>(profile.working_hours_end) &&
                              weekday >= 1 && weekday <= 5;
        if (!business) {
            ++off_hours;
        }
        if (is_transfer_event(event) && event.success) {
            bytes_window += std::max(0.0, event.bytes_transferred);
            files_window += static_cast<double>(event.file_count);
            max_single_bytes = std::max(max_single_bytes, event.bytes_transferred);
            if (is_external_recipient(event.recipient)) {
                ++external_transfers;
            }
            if (lower_copy(event.event_type).find("download") != std::string::npos && !business) {
                ++sensitive_downloads;
            }
        }
        if (is_privilege_event(event)) {
            if (event.success) {
                ++privilege_events;
            } else {
                ++failed_privileges;
            }
        }
        const std::string type = lower_copy(event.event_type);
        if (type.find("usb") != std::string::npos || type.find("removable") != std::string::npos) {
            ++usb_events;
        }
    }
    auto push = [&alert](const std::string& text) {
        if (alert.evidence.size() < 12) {
            alert.evidence.push_back(text);
        }
    };
    double score = 0.0;
    double remaining = 1.0;
    auto contribute = [&score, &remaining, &alert](const std::string& name, double value) {
        const double clamped = clamp01(value);
        if (clamped <= 0.0) {
            return;
        }
        alert.indicators[name] = clamped;
        remaining *= (1.0 - 0.8 * clamped);
        score = clamp01(1.0 - remaining);
    };
    const double baseline_daily_bytes = std::max(profile.avg_daily_bytes, 1.0);
    const double daily_bytes = bytes_window / 7.0;
    if (bytes_window > 0.0 && profile.events_total > 0) {
        const double ratio = daily_bytes / baseline_daily_bytes;
        if (ratio > 2.0 || bytes_window > options_.exfil_bytes_threshold * 3.0) {
            const double value = clamp01((ratio - 2.0) / 6.0) + (bytes_window > options_.exfil_bytes_threshold * 3.0 ? 0.35 : 0.0);
            contribute("abnormal_data_volume", value);
            push("weekly transfer volume " + format_number(bytes_window) + " bytes (" +
                 format_number(files_window) + " files), " + format_number(ratio) + "x baseline");
        }
    }
    if (external_transfers > 0) {
        contribute("external_transfers", std::min(0.8, 0.25 + 0.1 * static_cast<double>(external_transfers)));
        push(std::to_string(external_transfers) + " transfers to external recipients");
    }
    if (total_recent > 0) {
        const double ratio = static_cast<double>(off_hours) / static_cast<double>(total_recent);
        if (ratio > 0.35 && off_hours >= 5) {
            contribute("off_hours_activity", clamp01((ratio - 0.35) * 1.8 + 0.25));
            push("off-hours activity ratio " + format_number(ratio) + " (" + std::to_string(off_hours) +
                 "/" + std::to_string(total_recent) + ")");
        }
    }
    if (privilege_events > 0) {
        contribute("privilege_changes", std::min(0.85, 0.3 + 0.15 * static_cast<double>(privilege_events)));
        push(std::to_string(privilege_events) + " privilege changes in the last 7 days");
    }
    if (failed_privileges > 0) {
        contribute("failed_privilege_attempts", std::min(0.8, 0.3 + 0.12 * static_cast<double>(failed_privileges)));
        push(std::to_string(failed_privileges) + " failed privilege operations");
    }
    if (usb_events > 0) {
        contribute("removable_media", std::min(0.75, 0.35 + 0.15 * static_cast<double>(usb_events)));
        push(std::to_string(usb_events) + " removable media events");
    }
    if (sensitive_downloads > 0) {
        contribute("off_hours_downloads", std::min(0.8, 0.3 + 0.12 * static_cast<double>(sensitive_downloads)));
        push(std::to_string(sensitive_downloads) + " off-hours downloads");
    }
    if (max_single_bytes > options_.exfil_bytes_threshold * 5.0) {
        contribute("large_single_transfer", 0.7);
        push("single transfer of " + format_number(max_single_bytes) + " bytes");
    }
    {
        std::size_t recent_exfil_alerts = 0;
        std::size_t recent_priv_alerts = 0;
        for (const auto& past : state.alerts) {
            if (past.timestamp < window_start) {
                continue;
            }
            if (past.anomaly_type == "data_exfiltration") ++recent_exfil_alerts;
            if (past.anomaly_type == "privilege_abuse") ++recent_priv_alerts;
        }
        if (recent_exfil_alerts > 0) {
            contribute("exfiltration_alerts", std::min(0.9, 0.35 + 0.15 * static_cast<double>(recent_exfil_alerts)));
            push(std::to_string(recent_exfil_alerts) + " data exfiltration alerts in the last 7 days");
        }
        if (recent_priv_alerts > 0) {
            contribute("privilege_alerts", std::min(0.85, 0.3 + 0.15 * static_cast<double>(recent_priv_alerts)));
            push(std::to_string(recent_priv_alerts) + " privilege abuse alerts in the last 7 days");
        }
    }
    alert.risk_score = score;
    alert.is_alert = score >= options_.insider_threshold;
    alert.confidence = clamp01(0.5 + std::fabs(score - options_.insider_threshold));
    if (alert.is_alert) {
        alert.recommended_action = score >= 0.85 ? "revoke_access_and_investigate" : "investigate";
        if (logger_ != nullptr) {
            logger_->warn("insider threat detected", alert.json());
        }
    } else {
        alert.recommended_action = score >= options_.insider_threshold * 0.6 ? "monitor" : "none";
    }
    return alert;
}

BehaviorAlert UEBAModel::detect_account_takeover(const std::string& user_id) const {
    std::lock_guard<std::mutex> lock(mutex_);
    BehaviorAlert alert;
    alert.user_id = user_id;
    alert.anomaly_type = "account_takeover";
    alert.timestamp = std::chrono::system_clock::now();
    const auto found = users_.find(user_id);
    if (found == users_.end()) {
        alert.recommended_action = "monitor";
        return alert;
    }
    const UserState& state = found->second;
    const UserProfile& profile = state.profile;
    const auto& history = state.history;
    const auto now = alert.timestamp;
    const auto window_start = now - std::chrono::hours(24);
    auto push = [&alert](const std::string& text) {
        if (alert.evidence.size() < 12) {
            alert.evidence.push_back(text);
        }
    };
    double remaining = 1.0;
    auto contribute = [&remaining, &alert](const std::string& name, double value) {
        const double clamped = clamp01(value);
        if (clamped <= 0.0) {
            return;
        }
        alert.indicators[name] = clamped;
        remaining *= (1.0 - 0.82 * clamped);
    };
    bool has_location_login = false;
    BehaviorEvent last_success_login;
    std::size_t failures_15m = 0;
    std::size_t failures_1h = 0;
    std::size_t mfa_failures = 0;
    std::size_t unknown_devices = 0;
    std::size_t unknown_countries = 0;
    std::size_t successes_after_failures = 0;
    bool saw_failure_recently = false;
    for (const auto& event : history) {
        if (event.timestamp < window_start) {
            continue;
        }
        const double delta_minutes = std::chrono::duration<double, std::ratio<60>>(now - event.timestamp).count();
        if (is_failed_event(event)) {
            if (delta_minutes <= 15.0) ++failures_15m;
            if (delta_minutes <= 60.0) ++failures_1h;
            if (lower_copy(event.event_type).find("mfa") != std::string::npos) {
                ++mfa_failures;
            }
            saw_failure_recently = true;
        }
        if (is_login_event(event)) {
            if (event.success) {
                if (saw_failure_recently) {
                    ++successes_after_failures;
                }
                last_success_login = event;
                if (event.has_location) {
                    has_location_login = true;
                }
            }
            if (!event.device.empty() && profile.events_total > 0 && !profile.devices.count(event.device)) {
                ++unknown_devices;
            }
            if (!event.country.empty() && !profile.countries.count(lower_copy(event.country))) {
                ++unknown_countries;
            }
        }
    }
    if (unknown_devices > 0) {
        contribute("unusual_device", std::min(0.85, 0.45 + 0.12 * static_cast<double>(unknown_devices)));
        push(std::to_string(unknown_devices) + " logins from unknown devices in the last 24h");
    }
    if (unknown_countries > 0) {
        contribute("unusual_geo", std::min(0.85, 0.45 + 0.15 * static_cast<double>(unknown_countries)));
        push(std::to_string(unknown_countries) + " logins from unusual countries in the last 24h");
    }
    if (failures_1h > 0 || mfa_failures > 0) {
        const double score = std::max(clamp01(static_cast<double>(failures_1h) /
                                               std::max(1.0, options_.brute_force_failures_1h)),
                                      clamp01(static_cast<double>(failures_15m) /
                                              std::max(1.0, options_.brute_force_failures_5m)));
        if (score > 0.0 || failures_1h >= 3) {
            contribute("brute_force", std::max(score, clamp01(static_cast<double>(failures_1h) / 10.0)));
            push(std::to_string(failures_1h) + " failed logins in the last hour (" +
                 std::to_string(failures_15m) + " in 15m)");
        }
        if (mfa_failures > 0) {
            contribute("mfa_failures", std::min(0.8, 0.3 + 0.15 * static_cast<double>(mfa_failures)));
            push(std::to_string(mfa_failures) + " MFA failures in the last 24h");
        }
    }
    if (successes_after_failures > 0) {
        contribute("login_after_failures", 0.55);
        push("successful login after failed attempts");
    }
    if (has_location_login && profile.geo_weight > 0.0) {
        const double distance = haversine_km(profile.home_latitude, profile.home_longitude,
                                             last_success_login.latitude, last_success_login.longitude);
        if (distance > 1000.0) {
            contribute("geo_distance", clamp01((distance - 1000.0) / 6000.0) * 0.6 + 0.3);
            push("last successful login " + format_number(distance) + " km from usual location");
        }
    }
    if (!last_success_login.device.empty() && profile.events_total >= 10 &&
        !profile.devices.count(last_success_login.device)) {
        contribute("login_from_new_device", 0.6);
        push("last successful login from new device: " + last_success_login.device);
    }
    for (const auto& past : state.alerts) {
        if (past.timestamp < window_start) {
            continue;
        }
        if (past.anomaly_type == "impossible_travel") {
            contribute("impossible_travel", 0.8);
            push("impossible travel alert in the last 24h");
        } else if (past.anomaly_type == "account_takeover") {
            contribute("prior_takeover_alert", 0.5);
        } else if (past.anomaly_type == "brute_force") {
            contribute("prior_brute_force_alert", 0.45);
        }
    }
    const double score = clamp01(1.0 - remaining);
    alert.risk_score = score;
    alert.is_alert = score >= options_.takeover_threshold;
    alert.confidence = clamp01(0.5 + std::fabs(score - options_.takeover_threshold));
    if (alert.is_alert) {
        alert.recommended_action = score >= 0.85 ? "lock_account_and_reset_credentials"
                                                 : "require_mfa_and_reset_credentials";
        if (logger_ != nullptr) {
            logger_->warn("account takeover detected", alert.json());
        }
    } else {
        alert.recommended_action = score >= options_.takeover_threshold * 0.6 ? "require_mfa" : "none";
    }
    return alert;
}

double UEBAModel::get_risk_score(const std::string& user_id) const {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto found = users_.find(user_id);
    if (found == users_.end()) {
        return 0.0;
    }
    const UserState& state = found->second;
    double decayed = state.risk;
    if (!state.history.empty() && state.risk_updated > 0.0) {
        const double now = epoch_seconds(std::chrono::system_clock::now());
        const double delta_hours = std::max(0.0, (now - state.risk_updated) / 3600.0);
        const double half_life = std::max(0.1, options_.risk_decay_hours);
        decayed = state.risk * std::exp(-std::log(2.0) * delta_hours / half_life);
    }
    return clamp01(decayed);
}

std::vector<BehaviorAlert> UEBAModel::get_recent_alerts(const std::string& user_id,
                                                        std::size_t limit) const {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto found = users_.find(user_id);
    if (found == users_.end() || limit == 0) {
        return {};
    }
    const auto& alerts = found->second.alerts;
    const std::size_t start = alerts.size() > limit ? alerts.size() - limit : 0;
    return std::vector<BehaviorAlert>(alerts.begin() + static_cast<std::ptrdiff_t>(start), alerts.end());
}

} // namespace jarvis::ml
