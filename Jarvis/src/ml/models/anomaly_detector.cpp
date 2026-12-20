#include "anomaly_detector.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <filesystem>
#include <iomanip>
#include <sstream>

namespace jarvis::ml {

namespace {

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

double intrinsic_score(const std::string& name, double value) {
    if (!std::isfinite(value) || value == 0.0) {
        return 0.0;
    }
    const bool suspicious_name =
        name.find("suspicious") != std::string::npos || name.find("malicious") != std::string::npos ||
        name.find("dga") != std::string::npos || name.find("high_entropy") != std::string::npos ||
        name.find("unsigned") != std::string::npos || name.find("persistence") != std::string::npos ||
        name.find("anomaly_") != std::string::npos || name.find("location_anomaly") != std::string::npos;
    if (suspicious_name && value > 0.0) {
        return clamp01(0.4 + 0.1 * std::min(value, 4.0));
    }
    if (name == "network.payload_entropy" || name == "log.message_entropy" ||
        name == "endpoint.file_entropy") {
        return value > 7.2 ? clamp01((value - 6.5) / 1.5) : 0.0;
    }
    if (name == "user.logins_failure_5m" || name == "user.logins_failure_1h") {
        return clamp01(value / 10.0);
    }
    if (name == "user.unique_ips_5m" || name == "user.unique_devices_24h" ||
        name == "user.unique_ips_1h") {
        return value > 2.0 ? clamp01((value - 2.0) / 10.0) : 0.0;
    }
    return 0.0;
}

RecommendedAction action_for(AnomalyType type) {
    switch (type) {
        case AnomalyType::None: return RecommendedAction::None;
        case AnomalyType::DnsTunneling: return RecommendedAction::BlockSource;
        case AnomalyType::SynFlood: return RecommendedAction::RateLimit;
        case AnomalyType::BruteForce: return RecommendedAction::BlockSource;
        case AnomalyType::DataExfiltration: return RecommendedAction::IsolateHost;
        case AnomalyType::InsiderThreat: return RecommendedAction::Investigate;
        case AnomalyType::PortScan: return RecommendedAction::BlockSource;
        case AnomalyType::MalwareActivity: return RecommendedAction::IsolateHost;
        case AnomalyType::AccountTakeover: return RecommendedAction::RequireMfa;
        case AnomalyType::BehavioralAnomaly: return RecommendedAction::Alert;
    }
    return RecommendedAction::Alert;
}

struct TypeGuess {
    AnomalyType type = AnomalyType::None;
    double score = 0.0;
};

TypeGuess classify_type(const std::map<std::string, double>& values,
                        const std::vector<ContributingFeature>& top_features, bool is_anomaly) {
    auto get = [&values](const char* key) {
        const auto found = values.find(key);
        return found == values.end() ? 0.0 : found->second;
    };
    double dns = get("network.dns_dga_suspicious") * 2.0 + get("network.dns_long_query") +
                 (get("network.dns_query_entropy") > 3.8 ? 1.5 : 0.0) +
                 get("network.dns_qtype_txt") * 0.5 + get("network.dns_labels") / 8.0 +
                 (get("network.dns_query_length") > 40.0 ? 1.0 : 0.0) +
                 (get("network.dns_present") > 0.0 && get("network.dns_question_count") > 3.0 ? 0.8 : 0.0);
    double syn = get("network.tcp_syn") * 1.5 +
                 ((get("network.tcp_syn") > 0.0 && get("network.tcp_ack") == 0.0) ? 1.5 : 0.0) +
                 get("network.tcp_syn_only") * 2.0 + get("network.tcp_scan_pattern") * 0.5;
    double brute = get("user.logins_failure_5m") / 5.0 + get("user.logins_failure_1h") / 10.0 +
                   get("user.logins_failure_24h") / 20.0 + get("user.unique_ips_5m") / 5.0 +
                   get("user.event_account_locked") * 0.5;
    double exfil = get("network.payload_length") / 1500.0 +
                   get("network.payload_high_entropy") * 1.5 +
                   get("network.http_body_length") / 1500.0 + get("temporal.is_night") * 0.5 +
                   get("network.direction_outbound") * 0.8 + get("endpoint.file_size_large") * 0.8 +
                   get("user.max_distance_1h") / 500.0 + get("network.length") / 3000.0;
    double insider = get("temporal.is_night") + get("temporal.is_weekend") * 0.5 +
                     get("user.distance_from_usual_24h") / 500.0 +
                     get("user.unique_devices_24h") / 4.0 +
                     (get("user.logins_success_24h") > 20.0 ? 1.0 : 0.0) +
                     get("endpoint.file_size_large") * 0.5;
    double portscan = get("network.tcp_scan_pattern") * 2.5 +
                      get("network.destination_port_suspicious") * 1.5 +
                      get("network.tcp_syn_only") * 1.5 +
                      ((get("network.tcp_rst") > 0.0 && get("network.tcp_ack") == 0.0) ? 0.5 : 0.0);
    double malware = get("endpoint.command_line_suspicious_score") * 1.2 +
                     get("endpoint.process_path_is_temp") * 0.8 +
                     get("endpoint.process_unsigned") * 0.8 +
                     get("endpoint.registry_persistence") * 1.5 +
                     get("endpoint.file_high_entropy") * 1.5 +
                     get("endpoint.file_extension_suspicious") * 0.6 +
                     get("endpoint.process_is_script") * 0.5 +
                     get("endpoint.network_remote_port_suspicious") * 0.5;
    double takeover = get("user.logins_failure_5m") / 10.0 +
                      get("user.unique_devices_24h") / 3.0 +
                      get("user.location_anomaly_24h") * 2.0 + get("user.max_distance_1h") / 500.0 +
                      get("user.event_account_locked") * 0.8 +
                      get("user.has_location") * get("user.distance_from_usual_1h") / 500.0;

    auto hinted = [&top_features](const char* token) {
        for (std::size_t i = 0; i < top_features.size() && i < 5; ++i) {
            if (top_features[i].score > 0.5 &&
                top_features[i].name.find(token) != std::string::npos) {
                return true;
            }
        }
        return false;
    };
    if (hinted("dns_")) dns += 0.8;
    if (hinted("tcp_syn") || hinted("tcp_scan") || hinted("tcp_flags")) syn += 0.6;
    if (hinted("logins_failure")) brute += 0.6;
    if (hinted("payload") || hinted("http_body") || hinted("direction_outbound")) exfil += 0.4;
    if (hinted("registry_") || hinted("command_line") || hinted("process_") || hinted("file_")) malware += 0.4;
    if (hinted("destination_port") || hinted("tcp_scan")) portscan += 0.4;
    if (hinted("location_anomaly") || hinted("distance_from_usual") || hinted("unique_devices")) {
        takeover += 0.4;
    }
    if (hinted("is_night") || hinted("is_weekend")) insider += 0.3;

    const std::array<TypeGuess, 8> candidates = {{
        {AnomalyType::DnsTunneling, dns},
        {AnomalyType::SynFlood, syn},
        {AnomalyType::BruteForce, brute},
        {AnomalyType::DataExfiltration, exfil},
        {AnomalyType::InsiderThreat, insider},
        {AnomalyType::PortScan, portscan},
        {AnomalyType::MalwareActivity, malware},
        {AnomalyType::AccountTakeover, takeover},
    }};
    TypeGuess best;
    for (const auto& candidate : candidates) {
        if (candidate.score > best.score) {
            best = candidate;
        }
    }
    if (best.score < 1.0) {
        best.type = is_anomaly ? AnomalyType::BehavioralAnomaly : AnomalyType::None;
        best.score = 0.0;
    }
    return best;
}

} // namespace

const char* to_string(AnomalyType type) {
    switch (type) {
        case AnomalyType::None: return "none";
        case AnomalyType::DnsTunneling: return "dns_tunneling";
        case AnomalyType::SynFlood: return "syn_flood";
        case AnomalyType::BruteForce: return "brute_force";
        case AnomalyType::DataExfiltration: return "data_exfiltration";
        case AnomalyType::InsiderThreat: return "insider_threat";
        case AnomalyType::PortScan: return "port_scan";
        case AnomalyType::MalwareActivity: return "malware_activity";
        case AnomalyType::AccountTakeover: return "account_takeover";
        case AnomalyType::BehavioralAnomaly: return "behavioral_anomaly";
    }
    return "none";
}

std::optional<AnomalyType> parse_anomaly_type(const std::string& text) {
    std::string value = text;
    std::transform(value.begin(), value.end(), value.begin(), [](unsigned char ch) {
        return static_cast<char>(std::tolower(ch));
    });
    if (value == "none") return AnomalyType::None;
    if (value == "dns_tunneling" || value == "dns-tunneling") return AnomalyType::DnsTunneling;
    if (value == "syn_flood" || value == "syn-flood") return AnomalyType::SynFlood;
    if (value == "brute_force" || value == "brute-force") return AnomalyType::BruteForce;
    if (value == "data_exfiltration" || value == "data-exfiltration") return AnomalyType::DataExfiltration;
    if (value == "insider_threat" || value == "insider-threat") return AnomalyType::InsiderThreat;
    if (value == "port_scan" || value == "port-scan") return AnomalyType::PortScan;
    if (value == "malware_activity" || value == "malware-activity") return AnomalyType::MalwareActivity;
    if (value == "account_takeover" || value == "account-takeover") return AnomalyType::AccountTakeover;
    if (value == "behavioral_anomaly" || value == "behavioral-anomaly") return AnomalyType::BehavioralAnomaly;
    return std::nullopt;
}

const char* to_string(RecommendedAction action) {
    switch (action) {
        case RecommendedAction::None: return "none";
        case RecommendedAction::Monitor: return "monitor";
        case RecommendedAction::Alert: return "alert";
        case RecommendedAction::BlockSource: return "block_source";
        case RecommendedAction::IsolateHost: return "isolate_host";
        case RecommendedAction::RequireMfa: return "require_mfa";
        case RecommendedAction::RateLimit: return "rate_limit";
        case RecommendedAction::Investigate: return "investigate";
    }
    return "alert";
}

std::string AnomalyResult::json() const {
    std::ostringstream out;
    out << "{\"is_anomaly\":" << (is_anomaly ? "true" : "false")
        << ",\"anomaly_score\":" << format_number(anomaly_score) << ",\"anomaly_type\":\""
        << json_escape(anomaly_type.empty() ? to_string(type) : anomaly_type) << "\",\"confidence\":"
        << format_number(confidence) << ",\"recommended_action\":\""
        << json_escape(recommended_action_text.empty() ? to_string(recommended_action)
                                                       : recommended_action_text)
        << "\",\"contributing_features\":[";
    for (std::size_t i = 0; i < contributing_features.size(); ++i) {
        if (i != 0) {
            out << ',';
        }
        const auto& feature = contributing_features[i];
        out << "{\"name\":\"" << json_escape(feature.name) << "\",\"value\":"
            << format_number(feature.value) << ",\"score\":" << format_number(feature.score)
            << ",\"contribution\":" << format_number(feature.contribution) << '}';
    }
    out << "],\"model_scores\":{";
    bool first = true;
    for (const auto& [name, score] : model_scores) {
        if (!first) {
            out << ',';
        }
        first = false;
        out << '"' << json_escape(name) << "\":" << format_number(score);
    }
    out << "}}";
    return out.str();
}

AnomalyDetector::AnomalyDetector() : AnomalyDetector(nullptr, Options{}) {}

AnomalyDetector::AnomalyDetector(Logger* logger) : AnomalyDetector(logger, Options{}) {}

AnomalyDetector::AnomalyDetector(Logger* logger, Options options)
    : logger_(logger), options_(std::move(options)) {}

AnomalyDetector::~AnomalyDetector() = default;

void AnomalyDetector::set_logger(Logger* logger) {
    std::lock_guard<std::mutex> lock(mutex_);
    logger_ = logger;
}

void AnomalyDetector::set_options(Options options) {
    std::lock_guard<std::mutex> lock(mutex_);
    options_ = std::move(options);
}

AnomalyDetector::Options AnomalyDetector::options() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return options_;
}

void AnomalyDetector::set_normalizer(const Normalizer& normalizer) {
    std::lock_guard<std::mutex> lock(mutex_);
    normalizer_ = std::make_shared<Normalizer>(normalizer);
}

void AnomalyDetector::clear_normalizer() {
    std::lock_guard<std::mutex> lock(mutex_);
    normalizer_.reset();
}

std::shared_ptr<Normalizer> AnomalyDetector::normalizer_snapshot() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return normalizer_;
}

bool AnomalyDetector::load_models() {
    std::lock_guard<std::mutex> lock(mutex_);
    engines_.clear();
    loaded_models_.clear();
    const std::array<const char*, 4> slots = {"isolation_forest", "autoencoder", "one_class_svm",
                                              "lstm_autoencoder"};
    const std::array<const char*, 3> extensions = {".jmodel", ".model", ".txt"};
    for (const char* slot : slots) {
        std::string path;
        for (const char* extension : extensions) {
            const auto candidate = std::filesystem::path(options_.model_dir) / (std::string(slot) + extension);
            std::error_code ec;
            if (std::filesystem::exists(candidate, ec)) {
                path = candidate.string();
                break;
            }
        }
        if (path.empty()) {
            continue;
        }
        auto engine = std::make_shared<InferenceEngine>(logger_, InferenceEngine::Options{});
        try {
            if (engine->load_model(path)) {
                engines_[slot] = engine;
                loaded_models_.push_back(slot);
            }
        } catch (const std::exception& error) {
            if (logger_ != nullptr) {
                logger_->error("anomaly model load failed",
                               Logger::make_context({{"model", slot}, {"error", error.what()}}));
            }
        }
    }
    models_loaded_ = true;
    if (logger_ != nullptr) {
        logger_->info("anomaly detection models ready",
                      Logger::make_context({{"loaded", std::to_string(loaded_models_.size())},
                                            {"fallback", std::to_string(4 - loaded_models_.size())},
                                            {"model_dir", options_.model_dir}}));
    }
    return true;
}

bool AnomalyDetector::models_loaded() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return models_loaded_;
}

std::vector<std::string> AnomalyDetector::loaded_models() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return loaded_models_;
}

void AnomalyDetector::update_baseline(const Features& features) {
    const auto normalizer = normalizer_snapshot();
    const Features prepared = normalizer ? normalizer->normalize(features) : features;
    const auto flat = prepared.flattened();
    std::lock_guard<std::mutex> lock(mutex_);
    const double alpha = std::clamp(options_.baseline_ema_alpha, 0.001, 1.0);
    for (const auto& [name, value] : flat) {
        if (!std::isfinite(value)) {
            continue;
        }
        auto mean_it = baseline_.mean.find(name);
        if (mean_it == baseline_.mean.end()) {
            if (baseline_.mean.size() >= options_.max_baseline_features) {
                continue;
            }
            baseline_.mean[name] = value;
            baseline_.variance[name] = 0.0;
            continue;
        }
        const double old_mean = mean_it->second;
        const double new_mean = (1.0 - alpha) * old_mean + alpha * value;
        double& variance = baseline_.variance[name];
        variance = (1.0 - alpha) * variance + alpha * (value - old_mean) * (value - new_mean);
        if (variance < 0.0) {
            variance = 0.0;
        }
        mean_it->second = new_mean;
    }
    ++baseline_.samples;
    baseline_.updated = std::chrono::system_clock::now();
}

void AnomalyDetector::update_baseline(const std::map<std::string, double>& stats) {
    std::lock_guard<std::mutex> lock(mutex_);
    const double alpha = std::clamp(options_.baseline_ema_alpha, 0.001, 1.0);
    for (const auto& [name, value] : stats) {
        if (!std::isfinite(value)) {
            continue;
        }
        auto mean_it = baseline_.mean.find(name);
        if (mean_it == baseline_.mean.end()) {
            if (baseline_.mean.size() >= options_.max_baseline_features) {
                continue;
            }
            baseline_.mean[name] = value;
            baseline_.variance[name] = 0.0;
        } else {
            const double old_mean = mean_it->second;
            const double new_mean = (1.0 - alpha) * old_mean + alpha * value;
            double& variance = baseline_.variance[name];
            variance = (1.0 - alpha) * variance + alpha * (value - old_mean) * (value - new_mean);
            if (variance < 0.0) {
                variance = 0.0;
            }
            mean_it->second = new_mean;
        }
    }
    ++baseline_.samples;
    baseline_.updated = std::chrono::system_clock::now();
}

void AnomalyDetector::update_baseline(const BaselineStats& stats) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (baseline_.samples == 0 || stats.samples == 0) {
        if (baseline_.samples == 0) {
            baseline_.mean = stats.mean;
            baseline_.variance = stats.variance;
            for (const auto& [name, value] : baseline_.mean) {
                (void)value;
                if (!baseline_.variance.count(name)) {
                    baseline_.variance[name] = 0.0;
                }
            }
            baseline_.samples = stats.samples == 0 && !baseline_.mean.empty() ? 1 : stats.samples;
        } else {
            for (const auto& [name, value] : stats.mean) {
                auto mean_it = baseline_.mean.find(name);
                if (mean_it == baseline_.mean.end()) {
                    baseline_.mean[name] = value;
                    baseline_.variance[name] = 0.0;
                } else {
                    const double alpha = std::clamp(options_.baseline_ema_alpha, 0.001, 1.0);
                    const double old_mean = mean_it->second;
                    const double new_mean = (1.0 - alpha) * old_mean + alpha * value;
                    double& variance = baseline_.variance[name];
                    variance = (1.0 - alpha) * variance + alpha * (value - old_mean) * (value - new_mean);
                    if (variance < 0.0) {
                        variance = 0.0;
                    }
                    mean_it->second = new_mean;
                }
            }
            ++baseline_.samples;
        }
        baseline_.updated = std::chrono::system_clock::now();
        return;
    }
    const double old_count = static_cast<double>(baseline_.samples);
    const double new_count = static_cast<double>(stats.samples);
    const double total = old_count + new_count;
    for (const auto& [name, value] : stats.mean) {
        const auto old_mean_it = baseline_.mean.find(name);
        if (old_mean_it == baseline_.mean.end()) {
            baseline_.mean[name] = value;
            baseline_.variance[name] = stats.variance.count(name) ? stats.variance.at(name) : 0.0;
            continue;
        }
        const double old_mean = old_mean_it->second;
        const double old_variance = baseline_.variance.count(name) ? baseline_.variance.at(name) : 0.0;
        const double new_variance = stats.variance.count(name) ? stats.variance.at(name) : 0.0;
        const double combined_mean = (old_mean * old_count + value * new_count) / total;
        const double combined_variance =
            (old_variance * old_count + new_variance * new_count +
             (old_mean - value) * (old_mean - value) * old_count * new_count / total) /
            total;
        baseline_.mean[name] = combined_mean;
        baseline_.variance[name] = std::max(0.0, combined_variance);
    }
    baseline_.samples += stats.samples;
    baseline_.updated = std::chrono::system_clock::now();
}

BaselineStats AnomalyDetector::baseline() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return baseline_;
}

void AnomalyDetector::reset_baseline() {
    std::lock_guard<std::mutex> lock(mutex_);
    baseline_ = BaselineStats{};
}

std::size_t AnomalyDetector::baseline_samples() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return static_cast<std::size_t>(baseline_.samples);
}

AnomalyResult AnomalyDetector::detect(const Features& features) const {
    const auto started = std::chrono::steady_clock::now();
    Logger* logger = nullptr;
    Options options;
    BaselineStats baseline;
    std::shared_ptr<Normalizer> normalizer;
    std::map<std::string, std::shared_ptr<InferenceEngine>> engines;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        logger = logger_;
        options = options_;
        baseline = baseline_;
        normalizer = normalizer_;
        engines = engines_;
    }
    const Features prepared = normalizer ? normalizer->normalize(features) : features;
    const auto flat = prepared.flattened();

    std::vector<ContributingFeature> deviations;
    deviations.reserve(flat.size());
    for (const auto& [name, value] : flat) {
        double score = 0.0;
        const auto mean_it = baseline.mean.find(name);
        if (baseline.samples > 0 && mean_it != baseline.mean.end()) {
            const double mean = mean_it->second;
            const auto variance_it = baseline.variance.find(name);
            const double variance =
                variance_it == baseline.variance.end() ? 0.0 : std::max(0.0, variance_it->second);
            const double std_effective = std::sqrt(variance + 0.01 * mean * mean + 0.01);
            const double z = std::fabs(value - mean) / std_effective;
            score = 1.0 - std::exp(-z / 1.5);
        } else {
            score = intrinsic_score(name, value);
        }
        score = clamp01(score);
        if (score > 0.1) {
            deviations.push_back({name, value, score, 0.0});
        }
    }
    std::sort(deviations.begin(), deviations.end(),
              [](const ContributingFeature& left, const ContributingFeature& right) {
                  if (left.score != right.score) {
                      return left.score > right.score;
                  }
                  return left.name < right.name;
              });
    double score_sum = 0.0;
    for (const auto& feature : deviations) {
        score_sum += feature.score;
    }
    if (score_sum > 0.0) {
        for (auto& feature : deviations) {
            feature.contribution = feature.score / score_sum;
        }
    }
    if (deviations.size() > options.top_features) {
        deviations.resize(options.top_features);
    }

    double max_deviation = 0.0;
    double mean_deviation = 0.0;
    double top3_mean = 0.0;
    double temporal_sum = 0.0;
    std::size_t temporal_count = 0;
    std::size_t high_count = 0;
    for (std::size_t i = 0; i < deviations.size(); ++i) {
        const double score = deviations[i].score;
        max_deviation = std::max(max_deviation, score);
        mean_deviation += score;
        if (i < 3) {
            top3_mean += score;
        }
        if (score > 0.7) {
            ++high_count;
        }
        if (deviations[i].name.rfind("temporal.", 0) == 0 ||
            deviations[i].name.rfind("user.", 0) == 0) {
            temporal_sum += score;
            ++temporal_count;
        }
    }
    if (!deviations.empty()) {
        mean_deviation /= static_cast<double>(deviations.size());
        top3_mean /= static_cast<double>(std::min<std::size_t>(3, deviations.size()));
    }

    std::map<std::string, double> model_scores;
    const double heuristic_if = clamp01(0.55 * max_deviation + 0.45 * mean_deviation);
    const double heuristic_ae = clamp01(0.45 * max_deviation + 0.35 * mean_deviation + 0.20 * top3_mean);
    const double heuristic_svm =
        clamp01(0.50 * mean_deviation + 0.30 * max_deviation +
                0.20 * static_cast<double>(std::min<std::size_t>(high_count, 3)) / 3.0);
    const double temporal_mean =
        temporal_count > 0 ? temporal_sum / static_cast<double>(temporal_count) : mean_deviation * 0.8;
    const double heuristic_lstm = clamp01(0.6 * temporal_mean + 0.4 * mean_deviation);

    const std::map<std::string, double> fallback_scores = {
        {"isolation_forest", heuristic_if},
        {"autoencoder", heuristic_ae},
        {"one_class_svm", heuristic_svm},
        {"lstm_autoencoder", heuristic_lstm},
    };
    for (const auto& [slot, fallback] : fallback_scores) {
        double value = fallback;
        const auto engine_it = engines.find(slot);
        if (engine_it != engines.end() && engine_it->second) {
            try {
                const Prediction prediction = engine_it->second->predict(prepared);
                value = clamp01(prediction.anomaly_score > 0.0 ? prediction.anomaly_score
                                                               : prediction.confidence);
            } catch (const std::exception& error) {
                if (logger != nullptr) {
                    logger->warn("anomaly model prediction failed, using fallback",
                                 Logger::make_context({{"model", slot}, {"error", error.what()}}));
                }
            }
        }
        model_scores[slot] = value;
    }

    const double weights[4] = {std::max(0.0, options.weight_isolation_forest),
                               std::max(0.0, options.weight_autoencoder),
                               std::max(0.0, options.weight_one_class_svm),
                               std::max(0.0, options.weight_lstm_autoencoder)};
    const std::array<const char*, 4> order = {"isolation_forest", "autoencoder", "one_class_svm",
                                              "lstm_autoencoder"};
    double weighted = 0.0;
    double weight_sum = 0.0;
    for (std::size_t i = 0; i < order.size(); ++i) {
        weighted += weights[i] * model_scores[order[i]];
        weight_sum += weights[i];
    }
    const double score = clamp01(weight_sum > 0.0 ? weighted / weight_sum
                                                   : (model_scores["isolation_forest"] +
                                                      model_scores["autoencoder"] +
                                                      model_scores["one_class_svm"] +
                                                      model_scores["lstm_autoencoder"]) /
                                                         4.0);

    AnomalyResult result;
    result.anomaly_score = score;
    result.is_anomaly = score >= options.threshold;
    result.contributing_features = deviations;
    result.model_scores = model_scores;
    const TypeGuess guess = classify_type(flat, deviations, result.is_anomaly);
    result.type = result.is_anomaly ? guess.type : AnomalyType::None;
    result.anomaly_type = to_string(result.type);
    result.recommended_action = action_for(result.type);
    result.recommended_action_text = to_string(result.recommended_action);
    result.confidence = clamp01(0.5 + std::fabs(score - options.threshold));
    const double elapsed_ms =
        std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - started).count();
    if (logger != nullptr) {
        if (result.is_anomaly) {
            logger->warn("anomaly detected", result.json());
        }
        if (elapsed_ms > options.slow_detection_ms) {
            logger->warn("slow anomaly detection",
                         Logger::make_context({{"latency_ms", format_number(elapsed_ms)}}));
        }
    }
    return result;
}

double AnomalyDetector::get_anomaly_score(const Features& features) const {
    return detect(features).anomaly_score;
}

AnomalyType AnomalyDetector::get_anomaly_type(const Features& features) const {
    return detect(features).type;
}

std::string AnomalyDetector::get_anomaly_type_name(const Features& features) const {
    return to_string(detect(features).type);
}

} // namespace jarvis::ml
