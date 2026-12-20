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

enum class AnomalyType {
    None,
    DnsTunneling,
    SynFlood,
    BruteForce,
    DataExfiltration,
    InsiderThreat,
    PortScan,
    MalwareActivity,
    AccountTakeover,
    BehavioralAnomaly
};

const char* to_string(AnomalyType type);
std::optional<AnomalyType> parse_anomaly_type(const std::string& text);

enum class RecommendedAction {
    None,
    Monitor,
    Alert,
    BlockSource,
    IsolateHost,
    RequireMfa,
    RateLimit,
    Investigate
};

const char* to_string(RecommendedAction action);

struct ContributingFeature {
    std::string name;
    double value = 0.0;
    double score = 0.0;
    double contribution = 0.0;
};

struct AnomalyResult {
    bool is_anomaly = false;
    double anomaly_score = 0.0;
    AnomalyType type = AnomalyType::None;
    std::string anomaly_type;
    std::vector<ContributingFeature> contributing_features;
    double confidence = 0.0;
    RecommendedAction recommended_action = RecommendedAction::None;
    std::string recommended_action_text;
    std::map<std::string, double> model_scores;

    std::string json() const;
};

struct BaselineStats {
    std::map<std::string, double> mean;
    std::map<std::string, double> variance;
    std::uint64_t samples = 0;
    std::chrono::system_clock::time_point updated;
};

class AnomalyDetector {
public:
    struct Options {
        std::string model_dir = "models/anomaly";
        double weight_isolation_forest = 0.25;
        double weight_autoencoder = 0.30;
        double weight_one_class_svm = 0.20;
        double weight_lstm_autoencoder = 0.25;
        double threshold = 0.8;
        double baseline_ema_alpha = 0.1;
        std::size_t top_features = 10;
        std::size_t max_baseline_features = 2048;
        double slow_detection_ms = 5.0;
    };

    AnomalyDetector();
    explicit AnomalyDetector(Logger* logger);
    AnomalyDetector(Logger* logger, Options options);
    ~AnomalyDetector();

    AnomalyDetector(const AnomalyDetector&) = delete;
    AnomalyDetector& operator=(const AnomalyDetector&) = delete;

    void set_logger(Logger* logger);
    void set_options(Options options);
    Options options() const;
    void set_normalizer(const Normalizer& normalizer);
    void clear_normalizer();

    bool load_models();
    bool models_loaded() const;
    std::vector<std::string> loaded_models() const;

    AnomalyResult detect(const Features& features) const;
    double get_anomaly_score(const Features& features) const;
    AnomalyType get_anomaly_type(const Features& features) const;
    std::string get_anomaly_type_name(const Features& features) const;

    void update_baseline(const Features& features);
    void update_baseline(const std::map<std::string, double>& stats);
    void update_baseline(const BaselineStats& stats);
    BaselineStats baseline() const;
    void reset_baseline();
    std::size_t baseline_samples() const;

private:
    std::shared_ptr<Normalizer> normalizer_snapshot() const;

    Logger* logger_ = nullptr;
    Options options_;
    mutable std::mutex mutex_;
    std::shared_ptr<Normalizer> normalizer_;
    std::map<std::string, std::shared_ptr<InferenceEngine>> engines_;
    std::vector<std::string> loaded_models_;
    bool models_loaded_ = false;
    BaselineStats baseline_;
};

} // namespace jarvis::ml
