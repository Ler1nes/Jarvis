#pragma once

#include "feature_extractor.h"
#include "logger.h"
#include "normalizer.h"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <vector>

namespace jarvis::ml {

using core::Logger;
using features::Features;
using features::Normalizer;
using features::NormalizationMethod;

class InferenceError : public std::runtime_error {
public:
    explicit InferenceError(const std::string& message) : std::runtime_error(message) {}
};

struct ModelData;

enum class ModelType {
    Classification,
    Regression,
    AnomalyDetection,
    Autoencoder
};

const char* to_string(ModelType type);
std::optional<ModelType> parse_model_type(const std::string& text);

enum class Provider {
    Cpu,
    Cuda,
    TensorRT,
    OpenVINO,
    DirectML
};

const char* to_string(Provider provider);
std::optional<Provider> parse_provider(const std::string& text);

enum class GraphOptimizationLevel {
    None,
    Basic,
    Extended,
    All
};

const char* to_string(GraphOptimizationLevel level);

struct ModelMetadata {
    std::string name;
    std::string version = "0";
    std::string author;
    std::string source;
    std::string created_at;
    std::string description;
    std::string path;
    ModelType type = ModelType::Classification;
    std::map<std::string, std::string> attributes;
};

struct TensorInfo {
    std::string name;
    std::vector<std::int64_t> shape;
    std::string data_type = "float32";
};

struct ModelInfo {
    ModelMetadata metadata;
    std::vector<TensorInfo> inputs;
    std::vector<TensorInfo> outputs;
    std::vector<std::string> feature_names;
    std::vector<std::string> labels;
    std::size_t input_size = 0;
    std::size_t output_size = 0;
    Provider provider = Provider::Cpu;
    GraphOptimizationLevel optimization = GraphOptimizationLevel::All;
    double threshold = 0.5;
    bool loaded = false;
};

struct Prediction {
    std::string model_name;
    std::string model_version;
    std::string label;
    double confidence = 0.0;
    double anomaly_score = 0.0;
    double value = 0.0;
    bool is_anomaly = false;
    std::int64_t execution_time_us = 0;
    bool cached = false;
    std::vector<double> scores;

    std::string json() const;
};

struct PerformanceMetrics {
    std::string model;
    std::uint64_t predictions = 0;
    std::uint64_t batch_predictions = 0;
    std::uint64_t cache_hits = 0;
    std::uint64_t errors = 0;
    double total_latency_us = 0.0;
    double avg_latency_us = 0.0;
    double min_latency_us = 0.0;
    double max_latency_us = 0.0;
    double p50_latency_us = 0.0;
    double p95_latency_us = 0.0;
    double p99_latency_us = 0.0;
    double cpu_usage_percent = 0.0;
    double gpu_usage_percent = 0.0;
    bool latency_alert = false;
    std::chrono::system_clock::time_point last_updated;

    std::string json() const;
};

class InferenceEngine {
public:
    struct Options {
        std::size_t intra_op_threads = 0;
        std::size_t inter_op_threads = 1;
        GraphOptimizationLevel optimization = GraphOptimizationLevel::All;
        Provider provider = Provider::Cpu;
        bool allow_gpu_fallback = true;
        bool enable_caching = true;
        std::size_t cache_capacity = 100000;
        std::chrono::milliseconds cache_ttl{5 * 60 * 1000};
        double latency_alert_multiplier = 2.0;
        std::uint64_t latency_alert_min_samples = 10;
        double slow_inference_ms = 1000.0;
        double anomaly_threshold = 0.8;
        double classification_threshold = 0.5;
        std::string audit_action = "ml.predict";
    };

    InferenceEngine();
    explicit InferenceEngine(Logger* logger);
    InferenceEngine(Logger* logger, Options options);
    ~InferenceEngine();

    InferenceEngine(const InferenceEngine&) = delete;
    InferenceEngine& operator=(const InferenceEngine&) = delete;

    void set_logger(Logger* logger);
    void set_options(Options options);
    Options options() const;
    void set_normalizer(const Normalizer& normalizer);
    void set_normalizer(Normalizer&& normalizer);
    void clear_normalizer();
    bool has_normalizer() const;

    bool load_model(const std::string& path);
    bool unload_model(const std::string& name, const std::string& version = {});
    void clear_models();
    bool set_active_model(const std::string& name, const std::string& version = {});
    std::vector<ModelInfo> list_models() const;
    ModelInfo get_model_info() const;
    ModelInfo get_model_info(const std::string& name, const std::string& version = {}) const;
    bool has_model() const;
    std::string active_model_key() const;
    Provider active_provider() const;

    Prediction predict(const Features& features) const;
    std::vector<Prediction> predict_batch(const std::vector<Features>& batch) const;

    PerformanceMetrics get_metrics(const std::string& name = {},
                                   const std::string& version = {}) const;
    std::string metrics_prometheus() const;
    std::string metrics_json() const;
    void reset_metrics();
    void clear_cache();
    std::size_t cache_size() const;

private:
    struct MetricsState {
        PerformanceMetrics metrics;
        std::deque<double> latencies;
        double baseline_avg_us = 0.0;
        bool alerted = false;
    };
    struct CacheEntry {
        std::string key;
        Prediction prediction;
        std::chrono::steady_clock::time_point expires_at;
    };

    static ModelInfo build_info(const ModelData& model, GraphOptimizationLevel optimization);
    static std::string model_key(const ModelData& model);
    static std::shared_ptr<ModelData> parse_model(const std::string& content,
                                                  const std::string& path,
                                                  GraphOptimizationLevel optimization);
    static std::vector<std::vector<double>> run_layers(
        const ModelData& model, const std::vector<std::vector<double>>& inputs);
    static std::vector<double> prepare_input(const ModelData& model, const Normalizer* normalizer,
                                             const Features& features);
    static Prediction make_prediction(const ModelData& model, const std::vector<double>& input,
                                      const std::vector<double>& output, double threshold);
    static std::string make_cache_key(const std::string& key, const Features& features);
    std::shared_ptr<ModelData> find_model(const std::string& name, const std::string& version) const;
    void record_latency_locked(const std::string& key, double latency_us, bool batch,
                               bool cache_hit, bool error) const;
    void log(core::LogLevel level, const std::string& message, const std::string& context) const;

    Logger* logger_ = nullptr;
    Options options_;
    mutable std::mutex mutex_;
    std::map<std::string, std::shared_ptr<ModelData>> models_;
    std::string active_key_;
    Provider active_provider_ = Provider::Cpu;
    std::shared_ptr<Normalizer> normalizer_;

    mutable std::list<CacheEntry> cache_;
    mutable std::unordered_map<std::string, std::list<CacheEntry>::iterator> cache_index_;
    mutable std::map<std::string, MetricsState> metrics_;
};

} // namespace jarvis::ml
