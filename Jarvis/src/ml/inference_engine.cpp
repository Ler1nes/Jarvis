#include "inference_engine.h"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <limits>
#include <sstream>
#include <thread>

namespace jarvis::ml {

namespace {

struct Layer {
    enum class Kind {
        Dense,
        Relu,
        Sigmoid,
        Tanh,
        Softmax
    };

    Kind kind = Kind::Dense;
    std::size_t input_size = 0;
    std::size_t output_size = 0;
    std::vector<double> weights;
    std::vector<double> bias;
};

std::string trim(const std::string& text) {
    const auto begin = text.find_first_not_of(" \t\r\n");
    if (begin == std::string::npos) {
        return {};
    }
    const auto end = text.find_last_not_of(" \t\r\n");
    return text.substr(begin, end - begin + 1);
}

std::string lower_copy(std::string text) {
    std::transform(text.begin(), text.end(), text.begin(), [](unsigned char ch) {
        return static_cast<char>(std::tolower(ch));
    });
    return text;
}

std::vector<std::string> split_list(const std::string& text, char delimiter) {
    std::vector<std::string> result;
    std::size_t start = 0;
    while (start <= text.size()) {
        const std::size_t position = text.find(delimiter, start);
        const std::string part = trim(text.substr(start, position == std::string::npos ? std::string::npos
                                                                                       : position - start));
        if (!part.empty()) {
            result.push_back(part);
        }
        if (position == std::string::npos) {
            break;
        }
        start = position + 1;
    }
    return result;
}

std::vector<double> parse_numbers(const std::string& text) {
    std::string normalized = text;
    std::replace(normalized.begin(), normalized.end(), ',', ' ');
    std::istringstream stream(normalized);
    std::vector<double> values;
    double value = 0.0;
    while (stream >> value) {
        values.push_back(value);
    }
    if (!stream.eof()) {
        throw InferenceError("invalid numeric value in model file");
    }
    return values;
}

std::string rest_after_tag(const std::string& line) {
    const std::size_t space = line.find_first_of(" \t");
    if (space == std::string::npos) {
        return {};
    }
    return trim(line.substr(space + 1));
}

std::string rest_after_two_tokens(const std::string& line) {
    std::size_t position = line.find_first_of(" \t");
    if (position == std::string::npos) {
        return {};
    }
    position = line.find_first_not_of(" \t", position);
    if (position == std::string::npos) {
        return {};
    }
    position = line.find_first_of(" \t", position);
    if (position == std::string::npos) {
        return {};
    }
    return trim(line.substr(position + 1));
}

double sigmoid(double value) {
    if (value >= 0.0) {
        const double exp_value = std::exp(-std::min(value, 60.0));
        return 1.0 / (1.0 + exp_value);
    }
    const double exp_value = std::exp(std::max(value, -60.0));
    return exp_value / (1.0 + exp_value);
}

std::vector<double> softmax(const std::vector<double>& values) {
    std::vector<double> result(values.size(), 0.0);
    if (values.empty()) {
        return result;
    }
    const double maximum = *std::max_element(values.begin(), values.end());
    double sum = 0.0;
    for (std::size_t i = 0; i < values.size(); ++i) {
        result[i] = std::exp(values[i] - maximum);
        sum += result[i];
    }
    if (sum <= 0.0) {
        const double uniform = 1.0 / static_cast<double>(values.size());
        std::fill(result.begin(), result.end(), uniform);
        return result;
    }
    for (double& value : result) {
        value /= sum;
    }
    return result;
}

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
    out << std::setprecision(12) << value;
    return out.str();
}

std::string json_escape(const std::string& text) {
    std::string result;
    result.reserve(text.size() + 8);
    for (unsigned char ch : text) {
        switch (ch) {
            case '"': result += "\\\""; break;
            case '\\': result += "\\\\"; break;
            case '\b': result += "\\b"; break;
            case '\f': result += "\\f"; break;
            case '\n': result += "\\n"; break;
            case '\r': result += "\\r"; break;
            case '\t': result += "\\t"; break;
            default:
                if (ch < 0x20) {
                    char buffer[8]{};
                    std::snprintf(buffer, sizeof(buffer), "\\u%04x", ch);
                    result += buffer;
                } else {
                    result.push_back(static_cast<char>(ch));
                }
                break;
        }
    }
    return result;
}

double elapsed_us(std::chrono::steady_clock::time_point start) {
    return std::chrono::duration<double, std::micro>(std::chrono::steady_clock::now() - start).count();
}

Layer fuse_dense(const Layer& first, const Layer& second) {
    Layer fused;
    fused.kind = Layer::Kind::Dense;
    fused.input_size = first.input_size;
    fused.output_size = second.output_size;
    fused.weights.assign(second.output_size * first.input_size, 0.0);
    fused.bias.assign(second.output_size, 0.0);
    for (std::size_t o = 0; o < second.output_size; ++o) {
        double bias = second.bias[o];
        for (std::size_t k = 0; k < second.input_size; ++k) {
            const double weight = second.weights[o * second.input_size + k];
            bias += weight * first.bias[k];
            for (std::size_t i = 0; i < first.input_size; ++i) {
                fused.weights[o * first.input_size + i] += weight * first.weights[k * first.input_size + i];
            }
        }
        fused.bias[o] = bias;
    }
    return fused;
}

std::vector<Layer> optimize_layers(std::vector<Layer> layers, GraphOptimizationLevel level) {
    if (level == GraphOptimizationLevel::None) {
        return layers;
    }
    bool changed = true;
    while (changed) {
        changed = false;
        for (std::size_t i = 0; i + 1 < layers.size(); ++i) {
            if (layers[i].kind == Layer::Kind::Dense && layers[i + 1].kind == Layer::Kind::Dense) {
                layers[i] = fuse_dense(layers[i], layers[i + 1]);
                layers.erase(layers.begin() + static_cast<std::ptrdiff_t>(i + 1));
                changed = true;
                break;
            }
        }
    }
    return layers;
}

} // namespace

struct ModelData {
    ModelMetadata metadata;
    std::vector<std::string> feature_names;
    std::vector<std::string> labels;
    std::vector<Layer> layers;
    std::size_t input_size = 0;
    std::size_t output_size = 0;
    double threshold = 0.5;
    bool threshold_explicit = false;
    Provider provider = Provider::Cpu;
    std::string key;
};

const char* to_string(ModelType type) {
    switch (type) {
        case ModelType::Classification: return "classification";
        case ModelType::Regression: return "regression";
        case ModelType::AnomalyDetection: return "anomaly";
        case ModelType::Autoencoder: return "autoencoder";
    }
    return "classification";
}

std::optional<ModelType> parse_model_type(const std::string& text) {
    const std::string value = lower_copy(text);
    if (value == "classification" || value == "classifier" || value == "classification_model") {
        return ModelType::Classification;
    }
    if (value == "regression" || value == "regressor") return ModelType::Regression;
    if (value == "anomaly" || value == "anomaly_detection" || value == "anomalydetection") {
        return ModelType::AnomalyDetection;
    }
    if (value == "autoencoder" || value == "auto_encoder") return ModelType::Autoencoder;
    return std::nullopt;
}

const char* to_string(Provider provider) {
    switch (provider) {
        case Provider::Cpu: return "CPU";
        case Provider::Cuda: return "CUDA";
        case Provider::TensorRT: return "TensorRT";
        case Provider::OpenVINO: return "OpenVINO";
        case Provider::DirectML: return "DirectML";
    }
    return "CPU";
}

std::optional<Provider> parse_provider(const std::string& text) {
    const std::string value = lower_copy(text);
    if (value == "cpu") return Provider::Cpu;
    if (value == "cuda" || value == "gpu") return Provider::Cuda;
    if (value == "tensorrt" || value == "trt") return Provider::TensorRT;
    if (value == "openvino") return Provider::OpenVINO;
    if (value == "directml" || value == "dml") return Provider::DirectML;
    return std::nullopt;
}

const char* to_string(GraphOptimizationLevel level) {
    switch (level) {
        case GraphOptimizationLevel::None: return "none";
        case GraphOptimizationLevel::Basic: return "basic";
        case GraphOptimizationLevel::Extended: return "extended";
        case GraphOptimizationLevel::All: return "all";
    }
    return "all";
}

std::string Prediction::json() const {
    std::ostringstream out;
    out << "{\"model\":\"" << json_escape(model_name) << "\",\"version\":\"" << json_escape(model_version)
        << "\",\"label\":\"" << json_escape(label) << "\",\"confidence\":" << format_number(confidence)
        << ",\"anomaly_score\":" << format_number(anomaly_score) << ",\"value\":" << format_number(value)
        << ",\"is_anomaly\":" << (is_anomaly ? "true" : "false")
        << ",\"execution_time_us\":" << execution_time_us << ",\"cached\":" << (cached ? "true" : "false")
        << ",\"scores\":[";
    for (std::size_t i = 0; i < scores.size(); ++i) {
        if (i != 0) {
            out << ',';
        }
        out << format_number(scores[i]);
    }
    out << "]}";
    return out.str();
}

std::string PerformanceMetrics::json() const {
    std::ostringstream out;
    out << "{\"model\":\"" << json_escape(model) << "\",\"predictions\":" << predictions
        << ",\"batch_predictions\":" << batch_predictions << ",\"cache_hits\":" << cache_hits
        << ",\"errors\":" << errors << ",\"avg_latency_us\":" << format_number(avg_latency_us)
        << ",\"min_latency_us\":" << format_number(min_latency_us)
        << ",\"max_latency_us\":" << format_number(max_latency_us)
        << ",\"p50_latency_us\":" << format_number(p50_latency_us)
        << ",\"p95_latency_us\":" << format_number(p95_latency_us)
        << ",\"p99_latency_us\":" << format_number(p99_latency_us)
        << ",\"cpu_usage_percent\":" << format_number(cpu_usage_percent)
        << ",\"gpu_usage_percent\":" << format_number(gpu_usage_percent)
        << ",\"latency_alert\":" << (latency_alert ? "true" : "false") << '}';
    return out.str();
}

InferenceEngine::InferenceEngine() : InferenceEngine(nullptr, Options{}) {}

InferenceEngine::InferenceEngine(Logger* logger) : InferenceEngine(logger, Options{}) {}

InferenceEngine::InferenceEngine(Logger* logger, Options options)
    : logger_(logger), options_(std::move(options)) {
    if (options_.intra_op_threads == 0) {
        const unsigned int hardware = std::thread::hardware_concurrency();
        options_.intra_op_threads = hardware == 0 ? 1 : static_cast<std::size_t>(hardware);
    }
    if (options_.inter_op_threads == 0) {
        options_.inter_op_threads = 1;
    }
    if (options_.provider != Provider::Cpu) {
        log(core::LogLevel::Warn,
            std::string("provider ") + to_string(options_.provider) +
                " unavailable, falling back to CPU",
            Logger::make_context({{"module", "inference_engine"}}));
        active_provider_ = Provider::Cpu;
    }
}

InferenceEngine::~InferenceEngine() = default;

void InferenceEngine::set_logger(Logger* logger) {
    std::lock_guard<std::mutex> lock(mutex_);
    logger_ = logger;
}

void InferenceEngine::set_options(Options options) {
    std::lock_guard<std::mutex> lock(mutex_);
    options_ = std::move(options);
    if (options_.intra_op_threads == 0) {
        const unsigned int hardware = std::thread::hardware_concurrency();
        options_.intra_op_threads = hardware == 0 ? 1 : static_cast<std::size_t>(hardware);
    }
    if (options_.inter_op_threads == 0) {
        options_.inter_op_threads = 1;
    }
    if (!options_.enable_caching || options_.cache_capacity == 0) {
        cache_.clear();
        cache_index_.clear();
    } else {
        while (cache_.size() > options_.cache_capacity) {
            cache_index_.erase(cache_.back().key);
            cache_.pop_back();
        }
    }
}

InferenceEngine::Options InferenceEngine::options() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return options_;
}

void InferenceEngine::set_normalizer(const Normalizer& normalizer) {
    std::lock_guard<std::mutex> lock(mutex_);
    normalizer_ = std::make_shared<Normalizer>(normalizer);
    cache_.clear();
    cache_index_.clear();
}

void InferenceEngine::set_normalizer(Normalizer&& normalizer) {
    std::lock_guard<std::mutex> lock(mutex_);
    normalizer_ = std::make_shared<Normalizer>(std::move(normalizer));
    cache_.clear();
    cache_index_.clear();
}

void InferenceEngine::clear_normalizer() {
    std::lock_guard<std::mutex> lock(mutex_);
    normalizer_.reset();
    cache_.clear();
    cache_index_.clear();
}

bool InferenceEngine::has_normalizer() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return normalizer_ != nullptr;
}

void InferenceEngine::log(core::LogLevel level, const std::string& message,
                          const std::string& context) const {
    if (logger_ != nullptr) {
        logger_->log(level, message, context);
    }
}

std::string InferenceEngine::model_key(const ModelData& model) {
    const std::string version = model.metadata.version.empty() ? "0" : model.metadata.version;
    return model.metadata.name + "@" + version;
}

std::shared_ptr<ModelData> InferenceEngine::parse_model(const std::string& content,
                                                        const std::string& path,
                                                        GraphOptimizationLevel optimization) {
    std::istringstream input(content);
    std::string raw_line;
    ModelData model;
    model.metadata.path = path;
    bool header_seen = false;
    bool threshold_set = false;

    while (std::getline(input, raw_line)) {
        const std::size_t comment = raw_line.find('#');
        if (comment != std::string::npos) {
            raw_line.resize(comment);
        }
        const std::string line = trim(raw_line);
        if (line.empty()) {
            continue;
        }
        std::istringstream stream(line);
        std::string tag;
        stream >> tag;
        if (tag == "JARVIS_MODEL") {
            int version = 0;
            if (!(stream >> version) || version != 1) {
                throw InferenceError("unsupported JARVIS_MODEL version");
            }
            header_seen = true;
            continue;
        }
        if (!header_seen) {
            return nullptr;
        }
        if (tag == "name") {
            model.metadata.name = rest_after_tag(line);
        } else if (tag == "version") {
            model.metadata.version = rest_after_tag(line);
        } else if (tag == "type") {
            const auto parsed = parse_model_type(rest_after_tag(line));
            if (!parsed) {
                throw InferenceError("unknown model type: " + rest_after_tag(line));
            }
            model.metadata.type = *parsed;
        } else if (tag == "author") {
            model.metadata.author = rest_after_tag(line);
        } else if (tag == "source") {
            model.metadata.source = rest_after_tag(line);
        } else if (tag == "created" || tag == "created_at") {
            model.metadata.created_at = rest_after_tag(line);
        } else if (tag == "description") {
            model.metadata.description = rest_after_tag(line);
        } else if (tag == "threshold") {
            std::istringstream value_stream(rest_after_tag(line));
            if (!(value_stream >> model.threshold)) {
                throw InferenceError("invalid threshold value");
            }
            threshold_set = true;
        } else if (tag == "features") {
            model.feature_names = split_list(rest_after_tag(line), ',');
        } else if (tag == "labels") {
            model.labels = split_list(rest_after_tag(line), ',');
        } else if (tag == "layer") {
            std::string kind;
            stream >> kind;
            kind = lower_copy(kind);
            Layer layer;
            if (kind == "dense") {
                std::size_t in_size = 0;
                std::size_t out_size = 0;
                if (!(stream >> in_size >> out_size) || in_size == 0 || out_size == 0) {
                    throw InferenceError("invalid dense layer definition");
                }
                layer.kind = Layer::Kind::Dense;
                layer.input_size = in_size;
                layer.output_size = out_size;
            } else if (kind == "relu") {
                layer.kind = Layer::Kind::Relu;
            } else if (kind == "sigmoid") {
                layer.kind = Layer::Kind::Sigmoid;
            } else if (kind == "tanh") {
                layer.kind = Layer::Kind::Tanh;
            } else if (kind == "softmax") {
                layer.kind = Layer::Kind::Softmax;
            } else {
                throw InferenceError("unknown layer type: " + kind);
            }
            model.layers.push_back(layer);
        } else if (tag == "weights" || tag == "bias") {
            if (model.layers.empty() || model.layers.back().kind != Layer::Kind::Dense) {
                throw InferenceError("weights without preceding dense layer");
            }
            const std::vector<double> values = parse_numbers(rest_after_tag(line));
            std::vector<double>& target = tag == "weights" ? model.layers.back().weights : model.layers.back().bias;
            target.insert(target.end(), values.begin(), values.end());
        } else if (tag == "meta") {
            std::string key;
            stream >> key;
            model.metadata.attributes[key] = rest_after_two_tokens(line);
        } else {
            model.metadata.attributes[tag] = rest_after_tag(line);
        }
    }

    if (!header_seen) {
        return nullptr;
    }
    if (model.metadata.name.empty()) {
        model.metadata.name = std::filesystem::path(path).stem().string();
    }
    if (model.metadata.version.empty()) {
        model.metadata.version = "0";
    }
    if (model.feature_names.empty()) {
        throw InferenceError("model defines no input features");
    }
    if (model.layers.empty()) {
        throw InferenceError("model defines no layers");
    }
    model.input_size = model.feature_names.size();
    std::size_t expected_input = model.input_size;
    bool has_dense = false;
    for (std::size_t index = 0; index < model.layers.size(); ++index) {
        Layer& layer = model.layers[index];
        if (layer.kind != Layer::Kind::Dense) {
            continue;
        }
        has_dense = true;
        if (layer.input_size != expected_input) {
            throw InferenceError("layer shape mismatch at dense layer " + std::to_string(index) +
                                 ": expected input " + std::to_string(expected_input) + ", got " +
                                 std::to_string(layer.input_size));
        }
        if (layer.input_size * layer.output_size != layer.weights.size()) {
            throw InferenceError("weight count mismatch at dense layer " + std::to_string(index) +
                                 ": expected " + std::to_string(layer.input_size * layer.output_size) +
                                 ", got " + std::to_string(layer.weights.size()));
        }
        if (layer.bias.size() != layer.output_size) {
            throw InferenceError("bias count mismatch at dense layer " + std::to_string(index) +
                                 ": expected " + std::to_string(layer.output_size) + ", got " +
                                 std::to_string(layer.bias.size()));
        }
        expected_input = layer.output_size;
    }
    if (!has_dense) {
        throw InferenceError("model contains no dense layers");
    }
    model.output_size = expected_input;
    if (model.metadata.type == ModelType::Autoencoder && model.output_size != model.input_size) {
        throw InferenceError("autoencoder output shape must match input shape");
    }
    if (model.metadata.type == ModelType::Classification) {
        if (model.labels.empty()) {
            if (model.output_size == 1) {
                model.labels = {"negative", "positive"};
            } else {
                for (std::size_t i = 0; i < model.output_size; ++i) {
                    model.labels.push_back("class_" + std::to_string(i));
                }
            }
        } else if (model.output_size == 1 && model.labels.size() == 1) {
            model.labels.push_back("positive");
        } else if (model.labels.size() != model.output_size) {
            throw InferenceError("labels count mismatch: expected " + std::to_string(model.output_size) +
                                 ", got " + std::to_string(model.labels.size()));
        }
    }
    model.threshold_explicit = threshold_set;
    if (!threshold_set) {
        model.threshold = (model.metadata.type == ModelType::AnomalyDetection ||
                           model.metadata.type == ModelType::Autoencoder)
                              ? 0.8
                              : 0.5;
    }
    model.layers = optimize_layers(std::move(model.layers), optimization);
    model.key = model_key(model);
    return std::make_shared<ModelData>(std::move(model));
}

ModelInfo InferenceEngine::build_info(const ModelData& model, GraphOptimizationLevel optimization) {
    ModelInfo info;
    info.metadata = model.metadata;
    info.feature_names = model.feature_names;
    info.labels = model.labels;
    info.input_size = model.input_size;
    info.output_size = model.output_size;
    info.threshold = model.threshold;
    info.provider = model.provider;
    info.optimization = optimization;
    info.loaded = true;
    info.inputs.push_back(
        {"input", {1, static_cast<std::int64_t>(model.input_size)}, "float32"});
    info.outputs.push_back(
        {"output", {1, static_cast<std::int64_t>(model.output_size)}, "float32"});
    return info;
}

bool InferenceEngine::load_model(const std::string& path) {
    namespace fs = std::filesystem;
    std::error_code ec;
    if (!fs::exists(path, ec) || fs::is_directory(path, ec)) {
        throw InferenceError("model file not found: " + path);
    }
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        throw InferenceError("failed to open model file: " + path);
    }
    const std::string content((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
    GraphOptimizationLevel optimization = GraphOptimizationLevel::All;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        optimization = options_.optimization;
    }
    std::shared_ptr<ModelData> model;
    try {
        model = parse_model(content, path, optimization);
    } catch (const std::exception& error) {
        log(core::LogLevel::Error, "failed to load model: " + std::string(error.what()),
            Logger::make_context({{"path", path}}));
        return false;
    }
    if (!model) {
        log(core::LogLevel::Error, "unsupported model format", Logger::make_context({{"path", path}}));
        return false;
    }
    model->provider = Provider::Cpu;
    std::string key;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        key = model->key;
        models_[key] = model;
        active_key_ = key;
        active_provider_ = Provider::Cpu;
        cache_.clear();
        cache_index_.clear();
    }
    log(core::LogLevel::Info, "model loaded",
        Logger::make_context({{"model", model->metadata.name},
                              {"version", model->metadata.version},
                              {"type", to_string(model->metadata.type)},
                              {"inputs", std::to_string(model->input_size)},
                              {"outputs", std::to_string(model->output_size)},
                              {"layers", std::to_string(model->layers.size())},
                              {"provider", to_string(model->provider)},
                              {"optimization", to_string(optimization)},
                              {"path", path}}));
    return true;
}

bool InferenceEngine::unload_model(const std::string& name, const std::string& version) {
    std::lock_guard<std::mutex> lock(mutex_);
    std::string key;
    if (name.empty()) {
        key = active_key_;
    } else if (version.empty()) {
        key = active_key_;
        if (key.empty() || !models_.count(key)) {
            key.clear();
            for (const auto& [candidate, model] : models_) {
                if (model->metadata.name == name) {
                    key = candidate;
                    break;
                }
            }
        }
    } else {
        key = name + "@" + version;
    }
    if (key.empty()) {
        return false;
    }
    const auto found = models_.find(key);
    if (found == models_.end()) {
        return false;
    }
    if (version.empty() && !name.empty() && found->second->metadata.name != name) {
        key.clear();
        for (const auto& [candidate, model] : models_) {
            if (model->metadata.name == name) {
                key = candidate;
                break;
            }
        }
        if (key.empty() || !models_.count(key)) {
            return false;
        }
    }
    models_.erase(key);
    if (active_key_ == key) {
        active_key_.clear();
        if (!models_.empty()) {
            active_key_ = models_.begin()->first;
        }
    }
    cache_.clear();
    cache_index_.clear();
    return true;
}

void InferenceEngine::clear_models() {
    std::lock_guard<std::mutex> lock(mutex_);
    models_.clear();
    active_key_.clear();
    cache_.clear();
    cache_index_.clear();
}

bool InferenceEngine::set_active_model(const std::string& name, const std::string& version) {
    std::lock_guard<std::mutex> lock(mutex_);
    const std::string exact = name + "@" + (version.empty() ? "0" : version);
    const auto found_exact = models_.find(exact);
    if (!version.empty() && found_exact != models_.end()) {
        active_key_ = exact;
        return true;
    }
    if (version.empty()) {
        for (const auto& [key, model] : models_) {
            if (model->metadata.name == name && key == exact) {
                active_key_ = key;
                return true;
            }
        }
        for (const auto& [key, model] : models_) {
            if (model->metadata.name == name) {
                active_key_ = key;
                return true;
            }
        }
        return false;
    }
    return false;
}

std::shared_ptr<ModelData> InferenceEngine::find_model(const std::string& name,
                                                       const std::string& version) const {
    if (name.empty()) {
        const auto found = models_.find(active_key_);
        return found == models_.end() ? nullptr : found->second;
    }
    const std::string exact = name + "@" + (version.empty() ? "0" : version);
    const auto found_exact = models_.find(exact);
    if (found_exact != models_.end()) {
        return found_exact->second;
    }
    if (version.empty()) {
        const auto active = models_.find(active_key_);
        if (active != models_.end() && active->second->metadata.name == name) {
            return active->second;
        }
        for (const auto& [key, model] : models_) {
            (void)key;
            if (model->metadata.name == name) {
                return model;
            }
        }
    }
    return nullptr;
}

std::vector<ModelInfo> InferenceEngine::list_models() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<ModelInfo> result;
    result.reserve(models_.size());
    for (const auto& [key, model] : models_) {
        (void)key;
        result.push_back(build_info(*model, options_.optimization));
    }
    return result;
}

ModelInfo InferenceEngine::get_model_info() const {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto found = models_.find(active_key_);
    if (found == models_.end()) {
        return {};
    }
    return build_info(*found->second, options_.optimization);
}

ModelInfo InferenceEngine::get_model_info(const std::string& name,
                                          const std::string& version) const {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto model = find_model(name, version);
    if (!model) {
        return {};
    }
    return build_info(*model, options_.optimization);
}

bool InferenceEngine::has_model() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return !active_key_.empty() && models_.find(active_key_) != models_.end();
}

std::string InferenceEngine::active_model_key() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return active_key_;
}

Provider InferenceEngine::active_provider() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return active_provider_;
}

std::vector<double> InferenceEngine::prepare_input(const ModelData& model,
                                                   const Normalizer* normalizer,
                                                   const Features& features) {
    Features prepared = normalizer != nullptr ? normalizer->normalize(features) : features;
    const auto flat = prepared.flattened();
    std::vector<double> input;
    input.reserve(model.feature_names.size());
    for (const auto& name : model.feature_names) {
        const auto found = flat.find(name);
        if (found == flat.end()) {
            throw InferenceError("missing required feature '" + name + "': expected " +
                                 std::to_string(model.feature_names.size()) +
                                 " features, available " + std::to_string(flat.size()));
        }
        input.push_back(found->second);
    }
    if (input.size() != model.input_size) {
        throw InferenceError("input shape mismatch: expected [1, " +
                             std::to_string(model.input_size) + "], got [1, " +
                             std::to_string(input.size()) + "]");
    }
    return input;
}

std::vector<std::vector<double>> InferenceEngine::run_layers(
    const ModelData& model, const std::vector<std::vector<double>>& inputs) {
    std::vector<std::vector<double>> current = inputs;
    for (const Layer& layer : model.layers) {
        switch (layer.kind) {
            case Layer::Kind::Dense: {
                std::vector<std::vector<double>> next(
                    current.size(), std::vector<double>(layer.output_size, 0.0));
                for (std::size_t row = 0; row < current.size(); ++row) {
                    if (current[row].size() != layer.input_size) {
                        throw InferenceError("input shape mismatch: expected [1, " +
                                             std::to_string(layer.input_size) + "], got [1, " +
                                             std::to_string(current[row].size()) + "]");
                    }
                    for (std::size_t o = 0; o < layer.output_size; ++o) {
                        double sum = layer.bias[o];
                        const double* weights = layer.weights.data() + o * layer.input_size;
                        for (std::size_t i = 0; i < layer.input_size; ++i) {
                            sum += weights[i] * current[row][i];
                        }
                        next[row][o] = sum;
                    }
                }
                current = std::move(next);
                break;
            }
            case Layer::Kind::Relu: {
                for (auto& row : current) {
                    for (double& value : row) {
                        if (value < 0.0) {
                            value = 0.0;
                        }
                    }
                }
                break;
            }
            case Layer::Kind::Sigmoid: {
                for (auto& row : current) {
                    for (double& value : row) {
                        value = sigmoid(value);
                    }
                }
                break;
            }
            case Layer::Kind::Tanh: {
                for (auto& row : current) {
                    for (double& value : row) {
                        value = std::tanh(value);
                    }
                }
                break;
            }
            case Layer::Kind::Softmax: {
                for (auto& row : current) {
                    row = softmax(row);
                }
                break;
            }
        }
    }
    return current;
}

Prediction InferenceEngine::make_prediction(const ModelData& model,
                                            const std::vector<double>& input,
                                            const std::vector<double>& output,
                                            double threshold) {
    Prediction prediction;
    prediction.model_name = model.metadata.name;
    prediction.model_version = model.metadata.version;
    const bool last_softmax = !model.layers.empty() &&
                              model.layers.back().kind == Layer::Kind::Softmax;
    const bool last_sigmoid = !model.layers.empty() &&
                              model.layers.back().kind == Layer::Kind::Sigmoid;

    switch (model.metadata.type) {
        case ModelType::Classification: {
            if (output.empty()) {
                throw InferenceError("model produced empty output");
            }
            if (output.size() == 1) {
                const double probability = clamp01(last_sigmoid ? output[0] : sigmoid(output[0]));
                prediction.scores = {1.0 - probability, probability};
                prediction.confidence = std::max(probability, 1.0 - probability);
                prediction.label = probability >= threshold
                                       ? (model.labels.size() >= 2 ? model.labels[1] : "positive")
                                       : (model.labels.size() >= 2 ? model.labels[0] : "negative");
                prediction.value = probability;
            } else {
                std::vector<double> probabilities = last_softmax ? output : softmax(output);
                double best = -1.0;
                std::size_t best_index = 0;
                double sum = 0.0;
                for (std::size_t i = 0; i < probabilities.size(); ++i) {
                    probabilities[i] = std::max(0.0, probabilities[i]);
                    sum += probabilities[i];
                    if (probabilities[i] > best) {
                        best = probabilities[i];
                        best_index = i;
                    }
                }
                if (sum > 0.0) {
                    for (double& value : probabilities) {
                        value /= sum;
                    }
                    best /= sum;
                }
                prediction.scores = probabilities;
                prediction.label = best_index < model.labels.size()
                                       ? model.labels[best_index]
                                       : "class_" + std::to_string(best_index);
                prediction.confidence = clamp01(best);
                prediction.value = static_cast<double>(best_index);
            }
            break;
        }
        case ModelType::Regression: {
            if (output.empty()) {
                throw InferenceError("model produced empty output");
            }
            prediction.value = output[0];
            prediction.label = format_number(output[0]);
            prediction.confidence = 1.0;
            prediction.scores = output;
            break;
        }
        case ModelType::AnomalyDetection: {
            if (output.empty()) {
                throw InferenceError("model produced empty output");
            }
            double score = output[0];
            if (!last_sigmoid || score < 0.0 || score > 1.0) {
                score = sigmoid(score);
            }
            score = clamp01(score);
            prediction.anomaly_score = score;
            prediction.value = score;
            prediction.is_anomaly = score > threshold;
            prediction.label = prediction.is_anomaly ? "anomaly" : "normal";
            prediction.confidence = prediction.is_anomaly ? score : 1.0 - score;
            prediction.scores = {score};
            break;
        }
        case ModelType::Autoencoder: {
            if (output.size() != input.size()) {
                throw InferenceError("output shape mismatch: expected [1, " +
                                     std::to_string(input.size()) + "], got [1, " +
                                     std::to_string(output.size()) + "]");
            }
            double mse = 0.0;
            for (std::size_t i = 0; i < input.size(); ++i) {
                const double diff = input[i] - output[i];
                mse += diff * diff;
            }
            mse /= static_cast<double>(input.size());
            const double score = clamp01(1.0 - std::exp(-mse));
            prediction.anomaly_score = score;
            prediction.value = mse;
            prediction.is_anomaly = score > threshold;
            prediction.label = prediction.is_anomaly ? "anomaly" : "normal";
            prediction.confidence = prediction.is_anomaly ? score : 1.0 - score;
            prediction.scores = {score};
            break;
        }
    }
    if (!std::isfinite(prediction.confidence)) {
        prediction.confidence = 0.0;
    }
    prediction.confidence = clamp01(prediction.confidence);
    prediction.anomaly_score = clamp01(prediction.anomaly_score);
    return prediction;
}

std::string InferenceEngine::make_cache_key(const std::string& key, const Features& features) {
    std::uint64_t hash = 1469598103934665603ull;
    for (unsigned char ch : key) {
        hash ^= static_cast<std::uint64_t>(ch);
        hash *= 1099511628211ull;
    }
    for (const auto& [name, value] : features.flattened()) {
        for (unsigned char ch : name) {
            hash ^= static_cast<std::uint64_t>(ch);
            hash *= 1099511628211ull;
        }
        std::uint64_t bits = 0;
        const double safe = std::isfinite(value) ? value : 0.0;
        std::memcpy(&bits, &safe, sizeof(bits));
        hash ^= bits;
        hash *= 1099511628211ull;
    }
    std::ostringstream out;
    out << key << ':' << std::hex << std::setw(16) << std::setfill('0') << hash;
    return out.str();
}

void InferenceEngine::record_latency_locked(const std::string& key, double latency_us, bool batch,
                                            bool cache_hit, bool error) const {
    MetricsState& state = metrics_[key];
    PerformanceMetrics& metrics = state.metrics;
    metrics.model = key;
    metrics.last_updated = std::chrono::system_clock::now();
    if (error) {
        ++metrics.errors;
        return;
    }
    ++metrics.predictions;
    if (batch) {
        ++metrics.batch_predictions;
    }
    if (cache_hit) {
        ++metrics.cache_hits;
    }
    const double safe_latency = std::max(0.0, latency_us);
    metrics.total_latency_us += safe_latency;
    metrics.avg_latency_us = metrics.total_latency_us / static_cast<double>(metrics.predictions);
    if (metrics.predictions == 1) {
        metrics.min_latency_us = safe_latency;
        metrics.max_latency_us = safe_latency;
    } else {
        metrics.min_latency_us = std::min(metrics.min_latency_us, safe_latency);
        metrics.max_latency_us = std::max(metrics.max_latency_us, safe_latency);
    }
    state.latencies.push_back(safe_latency);
    while (state.latencies.size() > 4096) {
        state.latencies.pop_front();
    }
    if (!cache_hit) {
        if (state.baseline_avg_us <= 0.0) {
            state.baseline_avg_us = safe_latency;
        } else if (!state.alerted &&
                   metrics.predictions >= options_.latency_alert_min_samples &&
                   metrics.avg_latency_us >
                       state.baseline_avg_us * options_.latency_alert_multiplier) {
            state.alerted = true;
            metrics.latency_alert = true;
            log(core::LogLevel::Warn, "inference latency degraded",
                Logger::make_context({{"model", key},
                                      {"avg_latency_us", format_number(metrics.avg_latency_us)},
                                      {"baseline_us", format_number(state.baseline_avg_us)}}));
        }
    }
}

Prediction InferenceEngine::predict(const Features& features) const {
    const auto started = std::chrono::steady_clock::now();
    std::shared_ptr<ModelData> model;
    std::shared_ptr<Normalizer> normalizer;
    Options options;
    std::string key;
    std::string cache_key;
    bool use_cache = false;
    bool cache_hit = false;
    Prediction cached;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto found = models_.find(active_key_);
        if (found == models_.end()) {
            throw InferenceError("no model loaded");
        }
        model = found->second;
        normalizer = normalizer_;
        options = options_;
        key = active_key_;
        use_cache = options.enable_caching && options.cache_capacity > 0;
        if (use_cache) {
            cache_key = make_cache_key(key, features);
            const auto index = cache_index_.find(cache_key);
            if (index != cache_index_.end()) {
                auto entry = index->second;
                if (entry->expires_at > std::chrono::steady_clock::now()) {
                    cache_.splice(cache_.begin(), cache_, entry);
                    cached = entry->prediction;
                    cached.cached = true;
                    cache_hit = true;
                } else {
                    cache_index_.erase(index);
                    cache_.erase(entry);
                }
            }
            if (cache_hit) {
                const double lookup_us = elapsed_us(started);
                cached.execution_time_us = static_cast<std::int64_t>(std::llround(lookup_us));
                record_latency_locked(key, lookup_us, false, true, false);
            }
        }
    }
    if (cache_hit) {
        if (logger_ != nullptr) {
            logger_->audit(options.audit_action, cached.model_name + "@" + cached.model_version,
                           cached.json());
        }
        return cached;
    }
    try {
        const std::vector<double> input = prepare_input(*model, normalizer.get(), features);
        const auto outputs = run_layers(*model, {input});
        if (outputs.empty()) {
            throw InferenceError("model produced no output");
        }
        const auto finished = std::chrono::steady_clock::now();
        const double latency_us =
            std::chrono::duration<double, std::micro>(finished - started).count();
        double threshold = model->threshold;
        if (!model->threshold_explicit) {
            threshold = (model->metadata.type == ModelType::AnomalyDetection ||
                         model->metadata.type == ModelType::Autoencoder)
                            ? options.anomaly_threshold
                            : options.classification_threshold;
        }
        Prediction prediction = make_prediction(*model, input, outputs.front(), threshold);
        prediction.execution_time_us = static_cast<std::int64_t>(std::llround(latency_us));
        {
            std::lock_guard<std::mutex> lock(mutex_);
            record_latency_locked(key, latency_us, false, false, false);
            if (use_cache && options_.enable_caching && options_.cache_capacity > 0) {
                cache_index_.erase(cache_key);
                cache_.push_front({cache_key, prediction, std::chrono::steady_clock::now() +
                                                                   options_.cache_ttl});
                cache_index_[cache_key] = cache_.begin();
                while (cache_.size() > options_.cache_capacity) {
                    cache_index_.erase(cache_.back().key);
                    cache_.pop_back();
                }
            }
        }
        if (latency_us / 1000.0 > options.slow_inference_ms) {
            log(core::LogLevel::Warn, "slow inference",
                Logger::make_context({{"model", key},
                                      {"latency_ms", format_number(latency_us / 1000.0)}}));
        }
        if (logger_ != nullptr) {
            logger_->audit(options.audit_action, prediction.model_name + "@" + prediction.model_version,
                           prediction.json());
        }
        return prediction;
    } catch (const std::exception& error) {
        const double latency_us = elapsed_us(started);
        {
            std::lock_guard<std::mutex> lock(mutex_);
            record_latency_locked(key, latency_us, false, false, true);
        }
        log(core::LogLevel::Error, "prediction failed: " + std::string(error.what()),
            Logger::make_context({{"model", key}}));
        throw;
    }
}

std::vector<Prediction> InferenceEngine::predict_batch(const std::vector<Features>& batch) const {
    std::vector<Prediction> results;
    if (batch.empty()) {
        return results;
    }
    const auto started = std::chrono::steady_clock::now();
    results.resize(batch.size());
    std::shared_ptr<ModelData> model;
    std::shared_ptr<Normalizer> normalizer;
    Options options;
    std::string key;
    bool use_cache = false;
    std::vector<std::size_t> misses;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto found = models_.find(active_key_);
        if (found == models_.end()) {
            throw InferenceError("no model loaded");
        }
        model = found->second;
        normalizer = normalizer_;
        options = options_;
        key = active_key_;
        use_cache = options.enable_caching && options.cache_capacity > 0;
        for (std::size_t i = 0; i < batch.size(); ++i) {
            if (!use_cache) {
                misses.push_back(i);
                continue;
            }
            const auto lookup_start = std::chrono::steady_clock::now();
            const std::string cache_key = make_cache_key(key, batch[i]);
            const auto index = cache_index_.find(cache_key);
            bool hit = false;
            if (index != cache_index_.end()) {
                auto entry = index->second;
                if (entry->expires_at > std::chrono::steady_clock::now()) {
                    cache_.splice(cache_.begin(), cache_, entry);
                    results[i] = entry->prediction;
                    results[i].cached = true;
                    hit = true;
                } else {
                    cache_index_.erase(index);
                    cache_.erase(entry);
                }
            }
            if (hit) {
                const double lookup_us = elapsed_us(lookup_start);
                results[i].execution_time_us = static_cast<std::int64_t>(std::llround(lookup_us));
                record_latency_locked(key, lookup_us, true, true, false);
            } else {
                misses.push_back(i);
            }
        }
    }
    if (misses.empty()) {
        if (logger_ != nullptr) {
            for (const auto& prediction : results) {
                logger_->audit(options.audit_action, prediction.model_name + "@" + prediction.model_version,
                               prediction.json());
            }
        }
        return results;
    }
    const std::size_t miss_count = misses.size();
    try {
        std::vector<std::vector<double>> matrix;
        matrix.reserve(miss_count);
        for (const std::size_t index : misses) {
            matrix.push_back(prepare_input(*model, normalizer.get(), batch[index]));
        }
        const auto outputs = run_layers(*model, matrix);
        if (outputs.size() != miss_count) {
            throw InferenceError("output shape mismatch: expected [" + std::to_string(miss_count) +
                                 ", " + std::to_string(model->output_size) + "], got [" +
                                 std::to_string(outputs.size()) + ", ?]");
        }
        const double batch_us =
            std::chrono::duration<double, std::micro>(std::chrono::steady_clock::now() - started).count();
        const double per_item_us = batch_us / static_cast<double>(miss_count);
        double threshold = model->threshold;
        if (!model->threshold_explicit) {
            threshold = (model->metadata.type == ModelType::AnomalyDetection ||
                         model->metadata.type == ModelType::Autoencoder)
                            ? options.anomaly_threshold
                            : options.classification_threshold;
        }
        {
            std::lock_guard<std::mutex> lock(mutex_);
            for (std::size_t j = 0; j < miss_count; ++j) {
                const std::size_t index = misses[j];
                Prediction prediction =
                    make_prediction(*model, matrix[j], outputs[j], threshold);
                prediction.execution_time_us = static_cast<std::int64_t>(std::llround(per_item_us));
                results[index] = prediction;
                record_latency_locked(key, per_item_us, true, false, false);
                if (use_cache && options_.enable_caching && options_.cache_capacity > 0) {
                    const std::string cache_key = make_cache_key(key, batch[index]);
                    cache_index_.erase(cache_key);
                    cache_.push_front({cache_key, prediction,
                                       std::chrono::steady_clock::now() + options_.cache_ttl});
                    cache_index_[cache_key] = cache_.begin();
                    while (cache_.size() > options_.cache_capacity) {
                        cache_index_.erase(cache_.back().key);
                        cache_.pop_back();
                    }
                }
            }
        }
        if (batch_us / 1000.0 > options.slow_inference_ms) {
            log(core::LogLevel::Warn, "slow batch inference",
                Logger::make_context({{"model", key},
                                      {"latency_ms", format_number(batch_us / 1000.0)},
                                      {"batch_size", std::to_string(miss_count)}}));
        }
        if (logger_ != nullptr) {
            for (const std::size_t index : misses) {
                const Prediction& prediction = results[index];
                logger_->audit(options.audit_action, prediction.model_name + "@" + prediction.model_version,
                               prediction.json());
            }
        }
        return results;
    } catch (const std::exception& error) {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            for (std::size_t i = 0; i < miss_count; ++i) {
                record_latency_locked(key, 0.0, true, false, true);
            }
        }
        log(core::LogLevel::Error, "batch prediction failed: " + std::string(error.what()),
            Logger::make_context({{"model", key}, {"batch_size", std::to_string(miss_count)}}));
        throw;
    }
}

PerformanceMetrics InferenceEngine::get_metrics(const std::string& name,
                                                const std::string& version) const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::string key;
    if (name.empty()) {
        key = active_key_;
    } else {
        key = name + "@" + (version.empty() ? "0" : version);
    }
    const auto found = metrics_.find(key);
    if (found == metrics_.end()) {
        PerformanceMetrics empty;
        empty.model = key;
        return empty;
    }
    PerformanceMetrics metrics = found->second.metrics;
    std::vector<double> samples(found->second.latencies.begin(), found->second.latencies.end());
    if (!samples.empty()) {
        std::sort(samples.begin(), samples.end());
        auto percentile = [&samples](double fraction) {
            const double position = fraction * static_cast<double>(samples.size() - 1);
            const std::size_t low = static_cast<std::size_t>(std::floor(position));
            const std::size_t high = static_cast<std::size_t>(std::ceil(position));
            const double weight = position - static_cast<double>(low);
            return samples[low] * (1.0 - weight) + samples[high] * weight;
        };
        metrics.p50_latency_us = percentile(0.50);
        metrics.p95_latency_us = percentile(0.95);
        metrics.p99_latency_us = percentile(0.99);
    }
    return metrics;
}

std::string InferenceEngine::metrics_prometheus() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::ostringstream out;
    for (const auto& [key, state] : metrics_) {
        const PerformanceMetrics& metrics = state.metrics;
        out << "# model=\"" << json_escape(key) << "\"\n";
        out << "jarvis_ml_predictions_total{model=\"" << json_escape(key) << "\"} "
            << metrics.predictions << "\n";
        out << "jarvis_ml_batch_predictions_total{model=\"" << json_escape(key) << "\"} "
            << metrics.batch_predictions << "\n";
        out << "jarvis_ml_cache_hits_total{model=\"" << json_escape(key) << "\"} "
            << metrics.cache_hits << "\n";
        out << "jarvis_ml_errors_total{model=\"" << json_escape(key) << "\"} " << metrics.errors
            << "\n";
        out << "jarvis_ml_latency_avg_us{model=\"" << json_escape(key) << "\"} "
            << format_number(metrics.avg_latency_us) << "\n";
    }
    return out.str();
}

std::string InferenceEngine::metrics_json() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::ostringstream out;
    out << '{';
    bool first = true;
    for (const auto& [key, state] : metrics_) {
        if (!first) {
            out << ',';
        }
        first = false;
        PerformanceMetrics metrics = state.metrics;
        std::vector<double> samples(state.latencies.begin(), state.latencies.end());
        if (!samples.empty()) {
            std::sort(samples.begin(), samples.end());
            auto percentile = [&samples](double fraction) {
                const double position = fraction * static_cast<double>(samples.size() - 1);
                const std::size_t low = static_cast<std::size_t>(std::floor(position));
                const std::size_t high = static_cast<std::size_t>(std::ceil(position));
                const double weight = position - static_cast<double>(low);
                return samples[low] * (1.0 - weight) + samples[high] * weight;
            };
            metrics.p50_latency_us = percentile(0.50);
            metrics.p95_latency_us = percentile(0.95);
            metrics.p99_latency_us = percentile(0.99);
        }
        out << '"' << json_escape(key) << "\":" << metrics.json();
    }
    out << '}';
    return out.str();
}

void InferenceEngine::reset_metrics() {
    std::lock_guard<std::mutex> lock(mutex_);
    metrics_.clear();
}

void InferenceEngine::clear_cache() {
    std::lock_guard<std::mutex> lock(mutex_);
    cache_.clear();
    cache_index_.clear();
}

std::size_t InferenceEngine::cache_size() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return cache_.size();
}

} // namespace jarvis::ml
