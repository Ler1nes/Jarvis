#include "normalizer.h"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <fstream>
#include <iomanip>
#include <limits>
#include <sstream>
#include <utility>

namespace jarvis::features {

namespace {

double percentile(const std::vector<double>& sorted, double fraction) {
    if (sorted.empty()) {
        return 0.0;
    }
    if (sorted.size() == 1) {
        return sorted.front();
    }
    const double position = fraction * static_cast<double>(sorted.size() - 1);
    const std::size_t low = static_cast<std::size_t>(std::floor(position));
    const std::size_t high = static_cast<std::size_t>(std::ceil(position));
    const double weight = position - static_cast<double>(low);
    return sorted[low] * (1.0 - weight) + sorted[high] * weight;
}

FeatureStats compute_stats(std::vector<double> values) {
    FeatureStats stats;
    if (values.empty()) {
        return stats;
    }
    std::sort(values.begin(), values.end());
    stats.count = static_cast<std::uint64_t>(values.size());
    stats.min = values.front();
    stats.max = values.back();
    double sum = 0.0;
    for (const double value : values) {
        sum += value;
    }
    stats.mean = sum / static_cast<double>(values.size());
    double variance = 0.0;
    for (const double value : values) {
        const double diff = value - stats.mean;
        variance += diff * diff;
    }
    stats.stddev = std::sqrt(variance / static_cast<double>(values.size()));
    stats.median = percentile(values, 0.5);
    stats.q1 = percentile(values, 0.25);
    stats.q3 = percentile(values, 0.75);
    stats.iqr = stats.q3 - stats.q1;
    return stats;
}

} // namespace

const char* to_string(NormalizationMethod method) {
    switch (method) {
        case NormalizationMethod::None: return "none";
        case NormalizationMethod::MinMax: return "minmax";
        case NormalizationMethod::ZScore: return "zscore";
        case NormalizationMethod::Robust: return "robust";
        case NormalizationMethod::Log: return "log";
    }
    return "minmax";
}

std::optional<NormalizationMethod> parse_normalization_method(const std::string& text) {
    std::string value = text;
    std::transform(value.begin(), value.end(), value.begin(), [](unsigned char ch) {
        return static_cast<char>(std::tolower(ch));
    });
    if (value == "none" || value == "identity" || value == "raw") return NormalizationMethod::None;
    if (value == "minmax" || value == "min-max" || value == "min_max" || value == "minmaxscaling") {
        return NormalizationMethod::MinMax;
    }
    if (value == "zscore" || value == "z-score" || value == "z_score" || value == "standard") {
        return NormalizationMethod::ZScore;
    }
    if (value == "robust" || value == "robustscaling" || value == "iqr") {
        return NormalizationMethod::Robust;
    }
    if (value == "log" || value == "log1p" || value == "logarithmic") {
        return NormalizationMethod::Log;
    }
    return std::nullopt;
}

Normalizer::Normalizer() = default;

Normalizer::Normalizer(NormalizationMethod default_method) : default_method_(default_method) {}

void Normalizer::set_default_method(NormalizationMethod method) {
    default_method_ = method;
}

NormalizationMethod Normalizer::default_method() const {
    return default_method_;
}

void Normalizer::set_method(const std::string& feature, NormalizationMethod method) {
    methods_[feature] = method;
}

void Normalizer::clear_method(const std::string& feature) {
    methods_.erase(feature);
}

NormalizationMethod Normalizer::method(const std::string& feature) const {
    const auto found = methods_.find(feature);
    return found == methods_.end() ? default_method_ : found->second;
}

void Normalizer::fit(const std::vector<Features>& dataset) {
    std::map<std::string, std::vector<double>> values;
    for (const auto& features : dataset) {
        for (const auto& [name, value] : features.flattened()) {
            values[name].push_back(value);
        }
    }
    stats_.clear();
    for (auto& [name, samples] : values) {
        stats_[name] = compute_stats(std::move(samples));
    }
}

void Normalizer::fit(const std::vector<std::map<std::string, double>>& dataset) {
    std::map<std::string, std::vector<double>> values;
    for (const auto& features : dataset) {
        for (const auto& [name, value] : features) {
            values[name].push_back(value);
        }
    }
    stats_.clear();
    for (auto& [name, samples] : values) {
        stats_[name] = compute_stats(std::move(samples));
    }
}

double Normalizer::normalize_value(const std::string& feature, double value) const {
    if (!std::isfinite(value)) {
        return 0.0;
    }
    const NormalizationMethod selected = method(feature);
    if (selected == NormalizationMethod::None) {
        return value;
    }
    if (selected == NormalizationMethod::Log) {
        if (value > -1.0) {
            return std::log1p(value);
        }
        return 0.0;
    }
    const auto found = stats_.find(feature);
    if (found == stats_.end()) {
        return value;
    }
    const FeatureStats& stats = found->second;
    switch (selected) {
        case NormalizationMethod::MinMax: {
            const double range = stats.max - stats.min;
            if (range <= std::numeric_limits<double>::epsilon()) {
                return 0.0;
            }
            return (value - stats.min) / range;
        }
        case NormalizationMethod::ZScore: {
            if (stats.stddev <= std::numeric_limits<double>::epsilon()) {
                return 0.0;
            }
            return (value - stats.mean) / stats.stddev;
        }
        case NormalizationMethod::Robust: {
            if (stats.iqr <= std::numeric_limits<double>::epsilon()) {
                return 0.0;
            }
            return (value - stats.median) / stats.iqr;
        }
        case NormalizationMethod::Log:
        case NormalizationMethod::None:
            break;
    }
    return value;
}

Features Normalizer::normalize(const Features& features) const {
    Features result = features;
    auto apply = [this](const char* prefix, std::map<std::string, double>& section) {
        for (auto& [key, value] : section) {
            value = normalize_value(std::string(prefix) + "." + key, value);
        }
    };
    apply("network", result.network);
    apply("endpoint", result.endpoint);
    apply("user", result.user);
    apply("temporal", result.temporal);
    apply("log", result.log);
    return result;
}

std::map<std::string, double> Normalizer::normalize(
    const std::map<std::string, double>& features) const {
    std::map<std::string, double> result = features;
    for (auto& [name, value] : result) {
        value = normalize_value(name, value);
    }
    return result;
}

bool Normalizer::fitted() const {
    return !stats_.empty();
}

std::size_t Normalizer::feature_count() const {
    return stats_.size();
}

std::optional<FeatureStats> Normalizer::stats_for(const std::string& feature) const {
    const auto found = stats_.find(feature);
    if (found == stats_.end()) {
        return std::nullopt;
    }
    return found->second;
}

const std::map<std::string, FeatureStats>& Normalizer::stats() const {
    return stats_;
}

std::vector<std::string> Normalizer::features() const {
    std::vector<std::string> result;
    result.reserve(stats_.size());
    for (const auto& [name, stats] : stats_) {
        (void)stats;
        result.push_back(name);
    }
    return result;
}

bool Normalizer::save(const std::string& path) const {
    std::ofstream out(path, std::ios::trunc);
    if (!out) {
        return false;
    }
    out << "JARVIS_NORMALIZER 1\n";
    out << "default " << to_string(default_method_) << "\n";
    for (const auto& [name, method_value] : methods_) {
        out << "method " << name << ' ' << to_string(method_value) << "\n";
    }
    out << std::setprecision(17);
    for (const auto& [name, stats] : stats_) {
        out << "feature " << name << ' ' << stats.count << ' ' << stats.min << ' ' << stats.max << ' '
            << stats.mean << ' ' << stats.stddev << ' ' << stats.median << ' ' << stats.q1 << ' '
            << stats.q3 << ' ' << stats.iqr << "\n";
    }
    return static_cast<bool>(out);
}

bool Normalizer::load(const std::string& path) {
    std::ifstream in(path);
    if (!in) {
        return false;
    }
    std::string header;
    int version = 0;
    if (!(in >> header >> version) || header != "JARVIS_NORMALIZER" || version != 1) {
        return false;
    }
    Normalizer loaded;
    std::string line;
    std::getline(in, line);
    bool default_seen = false;
    while (std::getline(in, line)) {
        if (line.empty()) {
            continue;
        }
        std::istringstream stream(line);
        std::string tag;
        stream >> tag;
        if (tag == "default") {
            std::string name;
            if (!(stream >> name)) {
                return false;
            }
            const auto method_value = parse_normalization_method(name);
            if (!method_value) {
                return false;
            }
            loaded.default_method_ = *method_value;
            default_seen = true;
        } else if (tag == "method") {
            std::string name;
            std::string method_name;
            if (!(stream >> name >> method_name)) {
                return false;
            }
            const auto method_value = parse_normalization_method(method_name);
            if (!method_value) {
                return false;
            }
            loaded.methods_[name] = *method_value;
        } else if (tag == "feature") {
            std::string name;
            FeatureStats stats;
            if (!(stream >> name >> stats.count >> stats.min >> stats.max >> stats.mean >>
                  stats.stddev >> stats.median >> stats.q1 >> stats.q3 >> stats.iqr)) {
                return false;
            }
            loaded.stats_[name] = stats;
        } else {
            return false;
        }
    }
    if (!default_seen) {
        return false;
    }
    *this = std::move(loaded);
    return true;
}

void Normalizer::clear() {
    methods_.clear();
    stats_.clear();
}

} // namespace jarvis::features
