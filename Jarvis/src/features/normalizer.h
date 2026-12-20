#pragma once

#include "feature_extractor.h"

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace jarvis::features {

enum class NormalizationMethod {
    None,
    MinMax,
    ZScore,
    Robust,
    Log
};

const char* to_string(NormalizationMethod method);
std::optional<NormalizationMethod> parse_normalization_method(const std::string& text);

struct FeatureStats {
    std::uint64_t count = 0;
    double min = 0.0;
    double max = 0.0;
    double mean = 0.0;
    double stddev = 0.0;
    double median = 0.0;
    double q1 = 0.0;
    double q3 = 0.0;
    double iqr = 0.0;
};

class Normalizer {
public:
    Normalizer();
    explicit Normalizer(NormalizationMethod default_method);

    void set_default_method(NormalizationMethod method);
    NormalizationMethod default_method() const;

    void set_method(const std::string& feature, NormalizationMethod method);
    void clear_method(const std::string& feature);
    NormalizationMethod method(const std::string& feature) const;

    void fit(const std::vector<Features>& dataset);
    void fit(const std::vector<std::map<std::string, double>>& dataset);

    Features normalize(const Features& features) const;
    std::map<std::string, double> normalize(const std::map<std::string, double>& features) const;
    double normalize_value(const std::string& feature, double value) const;

    bool fitted() const;
    std::size_t feature_count() const;
    std::optional<FeatureStats> stats_for(const std::string& feature) const;
    const std::map<std::string, FeatureStats>& stats() const;
    std::vector<std::string> features() const;

    bool save(const std::string& path) const;
    bool load(const std::string& path);
    void clear();

private:
    NormalizationMethod default_method_ = NormalizationMethod::MinMax;
    std::map<std::string, NormalizationMethod> methods_;
    std::map<std::string, FeatureStats> stats_;
};

} // namespace jarvis::features
