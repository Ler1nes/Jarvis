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

enum class PhishingType {
    None,
    Url,
    Email,
    Webpage,
    Deepfake,
    SpearPhishing,
    CredentialHarvesting,
    BusinessEmailCompromise
};

const char* to_string(PhishingType type);
std::optional<PhishingType> parse_phishing_type(const std::string& text);

struct SuspiciousElement {
    std::string category;
    std::string description;
    double severity = 0.0;
    double score = 0.0;
    std::string evidence;
};

struct PhishingResult {
    bool is_phishing = false;
    PhishingType type = PhishingType::None;
    std::string phishing_type;
    double risk_score = 0.0;
    std::vector<SuspiciousElement> suspicious_elements;
    std::string brand_impersonated;
    std::string recommendation;
    double confidence = 0.0;
    std::map<std::string, double> category_scores;

    std::string json() const;
};

class PhishingDetector {
public:
    struct Options {
        std::string model_path;
        double risk_threshold = 0.5;
        double high_risk_threshold = 0.75;
        std::size_t max_url_length = 2048;
        std::size_t max_html_size = 2 * 1024 * 1024;
        std::vector<std::string> protected_brands = {
            "microsoft", "google", "apple", "amazon", "paypal", "facebook", "instagram",
            "netflix", "linkedin", "dropbox", "github", "gitlab", "outlook", "office365",
            "sberbank", "tinkoff", "gosuslugi", "yandex", "vk", "mail.ru", "alfabank",
            "binance", "coinbase", "steam", "dhl", "fedex", "bankofamerica", "chase",
            "wellsfargo", "citibank", "hsbc", "barclays", "revolut", "wise", "telegram",
            "whatsapp", "discord"};
        std::chrono::milliseconds timeout{2000};
    };

    PhishingDetector();
    explicit PhishingDetector(Logger* logger);
    PhishingDetector(Logger* logger, Options options);
    ~PhishingDetector();

    PhishingDetector(const PhishingDetector&) = delete;
    PhishingDetector& operator=(const PhishingDetector&) = delete;

    void set_logger(Logger* logger);
    void set_options(Options options);
    Options options() const;

    bool load_model(const std::string& path);
    void unload_model();
    bool model_loaded() const;

    PhishingResult analyze_url(const std::string& url) const;
    PhishingResult analyze_email(const std::string& email_content) const;
    PhishingResult analyze_webpage(const std::string& html_content,
                                   const std::string& url = {}) const;
    PhishingResult detect_deepfake(const std::vector<std::uint8_t>& media_data,
                                   const std::string& media_type = {}) const;
    PhishingResult detect_deepfake(const std::string& media_path) const;

    Features extract_url_features(const std::string& url) const;
    Features extract_email_features(const std::string& email_content) const;
    Features extract_webpage_features(const std::string& html_content) const;
    Features extract_deepfake_features(const std::vector<std::uint8_t>& media_data) const;

private:
    struct ModelHandle;

    static std::string normalize_text(const std::string& text);
    static std::string extract_host(const std::string& url);
    static std::string extract_registrable_domain(const std::string& host);
    static std::string best_brand_match(const std::string& text,
                                        const std::vector<std::string>& brands);
    PhishingResult finalize(PhishingResult result, const Features* features) const;

    Logger* logger_ = nullptr;
    Options options_;
    mutable std::mutex mutex_;
    std::shared_ptr<InferenceEngine> engine_;
    std::shared_ptr<Normalizer> normalizer_;
};

} // namespace jarvis::ml
