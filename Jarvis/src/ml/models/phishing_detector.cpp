#include "phishing_detector.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <set>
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

std::string lower_copy(std::string text) {
    std::transform(text.begin(), text.end(), text.begin(), [](unsigned char ch) {
        return static_cast<char>(std::tolower(ch));
    });
    return text;
}

std::string trim(const std::string& text) {
    const auto begin = text.find_first_not_of(" \t\r\n");
    if (begin == std::string::npos) {
        return {};
    }
    const auto end = text.find_last_not_of(" \t\r\n");
    return text.substr(begin, end - begin + 1);
}

bool contains_any(const std::string& text, const std::vector<std::string>& needles) {
    for (const auto& needle : needles) {
        if (text.find(needle) != std::string::npos) {
            return true;
        }
    }
    return false;
}

std::size_t count_occurrences(const std::string& text, const std::string& needle) {
    if (needle.empty()) {
        return 0;
    }
    std::size_t count = 0;
    std::size_t position = 0;
    while ((position = text.find(needle, position)) != std::string::npos) {
        ++count;
        position += needle.size();
    }
    return count;
}

bool is_cyrillic_utf8(const std::string& text) {
    for (std::size_t i = 0; i + 1 < text.size(); ++i) {
        const unsigned char first = static_cast<unsigned char>(text[i]);
        const unsigned char second = static_cast<unsigned char>(text[i + 1]);
        if (first == 0xD0 && second >= 0x80 && second <= 0xBF) {
            return true;
        }
        if (first == 0xD1 && second >= 0x80 && second <= 0x8F) {
            return true;
        }
    }
    return false;
}

bool is_valid_ipv4(const std::string& host) {
    int parts = 0;
    int value = 0;
    int digits = 0;
    for (std::size_t i = 0; i <= host.size(); ++i) {
        if (i == host.size() || host[i] == '.') {
            if (digits == 0 || value > 255) {
                return false;
            }
            ++parts;
            value = 0;
            digits = 0;
        } else if (std::isdigit(static_cast<unsigned char>(host[i]))) {
            value = value * 10 + (host[i] - '0');
            ++digits;
            if (digits > 3) {
                return false;
            }
        } else {
            return false;
        }
    }
    return parts == 4;
}

Features make_features(const std::string& source) {
    Features features;
    features.source = source;
    return features;
}

void add_element(PhishingResult& result, const std::string& category, const std::string& description,
                 double score, const std::string& evidence = {}) {
    if (score <= 0.0) {
        return;
    }
    SuspiciousElement element;
    element.category = category;
    element.description = description;
    element.score = clamp01(score);
    element.severity = element.score;
    element.evidence = evidence;
    result.suspicious_elements.push_back(std::move(element));
}

double category_score(const PhishingResult& result, const std::string& category) {
    double remaining = 1.0;
    for (const auto& element : result.suspicious_elements) {
        if (element.category == category) {
            remaining *= (1.0 - element.score);
        }
    }
    return clamp01(1.0 - remaining);
}

bool is_shortener(const std::string& host) {
    static const std::set<std::string> shorteners = {
        "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly", "cutt.ly",
        "rb.gy", "shorturl.at", "tiny.cc", "lnkd.in", "rebrand.ly", "bl.ink", "s.id",
        "clck.ru", "vk.cc", "u.to", "adf.ly", "bc.vc", "soo.gd", "x.co", "mcaf.ee",
        "qr.net", "v.gd", "shorte.st", "tr.im", "trib.al", "dlvr.it", "ift.tt"};
    const std::size_t dot = host.find('.');
    const std::string base = dot == std::string::npos ? host : host.substr(0, dot);
    (void)base;
    return shorteners.count(host) > 0 || host.find("bit.ly") != std::string::npos;
}

bool is_suspicious_tld(const std::string& host) {
    static const std::set<std::string> tlds = {
        "tk", "ml", "ga", "cf", "gq", "xyz", "top", "club", "work", "click", "link",
        "loan", "win", "bid", "date", "men", "review", "download", "racing", "stream",
        "trade", "party", "science", "accountant", "faith", "cricket", "gdn", "icu",
        "buzz", "monster", "quest", "rest", "cam", "surf", "bar", "uno", "pics", "zip",
        "mov", "country", "kim", "tokyo", "mom", "lol", "best", "life", "world", "today"};
    const std::size_t dot = host.rfind('.');
    if (dot == std::string::npos) {
        return false;
    }
    return tlds.count(host.substr(dot + 1)) > 0;
}

const std::vector<std::string>& url_keywords() {
    static const std::vector<std::string> keywords = {
        "login", "signin", "sign-in", "verify", "verification", "account", "update",
        "secure", "security", "confirm", "password", "passwd", "wallet", "banking",
        "paypal", "invoice", "billing", "payment", "webscr", "cmd", "recover",
        "unlock", "suspend", "restore", "authenticate", "authorize", "session",
        "token", "credential", "free", "prize", "bonus", "gift", "winner", "claim"};
    return keywords;
}

const std::vector<std::string>& urgent_keywords() {
    static const std::vector<std::string> keywords = {
        "urgent", "immediately", "asap", "expires", "expire", "within 24 hours", "within 48 hours",
        "final notice", "last chance", "act now", "time sensitive", "limited time", "deadline",
        "СЃСЂРѕС‡РЅРѕ", "РЅРµРјРµРґР»РµРЅРЅРѕ", "РІ С‚РµС‡РµРЅРёРµ 24", "РІ С‚РµС‡РµРЅРёРµ 48", "РїРѕСЃР»РµРґРЅРµРµ РїСЂРµРґСѓРїСЂРµР¶РґРµРЅРёРµ",
        "РѕРіСЂР°РЅРёС‡РµРЅРЅРѕРµ РІСЂРµРјСЏ", "РЅРµ РѕС‚РєР»Р°РґС‹РІР°Р№С‚Рµ"};
    return keywords;
}

const std::vector<std::string>& threat_keywords() {
    static const std::vector<std::string> keywords = {
        "suspended", "suspended account", "will be blocked", "blocked", "terminated", "closed",
        "deactivated", "unauthorized login", "unauthorized access", "suspicious activity",
        "security alert", "virus", "malware", "legal action", "fine", "penalty", "locked",
        "Р·Р°Р±Р»РѕРєРёСЂРѕРІР°РЅ", "РїСЂРёРѕСЃС‚Р°РЅРѕРІР»РµРЅ", "РѕС‚РєР»СЋС‡РµРЅ", "РЅРµСЃР°РЅРєС†РёРѕРЅРёСЂРѕРІР°РЅ", "РїРѕРґРѕР·СЂРёС‚РµР»СЊРЅР°СЏ Р°РєС‚РёРІРЅРѕСЃС‚СЊ",
        "РІРёСЂСѓСЃ", "С€С‚СЂР°С„", "СѓРґР°Р»РµРЅ", "Р·Р°РєСЂС‹С‚"};
    return keywords;
}

const std::vector<std::string>& credential_keywords() {
    static const std::vector<std::string> keywords = {
        "password", "username", "login", "credentials", "verify your account", "confirm your identity",
        "update your payment", "bank card", "card number", "cvv", "pin code", "ssn", "social security",
        "re-enter", "re-enter your", "sign in to confirm", "account verification", "2fa", "otp",
        "РїР°СЂРѕР»СЊ", "Р»РѕРіРёРЅ", "СѓС‡РµС‚РЅС‹Рµ РґР°РЅРЅС‹Рµ", "РїРѕРґС‚РІРµСЂРґРёС‚Рµ", "РєР°СЂС‚Р°", "cvv", "РїРёРЅ-РєРѕРґ",
        "РІРѕР№РґРёС‚Рµ", "РєРѕРґ РїРѕРґС‚РІРµСЂР¶РґРµРЅРёСЏ", "РїР°СЃРїРѕСЂС‚", "СЃРЅРёР»СЃ"};
    return keywords;
}

const std::vector<std::string>& payment_keywords() {
    static const std::vector<std::string> keywords = {
        "wire transfer", "bank transfer", "payment details", "change of bank", "new account number",
        "swift", "iban", "routing number", "gift card", "invoice attached", "remittance",
        "РїРµСЂРµРІРѕРґ", "СЂРµРєРІРёР·РёС‚С‹", "РѕРїР»Р°С‚Р° СЃС‡РµС‚Р°", "РёР·РјРµРЅРёР»РёСЃСЊ СЂРµРєРІРёР·РёС‚С‹", "РїРѕРґР°СЂРѕС‡РЅР°СЏ РєР°СЂС‚Р°"};
    return keywords;
}

const std::vector<std::string>& dangerous_extensions() {
    static const std::vector<std::string> extensions = {
        ".exe", ".scr", ".js", ".jse", ".vbs", ".vbe", ".bat", ".cmd", ".com", ".pif",
        ".hta", ".lnk", ".iso", ".img", ".vhd", ".vhdx", ".docm", ".xlsm", ".pptm",
        ".jar", ".ps1", ".wsf", ".reg", ".dll", ".msi", ".cpl", ".scf", ".chm"};
    return extensions;
}

std::string extension_of(const std::string& name) {
    const std::size_t dot = name.rfind('.');
    if (dot == std::string::npos) {
        return {};
    }
    return lower_copy(name.substr(dot));
}

std::string filename_from_header(const std::string& header) {
    const std::string lower = lower_copy(header);
    for (const char* key : {"filename=", "name="}) {
        const std::size_t position = lower.find(key);
        if (position == std::string::npos) {
            continue;
        }
        std::size_t start = position + std::strlen(key);
        if (start >= header.size()) {
            continue;
        }
        if (header[start] == '"') {
            ++start;
            const std::size_t end = header.find('"', start);
            return end == std::string::npos ? header.substr(start) : header.substr(start, end - start);
        }
        std::size_t end = header.find_first_of(";\r\n ", start);
        if (end == std::string::npos) {
            end = header.size();
        }
        return header.substr(start, end - start);
    }
    return {};
}

double byte_entropy(const std::vector<std::uint8_t>& data, std::size_t begin, std::size_t end) {
    if (end <= begin || end > data.size()) {
        return 0.0;
    }
    std::array<double, 256> counts{};
    const std::size_t size = end - begin;
    for (std::size_t i = begin; i < end; ++i) {
        counts[data[i]] += 1.0;
    }
    double entropy = 0.0;
    for (const double count : counts) {
        if (count > 0.0) {
            const double probability = count / static_cast<double>(size);
            entropy -= probability * std::log2(probability);
        }
    }
    return entropy;
}

std::string detect_container(const std::vector<std::uint8_t>& data) {
    auto starts = [&data](std::initializer_list<unsigned char> signature, std::size_t offset = 0) {
        if (data.size() < offset + signature.size()) {
            return false;
        }
        std::size_t i = 0;
        for (const unsigned char value : signature) {
            if (data[offset + i] != value) {
                return false;
            }
            ++i;
        }
        return true;
    };
    if (starts({'R', 'I', 'F', 'F'}) && data.size() >= 12) {
        if (data[8] == 'W' && data[9] == 'A' && data[10] == 'V' && data[11] == 'E') {
            return "wav";
        }
        if (data[8] == 'A' && data[9] == 'V' && data[10] == 'I') {
            return "avi";
        }
        return "riff";
    }
    if (data.size() >= 12 && data[4] == 'f' && data[5] == 't' && data[6] == 'y' && data[7] == 'p') {
        return "mp4";
    }
    if (starts({0x1A, 0x45, 0xDF, 0xA3})) {
        return "matroska";
    }
    if (starts({'O', 'g', 'g', 'S'})) {
        return "ogg";
    }
    if (starts({'I', 'D', '3'})) {
        return "mp3";
    }
    if (starts({0xFF, 0xFB}) || starts({0xFF, 0xF3}) || starts({0xFF, 0xF2})) {
        return "mp3";
    }
    if (starts({0x89, 'P', 'N', 'G'})) {
        return "png";
    }
    if (starts({0xFF, 0xD8, 0xFF})) {
        return "jpeg";
    }
    if (starts({'G', 'I', 'F', '8'})) {
        return "gif";
    }
    if (starts({'F', 'L', 'V', 0x01})) {
        return "flv";
    }
    return "unknown";
}

std::uint16_t read_u16(const std::vector<std::uint8_t>& data, std::size_t offset) {
    if (offset + 2 > data.size()) {
        return 0;
    }
    return static_cast<std::uint16_t>(data[offset] | (data[offset + 1] << 8));
}

std::uint32_t read_u32(const std::vector<std::uint8_t>& data, std::size_t offset) {
    if (offset + 4 > data.size()) {
        return 0;
    }
    return static_cast<std::uint32_t>(data[offset]) |
           (static_cast<std::uint32_t>(data[offset + 1]) << 8) |
           (static_cast<std::uint32_t>(data[offset + 2]) << 16) |
           (static_cast<std::uint32_t>(data[offset + 3]) << 24);
}

std::vector<std::string> extract_urls(const std::string& text) {
    std::vector<std::string> urls;
    const std::string lower = lower_copy(text);
    std::size_t position = 0;
    while (position < lower.size()) {
        std::size_t start = std::string::npos;
        for (const char* scheme : {"http://", "https://", "www."}) {
            const std::size_t found = lower.find(scheme, position);
            if (found != std::string::npos && (start == std::string::npos || found < start)) {
                start = found;
            }
        }
        if (start == std::string::npos) {
            break;
        }
        std::size_t end = start;
        while (end < text.size()) {
            const unsigned char ch = static_cast<unsigned char>(text[end]);
            if (std::isspace(ch) || ch == '"' || ch == '\'' || ch == '<' || ch == '>' ||
                ch == ')' || ch == ']' || ch == ',' || ch == ';') {
                break;
            }
            ++end;
        }
        std::string url = text.substr(start, end - start);
        while (!url.empty() && (url.back() == '.' || url.back() == ')' || url.back() == ',')) {
            url.pop_back();
        }
        if (!url.empty()) {
            urls.push_back(url);
        }
        position = end;
    }
    std::sort(urls.begin(), urls.end());
    urls.erase(std::unique(urls.begin(), urls.end()), urls.end());
    return urls;
}

std::string strip_tags(const std::string& html) {
    std::string result;
    result.reserve(html.size());
    bool in_tag = false;
    for (const char ch : html) {
        if (ch == '<') {
            in_tag = true;
            result.push_back(' ');
        } else if (ch == '>') {
            in_tag = false;
        } else if (!in_tag) {
            result.push_back(ch);
        }
    }
    return result;
}

std::string attr_value(const std::string& tag, const std::string& attribute) {
    const std::string lower = lower_copy(tag);
    std::size_t position = 0;
    while ((position = lower.find(attribute, position)) != std::string::npos) {
        const std::size_t end_name = position + attribute.size();
        if (end_name < lower.size() && lower[end_name] == '=') {
            std::size_t start = lower.find_first_not_of(" \t", end_name + 1);
            if (start == std::string::npos) {
                return {};
            }
            if (tag[start] == '"' || tag[start] == '\'') {
                const char quote = tag[start];
                ++start;
                const std::size_t end = tag.find(quote, start);
                return end == std::string::npos ? tag.substr(start) : tag.substr(start, end - start);
            }
            std::size_t end = tag.find_first_of(" \t>\r\n/", start);
            if (end == std::string::npos) {
                end = tag.size();
            }
            return tag.substr(start, end - start);
        }
        position = end_name;
    }
    return {};
}

std::vector<std::string> extract_tags(const std::string& html, const std::string& name) {
    std::vector<std::string> tags;
    const std::string lower = lower_copy(html);
    const std::string opening = "<" + name;
    std::size_t position = 0;
    while ((position = lower.find(opening, position)) != std::string::npos) {
        const std::size_t after = position + opening.size();
        if (after >= lower.size() ||
            (!std::isspace(static_cast<unsigned char>(lower[after])) && lower[after] != '>' &&
             lower[after] != '/')) {
            position = after;
            continue;
        }
        const std::size_t end = lower.find('>', after);
        if (end == std::string::npos) {
            break;
        }
        tags.push_back(html.substr(position, end - position + 1));
        position = end + 1;
    }
    return tags;
}

} // namespace

struct PhishingDetector::ModelHandle {
    std::shared_ptr<InferenceEngine> engine;
    Normalizer normalizer;
};

const char* to_string(PhishingType type) {
    switch (type) {
        case PhishingType::None: return "none";
        case PhishingType::Url: return "url";
        case PhishingType::Email: return "email";
        case PhishingType::Webpage: return "webpage";
        case PhishingType::Deepfake: return "deepfake";
        case PhishingType::SpearPhishing: return "spear_phishing";
        case PhishingType::CredentialHarvesting: return "credential_harvesting";
        case PhishingType::BusinessEmailCompromise: return "business_email_compromise";
    }
    return "none";
}

std::optional<PhishingType> parse_phishing_type(const std::string& text) {
    const std::string value = lower_copy(trim(text));
    if (value == "none") return PhishingType::None;
    if (value == "url") return PhishingType::Url;
    if (value == "email") return PhishingType::Email;
    if (value == "webpage" || value == "web") return PhishingType::Webpage;
    if (value == "deepfake") return PhishingType::Deepfake;
    if (value == "spear_phishing" || value == "spear-phishing") return PhishingType::SpearPhishing;
    if (value == "credential_harvesting" || value == "credential-harvesting") {
        return PhishingType::CredentialHarvesting;
    }
    if (value == "business_email_compromise" || value == "bec") {
        return PhishingType::BusinessEmailCompromise;
    }
    return std::nullopt;
}

std::string PhishingResult::json() const {
    std::ostringstream out;
    out << "{\"is_phishing\":" << (is_phishing ? "true" : "false") << ",\"phishing_type\":\""
        << json_escape(phishing_type.empty() ? to_string(type) : phishing_type)
        << "\",\"risk_score\":" << format_number(risk_score) << ",\"confidence\":"
        << format_number(confidence) << ",\"brand_impersonated\":\""
        << json_escape(brand_impersonated) << "\",\"recommendation\":\""
        << json_escape(recommendation) << "\",\"suspicious_elements\":[";
    for (std::size_t i = 0; i < suspicious_elements.size(); ++i) {
        if (i != 0) {
            out << ',';
        }
        const auto& element = suspicious_elements[i];
        out << "{\"category\":\"" << json_escape(element.category) << "\",\"description\":\""
            << json_escape(element.description) << "\",\"severity\":"
            << format_number(element.severity) << ",\"score\":" << format_number(element.score)
            << ",\"evidence\":\"" << json_escape(element.evidence) << "\"}";
    }
    out << "],\"category_scores\":{";
    bool first = true;
    for (const auto& [name, score] : category_scores) {
        if (!first) {
            out << ',';
        }
        first = false;
        out << '"' << json_escape(name) << "\":" << format_number(score);
    }
    out << "}}";
    return out.str();
}

PhishingDetector::PhishingDetector() : PhishingDetector(nullptr, Options{}) {}

PhishingDetector::PhishingDetector(Logger* logger) : PhishingDetector(logger, Options{}) {}

PhishingDetector::PhishingDetector(Logger* logger, Options options)
    : logger_(logger), options_(std::move(options)) {
    if (options_.protected_brands.empty()) {
        options_.protected_brands = Options{}.protected_brands;
    }
    if (!options_.model_path.empty()) {
        load_model(options_.model_path);
    }
}

PhishingDetector::~PhishingDetector() = default;

void PhishingDetector::set_logger(Logger* logger) {
    std::lock_guard<std::mutex> lock(mutex_);
    logger_ = logger;
}

void PhishingDetector::set_options(Options options) {
    std::lock_guard<std::mutex> lock(mutex_);
    options_ = std::move(options);
    if (options_.protected_brands.empty()) {
        options_.protected_brands = Options{}.protected_brands;
    }
}

PhishingDetector::Options PhishingDetector::options() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return options_;
}

bool PhishingDetector::load_model(const std::string& path) {
    auto engine = std::make_shared<InferenceEngine>(logger_);
    Normalizer normalizer;
    if (!engine->load_model(path)) {
        return false;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    engine_ = std::move(engine);
    if (logger_ != nullptr) {
        logger_->info("phishing model loaded", Logger::make_context({{"path", path}}));
    }
    return true;
}

void PhishingDetector::unload_model() {
    std::lock_guard<std::mutex> lock(mutex_);
    engine_.reset();
}

bool PhishingDetector::model_loaded() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return engine_ != nullptr;
}

std::string PhishingDetector::normalize_text(const std::string& text) {
    return lower_copy(text);
}

std::string PhishingDetector::extract_host(const std::string& url) {
    std::string value = trim(url);
    const std::size_t scheme = value.find("://");
    if (scheme != std::string::npos) {
        value = value.substr(scheme + 3);
    } else if (value.rfind("//", 0) == 0) {
        value = value.substr(2);
    }
    const std::size_t slash = value.find_first_of("/?#");
    if (slash != std::string::npos) {
        value = value.substr(0, slash);
    }
    const std::size_t at = value.rfind('@');
    if (at != std::string::npos) {
        value = value.substr(at + 1);
    }
    if (!value.empty() && value.front() == '[') {
        const std::size_t close = value.find(']');
        if (close != std::string::npos) {
            return lower_copy(value.substr(1, close - 1));
        }
    }
    const std::size_t colon = value.find(':');
    if (colon != std::string::npos) {
        value = value.substr(0, colon);
    }
    while (!value.empty() && value.back() == '.') {
        value.pop_back();
    }
    return lower_copy(value);
}

std::string PhishingDetector::extract_registrable_domain(const std::string& host) {
    if (host.empty() || is_valid_ipv4(host)) {
        return host;
    }
    static const std::set<std::string> second_level = {
        "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.jp",
        "com.br", "com.cn", "com.tr", "com.mx", "co.in", "co.za", "com.sg", "com.hk",
        "com.ua", "co.kr", "com.ar", "com.pl", "msk.ru", "spb.ru", "com.ru", "net.ru",
        "org.ru", "pp.ru", "co.nz", "co.id", "com.my", "com.ph", "com.vn"};
    std::vector<std::string> labels;
    std::size_t start = 0;
    while (start <= host.size()) {
        const std::size_t dot = host.find('.', start);
        labels.push_back(host.substr(start, dot == std::string::npos ? std::string::npos : dot - start));
        if (dot == std::string::npos) {
            break;
        }
        start = dot + 1;
    }
    if (labels.size() <= 2) {
        return host;
    }
    const std::string last_two = labels[labels.size() - 2] + "." + labels.back();
    if (second_level.count(last_two)) {
        return labels[labels.size() - 3] + "." + last_two;
    }
    return last_two;
}

std::string PhishingDetector::best_brand_match(const std::string& text,
                                               const std::vector<std::string>& brands) {
    const std::string lower = lower_copy(text);
    std::string best;
    for (const auto& brand : brands) {
        const std::string candidate = lower_copy(brand);
        if (candidate.empty()) {
            continue;
        }
        std::size_t position = 0;
        while ((position = lower.find(candidate, position)) != std::string::npos) {
            const bool left_ok = position == 0 ||
                                 !std::isalnum(static_cast<unsigned char>(lower[position - 1]));
            const std::size_t end = position + candidate.size();
            const bool right_ok = end >= lower.size() ||
                                  !std::isalnum(static_cast<unsigned char>(lower[end]));
            if ((left_ok && right_ok) || lower.find(candidate + ".") != std::string::npos ||
                lower.find("-" + candidate) != std::string::npos ||
                lower.find(candidate + "-") != std::string::npos) {
                if (candidate.size() > best.size()) {
                    best = brand;
                }
                break;
            }
            position = end;
        }
    }
    return best;
}

Features PhishingDetector::extract_url_features(const std::string& url) const {
    Options options;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        options = options_;
    }
    Features features = make_features("phishing_url");
    const std::string lower = lower_copy(url);
    const std::string host = extract_host(url);
    const std::string domain = extract_registrable_domain(host);
    const std::size_t scheme = lower.find("://");
    const bool https = lower.rfind("https://", 0) == 0;
    std::string path = url;
    if (scheme != std::string::npos) {
        path = url.substr(scheme + 3);
        const std::size_t slash = path.find('/');
        path = slash == std::string::npos ? std::string() : path.substr(slash);
    }
    const std::size_t query_start = path.find('?');
    const std::string query = query_start == std::string::npos ? std::string() : path.substr(query_start + 1);

    auto& f = features.network;
    f["url_length"] = static_cast<double>(url.size());
    f["url_host_length"] = static_cast<double>(host.size());
    f["url_path_length"] = static_cast<double>(path.size());
    std::size_t digits = 0;
    std::size_t hyphens = 0;
    std::size_t dots = 0;
    std::size_t ats = 0;
    std::size_t percent = 0;
    std::size_t letters = 0;
    for (const char ch : url) {
        if (std::isdigit(static_cast<unsigned char>(ch))) ++digits;
        else if (std::isalpha(static_cast<unsigned char>(ch))) ++letters;
        if (ch == '-') ++hyphens;
        if (ch == '.') ++dots;
        if (ch == '@') ++ats;
        if (ch == '%') ++percent;
    }
    f["url_digit_count"] = static_cast<double>(digits);
    f["url_digit_ratio"] = url.empty() ? 0.0 : static_cast<double>(digits) / static_cast<double>(url.size());
    f["url_hyphen_count"] = static_cast<double>(hyphens);
    f["url_dot_count"] = static_cast<double>(dots);
    f["url_at_count"] = static_cast<double>(ats);
    f["url_encoded_count"] = static_cast<double>(percent);
    std::size_t host_dots = 0;
    for (const char ch : host) {
        if (ch == '.') ++host_dots;
    }
    const std::size_t subdomain_count = host_dots > 1 ? host_dots - 1 : 0;
    f["url_subdomain_count"] = static_cast<double>(subdomain_count);
    std::size_t path_depth = 0;
    for (const char ch : path) {
        if (ch == '/') ++path_depth;
    }
    f["url_path_depth"] = static_cast<double>(path_depth > 0 ? path_depth - 1 : 0);
    f["url_query_length"] = static_cast<double>(query.size());
    std::size_t params = 0;
    for (const char ch : query) {
        if (ch == '&') ++params;
    }
    f["url_query_param_count"] = query.empty() ? 0.0 : static_cast<double>(params + 1);
    f["url_is_https"] = https ? 1.0 : 0.0;
    f["url_has_scheme"] = scheme != std::string::npos ? 1.0 : 0.0;
    f["url_is_ip"] = is_valid_ipv4(host) ? 1.0 : 0.0;
    f["url_has_ip_host"] = is_valid_ipv4(host) ? 1.0 : 0.0;
    f["url_shortener"] = is_shortener(host) ? 1.0 : 0.0;
    f["url_suspicious_tld"] = is_suspicious_tld(host) ? 1.0 : 0.0;
    f["url_punycode"] = (host.find("xn--") != std::string::npos ||
                                 lower.find("xn--") != std::string::npos) ? 1.0 : 0.0;
    const bool cyrillic = is_cyrillic_utf8(url);
    const bool latin = letters > 0;
    f["url_cyrillic"] = cyrillic ? 1.0 : 0.0;
    f["url_homograph"] = (cyrillic && latin) || host.find("xn--") != std::string::npos ? 1.0 : 0.0;
    std::size_t host_digits = 0;
    std::size_t host_hyphens = 0;
    for (const char ch : domain) {
        if (std::isdigit(static_cast<unsigned char>(ch))) ++host_digits;
        if (ch == '-') ++host_hyphens;
    }
    f["url_domain_digit_count"] = static_cast<double>(host_digits);
    f["url_domain_hyphen_count"] = static_cast<double>(host_hyphens);
    const std::string brand_in_host = best_brand_match(host, options.protected_brands);
    const std::string brand_in_domain = best_brand_match(domain, options.protected_brands);
    f["url_brand_in_host"] = brand_in_host.empty() ? 0.0 : 1.0;
    f["url_brand_in_subdomain"] = (!brand_in_host.empty() && brand_in_domain.empty()) ? 1.0 : 0.0;
    f["url_brand_mismatch"] = (!brand_in_host.empty() && brand_in_domain.empty()) ? 1.0 : 0.0;
    std::size_t keyword_count = 0;
    for (const auto& keyword : url_keywords()) {
        if (lower.find(keyword) != std::string::npos) {
            ++keyword_count;
        }
    }
    f["url_keyword_count"] = static_cast<double>(keyword_count);
    f["url_suspicious_keyword"] = keyword_count > 0 ? 1.0 : 0.0;
    const std::size_t port_colon = url.find(':', scheme == std::string::npos ? 0 : scheme + 3);
    const bool has_port = port_colon != std::string::npos && port_colon < url.find('/', scheme == std::string::npos ? 0 : scheme + 3);
    f["url_has_port"] = has_port ? 1.0 : 0.0;
    const std::size_t double_slash = path.find("//", 1);
    f["url_double_slash"] = double_slash != std::string::npos ? 1.0 : 0.0;
    f["url_has_credentials"] = (!host.empty() && url.find('@') != std::string::npos &&
                                        url.find('@') < url.find(host)) ? 1.0 : 0.0;
    std::size_t dat = lower.find("data:");
    f["url_data_uri"] = dat != std::string::npos ? 1.0 : 0.0;
    return features;
}

PhishingResult PhishingDetector::analyze_url(const std::string& url) const {
    Options options;
    Logger* logger = nullptr;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        options = options_;
        logger = logger_;
    }
    PhishingResult result;
    result.type = PhishingType::Url;
    const Features features = extract_url_features(url);
    const auto& f = features.network;
    auto get = [&f](const char* key) {
        const auto found = f.find(key);
        return found == f.end() ? 0.0 : found->second;
    };
    const std::string host = extract_host(url);
    const std::string domain = extract_registrable_domain(host);
    const bool https = get("url_is_https") > 0.5;
    const double length = get("url_length");
    const bool ip_host = get("url_is_ip") > 0.5;
    const bool at_sign = get("url_at_count") > 0.0;
    const bool shortener = get("url_shortener") > 0.5;
    const bool bad_tld = get("url_suspicious_tld") > 0.5;
    const bool punycode = get("url_punycode") > 0.5;
    const bool cyrillic = get("url_cyrillic") > 0.5;
    const bool homograph = get("url_homograph") > 0.5;
    const bool brand_mismatch = get("url_brand_mismatch") > 0.5;
    const std::string brand = best_brand_match(host, options.protected_brands);
    const std::size_t keyword_count = static_cast<std::size_t>(get("url_keyword_count"));
    const double digit_ratio = get("url_digit_ratio");
    const double subdomains = get("url_subdomain_count");
    const double hyphens = get("url_domain_hyphen_count");
    const double encoded = get("url_encoded_count");

    if (length > 75.0) {
        add_element(result, "url", "url_too_long", length > 120.0 ? 0.35 : 0.18,
                    std::to_string(static_cast<int>(length)) + " chars");
    }
    if (ip_host) {
        add_element(result, "url", "ip_address_instead_of_domain", 0.7, host);
    }
    if (at_sign) {
        add_element(result, "url", "at_symbol_in_url", 0.6, host);
    }
    if (get("url_has_credentials") > 0.5) {
        add_element(result, "url", "credentials_in_url", 0.75, host);
    }
    if (shortener) {
        add_element(result, "url", "url_shortener", 0.5, host);
    }
    if (bad_tld) {
        add_element(result, "url", "suspicious_tld", 0.5, domain);
    }
    if (punycode) {
        add_element(result, "url", "punycode_domain", 0.8, host);
    }
    if (cyrillic) {
        add_element(result, "url", "cyrillic_characters_in_url", homograph ? 0.85 : 0.45, host);
    }
    if (homograph) {
        add_element(result, "url", "homograph_attack", 0.85, host);
    }
    if (brand_mismatch) {
        result.brand_impersonated = brand;
        add_element(result, "url", "brand_in_subdomain_or_path", 0.7, brand + " -> " + domain);
    }
    if (subdomains >= 4.0) {
        add_element(result, "url", "excessive_subdomains", 0.4,
                    std::to_string(static_cast<int>(subdomains)));
    } else if (subdomains == 3.0) {
        add_element(result, "url", "many_subdomains", 0.2, host);
    }
    if (hyphens >= 3.0) {
        add_element(result, "url", "many_hyphens_in_domain", 0.35, domain);
    } else if (hyphens >= 1.0) {
        add_element(result, "url", "hyphen_in_domain", 0.12, domain);
    }
    if (digit_ratio > 0.25 && length > 20.0) {
        add_element(result, "url", "high_digit_ratio", 0.25, format_number(digit_ratio));
    }
    if (keyword_count > 0) {
        add_element(result, "url", "suspicious_keywords", std::min(0.6, 0.2 + 0.12 * static_cast<double>(keyword_count)),
                    std::to_string(keyword_count) + " keywords");
    }
    if (!https) {
        add_element(result, "url", "no_https", 0.18, url.rfind("http://", 0) == 0 ? "http" : "no scheme");
    }
    if (get("url_has_port") > 0.5) {
        add_element(result, "url", "explicit_port", 0.3, host);
    }
    if (encoded >= 3.0) {
        add_element(result, "url", "excessive_percent_encoding", 0.3,
                    std::to_string(static_cast<int>(encoded)));
    }
    if (get("url_double_slash") > 0.5) {
        add_element(result, "url", "redirect_in_path", 0.3);
    }
    if (get("url_data_uri") > 0.5) {
        add_element(result, "url", "data_uri", 0.4);
    }
    if (get("url_query_param_count") >= 4.0) {
        add_element(result, "url", "many_query_parameters", 0.2);
    }
    PhishingResult finalized = finalize(std::move(result), &features);
    if (logger != nullptr && finalized.is_phishing) {
        logger->warn("phishing url detected", finalized.json());
    }
    return finalized;
}

Features PhishingDetector::extract_email_features(const std::string& email_content) const {
    Options options;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        options = options_;
    }
    Features features = make_features("phishing_email");
    std::string headers;
    std::string body = email_content;
    std::map<std::string, std::string> header_map;
    {
        std::istringstream stream(email_content);
        std::string line;
        std::string current_header;
        bool in_headers = true;
        std::vector<std::string> header_lines;
        std::vector<std::string> body_lines;
        std::size_t header_like = 0;
        std::size_t inspected = 0;
        std::string raw;
        for (; std::getline(stream, raw);) {
            if (!raw.empty() && raw.back() == '\r') {
                raw.pop_back();
            }
            if (inspected < 40) {
                ++inspected;
                const std::size_t colon = raw.find(':');
                if (colon != std::string::npos && colon > 0 && colon < 32) {
                    bool valid_name = true;
                    for (std::size_t i = 0; i < colon; ++i) {
                        if (!(std::isalnum(static_cast<unsigned char>(raw[i])) || raw[i] == '-' || raw[i] == '_')) {
                            valid_name = false;
                            break;
                        }
                    }
                    if (valid_name) {
                        ++header_like;
                    }
                }
            }
        }
        const bool has_headers = header_like >= 2;
        stream.clear();
        stream.str(email_content);
        while (std::getline(stream, raw)) {
            if (!raw.empty() && raw.back() == '\r') {
                raw.pop_back();
            }
            if (has_headers) {
                if (in_headers) {
                    if (raw.empty()) {
                        in_headers = false;
                        continue;
                    }
                    if ((raw[0] == ' ' || raw[0] == '\t') && !current_header.empty()) {
                        header_map[current_header] += " " + trim(raw);
                    } else {
                        const std::size_t colon = raw.find(':');
                        if (colon != std::string::npos) {
                            current_header = lower_copy(trim(raw.substr(0, colon)));
                            header_map[current_header] = trim(raw.substr(colon + 1));
                        }
                    }
                    header_lines.push_back(raw);
                    continue;
                }
                body_lines.push_back(raw);
            } else {
                body_lines.push_back(raw);
            }
        }
        headers.clear();
        for (const auto& header_line : header_lines) {
            headers += header_line + "\n";
        }
        body.clear();
        for (std::size_t i = 0; i < body_lines.size(); ++i) {
            if (i != 0) {
                body += '\n';
            }
            body += body_lines[i];
        }
        if (!has_headers) {
            headers.clear();
        }
    }

    const std::string lower_body = lower_copy(body);
    const std::string plain_text = lower_copy(strip_tags(body));
    const std::string combined = lower_copy(headers + "\n" + body);
    auto header = [&header_map](const std::string& name) {
        const auto found = header_map.find(name);
        return found == header_map.end() ? std::string() : found->second;
    };
    const std::string auth = lower_copy(header("authentication-results") + " " + header("received-spf") +
                                        " " + header("arc-authentication-results"));
    const std::string from = header("from");
    const std::string reply_to = header("reply-to");
    const std::string return_path = header("return-path");
    const std::string subject = header("subject");
    const std::string content_type = lower_copy(header("content-type"));

    auto domain_from_address = [](const std::string& value) -> std::string {
        const std::size_t open = value.rfind('<');
        const std::size_t close = value.find('>', open == std::string::npos ? 0 : open);
        std::string inner = open != std::string::npos && close != std::string::npos && close > open
                                ? value.substr(open + 1, close - open - 1)
                                : value;
        inner = trim(inner);
        const std::size_t at = inner.rfind('@');
        if (at == std::string::npos) {
            return {};
        }
        return extract_registrable_domain(lower_copy(trim(inner.substr(at + 1))));
    };

    std::string from_display = from;
    const std::size_t angle = from.find('<');
    if (angle != std::string::npos) {
        from_display = from.substr(0, angle);
    }
    from_display = trim(from_display);
    if (from_display.size() >= 2 && from_display.front() == '"' && from_display.back() == '"') {
        from_display = from_display.substr(1, from_display.size() - 2);
    }
    const std::string from_domain = domain_from_address(from);
    const std::string reply_domain = domain_from_address(reply_to);
    const std::string return_domain = domain_from_address(return_path);
    const std::string brand_display = best_brand_match(from_display, options.protected_brands);
    const std::string brand_subject = best_brand_match(subject, options.protected_brands);
    const std::string brand_body = best_brand_match(plain_text, options.protected_brands);
    std::string brand = brand_display.empty() ? brand_subject : brand_display;

    std::string spf_state = "none";
    std::string dkim_state = "none";
    std::string dmarc_state = "none";
    auto detect_auth = [&auth](const std::string& key, std::string& state) {
        const std::size_t position = auth.find(key + "=");
        if (position != std::string::npos) {
            const std::string value = auth.substr(position + key.size() + 1, 6);
            if (value.rfind("pass", 0) == 0) state = "pass";
            else if (value.rfind("fail", 0) == 0) state = "fail";
            else if (value.rfind("softfail", 0) == 0) state = "softfail";
            else if (value.rfind("none", 0) == 0) state = "none";
            else if (value.rfind("neutral", 0) == 0) state = "neutral";
            else state = "unknown";
        }
    };
    detect_auth("spf", spf_state);
    detect_auth("dkim", dkim_state);
    detect_auth("dmarc", dmarc_state);
    if (spf_state == "none" && !auth.empty()) {
        if (auth.find("spf") != std::string::npos) spf_state = "unknown";
    }

    std::vector<std::string> urls = extract_urls(body);
    const std::vector<std::string> header_urls = extract_urls(headers);
    urls.insert(urls.end(), header_urls.begin(), header_urls.end());
    std::sort(urls.begin(), urls.end());
    urls.erase(std::unique(urls.begin(), urls.end()), urls.end());
    std::size_t suspicious_links = 0;
    std::string suspicious_link_evidence;
    std::vector<std::string> link_hosts;
    for (const auto& link : urls) {
        const std::string host = extract_host(link);
        const std::string domain = extract_registrable_domain(host);
        link_hosts.push_back(domain);
        const std::string lower_link = lower_copy(link);
        const bool bad = is_valid_ipv4(host) || is_shortener(host) ||
                         is_suspicious_tld(host) || host.find("xn--") != std::string::npos ||
                         is_cyrillic_utf8(link) ||
                         lower_link.find("@") != std::string::npos ||
                         (!brand.empty() && domain.find(lower_copy(brand)) == std::string::npos &&
                          (host.find(lower_copy(brand)) != std::string::npos ||
                           lower_link.find(lower_copy(brand)) != std::string::npos &&
                               domain.find(lower_copy(brand)) == std::string::npos));
        if (bad) {
            ++suspicious_links;
            if (suspicious_link_evidence.empty()) {
                suspicious_link_evidence = link;
            }
        }
    }
    std::sort(link_hosts.begin(), link_hosts.end());
    link_hosts.erase(std::unique(link_hosts.begin(), link_hosts.end()), link_hosts.end());

    std::size_t attachment_count = 0;
    std::size_t dangerous_count = 0;
    std::string dangerous_name;
    std::vector<std::string> attachment_names;
    {
        std::istringstream stream(email_content);
        for (std::string raw; std::getline(stream, raw);) {
            const std::string lower_line = lower_copy(raw);
            if (lower_line.find("content-disposition") != std::string::npos &&
                lower_line.find("attachment") != std::string::npos) {
                const std::string name = filename_from_header(raw);
                if (!name.empty()) {
                    attachment_names.push_back(name);
                }
                ++attachment_count;
            } else if (lower_line.find("filename=") != std::string::npos) {
                const std::string name = filename_from_header(raw);
                if (!name.empty() &&
                    std::find(attachment_names.begin(), attachment_names.end(), name) == attachment_names.end()) {
                    attachment_names.push_back(name);
                    ++attachment_count;
                }
            }
        }
    }
    for (const auto& name : attachment_names) {
        const std::string extension = extension_of(name);
        if (std::find(dangerous_extensions().begin(), dangerous_extensions().end(), extension) !=
            dangerous_extensions().end()) {
            ++dangerous_count;
            if (dangerous_name.empty()) {
                dangerous_name = name;
            }
        }
    }
    double attachment_entropy = 0.0;
    if (!attachment_names.empty()) {
        std::string joined;
        for (const auto& name : attachment_names) {
            joined += name;
        }
        std::array<double, 256> counts{};
        for (unsigned char ch : joined) {
            counts[ch] += 1.0;
        }
        for (const double count : counts) {
            if (count > 0.0) {
                const double probability = count / static_cast<double>(joined.size());
                attachment_entropy -= probability * std::log2(probability);
            }
        }
    }

    std::size_t urgent_count = 0;
    for (const auto& keyword : urgent_keywords()) {
        urgent_count += count_occurrences(combined, keyword);
    }
    std::size_t threat_count = 0;
    for (const auto& keyword : threat_keywords()) {
        threat_count += count_occurrences(combined, keyword);
    }
    std::size_t credential_count = 0;
    for (const auto& keyword : credential_keywords()) {
        credential_count += count_occurrences(combined, keyword);
    }
    std::size_t payment_count = 0;
    for (const auto& keyword : payment_keywords()) {
        payment_count += count_occurrences(combined, keyword);
    }
    std::size_t brand_count = 0;
    for (const auto& candidate : options.protected_brands) {
        const std::string brand_lower = lower_copy(candidate);
        if (plain_text.find(brand_lower) != std::string::npos ||
            lower_copy(subject).find(brand_lower) != std::string::npos) {
            ++brand_count;
        }
    }
    const bool html_body = body.find('<') != std::string::npos && body.find('>') != std::string::npos;
    std::size_t form_count = count_occurrences(lower_copy(body), "<form");
    std::size_t hidden_inputs = count_occurrences(lower_copy(body), "type=\"hidden\"") +
                               count_occurrences(lower_copy(body), "type='hidden'");
    std::size_t generic_greeting = 0;
    for (const char* greeting : {"dear customer", "dear user", "dear client", "dear sir", "dear madam",
                                 "valued customer", "СѓРІР°Р¶Р°РµРјС‹Р№ РєР»РёРµРЅС‚", "СѓРІР°Р¶Р°РµРјС‹Р№ РїРѕР»СЊР·РѕРІР°С‚РµР»СЊ",
                                 "РґРѕСЂРѕРіРѕР№ РєР»РёРµРЅС‚", "Р·РґСЂР°РІСЃС‚РІСѓР№С‚Рµ, СѓРІР°Р¶Р°РµРјС‹Р№"}) {
        if (plain_text.find(greeting) != std::string::npos) {
            ++generic_greeting;
        }
    }
    std::size_t mismatch_links = 0;
    {
        std::size_t position = 0;
        const std::string lower_html = lower_copy(body);
        while ((position = lower_html.find("<a ", position)) != std::string::npos) {
            const std::size_t close = lower_html.find("</a>", position);
            const std::size_t tag_end = lower_html.find('>', position);
            if (tag_end == std::string::npos) {
                break;
            }
            const std::string tag = body.substr(position, tag_end - position + 1);
            const std::string href = attr_value(tag, "href");
            if (!href.empty() && close != std::string::npos) {
                const std::string text = lower_copy(trim(strip_tags(body.substr(tag_end + 1, close - tag_end - 1))));
                const std::string href_host = extract_registrable_domain(extract_host(href));
                if (!href_host.empty()) {
                    if (text.find("http") != std::string::npos) {
                        const std::string text_host = extract_registrable_domain(extract_host(text));
                        if (!text_host.empty() && text_host != href_host) {
                            ++mismatch_links;
                        }
                    } else if (!brand.empty() && text.find(lower_copy(brand)) != std::string::npos &&
                               href_host.find(lower_copy(brand)) == std::string::npos) {
                        ++mismatch_links;
                    }
                }
            }
            position = tag_end + 1;
        }
    }
    const bool from_brand_mismatch = !brand_display.empty() && !from_domain.empty() &&
                                     from_domain.find(lower_copy(brand_display)) == std::string::npos;
    const bool reply_mismatch = !reply_domain.empty() && !from_domain.empty() && reply_domain != from_domain;
    const bool return_mismatch = !return_domain.empty() && !from_domain.empty() &&
                                 return_domain != from_domain;

    auto& f = features.log;
    f["email.has_headers"] = header_map.empty() ? 0.0 : 1.0;
    f["email.has_spf"] = spf_state == "none" && header_map.empty() ? 0.0 : (spf_state == "pass" ? 1.0 : 0.0);
    f["email.spf_pass"] = spf_state == "pass" ? 1.0 : 0.0;
    f["email.spf_fail"] = (spf_state == "fail" || spf_state == "softfail") ? 1.0 : 0.0;
    f["email.spf_missing"] = spf_state == "none" ? 1.0 : 0.0;
    f["email.dkim_pass"] = dkim_state == "pass" ? 1.0 : 0.0;
    f["email.dkim_fail"] = dkim_state == "fail" ? 1.0 : 0.0;
    f["email.dkim_missing"] = dkim_state == "none" ? 1.0 : 0.0;
    f["email.dmarc_pass"] = dmarc_state == "pass" ? 1.0 : 0.0;
    f["email.dmarc_fail"] = dmarc_state == "fail" ? 1.0 : 0.0;
    f["email.dmarc_missing"] = dmarc_state == "none" ? 1.0 : 0.0;
    f["email.from_reply_mismatch"] = reply_mismatch ? 1.0 : 0.0;
    f["email.return_path_mismatch"] = return_mismatch ? 1.0 : 0.0;
    f["email.display_name_brand"] = brand_display.empty() ? 0.0 : 1.0;
    f["email.from_brand_mismatch"] = from_brand_mismatch ? 1.0 : 0.0;
    f["email.subject_length"] = static_cast<double>(subject.size());
    f["email.body_length"] = static_cast<double>(body.size());
    f["email.urgent_keyword_count"] = static_cast<double>(urgent_count);
    f["email.threat_keyword_count"] = static_cast<double>(threat_count);
    f["email.credential_keyword_count"] = static_cast<double>(credential_count);
    f["email.payment_keyword_count"] = static_cast<double>(payment_count);
    f["email.brand_count"] = static_cast<double>(brand_count);
    f["email.link_count"] = static_cast<double>(urls.size());
    f["email.suspicious_link_count"] = static_cast<double>(suspicious_links);
    f["email.suspicious_link_ratio"] =
        urls.empty() ? 0.0 : static_cast<double>(suspicious_links) / static_cast<double>(urls.size());
    f["email.mismatch_links"] = static_cast<double>(mismatch_links);
    f["email.link_text_mismatch"] = mismatch_links > 0 ? 1.0 : 0.0;
    f["email.attachment_count"] = static_cast<double>(attachment_count);
    f["email.dangerous_attachment_count"] = static_cast<double>(dangerous_count);
    f["email.dangerous_attachment"] = dangerous_count > 0 ? 1.0 : 0.0;
    f["email.attachment_entropy"] = attachment_entropy;
    f["email.html_body"] = html_body ? 1.0 : 0.0;
    f["email.html_only"] = (html_body && plain_text.find_first_not_of(" \t\r\n") == std::string::npos) ? 1.0 : 0.0;
    f["email.form_count"] = static_cast<double>(form_count);
    f["email.hidden_input_count"] = static_cast<double>(hidden_inputs);
    f["email.generic_greeting"] = static_cast<double>(generic_greeting);
    f["email.subject_all_caps"] = (!subject.empty() &&
                                       std::all_of(subject.begin(), subject.end(), [](unsigned char ch) {
                                           return !std::isalpha(ch) || std::isupper(ch);
                                       }) &&
                                       std::any_of(subject.begin(), subject.end(), [](unsigned char ch) {
                                           return std::isalpha(ch);
                                       })) ? 1.0 : 0.0;
    f["email.has_unsubscribe"] = (combined.find("unsubscribe") != std::string::npos ||
                                      combined.find("РѕС‚РїРёСЃР°С‚СЊСЃСЏ") != std::string::npos) ? 1.0 : 0.0;
    f["email.payment_keywords"] = payment_count > 0 ? 1.0 : 0.0;
    return features;
}

PhishingResult PhishingDetector::analyze_email(const std::string& email_content) const {
    Options options;
    Logger* logger = nullptr;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        options = options_;
        logger = logger_;
    }
    PhishingResult result;
    result.type = PhishingType::Email;
    const Features features = extract_email_features(email_content);
    const auto& f = features.log;
    auto get = [&f](const char* key) {
        const auto found = f.find(key);
        return found == f.end() ? 0.0 : found->second;
    };
    const std::size_t urgent = static_cast<std::size_t>(get("email.urgent_keyword_count"));
    const std::size_t threat = static_cast<std::size_t>(get("email.threat_keyword_count"));
    const std::size_t credential = static_cast<std::size_t>(get("email.credential_keyword_count"));
    const std::size_t payment = static_cast<std::size_t>(get("email.payment_keyword_count"));
    const std::size_t suspicious_links = static_cast<std::size_t>(get("email.suspicious_link_count"));
    const std::size_t links = static_cast<std::size_t>(get("email.link_count"));
    const std::size_t danger_attachments =
        static_cast<std::size_t>(get("email.dangerous_attachment_count"));
    const std::string brand = best_brand_match(
        email_content.substr(0, std::min<std::size_t>(email_content.size(), 4096)),
        options.protected_brands);
    if (!brand.empty()) {
        result.brand_impersonated = brand;
    }

    if (get("email.spf_fail") > 0.5) {
        add_element(result, "email", "spf_validation_failed", 0.55);
    } else if (get("email.has_headers") > 0.5 && get("email.spf_missing") > 0.5) {
        add_element(result, "email", "spf_header_missing", 0.15);
    }
    if (get("email.dkim_fail") > 0.5) {
        add_element(result, "email", "dkim_validation_failed", 0.55);
    }
    if (get("email.dmarc_fail") > 0.5) {
        add_element(result, "email", "dmarc_validation_failed", 0.6);
    } else if (get("email.has_headers") > 0.5 && get("email.dmarc_missing") > 0.5 &&
               get("email.from_brand_mismatch") > 0.5) {
        add_element(result, "email", "dmarc_missing", 0.25);
    }
    if (get("email.display_name_brand") > 0.5 && get("email.from_brand_mismatch") > 0.5) {
        add_element(result, "email", "display_name_brand_spoofing", 0.75, brand);
    }
    if (get("email.from_reply_mismatch") > 0.5) {
        add_element(result, "email", "reply_to_mismatch", 0.55);
    }
    if (get("email.return_path_mismatch") > 0.5) {
        add_element(result, "email", "return_path_mismatch", 0.45);
    }
    if (get("email.subject_all_caps") > 0.5) {
        add_element(result, "email", "subject_all_caps", 0.2);
    }
    if (urgent > 0) {
        add_element(result, "email", "urgent_language", std::min(0.5, 0.2 + 0.08 * static_cast<double>(urgent)),
                    std::to_string(urgent) + " matches");
    }
    if (threat > 0) {
        add_element(result, "email", "threatening_language", std::min(0.55, 0.22 + 0.08 * static_cast<double>(threat)),
                    std::to_string(threat) + " matches");
    }
    if (credential > 0) {
        add_element(result, "email", "credential_request_keywords",
                    std::min(0.65, 0.25 + 0.1 * static_cast<double>(credential)),
                    std::to_string(credential) + " matches");
    }
    if (payment > 0) {
        add_element(result, "email", "payment_fraud_keywords",
                    std::min(0.6, 0.25 + 0.12 * static_cast<double>(payment)),
                    std::to_string(payment) + " matches");
    }
    if (get("email.generic_greeting") > 0.5) {
        add_element(result, "email", "generic_greeting", 0.2);
    }
    if (suspicious_links > 0) {
        add_element(result, "email", "suspicious_links",
                    std::min(0.8, 0.35 + 0.12 * static_cast<double>(suspicious_links)),
                    std::to_string(suspicious_links) + "/" + std::to_string(links) + " links");
    } else if (links > 0 && get("email.suspicious_link_ratio") > 0.3) {
        add_element(result, "email", "suspicious_link_ratio", 0.25);
    }
    if (get("email.link_text_mismatch") > 0.5) {
        add_element(result, "email", "link_text_mismatch", 0.55);
    }
    if (danger_attachments > 0) {
        add_element(result, "email", "dangerous_attachment",
                    std::min(0.85, 0.55 + 0.1 * static_cast<double>(danger_attachments)),
                    std::to_string(danger_attachments) + " dangerous");
    }
    if (get("email.attachment_entropy") > 4.2) {
        add_element(result, "email", "obfuscated_attachment_name", 0.25);
    }
    if (get("email.form_count") > 0.5 && get("email.html_body") > 0.5) {
        add_element(result, "email", "embedded_form", 0.45);
    }
    if (get("email.html_only") > 0.5) {
        add_element(result, "email", "html_only_body", 0.15);
    }
    if (get("email.has_unsubscribe") < 0.5 &&
        (get("email.has_headers") < 0.5 || get("email.brand_count") > 0.5)) {
        add_element(result, "email", "no_unsubscribe_link", 0.12);
    }
    if (!brand.empty() && get("email.brand_count") > 0.5) {
        add_element(result, "email", "brand_mentioned", 0.15, brand);
    }
    if (get("email.body_length") == 0.0 && get("email.attachment_count") == 0.0) {
        add_element(result, "email", "empty_body", 0.2);
    }

    if (credential > 0 && (suspicious_links > 0 || get("email.form_count") > 0.5)) {
        result.type = PhishingType::CredentialHarvesting;
    } else if (payment > 0 && (get("email.from_reply_mismatch") > 0.5 ||
                               get("email.return_path_mismatch") > 0.5 ||
                               get("email.display_name_brand") > 0.5)) {
        result.type = PhishingType::BusinessEmailCompromise;
    } else if (danger_attachments > 0 && (urgent > 0 || threat > 0) &&
               (get("email.generic_greeting") < 0.5)) {
        result.type = PhishingType::SpearPhishing;
    }
    PhishingResult finalized = finalize(std::move(result), &features);
    if (logger != nullptr && finalized.is_phishing) {
        logger->warn("phishing email detected", finalized.json());
    }
    return finalized;
}

Features PhishingDetector::extract_webpage_features(const std::string& html_content) const {
    Options options;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        options = options_;
    }
    Features features = make_features("phishing_webpage");
    const std::string lower = lower_copy(html_content);
    const std::string text = lower_copy(strip_tags(html_content));
    std::size_t password_inputs = 0;
    std::size_t hidden_inputs = 0;
    std::size_t input_count = 0;
    for (const auto& tag : extract_tags(html_content, "input")) {
        ++input_count;
        const std::string type = lower_copy(attr_value(tag, "type"));
        if (type == "password") {
            ++password_inputs;
        }
        if (type == "hidden") {
            ++hidden_inputs;
        }
    }
    const auto forms = extract_tags(html_content, "form");
    std::size_t external_actions = 0;
    std::size_t empty_actions = 0;
    for (const auto& tag : forms) {
        const std::string action = lower_copy(trim(attr_value(tag, "action")));
        if (action.empty()) {
            ++empty_actions;
        } else if (action.rfind("http://", 0) == 0 || action.rfind("https://", 0) == 0 ||
                   action.rfind("//", 0) == 0) {
            ++external_actions;
        }
    }
    const auto iframes = extract_tags(html_content, "iframe");
    const auto scripts = extract_tags(html_content, "script");
    const auto links = extract_tags(html_content, "a");
    std::size_t external_links = 0;
    for (const auto& tag : links) {
        const std::string href = lower_copy(trim(attr_value(tag, "href")));
        if (href.rfind("http://", 0) == 0 || href.rfind("https://", 0) == 0) {
            ++external_links;
        }
    }
    std::size_t obfuscated = 0;
    for (const char* token : {"eval(", "atob(", "unescape(", "fromcharcode", "document.write",
                              "decodeuri", "string.fromcharcode", "unescape("}) {
        if (lower.find(token) != std::string::npos) {
            ++obfuscated;
        }
    }
    std::size_t long_encoded = 0;
    for (const auto& tag : scripts) {
        if (tag.size() > 4000) {
            ++long_encoded;
        }
    }
    const std::size_t base64_runs = count_occurrences(html_content, "base64,");
    std::size_t data_uris = count_occurrences(lower, "data:");
    std::size_t brand_count = 0;
    std::string brand;
    for (const auto& candidate : options.protected_brands) {
        const std::string brand_lower = lower_copy(candidate);
        if (text.find(brand_lower) != std::string::npos || lower.find(brand_lower) != std::string::npos) {
            ++brand_count;
            if (brand.empty() && text.find(brand_lower) != std::string::npos) {
                brand = candidate;
            }
        }
    }
    std::size_t credential_count = 0;
    for (const auto& keyword : credential_keywords()) {
        if (text.find(keyword) != std::string::npos) {
            ++credential_count;
        }
    }
    std::size_t threat_count = 0;
    for (const auto& keyword : threat_keywords()) {
        if (text.find(keyword) != std::string::npos) {
            ++threat_count;
        }
    }
    std::size_t external_favicon = 0;
    for (const auto& tag : extract_tags(html_content, "link")) {
        const std::string rel = lower_copy(attr_value(tag, "rel"));
        const std::string href = lower_copy(attr_value(tag, "href"));
        if (rel.find("icon") != std::string::npos &&
            (href.rfind("http://", 0) == 0 || href.rfind("https://", 0) == 0)) {
            ++external_favicon;
        }
    }
    const std::size_t meta_refresh = count_occurrences(lower, "http-equiv=\"refresh\"") +
                                     count_occurrences(lower, "http-equiv='refresh'");
    std::size_t bg_obfuscation = 0;
    for (const char* token : {"oncontextmenu", "return false", "disable right click", "nostr", "onkeydown"}) {
        if (lower.find(token) != std::string::npos) {
            ++bg_obfuscation;
        }
    }
    std::string title;
    {
        const std::size_t begin = lower.find("<title");
        if (begin != std::string::npos) {
            const std::size_t gt = lower.find('>', begin);
            const std::size_t end = lower.find("</title>", gt == std::string::npos ? begin : gt);
            if (gt != std::string::npos && end != std::string::npos) {
                title = lower_copy(trim(html_content.substr(gt + 1, end - gt - 1)));
            }
        }
    }
    const bool title_brand = !best_brand_match(title, options.protected_brands).empty();
    const bool punycode = lower.find("xn--") != std::string::npos;
    const bool cyrillic = is_cyrillic_utf8(html_content);

    auto& f = features.log;
    f["web.html_size"] = static_cast<double>(html_content.size());
    f["web.login_form_count"] = password_inputs > 0 ? 1.0 : 0.0;
    f["web.password_input_count"] = static_cast<double>(password_inputs);
    f["web.input_count"] = static_cast<double>(input_count);
    f["web.hidden_input_count"] = static_cast<double>(hidden_inputs);
    f["web.form_count"] = static_cast<double>(forms.size());
    f["web.external_action_forms"] = static_cast<double>(external_actions);
    f["web.empty_action_forms"] = static_cast<double>(empty_actions);
    f["web.iframe_count"] = static_cast<double>(iframes.size());
    f["web.script_count"] = static_cast<double>(scripts.size());
    f["web.external_script_count"] =
        static_cast<double>(std::count_if(scripts.begin(), scripts.end(), [](const std::string& tag) {
            const std::string src = lower_copy(attr_value(tag, "src"));
            return src.rfind("http://", 0) == 0 || src.rfind("https://", 0) == 0 ||
                   src.rfind("//", 0) == 0;
        }));
    f["web.link_count"] = static_cast<double>(links.size());
    f["web.external_link_count"] = static_cast<double>(external_links);
    f["web.external_link_ratio"] =
        links.empty() ? 0.0 : static_cast<double>(external_links) / static_cast<double>(links.size());
    f["web.obfuscated_script"] = obfuscated > 0 ? 1.0 : 0.0;
    f["web.obfuscation_score"] = static_cast<double>(obfuscated);
    f["web.eval_count"] = static_cast<double>(count_occurrences(lower, "eval("));
    f["web.atob_count"] = static_cast<double>(count_occurrences(lower, "atob("));
    f["web.long_script_count"] = static_cast<double>(long_encoded);
    f["web.base64_count"] = static_cast<double>(base64_runs);
    f["web.data_uri_count"] = static_cast<double>(data_uris);
    f["web.brand_count"] = static_cast<double>(brand_count);
    f["web.brand_impersonation"] = brand_count > 0 ? 1.0 : 0.0;
    f["web.title_brand"] = title_brand ? 1.0 : 0.0;
    f["web.credential_keyword_count"] = static_cast<double>(credential_count);
    f["web.threat_keyword_count"] = static_cast<double>(threat_count);
    f["web.external_favicon"] = external_favicon > 0 ? 1.0 : 0.0;
    f["web.meta_refresh"] = meta_refresh > 0 ? 1.0 : 0.0;
    f["web.right_click_disabled"] = bg_obfuscation > 0 ? 1.0 : 0.0;
    f["web.punycode"] = punycode ? 1.0 : 0.0;
    f["web.cyrillic"] = cyrillic ? 1.0 : 0.0;
    f["web.text_length"] = static_cast<double>(text.size());
    return features;
}

PhishingResult PhishingDetector::analyze_webpage(const std::string& html_content,
                                                const std::string& url) const {
    Options options;
    Logger* logger = nullptr;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        options = options_;
        logger = logger_;
    }
    PhishingResult result;
    result.type = PhishingType::Webpage;
    const Features features = extract_webpage_features(html_content);
    const auto& f = features.log;
    auto get = [&f](const char* key) {
        const auto found = f.find(key);
        return found == f.end() ? 0.0 : found->second;
    };
    const double password_inputs = get("web.password_input_count");
    const double hidden_inputs = get("web.hidden_input_count");
    const double brand_count = get("web.brand_count");
    const double credential_count = get("web.credential_keyword_count");
    const double obfuscation = get("web.obfuscation_score");
    const double base64 = get("web.base64_count");
    const double iframes = get("web.iframe_count");
    std::string brand;
    for (const auto& candidate : options.protected_brands) {
        if (lower_copy(html_content).find(lower_copy(candidate)) != std::string::npos) {
            brand = candidate;
            break;
        }
    }
    if (password_inputs > 0.0) {
        add_element(result, "webpage", "credential_login_form", password_inputs >= 2.0 ? 0.55 : 0.4,
                    std::to_string(static_cast<int>(password_inputs)) + " password inputs");
    }
    if (get("web.external_action_forms") > 0.5) {
        add_element(result, "webpage", "form_submits_to_external_domain", 0.65);
    }
    if (get("web.empty_action_forms") > 0.5 && password_inputs > 0.0) {
        add_element(result, "webpage", "form_without_action", 0.25);
    }
    if (brand_count > 0.0) {
        if (!brand.empty()) {
            result.brand_impersonated = brand;
        }
        add_element(result, "webpage", "brand_impersonation", std::min(0.6, 0.3 + 0.08 * brand_count),
                    std::to_string(static_cast<int>(brand_count)) + " brands");
        if (get("web.title_brand") > 0.5) {
            add_element(result, "webpage", "title_contains_brand", 0.25, brand);
        }
    }
    if (credential_count > 0.0) {
        add_element(result, "webpage", "credential_harvesting_language",
                    std::min(0.6, 0.25 + 0.08 * credential_count),
                    std::to_string(static_cast<int>(credential_count)) + " keywords");
    }
    if (get("web.threat_keyword_count") > 0.5) {
        add_element(result, "webpage", "threatening_language", 0.3);
    }
    if (obfuscation > 0.0) {
        add_element(result, "webpage", "obfuscated_javascript", std::min(0.75, 0.3 + 0.12 * obfuscation),
                    std::to_string(static_cast<int>(obfuscation)) + " patterns");
    }
    if (get("web.eval_count") > 0.5) {
        add_element(result, "webpage", "eval_usage", 0.3);
    }
    if (get("web.atob_count") > 0.5) {
        add_element(result, "webpage", "atob_usage", 0.3);
    }
    if (get("web.long_script_count") > 0.5) {
        add_element(result, "webpage", "large_embedded_script", 0.25);
    }
    if (base64 > 0.0) {
        add_element(result, "webpage", "base64_encoded_content", std::min(0.5, 0.2 + 0.1 * base64));
    }
    if (iframes > 0.0) {
        add_element(result, "webpage", "iframe_usage", iframes >= 3.0 ? 0.4 : 0.2,
                    std::to_string(static_cast<int>(iframes)));
    }
    if (hidden_inputs > 0.0) {
        add_element(result, "webpage", "hidden_inputs", hidden_inputs >= 3.0 ? 0.35 : 0.15);
    }
    if (get("web.external_favicon") > 0.5) {
        add_element(result, "webpage", "external_favicon", 0.2);
    }
    if (get("web.meta_refresh") > 0.5) {
        add_element(result, "webpage", "meta_refresh_redirect", 0.3);
    }
    if (get("web.right_click_disabled") > 0.5) {
        add_element(result, "webpage", "right_click_disabled", 0.2);
    }
    if (get("web.punycode") > 0.5) {
        add_element(result, "webpage", "punycode_in_page", 0.5);
    }
    if (get("web.cyrillic") > 0.5) {
        add_element(result, "webpage", "cyrillic_content", 0.1);
    }
    if (get("web.data_uri_count") > 0.5) {
        add_element(result, "webpage", "embedded_data_uris", 0.15);
    }
    if (get("web.external_link_ratio") > 0.85 && get("web.link_count") > 2.0) {
        add_element(result, "webpage", "mostly_external_links", 0.2);
    }
    Features combined = features;
    if (!url.empty()) {
        const Features url_features = extract_url_features(url);
        for (const auto& [name, value] : url_features.network) {
            combined.network[name] = value;
        }
        const PhishingResult url_result = analyze_url(url);
        for (const auto& element : url_result.suspicious_elements) {
            result.suspicious_elements.push_back(element);
        }
        if (!url_result.brand_impersonated.empty()) {
            result.brand_impersonated = url_result.brand_impersonated;
            if (brand_count > 0.0) {
                add_element(result, "webpage", "brand_domain_mismatch", 0.5, url_result.brand_impersonated);
            }
        }
    }
    PhishingResult finalized = finalize(std::move(result), &combined);
    if (logger != nullptr && finalized.is_phishing) {
        logger->warn("phishing webpage detected", finalized.json());
    }
    return finalized;
}

Features PhishingDetector::extract_deepfake_features(const std::vector<std::uint8_t>& media_data) const {
    Features features = make_features("deepfake_media");
    const std::string container = detect_container(media_data);
    const double entropy = byte_entropy(media_data, 0, media_data.size());
    std::array<double, 256> counts{};
    std::size_t null_bytes = 0;
    for (const std::uint8_t byte : media_data) {
        counts[byte] += 1.0;
        if (byte == 0) {
            ++null_bytes;
        }
    }
    std::size_t unique = 0;
    for (const double count : counts) {
        if (count > 0.0) {
            ++unique;
        }
    }
    const bool is_wav = container == "wav";
    const bool is_video = container == "mp4" || container == "avi" || container == "matroska" ||
                          container == "flv";
    const bool is_audio = container == "wav" || container == "mp3" || container == "ogg";
    double sample_rate = 0.0;
    double channels = 0.0;
    double bits = 0.0;
    double duration = 0.0;
    double rms = 0.0;
    double crest_factor = 0.0;
    double silence_ratio = 1.0;
    double clipping_ratio = 0.0;
    double flat_run_ratio = 0.0;
    double zero_crossing_rate = 0.0;
    double noise_floor = 0.0;
    double dynamic_range = 0.0;
    if (is_wav && media_data.size() > 44) {
        std::size_t position = 12;
        std::size_t data_offset = 0;
        std::size_t data_size = 0;
        while (position + 8 <= media_data.size()) {
            const std::uint32_t chunk_size = read_u32(media_data, position + 4);
            if (std::memcmp(&media_data[position], "fmt ", 4) == 0 && position + 8 + 16 <= media_data.size()) {
                channels = static_cast<double>(read_u16(media_data, position + 10));
                sample_rate = static_cast<double>(read_u32(media_data, position + 12));
                bits = static_cast<double>(read_u16(media_data, position + 22));
            } else if (std::memcmp(&media_data[position], "data", 4) == 0) {
                data_offset = position + 8;
                data_size = std::min<std::size_t>(chunk_size, media_data.size() - data_offset);
                break;
            }
            position += 8 + chunk_size + (chunk_size & 1u);
        }
        if (data_size == 0 && media_data.size() > 44) {
            data_offset = 44;
            data_size = media_data.size() - 44;
        }
        if (data_size >= 2 && bits >= 8.0 && data_offset + data_size <= media_data.size()) {
            const std::size_t bytes_per_sample = bits >= 16.0 ? 2 : 1;
            const std::size_t sample_count = data_size / bytes_per_sample;
            if (sample_count > 0) {
                duration = sample_rate > 0.0 ? static_cast<double>(sample_count) / sample_rate : 0.0;
                double sum_squares = 0.0;
                double peak = 0.0;
                std::size_t loud = 0;
                std::size_t silent = 0;
                std::size_t clipped = 0;
                std::size_t equal_neighbours = 0;
                std::size_t zero_crossings = 0;
                std::size_t window = 0;
                double window_squares = 0.0;
                double min_window_rms = 1e9;
                double max_window_rms = 0.0;
                double previous = 0.0;
                double previous_window_rms = 0.0;
                std::size_t windows = 0;
                for (std::size_t i = 0; i < sample_count; ++i) {
                    double sample = 0.0;
                    if (bits >= 16.0) {
                        const std::int16_t raw = static_cast<std::int16_t>(
                            static_cast<std::uint16_t>(media_data[data_offset + i * 2]) |
                            (static_cast<std::uint16_t>(media_data[data_offset + i * 2 + 1]) << 8));
                        sample = static_cast<double>(raw) / 32768.0;
                    } else {
                        sample = (static_cast<double>(media_data[data_offset + i]) - 128.0) / 128.0;
                    }
                    if (i > 0 && sample == previous) {
                        ++equal_neighbours;
                    }
                    if ((sample >= 0.0) != (previous >= 0.0)) {
                        ++zero_crossings;
                    }
                    previous = sample;
                    sum_squares += sample * sample;
                    const double magnitude = std::fabs(sample);
                    peak = std::max(peak, magnitude);
                    if (magnitude > 0.6) ++loud;
                    if (magnitude < 0.002) ++silent;
                    if (magnitude > 0.995) ++clipped;
                    window_squares += sample * sample;
                    ++window;
                    if (window == 1024) {
                        const double window_rms = std::sqrt(window_squares / static_cast<double>(window));
                        if (window_rms > 0.001) {
                            min_window_rms = std::min(min_window_rms, window_rms);
                            max_window_rms = std::max(max_window_rms, window_rms);
                            previous_window_rms = window_rms;
                            ++windows;
                        }
                        window = 0;
                        window_squares = 0.0;
                    }
                }
                rms = std::sqrt(sum_squares / static_cast<double>(sample_count));
                crest_factor = rms > 1e-9 ? peak / rms : 0.0;
                silence_ratio = static_cast<double>(silent) / static_cast<double>(sample_count);
                clipping_ratio = static_cast<double>(clipped) / static_cast<double>(sample_count);
                flat_run_ratio = static_cast<double>(equal_neighbours) / static_cast<double>(sample_count);
                zero_crossing_rate = static_cast<double>(zero_crossings) / static_cast<double>(sample_count);
                noise_floor = windows > 0 && min_window_rms < 1e8 ? min_window_rms : 0.0;
                dynamic_range = windows > 0 ? max_window_rms - min_window_rms : 0.0;
                (void)previous_window_rms;
                (void)loud;
            }
        }
    }
    if (is_video) {
        std::string ascii(media_data.begin(), media_data.begin() + std::min<std::size_t>(media_data.size(), 4 * 1024 * 1024));
        for (char& ch : ascii) {
            if (ch < 32 || ch > 126) {
                ch = ' ';
            }
        }
        const std::string lower = lower_copy(ascii);
        features.endpoint["media.generated_by_ffmpeg"] =
            (lower.find("lavf") != std::string::npos || lower.find("libavformat") != std::string::npos) ? 1.0 : 0.0;
        features.endpoint["media.generated_by_ai_tool"] =
            (lower.find("runway") != std::string::npos || lower.find("sora") != std::string::npos ||
             lower.find("deepfake") != std::string::npos || lower.find("synthsia") != std::string::npos ||
             lower.find("heygen") != std::string::npos || lower.find("did") != std::string::npos)
                ? 1.0
                : 0.0;
    }
    auto& f = features.endpoint;
    f["media.size_bytes"] = static_cast<double>(media_data.size());
    f["media.entropy"] = entropy;
    f["media.null_byte_ratio"] =
        media_data.empty() ? 0.0 : static_cast<double>(null_bytes) / static_cast<double>(media_data.size());
    f["media.unique_bytes"] = static_cast<double>(unique);
    f["media.is_audio"] = is_audio ? 1.0 : 0.0;
    f["media.is_video"] = is_video ? 1.0 : 0.0;
    f["media.container_known"] = container != "unknown" ? 1.0 : 0.0;
    f["media.audio_sample_rate"] = sample_rate;
    f["media.audio_channels"] = channels;
    f["media.audio_bits"] = bits;
    f["media.duration_seconds"] = duration;
    f["media.rms"] = rms;
    f["media.crest_factor"] = crest_factor;
    f["media.silence_ratio"] = silence_ratio;
    f["media.clipping_ratio"] = clipping_ratio;
    f["media.flat_run_ratio"] = flat_run_ratio;
    f["media.zero_crossing_rate"] = zero_crossing_rate;
    f["media.noise_floor"] = noise_floor;
    f["media.dynamic_range"] = dynamic_range;
    if (!f.count("media.generated_by_ffmpeg")) {
        f["media.generated_by_ffmpeg"] = 0.0;
    }
    if (!f.count("media.generated_by_ai_tool")) {
        f["media.generated_by_ai_tool"] = 0.0;
    }
    return features;
}

PhishingResult PhishingDetector::detect_deepfake(const std::vector<std::uint8_t>& media_data,
                                                const std::string& media_type) const {
    Logger* logger = nullptr;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        logger = logger_;
    }
    PhishingResult result;
    result.type = PhishingType::Deepfake;
    const Features features = extract_deepfake_features(media_data);
    const auto& f = features.endpoint;
    auto get = [&f](const char* key) {
        const auto found = f.find(key);
        return found == f.end() ? 0.0 : found->second;
    };
    const std::string container = detect_container(media_data);
    const std::string expected = lower_copy(trim(media_type));
    const auto type_matches = [&container](const std::string& expected_type) {
        if (expected_type.empty()) return true;
        const std::string value = lower_copy(expected_type);
        if (value.find("wav") != std::string::npos || value.find("audio/wav") != std::string::npos) {
            return container == "wav";
        }
        if (value.find("mp3") != std::string::npos || value.find("mpeg") != std::string::npos) {
            return container == "mp3";
        }
        if (value.find("ogg") != std::string::npos) return container == "ogg";
        if (value.find("mp4") != std::string::npos || value.find("video") != std::string::npos ||
            value.find("mov") != std::string::npos) {
            return container == "mp4" || container == "matroska" || container == "avi" ||
                   container == "flv";
        }
        if (value.find("webm") != std::string::npos || value.find("mkv") != std::string::npos) {
            return container == "matroska";
        }
        if (value.find("png") != std::string::npos) return container == "png";
        if (value.find("jpeg") != std::string::npos || value.find("jpg") != std::string::npos) {
            return container == "jpeg";
        }
        if (value.find("image") != std::string::npos) {
            return container == "png" || container == "jpeg" || container == "gif";
        }
        return true;
    };
    const double size = get("media.size_bytes");
    if (size < 1024.0) {
        add_element(result, "deepfake", "media_too_small", 0.3,
                    std::to_string(static_cast<int>(size)) + " bytes");
    }
    if (!type_matches(expected)) {
        add_element(result, "deepfake", "extension_container_mismatch", 0.55,
                    "container=" + container + " declared=" + expected);
    }
    if (get("media.container_known") < 0.5) {
        add_element(result, "deepfake", "unknown_container", 0.2);
    }
    if (get("media.is_audio") > 0.5) {
        const double sample_rate = get("media.audio_sample_rate");
        const bool common_rate = sample_rate == 8000.0 || sample_rate == 11025.0 ||
                                 sample_rate == 16000.0 || sample_rate == 22050.0 ||
                                 sample_rate == 24000.0 || sample_rate == 32000.0 ||
                                 sample_rate == 44100.0 || sample_rate == 48000.0 ||
                                 sample_rate == 96000.0 || sample_rate == 192000.0;
        if (!common_rate && sample_rate > 0.0) {
            add_element(result, "deepfake", "unusual_sample_rate", 0.2, format_number(sample_rate));
        }
        const double silence = get("media.silence_ratio");
        const double noise = get("media.noise_floor");
        const double crest = get("media.crest_factor");
        const double clipping = get("media.clipping_ratio");
        const double flat = get("media.flat_run_ratio");
        const double zcr = get("media.zero_crossing_rate");
        const double dynamic = get("media.dynamic_range");
        if (silence < 0.005) {
            add_element(result, "deepfake", "no_pauses_in_audio", 0.2, format_number(silence));
        }
        if (noise > 0.0 && noise < 0.0008) {
            add_element(result, "deepfake", "ultra_low_noise_floor", 0.3, format_number(noise));
        }
        if (crest > 0.0 && crest < 4.5) {
            add_element(result, "deepfake", "compressed_dynamic_range", 0.25, format_number(crest));
        }
        if (clipping > 0.002) {
            add_element(result, "deepfake", "audio_clipping", 0.2, format_number(clipping));
        }
        if (flat > 0.05) {
            add_element(result, "deepfake", "synthetic_flat_segments", 0.3, format_number(flat));
        }
        if (zcr > 0.28) {
            add_element(result, "deepfake", "abnormal_zero_crossing_rate", 0.25, format_number(zcr));
        }
        if (dynamic < 0.015 && get("media.duration_seconds") > 0.5) {
            add_element(result, "deepfake", "flat_amplitude_envelope", 0.25, format_number(dynamic));
        }
        if (get("media.audio_channels") > 2.0) {
            add_element(result, "deepfake", "unusual_channel_count", 0.15);
        }
        if (get("media.audio_bits") > 0.0 && get("media.audio_bits") != 16.0 &&
            get("media.audio_bits") != 8.0 && get("media.audio_bits") != 24.0 &&
            get("media.audio_bits") != 32.0) {
            add_element(result, "deepfake", "unusual_bit_depth", 0.15);
        }
    }
    if (get("media.is_video") > 0.5) {
        if (get("media.generated_by_ffmpeg") > 0.5) {
            add_element(result, "deepfake", "video_synthesized_or_reencoded", 0.4, "ffmpeg signature");
        }
        if (get("media.generated_by_ai_tool") > 0.5) {
            add_element(result, "deepfake", "ai_generation_tool_metadata", 0.85);
        }
        const double entropy = get("media.entropy");
        if (entropy < 6.5) {
            add_element(result, "deepfake", "low_container_entropy", 0.2, format_number(entropy));
        }
        if (size > 0.0 && size < 50000.0) {
            add_element(result, "deepfake", "suspiciously_small_video", 0.2);
        }
    }
    if (get("media.is_audio") < 0.5 && get("media.is_video") < 0.5 &&
        size >= 1024.0) {
        add_element(result, "deepfake", "unsupported_media_for_deepfake_analysis", 0.25, container);
    }
    PhishingResult finalized = finalize(std::move(result), &features);
    if (logger != nullptr && finalized.is_phishing) {
        logger->warn("deepfake media detected", finalized.json());
    }
    return finalized;
}

PhishingResult PhishingDetector::detect_deepfake(const std::string& media_path) const {
    namespace fs = std::filesystem;
    std::error_code ec;
    if (!fs::exists(media_path, ec) || fs::is_directory(media_path, ec)) {
        if (logger_ != nullptr) {
            logger_->warn("deepfake media file not found",
                          Logger::make_context({{"path", media_path}}));
        }
        PhishingResult result;
        result.type = PhishingType::Deepfake;
        result.phishing_type = to_string(PhishingType::Deepfake);
        result.recommendation = "unable to analyze media: file not found";
        return result;
    }
    std::ifstream input(media_path, std::ios::binary);
    if (!input) {
        PhishingResult result;
        result.type = PhishingType::Deepfake;
        result.phishing_type = to_string(PhishingType::Deepfake);
        result.recommendation = "unable to open media file";
        return result;
    }
    const std::size_t max_bytes = 64 * 1024 * 1024;
    std::vector<std::uint8_t> data;
    data.reserve(static_cast<std::size_t>(std::min<std::uintmax_t>(fs::file_size(media_path, ec), max_bytes)));
    std::array<char, 65536> buffer{};
    while (input && data.size() < max_bytes) {
        input.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
        const std::streamsize read = input.gcount();
        if (read <= 0) {
            break;
        }
        data.insert(data.end(), reinterpret_cast<const std::uint8_t*>(buffer.data()),
                    reinterpret_cast<const std::uint8_t*>(buffer.data()) + read);
    }
    PhishingResult result = detect_deepfake(data, fs::path(media_path).extension().string());
    if (logger_ != nullptr && result.is_phishing) {
        logger_->warn("deepfake media file flagged", Logger::make_context({{"path", media_path}}));
    }
    return result;
}

PhishingResult PhishingDetector::finalize(PhishingResult result, const Features* features) const {
    Options options;
    std::shared_ptr<InferenceEngine> engine;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        options = options_;
        engine = engine_;
    }
    double remaining = 1.0;
    for (const auto& element : result.suspicious_elements) {
        remaining *= (1.0 - clamp01(element.score));
    }
    double risk = clamp01(1.0 - remaining);
    if (engine && features != nullptr) {
        try {
            const Prediction prediction = engine->predict(*features);
            const std::string label = lower_copy(prediction.label);
            const bool positive = label.find("phish") != std::string::npos ||
                                  label.find("malicious") != std::string::npos ||
                                  label.find("fraud") != std::string::npos ||
                                  label.find("deepfake") != std::string::npos ||
                                  label == "positive" || label == "1";
            const double probability = clamp01(positive ? prediction.confidence
                                                         : (prediction.anomaly_score > 0.0
                                                                ? prediction.anomaly_score
                                                                : 1.0 - prediction.confidence));
            risk = clamp01(0.35 * risk + 0.65 * probability);
        } catch (const std::exception& error) {
            if (logger_ != nullptr) {
                logger_->warn("phishing model prediction failed, using heuristics",
                              Logger::make_context({{"error", error.what()}}));
            }
        }
    }
    result.risk_score = risk;
    result.is_phishing = risk >= options.risk_threshold;
    if (!result.is_phishing) {
        result.type = PhishingType::None;
    }
    result.phishing_type = to_string(result.type);
    result.confidence = result.is_phishing
                            ? clamp01(0.5 + std::fabs(risk - options.risk_threshold))
                            : clamp01(1.0 - risk / std::max(1e-6, options.risk_threshold) * 0.5);
    result.category_scores.clear();
    for (const auto& element : result.suspicious_elements) {
        result.category_scores[element.category] =
            category_score(result, element.category);
    }
    if (risk >= options.high_risk_threshold) {
        result.recommendation = "block and report: high-confidence phishing or synthetic media";
    } else if (result.is_phishing) {
        result.recommendation = "quarantine and verify through an out-of-band channel";
    } else if (risk >= options.risk_threshold * 0.6) {
        result.recommendation = "treat with caution and inspect manually";
    } else {
        result.recommendation = "no action required";
    }
    std::sort(result.suspicious_elements.begin(), result.suspicious_elements.end(),
              [](const SuspiciousElement& left, const SuspiciousElement& right) {
                  if (left.score != right.score) {
                      return left.score > right.score;
                  }
                  return left.description < right.description;
              });
    return result;
}

} // namespace jarvis::ml
