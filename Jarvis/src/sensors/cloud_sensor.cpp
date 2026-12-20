#define _CRT_SECURE_NO_WARNINGS

#include "cloud_sensor.h"

#include "crypto.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <sstream>

#ifdef _WIN32
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winhttp.h>
#pragma comment(lib, "winhttp.lib")
#endif

namespace jarvis::sensors {
namespace {

using Bytes = core::Crypto::Bytes;

std::string trim(const std::string& text) {
    std::size_t begin = 0;
    std::size_t end = text.size();
    while (begin < end && std::isspace(static_cast<unsigned char>(text[begin]))) {
        ++begin;
    }
    while (end > begin && std::isspace(static_cast<unsigned char>(text[end - 1]))) {
        --end;
    }
    return text.substr(begin, end - begin);
}

std::string lowercase(std::string text) {
    for (char& c : text) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return text;
}

std::string replace_all(std::string text, const std::string& from, const std::string& to) {
    if (from.empty()) {
        return text;
    }
    std::size_t position = 0;
    while ((position = text.find(from, position)) != std::string::npos) {
        text.replace(position, from.size(), to);
        position += to.size();
    }
    return text;
}

std::string json_escape(const std::string& text) {
    std::string result;
    result.reserve(text.size() + 8);
    for (char c : text) {
        switch (c) {
        case '"': result += "\\\""; break;
        case '\\': result += "\\\\"; break;
        case '\n': result += "\\n"; break;
        case '\r': result += "\\r"; break;
        case '\t': result += "\\t"; break;
        default:
            if (static_cast<unsigned char>(c) < 0x20) {
                char buffer[8] = {};
                std::snprintf(buffer, sizeof(buffer), "\\u%04x",
                              static_cast<unsigned int>(static_cast<unsigned char>(c)));
                result += buffer;
            } else {
                result.push_back(c);
            }
            break;
        }
    }
    return result;
}

std::string json_unescape(const std::string& text) {
    std::string result;
    result.reserve(text.size());
    for (std::size_t i = 0; i < text.size(); ++i) {
        if (text[i] != '\\' || i + 1 >= text.size()) {
            result.push_back(text[i]);
            continue;
        }
        const char next = text[++i];
        switch (next) {
        case 'n': result.push_back('\n'); break;
        case 'r': result.push_back('\r'); break;
        case 't': result.push_back('\t'); break;
        case '"': result.push_back('"'); break;
        case '\\': result.push_back('\\'); break;
        case '/': result.push_back('/'); break;
        default: result.push_back(next); break;
        }
    }
    return result;
}

std::string format_utc(const char* format) {
    const std::time_t now = std::time(nullptr);
    std::tm tm{};
#ifdef _WIN32
    gmtime_s(&tm, &now);
#else
    gmtime_r(&now, &tm);
#endif
    char buffer[64] = {};
    std::strftime(buffer, sizeof(buffer), format, &tm);
    return buffer;
}

std::string sha256_hex(const std::string& data) {
    return core::Crypto::to_hex(core::Crypto::hash_sha256(std::string_view(data)));
}

Bytes hmac_sha256(const Bytes& key, const std::string& data) {
    return core::Crypto::hmac_sha256(std::string_view(data), key);
}

#ifdef _WIN32
std::wstring widen_utf8(const std::string& text) {
    if (text.empty()) {
        return {};
    }
    const int size = MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()),
                                         nullptr, 0);
    std::wstring result(static_cast<std::size_t>(size), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), result.data(), size);
    return result;
}

std::string narrow_utf8(const std::wstring& text) {
    if (text.empty()) {
        return {};
    }
    const int size = WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()),
                                         nullptr, 0, nullptr, nullptr);
    if (size <= 0) {
        return {};
    }
    std::string result(static_cast<std::size_t>(size), '\0');
    WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), result.data(), size,
                        nullptr, nullptr);
    return result;
}

struct ParsedUrl {
    bool secure = false;
    std::string host;
    std::string path = "/";
    std::string query;
    std::uint16_t port = 80;
};

ParsedUrl parse_url(const std::string& url) {
    ParsedUrl result;
    std::string rest = url;
    if (rest.rfind("https://", 0) == 0) {
        result.secure = true;
        rest = rest.substr(8);
    } else if (rest.rfind("http://", 0) == 0) {
        rest = rest.substr(7);
    }
    const std::size_t slash = rest.find('/');
    std::string authority = slash == std::string::npos ? rest : rest.substr(0, slash);
    std::string path = slash == std::string::npos ? "/" : rest.substr(slash);
    const std::size_t question = path.find('?');
    if (question != std::string::npos) {
        result.query = path.substr(question + 1);
        path = path.substr(0, question);
    }
    const std::size_t colon = authority.find(':');
    if (colon != std::string::npos) {
        try {
            result.port = static_cast<std::uint16_t>(std::stoi(authority.substr(colon + 1)));
        } catch (...) {
            result.port = 0;
        }
        authority = authority.substr(0, colon);
    }
    if (result.port == 0) {
        result.port = result.secure ? 443 : 80;
    }
    result.host = authority;
    result.path = path.empty() ? "/" : path;
    return result;
}

struct HttpResult {
    int status = 0;
    std::string body;
    bool ok = false;
};

HttpResult http_request(const ParsedUrl& url, const std::map<std::string, std::string>& headers,
                        const std::string& body, int timeout_ms) {
    HttpResult result;
    HINTERNET session = WinHttpOpen(L"JarvisCloudSensor/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY,
                                    WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (session == nullptr) {
        return result;
    }
    WinHttpSetTimeouts(session, timeout_ms, timeout_ms, timeout_ms, timeout_ms);
    const std::wstring host = widen_utf8(url.host);
    HINTERNET connection = WinHttpConnect(session, host.c_str(), url.port, 0);
    if (connection == nullptr) {
        WinHttpCloseHandle(session);
        return result;
    }
    const std::string target = url.query.empty() ? url.path : url.path + "?" + url.query;
    HINTERNET request = WinHttpOpenRequest(
        connection, L"GET", widen_utf8(target).c_str(), nullptr, WINHTTP_NO_REFERER,
        WINHTTP_DEFAULT_ACCEPT_TYPES, url.secure ? WINHTTP_FLAG_SECURE : 0);
    if (request == nullptr) {
        WinHttpCloseHandle(connection);
        WinHttpCloseHandle(session);
        return result;
    }
    std::wstring header_block;
    for (const auto& [key, value] : headers) {
        header_block += widen_utf8(key) + L": " + widen_utf8(value) + L"\r\n";
    }
    if (!header_block.empty()) {
        WinHttpAddRequestHeaders(request, header_block.c_str(),
                                 static_cast<DWORD>(header_block.size()), WINHTTP_ADDREQ_FLAG_ADD);
    }
    BOOL sent = WinHttpSendRequest(request, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                                   body.empty() ? WINHTTP_NO_REQUEST_DATA
                                                : const_cast<char*>(body.data()),
                                   static_cast<DWORD>(body.size()), 0, 0);
    if (sent) {
        sent = WinHttpReceiveResponse(request, nullptr);
    }
    if (sent) {
        DWORD status = 0;
        DWORD size = sizeof(status);
        if (WinHttpQueryHeaders(request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                WINHTTP_HEADER_NAME_BY_INDEX, &status, &size,
                                WINHTTP_NO_HEADER_INDEX)) {
            result.status = static_cast<int>(status);
        }
        result.ok = result.status >= 200 && result.status < 300;
        for (;;) {
            DWORD available = 0;
            if (!WinHttpQueryDataAvailable(request, &available) || available == 0) {
                break;
            }
            std::string chunk(available, '\0');
            DWORD read = 0;
            if (!WinHttpReadData(request, chunk.data(), available, &read)) {
                break;
            }
            if (read == 0) {
                break;
            }
            result.body.append(chunk.data(), read);
            if (result.body.size() > 32 * 1024 * 1024) {
                break;
            }
        }
    }
    WinHttpCloseHandle(request);
    WinHttpCloseHandle(connection);
    WinHttpCloseHandle(session);
    return result;
}
#endif

std::string canonical_query(const std::string& query) {
    if (query.empty()) {
        return {};
    }
    std::vector<std::string> parts;
    std::size_t start = 0;
    while (start <= query.size()) {
        const std::size_t ampersand = query.find('&', start);
        if (ampersand == std::string::npos) {
            parts.push_back(query.substr(start));
            break;
        }
        parts.push_back(query.substr(start, ampersand - start));
        start = ampersand + 1;
    }
    std::sort(parts.begin(), parts.end());
    std::string result;
    for (std::size_t i = 0; i < parts.size(); ++i) {
        if (i != 0) {
            result.push_back('&');
        }
        result += parts[i];
    }
    return result;
}

#ifdef _WIN32
void sign_aws_request(const ParsedUrl& url, const CloudProvider& provider,
                      const std::string& service, std::map<std::string, std::string>& headers) {
    const std::string region = provider.region.empty() ? "us-east-1" : provider.region;
    const std::string amz_date = format_utc("%Y%m%dT%H%M%SZ");
    const std::string date = format_utc("%Y%m%d");
    headers["host"] = url.host;
    headers["x-amz-date"] = amz_date;
    if (!provider.credentials.session_token.empty()) {
        headers["x-amz-security-token"] = provider.credentials.session_token;
    }
    std::string canonical_headers;
    std::string signed_headers;
    for (const auto& [key, value] : headers) {
        canonical_headers += key + ":" + trim(value) + "\n";
        if (!signed_headers.empty()) {
            signed_headers.push_back(';');
        }
        signed_headers += key;
    }
    const std::string payload_hash = sha256_hex({});
    const std::string canonical_request = "GET\n" + url.path + "\n" + canonical_query(url.query) +
                                          "\n" + canonical_headers + "\n" + signed_headers + "\n" +
                                          payload_hash;
    const std::string scope = date + "/" + region + "/" + service + "/aws4_request";
    const std::string string_to_sign = "AWS4-HMAC-SHA256\n" + amz_date + "\n" + scope + "\n" +
                                       sha256_hex(canonical_request);
    const std::string key_text = "AWS4" + provider.credentials.secret_key;
    const Bytes key_bytes(key_text.begin(), key_text.end());
    const Bytes k_date = hmac_sha256(key_bytes, date);
    const Bytes k_region = hmac_sha256(k_date, region);
    const Bytes k_service = hmac_sha256(k_region, service);
    const Bytes k_signing = hmac_sha256(k_service, "aws4_request");
    const std::string signature = core::Crypto::to_hex(hmac_sha256(k_signing, string_to_sign));
    headers["authorization"] =
        "AWS4-HMAC-SHA256 Credential=" + provider.credentials.access_key + "/" + scope +
        ", SignedHeaders=" + signed_headers + ", Signature=" + signature;
}
#endif

std::string json_string_value(const std::string& object, const std::string& key) {
    const std::string needle = "\"" + key + "\"";
    std::size_t position = object.find(needle);
    if (position == std::string::npos) {
        return {};
    }
    position = object.find(':', position + needle.size());
    if (position == std::string::npos) {
        return {};
    }
    ++position;
    while (position < object.size() &&
           std::isspace(static_cast<unsigned char>(object[position]))) {
        ++position;
    }
    if (position >= object.size() || object[position] != '"') {
        std::size_t end = position;
        while (end < object.size() && object[end] != ',' && object[end] != '}') {
            ++end;
        }
        return trim(object.substr(position, end - position));
    }
    ++position;
    std::string result;
    bool escaped = false;
    while (position < object.size()) {
        const char c = object[position];
        if (escaped) {
            result.push_back('\\');
            result.push_back(c);
            escaped = false;
        } else if (c == '\\') {
            escaped = true;
        } else if (c == '"') {
            break;
        } else {
            result.push_back(c);
        }
        ++position;
    }
    return json_unescape(result);
}

std::string json_first(const std::string& object, std::initializer_list<const char*> keys) {
    for (const char* key : keys) {
        const std::string value = json_string_value(object, key);
        if (!value.empty()) {
            return value;
        }
    }
    return {};
}

std::vector<std::string> split_objects(const std::string& text, std::size_t start) {
    std::vector<std::string> result;
    std::size_t position = start;
    while (position < text.size()) {
        while (position < text.size() &&
               (std::isspace(static_cast<unsigned char>(text[position])) ||
                text[position] == ',')) {
            ++position;
        }
        if (position >= text.size() || text[position] == ']') {
            break;
        }
        if (text[position] != '{') {
            ++position;
            continue;
        }
        const std::size_t object_start = position;
        int depth = 0;
        bool in_string = false;
        bool escaped = false;
        while (position < text.size()) {
            const char c = text[position];
            if (in_string) {
                if (escaped) {
                    escaped = false;
                } else if (c == '\\') {
                    escaped = true;
                } else if (c == '"') {
                    in_string = false;
                }
            } else if (c == '"') {
                in_string = true;
            } else if (c == '{') {
                ++depth;
            } else if (c == '}') {
                --depth;
                if (depth == 0) {
                    ++position;
                    result.push_back(text.substr(object_start, position - object_start));
                    break;
                }
            }
            ++position;
        }
        if (depth != 0) {
            break;
        }
    }
    return result;
}

std::vector<std::string> extract_objects(const std::string& body, const std::string& key) {
    const std::string text = trim(body);
    if (text.empty()) {
        return {};
    }
    if (text.front() == '[') {
        return split_objects(text, 1);
    }
    if (text.front() == '{') {
        if (!key.empty()) {
            const std::string needle = "\"" + key + "\"";
            const std::size_t position = text.find(needle);
            if (position != std::string::npos) {
                const std::size_t bracket = text.find('[', position);
                if (bracket != std::string::npos) {
                    const auto values = split_objects(text, bracket + 1);
                    if (!values.empty()) {
                        return values;
                    }
                }
            }
        }
        return {text};
    }
    return {};
}

std::string infer_severity(const std::string& object) {
    const std::string lower = lowercase(object);
    if (lower.find("critical") != std::string::npos) return "critical";
    if (lower.find("high") != std::string::npos) return "high";
    if (lower.find("medium") != std::string::npos) return "medium";
    if (lower.find("warning") != std::string::npos) return "warning";
    if (lower.find("low") != std::string::npos) return "low";
    return "info";
}

std::string normalize_topic_segment(std::string text) {
    text = lowercase(text);
    for (char& c : text) {
        if (!std::isalnum(static_cast<unsigned char>(c))) {
            c = '_';
        }
    }
    while (!text.empty() && text.front() == '_') {
        text.erase(text.begin());
    }
    while (!text.empty() && text.back() == '_') {
        text.pop_back();
    }
    return text;
}

std::string service_identifier(CloudServiceType type) {
    switch (type) {
    case CloudServiceType::CloudTrail: return "cloudtrail";
    case CloudServiceType::GuardDuty: return "guardduty";
    case CloudServiceType::AwsConfig: return "config";
    case CloudServiceType::VpcFlow: return "vpc_flow";
    case CloudServiceType::AzureMonitor: return "monitor";
    case CloudServiceType::AzureDefender: return "defender";
    case CloudServiceType::AzureActivity: return "activity";
    case CloudServiceType::AzureNsg: return "nsg";
    case CloudServiceType::GcpAudit: return "audit";
    case CloudServiceType::GcpSecurity: return "scc";
    case CloudServiceType::GcpVpcFlow: return "vpc_flow";
    case CloudServiceType::YandexAudit: return "audit";
    case CloudServiceType::YandexSecurity: return "scc";
    case CloudServiceType::Unknown: break;
    }
    return "unknown";
}

std::string build_url(const CloudProvider& provider, const std::string& service) {
    const std::string region = provider.region.empty() ? "us-east-1" : provider.region;
    std::string url;
    switch (provider.type) {
    case CloudProviderType::Aws:
        if (service == "guardduty") {
            url = "https://guardduty." + region + ".amazonaws.com/detector";
        } else if (service == "config") {
            url = "https://config." + region + ".amazonaws.com/";
        } else if (service == "vpc_flow") {
            url = "https://logs." + region + ".amazonaws.com/";
        } else {
            url = "https://cloudtrail." + region + ".amazonaws.com/";
        }
        break;
    case CloudProviderType::Azure: {
        const std::string subscription = provider.credentials.subscription_id;
        if (service == "monitor") {
            url = "https://management.azure.com/subscriptions/" + subscription +
                  "/providers/Microsoft.Insights/metricAlerts?api-version=2023-01-01";
        } else if (service == "defender") {
            url = "https://management.azure.com/subscriptions/" + subscription +
                  "/providers/Microsoft.Security/alerts?api-version=2022-01-01";
        } else if (service == "nsg") {
            url = "https://management.azure.com/subscriptions/" + subscription +
                  "/providers/Microsoft.Network/networkWatchers?api-version=2023-05-01";
        } else {
            url = "https://management.azure.com/subscriptions/" + subscription +
                  "/providers/Microsoft.Insights/eventtypes/management/values"
                  "?api-version=2015-04-01";
        }
        break;
    }
    case CloudProviderType::Gcp:
        if (service == "scc") {
            url = "https://securitycenter.googleapis.com/v1/organizations/" +
                  provider.credentials.project_id + "/sources/-/findings";
        } else {
            url = "https://logging.googleapis.com/v2/entries:list";
        }
        break;
    case CloudProviderType::Yandex:
        if (service == "scc") {
            url = "https://securitycenter.api.cloud.yandex.net/security/v1/findings";
        } else {
            url = "https://logging.api.cloud.yandex.net/logging/v1/entries";
        }
        break;
    }
    if (!provider.endpoint.empty()) {
        url = provider.endpoint;
        url = replace_all(url, "{service}", service);
        url = replace_all(url, "{region}", region);
        url = replace_all(url, "{subscription}", provider.credentials.subscription_id);
        url = replace_all(url, "{project}", provider.credentials.project_id);
    }
    return url;
}

std::string aws_signing_service(const std::string& service) {
    if (service == "guardduty") return "guardduty";
    if (service == "config") return "config";
    if (service == "vpc_flow") return "logs";
    return "cloudtrail";
}

bool credentials_valid(const CloudProvider& provider, std::string& reason) {
    switch (provider.type) {
    case CloudProviderType::Aws:
        if (provider.credentials.access_key.empty() ||
            provider.credentials.secret_key.empty()) {
            reason = "aws access key or secret key is missing";
            return false;
        }
        return true;
    case CloudProviderType::Azure:
        if (provider.credentials.token.empty() && (provider.credentials.client_id.empty() ||
                                                   provider.credentials.client_secret.empty() ||
                                                   provider.credentials.tenant_id.empty())) {
            reason = "azure bearer token or client credentials are missing";
            return false;
        }
        return true;
    case CloudProviderType::Gcp:
    case CloudProviderType::Yandex:
        if (provider.credentials.token.empty() && provider.credentials.service_account.empty() &&
            provider.credentials.project_id.empty()) {
            reason = "gcp/yandex token or service account is missing";
            return false;
        }
        return true;
    }
    return false;
}

bool body_indicates_quota(const std::string& body) {
    const std::string lower = lowercase(body);
    return lower.find("quota") != std::string::npos ||
           lower.find("throttl") != std::string::npos ||
           lower.find("rate limit") != std::string::npos ||
           lower.find("too many requests") != std::string::npos ||
           lower.find("requestlimitexceeded") != std::string::npos;
}

} // namespace

const char* to_string(CloudProviderType type) {
    switch (type) {
    case CloudProviderType::Aws: return "aws";
    case CloudProviderType::Azure: return "azure";
    case CloudProviderType::Gcp: return "gcp";
    case CloudProviderType::Yandex: return "yandex";
    }
    return "unknown";
}

const char* to_string(CloudServiceType type) {
    switch (type) {
    case CloudServiceType::CloudTrail: return "cloudtrail";
    case CloudServiceType::GuardDuty: return "guardduty";
    case CloudServiceType::AwsConfig: return "config";
    case CloudServiceType::VpcFlow: return "vpc_flow";
    case CloudServiceType::AzureMonitor: return "monitor";
    case CloudServiceType::AzureDefender: return "defender";
    case CloudServiceType::AzureActivity: return "activity";
    case CloudServiceType::AzureNsg: return "nsg";
    case CloudServiceType::GcpAudit: return "audit";
    case CloudServiceType::GcpSecurity: return "scc";
    case CloudServiceType::GcpVpcFlow: return "vpc_flow";
    case CloudServiceType::YandexAudit: return "audit";
    case CloudServiceType::YandexSecurity: return "scc";
    case CloudServiceType::Unknown: break;
    }
    return "unknown";
}

std::optional<CloudProviderType> parse_provider_type(const std::string& text) {
    const std::string value = lowercase(trim(text));
    if (value == "aws" || value == "amazon") return CloudProviderType::Aws;
    if (value == "azure" || value == "microsoft") return CloudProviderType::Azure;
    if (value == "gcp" || value == "google") return CloudProviderType::Gcp;
    if (value == "yandex" || value == "yc" || value == "yandex_cloud") {
        return CloudProviderType::Yandex;
    }
    return std::nullopt;
}

CloudServiceType parse_service_type(const std::string& text) {
    const std::string value = lowercase(trim(text));
    if (value == "cloudtrail") return CloudServiceType::CloudTrail;
    if (value == "guardduty") return CloudServiceType::GuardDuty;
    if (value == "config" || value == "aws_config") return CloudServiceType::AwsConfig;
    if (value == "vpc_flow" || value == "vpcflow" || value == "vpc-flow") {
        return CloudServiceType::VpcFlow;
    }
    if (value == "monitor" || value == "azure_monitor") return CloudServiceType::AzureMonitor;
    if (value == "defender" || value == "azure_defender") return CloudServiceType::AzureDefender;
    if (value == "activity" || value == "activity_log") {
        return CloudServiceType::AzureActivity;
    }
    if (value == "nsg" || value == "nsg_flow") return CloudServiceType::AzureNsg;
    if (value == "audit" || value == "gcp_audit") return CloudServiceType::GcpAudit;
    if (value == "scc" || value == "security_command_center") {
        return CloudServiceType::GcpSecurity;
    }
    if (value == "yandex_audit" || value == "yandex_scc") {
        return value == "yandex_scc" ? CloudServiceType::YandexSecurity
                                     : CloudServiceType::YandexAudit;
    }
    return CloudServiceType::Unknown;
}

bool CloudCredentials::empty() const {
    return access_key.empty() && secret_key.empty() && session_token.empty() &&
           tenant_id.empty() && client_id.empty() && client_secret.empty() &&
           subscription_id.empty() && project_id.empty() && service_account.empty() &&
           private_key.empty() && token.empty() && folder_id.empty();
}

std::string CloudEvent::topic() const {
    std::string provider_name = to_string(provider);
    std::string segment = normalize_topic_segment(service);
    if (segment.empty()) {
        segment = "unknown";
    }
    return "cloud." + provider_name + "." + segment;
}

std::string CloudEvent::summary() const {
    std::ostringstream os;
    os << '[' << to_string(provider) << '/' << service << "] " << severity << ' ' << event_type;
    if (!resource.empty()) {
        os << " resource=" << resource;
    }
    os << ": " << message.substr(0, 200);
    return os.str();
}

std::string CloudEvent::json() const {
    std::ostringstream os;
    os << '{';
    os << "\"id\":\"" << json_escape(id) << "\",";
    os << "\"provider\":\"" << to_string(provider) << "\",";
    os << "\"provider_id\":\"" << json_escape(provider_id) << "\",";
    os << "\"service\":\"" << json_escape(service) << "\",";
    os << "\"region\":\"" << json_escape(region) << "\",";
    os << "\"event_type\":\"" << json_escape(event_type) << "\",";
    os << "\"severity\":\"" << json_escape(severity) << "\",";
    os << "\"resource\":\"" << json_escape(resource) << "\",";
    os << "\"action\":\"" << json_escape(action) << "\",";
    os << "\"message\":\"" << json_escape(message) << "\",";
    os << "\"raw\":\"" << json_escape(raw) << "\",";
    os << "\"fields\":{";
    bool first = true;
    for (const auto& [key, value] : fields) {
        if (!first) {
            os << ',';
        }
        first = false;
        os << '"' << json_escape(key) << "\":\"" << json_escape(value) << '"';
    }
    os << "}}";
    return os.str();
}

std::string Misconfiguration::json() const {
    std::ostringstream os;
    os << '{';
    os << "\"provider_id\":\"" << json_escape(provider_id) << "\",";
    os << "\"severity\":\"" << json_escape(severity) << "\",";
    os << "\"check\":\"" << json_escape(check) << "\",";
    os << "\"resource\":\"" << json_escape(resource) << "\",";
    os << "\"description\":\"" << json_escape(description) << "\",";
    os << "\"recommendation\":\"" << json_escape(recommendation) << "\"";
    os << '}';
    return os.str();
}

CloudSensor::CloudSensor(EventBus* bus, Logger* logger)
    : CloudSensor(bus, logger, Options{}) {}

CloudSensor::CloudSensor(EventBus* bus, Logger* logger, Options options)
    : bus_(bus), logger_(logger), options_(std::move(options)) {
    if (logger_ == nullptr) {
        logger_ = &Logger::instance();
    }
}

CloudSensor::~CloudSensor() {
    stop();
}

bool CloudSensor::start() {
    std::lock_guard<std::mutex> lifecycle_lock(lifecycle_mutex_);
    if (running_.load(std::memory_order_acquire)) {
        return true;
    }
    running_.store(true, std::memory_order_release);
    std::vector<CloudProvider> to_start;
    {
        std::lock_guard<std::mutex> lock(providers_mutex_);
        for (const auto& [id, provider] : providers_) {
            if (provider.enabled) {
                to_start.push_back(provider);
            }
        }
    }
    for (const auto& provider : to_start) {
        spawn(provider);
    }
    if (logger_ != nullptr) {
        logger_->info("cloud sensor started",
                      Logger::make_context({{"providers", std::to_string(to_start.size())}}));
    }
    return true;
}

void CloudSensor::stop() {
    std::lock_guard<std::mutex> lifecycle_lock(lifecycle_mutex_);
    if (!running_.exchange(false, std::memory_order_acq_rel)) {
        return;
    }
    std::vector<std::shared_ptr<ProviderState>> states;
    {
        std::lock_guard<std::mutex> lock(providers_mutex_);
        for (auto& [id, state] : states_) {
            (void)id;
            state->active.store(false, std::memory_order_release);
            states.push_back(state);
        }
    }
    for (auto& state : states) {
        if (state->worker.joinable()) {
            state->worker.join();
        }
    }
    {
        std::lock_guard<std::mutex> lock(providers_mutex_);
        states_.clear();
    }
    if (logger_ != nullptr) {
        logger_->info("cloud sensor stopped");
    }
}

bool CloudSensor::running() const noexcept {
    return running_.load(std::memory_order_acquire);
}

bool CloudSensor::add_provider(const CloudProvider& provider) {
    CloudProvider normalized = provider;
    if (normalized.id.empty()) {
        normalized.id = core::Crypto::generate_random_uuid();
    }
    if (normalized.name.empty()) {
        normalized.name = normalized.id;
    }
    if (normalized.services.empty()) {
        switch (normalized.type) {
        case CloudProviderType::Aws:
            normalized.services = {"cloudtrail", "guardduty", "config", "vpc_flow"};
            break;
        case CloudProviderType::Azure:
            normalized.services = {"activity", "monitor", "defender", "nsg"};
            break;
        case CloudProviderType::Gcp:
            normalized.services = {"audit", "scc", "vpc_flow"};
            break;
        case CloudProviderType::Yandex:
            normalized.services = {"audit", "scc"};
            break;
        }
    }
    if (normalized.credentials.empty()) {
        if (logger_ != nullptr) {
            logger_->critical("cloud provider added without credentials (will fail on poll)",
                              Logger::make_context({{"provider", normalized.id},
                                                    {"type", to_string(normalized.type)}}));
        }
    }
    {
        std::lock_guard<std::mutex> lock(providers_mutex_);
        if (providers_.count(normalized.id) != 0) {
            if (logger_ != nullptr) {
                logger_->warn("cloud provider already exists",
                              Logger::make_context({{"provider", normalized.id}}));
            }
            return false;
        }
        providers_[normalized.id] = normalized;
    }
    if (running_.load(std::memory_order_acquire) && normalized.enabled) {
        spawn(normalized);
    }
    if (logger_ != nullptr) {
        logger_->info("cloud provider added",
                      Logger::make_context({{"provider", normalized.id},
                                            {"type", to_string(normalized.type)}}));
    }
    return true;
}

bool CloudSensor::remove_provider(const std::string& id) {
    stop_provider(id);
    std::lock_guard<std::mutex> lock(providers_mutex_);
    const auto erased = providers_.erase(id);
    if (erased != 0 && logger_ != nullptr) {
        logger_->info("cloud provider removed", Logger::make_context({{"provider", id}}));
    }
    return erased != 0;
}

std::vector<CloudProvider> CloudSensor::providers() const {
    std::lock_guard<std::mutex> lock(providers_mutex_);
    std::vector<CloudProvider> result;
    result.reserve(providers_.size());
    for (const auto& [id, provider] : providers_) {
        (void)id;
        result.push_back(provider);
    }
    return result;
}

std::shared_ptr<CloudSensor::ProviderState> CloudSensor::spawn(const CloudProvider& provider) {
    auto state = std::make_shared<ProviderState>();
    state->active.store(true, std::memory_order_release);
    state->interval = provider.poll_interval;
    {
        std::lock_guard<std::mutex> lock(providers_mutex_);
        states_[provider.id] = state;
    }
    state->worker = std::thread(&CloudSensor::run_provider, this, provider.id, state);
    return state;
}

void CloudSensor::stop_provider(const std::string& id) {
    std::shared_ptr<ProviderState> state;
    {
        std::lock_guard<std::mutex> lock(providers_mutex_);
        const auto found = states_.find(id);
        if (found == states_.end()) {
            return;
        }
        state = found->second;
        states_.erase(found);
    }
    state->active.store(false, std::memory_order_release);
    if (state->worker.joinable()) {
        state->worker.join();
    }
}

std::size_t CloudSensor::poll_provider(const std::string& id) {
    CloudProvider provider;
    {
        std::lock_guard<std::mutex> lock(providers_mutex_);
        const auto found = providers_.find(id);
        if (found == providers_.end()) {
            return 0;
        }
        provider = found->second;
    }
    ProviderState state;
    return poll_once(provider, state);
}

void CloudSensor::run_provider(std::string id, std::shared_ptr<ProviderState> state) {
    CloudProvider provider;
    {
        std::lock_guard<std::mutex> lock(providers_mutex_);
        const auto found = providers_.find(id);
        if (found == providers_.end()) {
            return;
        }
        provider = found->second;
    }
    while (running_.load(std::memory_order_acquire) &&
           state->active.load(std::memory_order_acquire)) {
        try {
            poll_once(provider, *state);
        } catch (const std::exception& e) {
            if (logger_ != nullptr) {
                logger_->error("cloud provider poll failed: " + std::string(e.what()),
                               Logger::make_context({{"provider", id}}));
            }
            std::lock_guard<std::mutex> lock(stats_mutex_);
            stats_.errors += 1;
        }
        auto wait = provider.poll_interval + state->backoff;
        if (wait.count() <= 0) {
            wait = std::chrono::milliseconds(1000);
        }
        const auto deadline = std::chrono::steady_clock::now() + wait;
        while (running_.load(std::memory_order_acquire) &&
               state->active.load(std::memory_order_acquire) &&
               std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
    }
}

std::size_t CloudSensor::poll_once(const CloudProvider& provider, ProviderState& state) {
    {
        std::lock_guard<std::mutex> lock(stats_mutex_);
        stats_.polls += 1;
    }
    std::string reason;
    if (!credentials_valid(provider, reason)) {
        if (logger_ != nullptr) {
            logger_->critical("cloud provider credentials are invalid: " + reason,
                              Logger::make_context({{"provider", provider.id},
                                                    {"type", to_string(provider.type)}}));
        }
        {
            std::lock_guard<std::mutex> lock(stats_mutex_);
            stats_.auth_errors += 1;
            stats_.errors += 1;
        }
        CloudEvent event;
        event.id = core::Crypto::generate_random_uuid();
        event.timestamp = std::chrono::system_clock::now();
        event.provider = provider.type;
        event.provider_id = provider.id;
        event.service = "credentials";
        event.region = provider.region;
        event.event_type = "credential_error";
        event.severity = "critical";
        event.message = reason;
        event.raw = reason;
        publish(std::move(event));
        return 0;
    }

    std::size_t total = 0;
    for (const auto& service_name : provider.services) {
        const CloudServiceType service = parse_service_type(service_name);
        const std::string identifier = service == CloudServiceType::Unknown
                                           ? normalize_topic_segment(service_name)
                                           : service_identifier(service);
        const std::string url = build_url(provider, identifier);
        if (url.empty()) {
            continue;
        }
#ifdef _WIN32
        const ParsedUrl parsed = parse_url(url);
        std::map<std::string, std::string> headers;
        if (!provider.credentials.token.empty()) {
            headers["authorization"] = "Bearer " + provider.credentials.token;
        }
        if (provider.type == CloudProviderType::Aws) {
            headers["x-amz-target"] = identifier;
            headers["content-type"] = "application/x-amz-json-1.1";
        }
        if (provider.type == CloudProviderType::Aws &&
            !provider.credentials.access_key.empty() &&
            !provider.credentials.secret_key.empty()) {
            sign_aws_request(parsed, provider, aws_signing_service(identifier), headers);
        }
        const HttpResult response =
            http_request(parsed, headers, {}, static_cast<int>(options_.request_timeout.count()));
        if (response.status == 401 || response.status == 403) {
            const bool quota = body_indicates_quota(response.body);
            if (quota) {
                state.backoff = state.backoff.count() == 0
                                    ? std::chrono::milliseconds(5000)
                                    : std::min(state.backoff * 2, provider.max_backoff);
                if (logger_ != nullptr) {
                    logger_->warn("cloud provider quota exceeded, reducing poll frequency",
                                  Logger::make_context({{"provider", provider.id},
                                                        {"service", identifier},
                                                        {"backoff_ms",
                                                         std::to_string(state.backoff.count())}}));
                }
                std::lock_guard<std::mutex> lock(stats_mutex_);
                stats_.throttled += 1;
                continue;
            }
            if (logger_ != nullptr) {
                logger_->critical("cloud provider credentials rejected",
                                  Logger::make_context({{"provider", provider.id},
                                                        {"service", identifier},
                                                        {"status", std::to_string(response.status)}}));
            }
            std::lock_guard<std::mutex> lock(stats_mutex_);
            stats_.auth_errors += 1;
            stats_.errors += 1;
            CloudEvent event;
            event.id = core::Crypto::generate_random_uuid();
            event.provider = provider.type;
            event.provider_id = provider.id;
            event.service = identifier;
            event.region = provider.region;
            event.event_type = "credential_error";
            event.severity = "critical";
            event.message = "cloud provider rejected credentials";
            event.raw = response.body;
            publish(std::move(event));
            return total;
        }
        if (response.status == 429) {
            state.backoff = state.backoff.count() == 0
                                ? std::chrono::milliseconds(5000)
                                : std::min(state.backoff * 2, provider.max_backoff);
            if (logger_ != nullptr) {
                logger_->warn("cloud provider rate limited, reducing poll frequency",
                              Logger::make_context({{"provider", provider.id},
                                                    {"service", identifier},
                                                    {"backoff_ms",
                                                     std::to_string(state.backoff.count())}}));
            }
            std::lock_guard<std::mutex> lock(stats_mutex_);
            stats_.throttled += 1;
            continue;
        }
        if (!response.ok) {
            state.backoff = state.backoff.count() == 0
                                ? std::chrono::milliseconds(2000)
                                : std::min(state.backoff * 2, provider.max_backoff);
            if (logger_ != nullptr) {
                logger_->warn("cloud provider request failed",
                              Logger::make_context({{"provider", provider.id},
                                                    {"service", identifier},
                                                    {"status", std::to_string(response.status)}}));
            }
            std::lock_guard<std::mutex> lock(stats_mutex_);
            stats_.errors += 1;
            continue;
        }
        state.backoff = std::chrono::milliseconds(0);
        const auto objects = extract_objects(response.body, "events");
        if (objects.empty()) {
            const auto findings = extract_objects(response.body, "findings");
            for (const auto& object : findings) {
                CloudEvent event;
                event.id = core::Crypto::generate_random_uuid();
                event.timestamp = std::chrono::system_clock::now();
                event.provider = provider.type;
                event.provider_id = provider.id;
                event.service = identifier;
                event.region = provider.region;
                event.event_type = "finding";
                event.severity = json_first(object, {"severity", "Severity"});
                if (event.severity.empty()) {
                    event.severity = infer_severity(object);
                }
                event.resource = json_first(object, {"resourceName", "resource", "Resource"});
                event.action = json_first(object, {"category", "state"});
                event.message = json_first(object, {"description", "message", "title"});
                event.raw = object;
                publish(std::move(event));
                ++total;
                if (total >= options_.max_events_per_poll) {
                    break;
                }
            }
        } else {
            for (const auto& object : objects) {
                CloudEvent event;
                event.id = core::Crypto::generate_random_uuid();
                event.timestamp = std::chrono::system_clock::now();
                event.provider = provider.type;
                event.provider_id = provider.id;
                event.service = identifier;
                event.region = provider.region;
                event.event_type = json_first(object, {"eventType", "type", "eventName"});
                if (event.event_type.empty()) {
                    event.event_type = identifier;
                }
                event.severity = json_first(object, {"severity", "level", "severityText"});
                if (event.severity.empty()) {
                    event.severity = infer_severity(object);
                }
                event.resource = json_first(object, {"resource", "resourceName", "arn", "resourceId"});
                event.action = json_first(object, {"action", "eventName", "operation"});
                event.message = json_first(object, {"message", "description", "title", "detail"});
                if (event.message.empty()) {
                    event.message = event.event_type;
                }
                event.raw = object;
                event.fields["service"] = identifier;
                publish(std::move(event));
                ++total;
                if (total >= options_.max_events_per_poll) {
                    break;
                }
            }
        }
        if (total >= options_.max_events_per_poll) {
            break;
        }
#else
        (void)provider;
        (void)service;
        (void)url;
#endif
    }
    if (logger_ != nullptr && options_.debug_logging) {
        logger_->debug("cloud provider poll completed",
                       Logger::make_context({{"provider", provider.id},
                                             {"events", std::to_string(total)}}));
    }
    return total;
}

std::vector<Misconfiguration> CloudSensor::check_misconfigurations() const {
    std::vector<CloudProvider> snapshot;
    {
        std::lock_guard<std::mutex> lock(providers_mutex_);
        for (const auto& [id, provider] : providers_) {
            (void)id;
            snapshot.push_back(provider);
        }
    }
    std::vector<Misconfiguration> issues;
    for (const auto& provider : snapshot) {
        auto add = [&](const char* severity, const char* check, const std::string& resource,
                       const std::string& description, const std::string& recommendation) {
            Misconfiguration issue;
            issue.provider_id = provider.id;
            issue.severity = severity;
            issue.check = check;
            issue.resource = resource.empty() ? provider.id : resource;
            issue.description = description;
            issue.recommendation = recommendation;
            issues.push_back(issue);
        };
        if (provider.credentials.empty()) {
            add("critical", "credentials_missing", provider.id,
                "cloud provider has no credentials configured",
                "configure least-privilege credentials for the provider");
        }
        if (provider.type == CloudProviderType::Aws &&
            (provider.credentials.access_key.empty() || provider.credentials.secret_key.empty())) {
            add("critical", "aws_keys_missing", provider.id,
                "aws access key or secret key is missing",
                "provide an access key and secret key or use an instance role");
        }
        if (provider.type == CloudProviderType::Azure &&
            provider.credentials.token.empty() &&
            (provider.credentials.client_id.empty() || provider.credentials.tenant_id.empty() ||
             provider.credentials.client_secret.empty())) {
            add("critical", "azure_credentials_missing", provider.id,
                "azure bearer token or client credentials are incomplete",
                "configure tenant_id, client_id and client_secret or a bearer token");
        }
        if ((provider.type == CloudProviderType::Gcp ||
             provider.type == CloudProviderType::Yandex) &&
            provider.credentials.token.empty() && provider.credentials.service_account.empty()) {
            add("critical", "gcp_credentials_missing", provider.id,
                "gcp/yandex token or service account is missing",
                "configure a bearer token or a service account");
        }
        if (provider.region.empty() && provider.type != CloudProviderType::Azure) {
            add("medium", "region_missing", provider.id,
                "cloud provider region is not set",
                "set an explicit region to avoid cross-region blind spots");
        }
        if (provider.services.empty()) {
            add("low", "services_empty", provider.id,
                "cloud provider has no monitored services",
                "enable at least one audit or threat service");
        }
        for (const auto& service : provider.services) {
            if (service == "*") {
                add("medium", "service_wildcard", provider.id,
                    "wildcard service subscription may collect excessive data",
                    "list explicit services instead of a wildcard");
            }
        }
        if (provider.endpoint.rfind("http://", 0) == 0) {
            add("high", "endpoint_insecure", provider.endpoint,
                "cloud provider endpoint uses plain HTTP",
                "use HTTPS endpoints with certificate validation");
        }
        if (provider.poll_interval < std::chrono::seconds(5)) {
            add("low", "poll_interval_too_low", provider.id,
                "poll interval below five seconds may trigger provider throttling",
                "increase the poll interval to at least five seconds");
        }
        if ((provider.type == CloudProviderType::Aws && provider.services.size() > 0 &&
             provider.services.front() == "cloudtrail") &&
            provider.region.empty()) {
            add("medium", "cloudtrail_region_missing", provider.id,
                "cloudtrail is subscribed without an explicit region",
                "set the trail region to capture regional management events");
        }
    }
    for (const auto& issue : issues) {
        publish_misconfiguration(issue);
    }
    return issues;
}

void CloudSensor::publish_misconfiguration(const Misconfiguration& issue) const {
    if (logger_ != nullptr) {
        const bool critical = issue.severity == "critical";
        const std::string message = "cloud misconfiguration: " + issue.description;
        const std::string context = Logger::make_context(
            {{"provider", issue.provider_id},
             {"check", issue.check},
             {"severity", issue.severity},
             {"resource", issue.resource}});
        if (critical) {
            logger_->critical(message, context);
        } else {
            logger_->warn(message, context);
        }
    }
    if (bus_ == nullptr) {
        return;
    }
    auto event = EventBus::make_event("cloud.misconfiguration", "cloud_sensor", 0, issue);
    if (bus_->running()) {
        bus_->publish_async(std::move(event));
    } else {
        bus_->publish(event);
    }
}

void CloudSensor::publish(CloudEvent event) {
    if (event.id.empty()) {
        event.id = core::Crypto::generate_random_uuid();
    }
    const std::string topic = event.topic();
    {
        std::lock_guard<std::mutex> lock(stats_mutex_);
        stats_.events += 1;
    }
    if (logger_ != nullptr && options_.debug_logging) {
        logger_->debug("cloud event",
                       Logger::make_context({{"summary", event.summary()}, {"topic", topic}}));
    }
    if (bus_ == nullptr) {
        return;
    }
    auto bus_event = EventBus::make_event(topic, "cloud_sensor", 0, std::move(event));
    if (bus_->running()) {
        bus_->publish_async(std::move(bus_event));
    } else {
        bus_->publish(bus_event);
    }
}

CloudSensor::Stats CloudSensor::stats() const {
    std::lock_guard<std::mutex> lock(stats_mutex_);
    return stats_;
}

void CloudSensor::reset_stats() {
    std::lock_guard<std::mutex> lock(stats_mutex_);
    stats_ = Stats{};
}

} // namespace jarvis::sensors
