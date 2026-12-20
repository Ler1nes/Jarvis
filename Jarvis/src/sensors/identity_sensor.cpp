#define _CRT_SECURE_NO_WARNINGS

#include "identity_sensor.h"

#include "crypto.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <sstream>

#ifdef _WIN32
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winhttp.h>
#include <winevt.h>
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "wevtapi.lib")
#endif

namespace jarvis::sensors {
namespace {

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

std::chrono::system_clock::time_point parse_iso8601(const std::string& text) {
    int year = 1970;
    int month = 1;
    int day = 1;
    int hour = 0;
    int minute = 0;
    int second = 0;
    if (std::sscanf(text.c_str(), "%4d-%2d-%2dT%2d:%2d:%2d", &year, &month, &day, &hour, &minute,
                    &second) < 6) {
        return std::chrono::system_clock::now();
    }
    std::tm tm{};
    tm.tm_year = year - 1900;
    tm.tm_mon = month - 1;
    tm.tm_mday = day;
    tm.tm_hour = hour;
    tm.tm_min = minute;
    tm.tm_sec = second;
#ifdef _WIN32
    const std::time_t value = _mkgmtime(&tm);
#else
    const std::time_t value = timegm(&tm);
#endif
    if (value < 0) {
        return std::chrono::system_clock::now();
    }
    return std::chrono::system_clock::from_time_t(value);
}

std::string timestamp_iso(std::chrono::system_clock::time_point point) {
    const std::time_t value = std::chrono::system_clock::to_time_t(point);
    std::tm tm{};
#ifdef _WIN32
    gmtime_s(&tm, &value);
#else
    gmtime_r(&value, &tm);
#endif
    char buffer[32] = {};
    std::strftime(buffer, sizeof(buffer), "%Y-%m-%dT%H:%M:%SZ", &tm);
    return buffer;
}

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
    if (position >= object.size()) {
        return {};
    }
    if (object[position] != '"') {
        const std::size_t end = object.find_first_of(",}", position);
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

std::string json_sub_object(const std::string& object, const std::string& key) {
    const std::string needle = "\"" + key + "\"";
    std::size_t position = object.find(needle);
    if (position == std::string::npos) {
        return {};
    }
    position = object.find('{', position + needle.size());
    if (position == std::string::npos) {
        return {};
    }
    const std::size_t start = position;
    int depth = 0;
    bool in_string = false;
    bool escaped = false;
    while (position < object.size()) {
        const char c = object[position];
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
                return object.substr(start, position - start);
            }
        }
        ++position;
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

std::vector<std::string> extract_json_objects(const std::string& body) {
    const std::string text = trim(body);
    if (text.empty()) {
        return {};
    }
    if (text.front() == '[') {
        return split_objects(text, 1);
    }
    if (text.front() == '{') {
        const std::size_t value = text.find("\"value\"");
        if (value != std::string::npos) {
            const std::size_t bracket = text.find('[', value);
            if (bracket != std::string::npos) {
                const auto objects = split_objects(text, bracket + 1);
                if (!objects.empty()) {
                    return objects;
                }
            }
        }
        return {text};
    }
    return {};
}

std::string xml_text(const std::string& text, const std::string& element) {
    const std::string open = "<" + element;
    const std::string close = "</" + element + ">";
    std::size_t position = 0;
    while ((position = text.find(open, position)) != std::string::npos) {
        const std::size_t after = position + open.size();
        if (after < text.size() && text[after] != '>' && text[after] != ' ' &&
            text[after] != '\t' && text[after] != '\r' && text[after] != '\n') {
            position = after;
            continue;
        }
        const std::size_t start = text.find('>', after);
        if (start == std::string::npos) {
            break;
        }
        const std::size_t end = text.find(close, start + 1);
        if (end == std::string::npos) {
            break;
        }
        return trim(text.substr(start + 1, end - start - 1));
    }
    return {};
}

std::string xml_attribute(const std::string& text, const std::string& element,
                          const std::string& attribute) {
    const std::string open = "<" + element;
    const std::size_t position = text.find(open);
    if (position == std::string::npos) {
        return {};
    }
    const std::size_t end = text.find('>', position);
    if (end == std::string::npos) {
        return {};
    }
    const std::string tag = text.substr(position, end - position);
    const std::string key = attribute + "=\"";
    const std::size_t key_position = tag.find(key);
    if (key_position == std::string::npos) {
        return {};
    }
    const std::size_t value_start = key_position + key.size();
    const std::size_t value_end = tag.find('"', value_start);
    if (value_end == std::string::npos) {
        return {};
    }
    return tag.substr(value_start, value_end - value_start);
}

std::map<std::string, std::string> extract_event_data(const std::string& xml) {
    std::map<std::string, std::string> result;
    const std::string open = "<Data Name=\"";
    std::size_t position = 0;
    while ((position = xml.find(open, position)) != std::string::npos) {
        const std::size_t name_start = position + open.size();
        const std::size_t name_end = xml.find('"', name_start);
        if (name_end == std::string::npos) {
            break;
        }
        const std::size_t value_start = xml.find('>', name_end);
        const std::size_t value_end = xml.find("</Data>", value_start);
        if (value_start == std::string::npos || value_end == std::string::npos) {
            break;
        }
        result[xml.substr(name_start, name_end - name_start)] =
            trim(xml.substr(value_start + 1, value_end - value_start - 1));
        position = value_end + 7;
    }
    return result;
}

std::string failure_reason_from_status(const std::string& status, const std::string& substatus,
                                       const std::string& logon_type) {
    const std::string code = status.empty() ? "unknown" : status;
    if (code == "0x0" || code == "0") {
        return {};
    }
    std::string reason = "status " + code;
    if (!substatus.empty() && substatus != "0x0") {
        reason += " substatus " + substatus;
    }
    if (code == "0xC000006A" || code == "3221225578") {
        reason += " (bad password)";
    } else if (code == "0xC0000064" || code == "3221225508") {
        reason += " (unknown user)";
    } else if (code == "0xC0000234" || code == "3221225524") {
        reason += " (account locked)";
    } else if (code == "0xC0000072" || code == "3221225586") {
        reason += " (account disabled)";
    }
    if (!logon_type.empty()) {
        reason += " logon_type " + logon_type;
    }
    return reason;
}

std::string normalize_provider_topic(IdentityProviderType type) {
    switch (type) {
    case IdentityProviderType::ActiveDirectory: return "ad";
    case IdentityProviderType::AzureAd: return "azure_ad";
    case IdentityProviderType::Okta: return "okta";
    }
    return "unknown";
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

bool ensure_winsock() {
    static const bool ready = [] {
        WSADATA data{};
        return WSAStartup(MAKEWORD(2, 2), &data) == 0;
    }();
    return ready;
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

HttpResult http_get(const std::string& url, const std::map<std::string, std::string>& headers,
                    int timeout_ms) {
    HttpResult result;
    const ParsedUrl parsed = parse_url(url);
    if (parsed.host.empty()) {
        return result;
    }
    HINTERNET session = WinHttpOpen(L"JarvisIdentitySensor/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY,
                                    WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (session == nullptr) {
        return result;
    }
    WinHttpSetTimeouts(session, timeout_ms, timeout_ms, timeout_ms, timeout_ms);
    const std::wstring host = widen_utf8(parsed.host);
    HINTERNET connection = WinHttpConnect(session, host.c_str(), parsed.port, 0);
    if (connection == nullptr) {
        WinHttpCloseHandle(session);
        return result;
    }
    const std::string target = parsed.query.empty() ? parsed.path : parsed.path + "?" + parsed.query;
    HINTERNET request = WinHttpOpenRequest(
        connection, L"GET", widen_utf8(target).c_str(), nullptr, WINHTTP_NO_REFERER,
        WINHTTP_DEFAULT_ACCEPT_TYPES, parsed.secure ? WINHTTP_FLAG_SECURE : 0);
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
                                   WINHTTP_NO_REQUEST_DATA, 0, 0, 0);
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

} // namespace

const char* to_string(IdentityProviderType type) {
    switch (type) {
    case IdentityProviderType::ActiveDirectory: return "active_directory";
    case IdentityProviderType::AzureAd: return "azure_ad";
    case IdentityProviderType::Okta: return "okta";
    }
    return "unknown";
}

const char* to_string(IdentityEventType type) {
    switch (type) {
    case IdentityEventType::LogonSuccess: return "logon_success";
    case IdentityEventType::LogonFailure: return "logon_failure";
    case IdentityEventType::AccountLocked: return "account_locked";
    case IdentityEventType::SignInSuccess: return "sign_in_success";
    case IdentityEventType::SignInFailure: return "sign_in_failure";
    case IdentityEventType::MfaChallenge: return "mfa_challenge";
    case IdentityEventType::PasswordReset: return "password_reset";
    case IdentityEventType::SuspiciousActivity: return "suspicious_activity";
    case IdentityEventType::Unknown: break;
    }
    return "unknown";
}

const char* to_string(IdentityResult result) {
    switch (result) {
    case IdentityResult::Success: return "success";
    case IdentityResult::Failure: return "failure";
    case IdentityResult::Unknown: break;
    }
    return "unknown";
}

std::optional<IdentityProviderType> parse_identity_provider(const std::string& text) {
    const std::string value = lowercase(trim(text));
    if (value == "ad" || value == "active_directory" || value == "activedirectory" ||
        value == "windows") {
        return IdentityProviderType::ActiveDirectory;
    }
    if (value == "azure_ad" || value == "azuread" || value == "azure" || value == "entra") {
        return IdentityProviderType::AzureAd;
    }
    if (value == "okta") {
        return IdentityProviderType::Okta;
    }
    return std::nullopt;
}

std::string IdentityEvent::topic() const {
    return "identity." + normalize_provider_topic(provider);
}

std::string IdentityEvent::summary() const {
    std::ostringstream os;
    os << '[' << to_string(provider) << "] " << to_string(type) << " user=" << user;
    if (!source_ip.empty()) {
        os << " ip=" << source_ip;
    }
    if (!location.country.empty()) {
        os << " country=" << location.country;
    }
    if (!failure_reason.empty()) {
        os << " reason=" << failure_reason;
    }
    return os.str();
}

std::string IdentityEvent::json() const {
    std::ostringstream os;
    os << '{';
    os << "\"id\":\"" << json_escape(id) << "\",";
    os << "\"type\":\"" << to_string(type) << "\",";
    os << "\"timestamp\":\"" << timestamp_iso(timestamp) << "\",";
    os << "\"provider\":\"" << to_string(provider) << "\",";
    os << "\"provider_id\":\"" << json_escape(provider_id) << "\",";
    os << "\"user\":\"" << json_escape(user) << "\",";
    os << "\"domain\":\"" << json_escape(domain) << "\",";
    os << "\"source_ip\":\"" << json_escape(source_ip) << "\",";
    os << "\"location\":{\"country\":\"" << json_escape(location.country)
       << "\",\"region\":\"" << json_escape(location.region) << "\",\"city\":\""
       << json_escape(location.city) << "\",\"latitude\":" << location.latitude
       << ",\"longitude\":" << location.longitude << ",\"asn\":\"" << json_escape(location.asn)
       << "\",\"isp\":\"" << json_escape(location.isp) << "\"},";
    os << "\"device\":{\"name\":\"" << json_escape(device.name) << "\",\"id\":\""
       << json_escape(device.id) << "\",\"os\":\"" << json_escape(device.os) << "\",\"browser\":\""
       << json_escape(device.browser) << "\",\"managed\":" << (device.managed ? "true" : "false")
       << ",\"compliant\":" << (device.compliant ? "true" : "false") << "},";
    os << "\"result\":\"" << to_string(result) << "\",";
    os << "\"failure_reason\":\"" << json_escape(failure_reason) << "\",";
    os << "\"application\":\"" << json_escape(application) << "\",";
    os << "\"session_id\":\"" << json_escape(session_id) << "\",";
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

void GeoIpResolver::load_database(const std::string& path) {
    if (path.empty()) {
        return;
    }
    std::ifstream input(path);
    if (!input.is_open()) {
        return;
    }
    std::string line;
    while (std::getline(input, line)) {
        line = trim(line);
        if (line.empty() || line.front() == '#') {
            continue;
        }
        std::vector<std::string> parts;
        std::size_t start = 0;
        const char separator = line.find('\t') != std::string::npos ? '\t' : ',';
        while (start <= line.size()) {
            const std::size_t position = line.find(separator, start);
            if (position == std::string::npos) {
                parts.push_back(line.substr(start));
                break;
            }
            parts.push_back(line.substr(start, position - start));
            start = position + 1;
        }
        if (parts.size() < 4) {
            continue;
        }
        GeoLocation location;
        location.resolved = true;
        location.country = trim(parts[1]);
        location.region = trim(parts[2]);
        location.city = trim(parts[3]);
        if (parts.size() > 5) {
            try {
                location.latitude = std::stod(trim(parts[4]));
                location.longitude = std::stod(trim(parts[5]));
            } catch (...) {
                location.latitude = 0.0;
                location.longitude = 0.0;
            }
        }
        add_entry(trim(parts[0]), location);
    }
}

bool GeoIpResolver::add_entry(const std::string& address, const GeoLocation& location) {
    if (address.empty()) {
        return false;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    cache_[address] = location;
    return true;
}

GeoLocation GeoIpResolver::resolve(const std::string& address) const {
    GeoLocation result;
    if (address.empty()) {
        return result;
    }
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto found = cache_.find(address);
        if (found != cache_.end()) {
            return found->second;
        }
    }
    if (is_private_address(address)) {
        result.resolved = true;
        result.country = "private";
        result.city = "local";
        return result;
    }
    return result;
}

std::size_t GeoIpResolver::size() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return cache_.size();
}

bool GeoIpResolver::is_private_address(const std::string& address) {
#ifdef _WIN32
    const bool winsock_ready = ensure_winsock();
    (void)winsock_ready;
#endif
    in_addr v4{};
    if (inet_pton(AF_INET, address.c_str(), &v4) == 1) {
        const std::uint32_t value = ntohl(v4.s_addr);
        const std::uint32_t first = (value >> 24) & 0xFF;
        const std::uint32_t second = (value >> 16) & 0xFF;
        if (first == 10 || first == 127) {
            return true;
        }
        if (first == 172 && second >= 16 && second <= 31) {
            return true;
        }
        if (first == 192 && second == 168) {
            return true;
        }
        if (first == 169 && second == 254) {
            return true;
        }
        return false;
    }
    in6_addr v6{};
    if (inet_pton(AF_INET6, address.c_str(), &v6) == 1) {
        const bool loopback = v6.s6_addr[15] == 1;
        bool zero_prefix = true;
        for (int i = 0; i < 15; ++i) {
            if (v6.s6_addr[i] != 0) {
                zero_prefix = false;
                break;
            }
        }
        if (loopback || zero_prefix) {
            return true;
        }
        if ((v6.s6_addr[0] & 0xFE) == 0xFC) {
            return true;
        }
        if (v6.s6_addr[0] == 0xFE && (v6.s6_addr[1] & 0xC0) == 0x80) {
            return true;
        }
    }
    return false;
}

std::optional<IdentityEvent> IdentitySensor::parse_windows_event(const std::string& xml) {
    if (xml.empty()) {
        return std::nullopt;
    }
    const std::string event_id_text = xml_text(xml, "EventID");
    if (event_id_text.empty()) {
        return std::nullopt;
    }
    int event_id = 0;
    try {
        event_id = std::stoi(event_id_text);
    } catch (...) {
        return std::nullopt;
    }
    if (event_id != 4624 && event_id != 4625 && event_id != 4740) {
        return std::nullopt;
    }
    const auto data = extract_event_data(xml);
    auto value = [&](const char* key) {
        const auto found = data.find(key);
        return found == data.end() ? std::string() : found->second;
    };
    IdentityEvent event;
    event.id = core::Crypto::generate_random_uuid();
    event.provider = IdentityProviderType::ActiveDirectory;
    event.raw = xml;
    event.fields["event_id"] = event_id_text;
    const std::string time = xml_attribute(xml, "TimeCreated", "SystemTime");
    if (!time.empty()) {
        event.timestamp = parse_iso8601(time);
    }
    event.user = value("TargetUserName");
    if (event.user.empty()) {
        event.user = value("SubjectUserName");
    }
    event.domain = value("TargetDomainName");
    if (event.domain.empty()) {
        event.domain = value("SubjectDomainName");
    }
    event.source_ip = value("IpAddress");
    if (event.source_ip.empty() || event.source_ip == "-") {
        event.source_ip.clear();
    }
    event.device.name = value("WorkstationName");
    event.application = value("LogonProcessName");
    event.fields["logon_type"] = value("LogonType");
    event.fields["status"] = value("Status");
    event.fields["sub_status"] = value("SubStatus");
    if (event_id == 4624) {
        event.type = IdentityEventType::LogonSuccess;
        event.result = IdentityResult::Success;
    } else if (event_id == 4625) {
        event.type = IdentityEventType::LogonFailure;
        event.result = IdentityResult::Failure;
        event.failure_reason =
            failure_reason_from_status(value("Status"), value("SubStatus"), value("LogonType"));
        if (event.failure_reason.empty()) {
            event.failure_reason = "logon failure";
        }
    } else {
        event.type = IdentityEventType::AccountLocked;
        event.result = IdentityResult::Failure;
        event.failure_reason = "account locked out";
    }
    return event;
}

std::vector<IdentityEvent> IdentitySensor::parse_json_events(const std::string& json,
                                                             IdentityProviderType type) {
    std::vector<IdentityEvent> events;
    for (const auto& object : extract_json_objects(json)) {
        IdentityEvent event;
        event.id = core::Crypto::generate_random_uuid();
        event.provider = type;
        event.raw = object;
        if (type == IdentityProviderType::AzureAd) {
            event.user = json_first(object, {"userPrincipalName", "userDisplayName", "user"});
            event.source_ip = json_first(object, {"ipAddress", "clientIp"});
            event.application = json_first(object, {"appDisplayName", "resourceDisplayName"});
            event.session_id = json_first(object, {"id", "correlationId"});
            const std::string created = json_first(object, {"createdDateTime", "createdAt"});
            if (!created.empty()) {
                event.timestamp = parse_iso8601(created);
            }
            const std::string status = json_sub_object(object, "status");
            const std::string error_code = json_first(status, {"errorCode"});
            event.failure_reason = json_first(status, {"failureReason", "additionalDetails"});
            if (error_code.empty() || error_code == "0") {
                event.type = IdentityEventType::SignInSuccess;
                event.result = IdentityResult::Success;
                event.failure_reason.clear();
            } else {
                event.type = IdentityEventType::SignInFailure;
                event.result = IdentityResult::Failure;
                if (event.failure_reason.empty()) {
                    event.failure_reason = "error code " + error_code;
                }
            }
            const std::string location = json_sub_object(object, "location");
            if (!location.empty()) {
                event.location.country = json_first(location, {"countryOrRegion", "country"});
                event.location.region = json_first(location, {"state", "region"});
                event.location.city = json_first(location, {"city"});
                event.location.resolved = true;
            }
            const std::string device = json_sub_object(object, "deviceDetail");
            if (!device.empty()) {
                event.device.name = json_first(device, {"displayName"});
                event.device.id = json_first(device, {"deviceId"});
                event.device.os = json_first(device, {"operatingSystem"});
                event.device.browser = json_first(device, {"browser"});
                event.device.managed = lowercase(json_first(device, {"isManaged"})) == "true";
                event.device.compliant = lowercase(json_first(device, {"isCompliant"})) == "true";
            }
            if (!event.location.country.empty()) {
                event.fields["country"] = event.location.country;
            }
        } else if (type == IdentityProviderType::Okta) {
            const std::string event_type = json_first(object, {"eventType", "type"});
            const std::string actor = json_sub_object(object, "actor");
            event.user = json_first(actor, {"alternateId", "displayName", "login"});
            event.domain = json_first(actor, {"type"});
            const std::string client = json_sub_object(object, "client");
            event.source_ip = json_first(client, {"ipAddress", "ip"});
            if (!client.empty()) {
                const std::string geo = json_sub_object(client, "geographicalContext");
                if (!geo.empty()) {
                    event.location.country = json_first(geo, {"country"});
                    event.location.region = json_first(geo, {"state", "region"});
                    event.location.city = json_first(geo, {"city"});
                    event.location.resolved = true;
                }
            }
            event.application = json_first(object, {"displayMessage", "target"});
            const std::string outcome = json_sub_object(object, "outcome");
            const std::string result = lowercase(json_first(outcome, {"result"}));
            event.failure_reason = json_first(outcome, {"reason"});
            event.result = result == "success" ? IdentityResult::Success
                           : result == "failure" ? IdentityResult::Failure
                                                 : IdentityResult::Unknown;
            const std::string lower_type = lowercase(event_type);
            if (lower_type.find("lock") != std::string::npos) {
                event.type = IdentityEventType::AccountLocked;
            } else if (lower_type.find("mfa") != std::string::npos) {
                event.type = IdentityEventType::MfaChallenge;
            } else if (lower_type.find("password") != std::string::npos &&
                       (lower_type.find("reset") != std::string::npos ||
                        lower_type.find("change") != std::string::npos)) {
                event.type = IdentityEventType::PasswordReset;
            } else if (lower_type.find("suspicious") != std::string::npos ||
                       lower_type.find("threat") != std::string::npos) {
                event.type = IdentityEventType::SuspiciousActivity;
            } else if (event.result == IdentityResult::Failure) {
                event.type = IdentityEventType::SignInFailure;
            } else {
                event.type = IdentityEventType::SignInSuccess;
            }
            if (event.result == IdentityResult::Failure && event.failure_reason.empty()) {
                event.failure_reason = event_type;
            }
            event.fields["event_type"] = event_type;
            const std::string published = json_first(object, {"published", "publishedAt"});
            if (!published.empty()) {
                event.timestamp = parse_iso8601(published);
            }
        } else {
            continue;
        }
        events.push_back(std::move(event));
    }
    return events;
}

IdentitySensor::IdentitySensor(EventBus* bus, Logger* logger)
    : IdentitySensor(bus, logger, Options{}) {}

IdentitySensor::IdentitySensor(EventBus* bus, Logger* logger, Options options)
    : bus_(bus), logger_(logger), options_(std::move(options)) {
    if (logger_ == nullptr) {
        logger_ = &Logger::instance();
    }
    if (!options_.geoip_database.empty()) {
        geoip_.load_database(options_.geoip_database);
    }
}

IdentitySensor::~IdentitySensor() {
    stop();
}

bool IdentitySensor::start() {
    std::lock_guard<std::mutex> lifecycle_lock(lifecycle_mutex_);
    if (running_.load(std::memory_order_acquire)) {
        return true;
    }
    running_.store(true, std::memory_order_release);
    std::vector<IdentityProvider> to_start;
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
        logger_->info("identity sensor started",
                      Logger::make_context({{"providers", std::to_string(to_start.size())}}));
    }
    return true;
}

void IdentitySensor::stop() {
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
        logger_->info("identity sensor stopped");
    }
}

bool IdentitySensor::running() const noexcept {
    return running_.load(std::memory_order_acquire);
}

bool IdentitySensor::add_provider(const IdentityProvider& provider) {
    IdentityProvider normalized = provider;
    if (normalized.id.empty()) {
        normalized.id = core::Crypto::generate_random_uuid();
    }
    if (normalized.name.empty()) {
        normalized.name = normalized.id;
    }
    if (normalized.type == IdentityProviderType::Okta && normalized.url.empty() &&
        !normalized.domain.empty()) {
        normalized.url = "https://" + normalized.domain + "/api/v1/logs";
    }
    if (normalized.type == IdentityProviderType::ActiveDirectory && normalized.query.empty()) {
        normalized.query = "*[System[(EventID=4624 or EventID=4625 or EventID=4740)]]";
    }
    {
        std::lock_guard<std::mutex> lock(providers_mutex_);
        if (providers_.count(normalized.id) != 0) {
            if (logger_ != nullptr) {
                logger_->warn("identity provider already exists",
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
        logger_->info("identity provider added",
                      Logger::make_context({{"provider", normalized.id},
                                            {"type", to_string(normalized.type)}}));
    }
    return true;
}

bool IdentitySensor::remove_provider(const std::string& id) {
    stop_provider(id);
    std::lock_guard<std::mutex> lock(providers_mutex_);
    const auto erased = providers_.erase(id);
    if (erased != 0 && logger_ != nullptr) {
        logger_->info("identity provider removed", Logger::make_context({{"provider", id}}));
    }
    return erased != 0;
}

std::vector<IdentityProvider> IdentitySensor::providers() const {
    std::lock_guard<std::mutex> lock(providers_mutex_);
    std::vector<IdentityProvider> result;
    result.reserve(providers_.size());
    for (const auto& [id, provider] : providers_) {
        (void)id;
        result.push_back(provider);
    }
    return result;
}

GeoIpResolver& IdentitySensor::geoip() {
    return geoip_;
}

const GeoIpResolver& IdentitySensor::geoip() const {
    return geoip_;
}

std::shared_ptr<IdentitySensor::ProviderState> IdentitySensor::spawn(
    const IdentityProvider& provider) {
    auto state = std::make_shared<ProviderState>();
    state->active.store(true, std::memory_order_release);
    {
        std::lock_guard<std::mutex> lock(providers_mutex_);
        states_[provider.id] = state;
    }
    state->worker = std::thread(&IdentitySensor::run_provider, this, provider.id, state);
    return state;
}

void IdentitySensor::stop_provider(const std::string& id) {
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

std::size_t IdentitySensor::poll_provider(const std::string& id) {
    IdentityProvider provider;
    {
        std::lock_guard<std::mutex> lock(providers_mutex_);
        const auto found = providers_.find(id);
        if (found == providers_.end()) {
            return 0;
        }
        provider = found->second;
    }
    const std::uint64_t before = stats().published;
#ifdef _WIN32
    if (provider.type == IdentityProviderType::ActiveDirectory) {
        const std::wstring channel =
            widen_utf8(provider.channel.empty() ? "Security" : provider.channel);
        const std::wstring query = widen_utf8(
            provider.query.empty() ? "*[System[(EventID=4624 or EventID=4625 or EventID=4740)]]"
                                   : provider.query);
        const EVT_HANDLE result = EvtQuery(nullptr, channel.c_str(), query.c_str(),
                                           EvtQueryChannelPath | EvtQueryForwardDirection);
        if (result != nullptr) {
            bool exhausted = false;
            while (!exhausted) {
                EVT_HANDLE events[32] = {};
                DWORD returned = 0;
                if (!EvtNext(result, 32, events, 200, 0, &returned)) {
                    exhausted = true;
                }
                for (DWORD i = 0; i < returned; ++i) {
                    DWORD xml_size = 0;
                    DWORD property_count = 0;
                    EvtRender(nullptr, events[i], EvtRenderEventXml, 0, nullptr, &xml_size,
                              &property_count);
                    if (xml_size != 0) {
                        std::wstring xml(xml_size / sizeof(wchar_t), L'\0');
                        if (EvtRender(nullptr, events[i], EvtRenderEventXml, xml_size, xml.data(),
                                      &xml_size, &property_count)) {
                            ingest_windows_event(narrow_utf8(xml.c_str()), provider);
                        }
                    }
                    EvtClose(events[i]);
                }
            }
            EvtClose(result);
        }
    } else if (provider.type == IdentityProviderType::AzureAd) {
        if (!provider.token.empty()) {
            std::string url = provider.url;
            if (url.empty()) {
                url = "https://graph.microsoft.com/v1.0/auditLogs/signIns";
            }
            std::map<std::string, std::string> headers = provider.headers;
            headers["authorization"] = "Bearer " + provider.token;
            const HttpResult response =
                http_get(url, headers, static_cast<int>(options_.request_timeout.count()));
            if (response.ok) {
                ingest_json(response.body, provider);
            }
        }
    } else if (provider.type == IdentityProviderType::Okta) {
        if (!provider.url.empty()) {
            std::map<std::string, std::string> headers = provider.headers;
            if (!provider.token.empty()) {
                headers["authorization"] = "SSWS " + provider.token;
            }
            const HttpResult response = http_get(provider.url, headers,
                                                 static_cast<int>(options_.request_timeout.count()));
            if (response.ok) {
                ingest_json(response.body, provider);
            }
        }
    }
#endif
    return static_cast<std::size_t>(stats().published - before);
}

void IdentitySensor::run_provider(std::string id, std::shared_ptr<ProviderState> state) {
    IdentityProvider provider;
    {
        std::lock_guard<std::mutex> lock(providers_mutex_);
        const auto found = providers_.find(id);
        if (found == providers_.end()) {
            return;
        }
        provider = found->second;
    }
    try {
        switch (provider.type) {
        case IdentityProviderType::ActiveDirectory: ad_loop(provider, *state); break;
        case IdentityProviderType::AzureAd: azure_loop(provider, *state); break;
        case IdentityProviderType::Okta: okta_loop(provider, *state); break;
        }
    } catch (const std::exception& e) {
        if (logger_ != nullptr) {
            logger_->error("identity provider failed: " + std::string(e.what()),
                           Logger::make_context({{"provider", id}}));
        }
        std::lock_guard<std::mutex> lock(stats_mutex_);
        stats_.errors += 1;
    }
}

void IdentitySensor::apply_geoip(IdentityEvent& event) {
    if (!options_.enable_geoip || event.source_ip.empty()) {
        return;
    }
    if (event.location.resolved && !event.location.country.empty()) {
        return;
    }
    const GeoLocation location = geoip_.resolve(event.source_ip);
    if (location.resolved) {
        event.location = location;
    }
}

void IdentitySensor::publish(IdentityEvent event) {
    if (event.id.empty()) {
        event.id = core::Crypto::generate_random_uuid();
    }
    apply_geoip(event);
    {
        std::lock_guard<std::mutex> lock(stats_mutex_);
        stats_.published += 1;
        if (event.result == IdentityResult::Failure) {
            stats_.failures += 1;
        }
    }
    if (logger_ != nullptr && options_.debug_logging) {
        logger_->debug("identity event",
                       Logger::make_context({{"summary", event.summary()}}));
    }
    if (bus_ == nullptr) {
        return;
    }
    auto bus_event = EventBus::make_event(event.topic(), "identity_sensor", 0, std::move(event));
    if (bus_->running()) {
        bus_->publish_async(std::move(bus_event));
    } else {
        bus_->publish(bus_event);
    }
}

bool IdentitySensor::ingest_windows_event(const std::string& xml,
                                          const IdentityProvider& provider) {
    const auto event = parse_windows_event(xml);
    if (!event) {
        return false;
    }
    IdentityEvent copy = *event;
    copy.provider_id = provider.id;
    {
        std::lock_guard<std::mutex> lock(stats_mutex_);
        stats_.received += 1;
    }
    publish(std::move(copy));
    return true;
}

bool IdentitySensor::ingest_json(const std::string& json, const IdentityProvider& provider) {
    const auto events = parse_json_events(json, provider.type);
    if (events.empty()) {
        return false;
    }
    std::size_t published = 0;
    for (const auto& parsed : events) {
        IdentityEvent copy = parsed;
        copy.provider_id = provider.id;
        {
            std::lock_guard<std::mutex> lock(stats_mutex_);
            stats_.received += 1;
        }
        publish(std::move(copy));
        ++published;
        if (options_.max_events_per_poll != 0 && published >= options_.max_events_per_poll) {
            break;
        }
    }
    return true;
}

void IdentitySensor::ad_loop(const IdentityProvider& provider, ProviderState& state) {
#ifdef _WIN32
    const std::wstring channel = widen_utf8(provider.channel.empty() ? "Security" : provider.channel);
    const std::wstring query = widen_utf8(
        provider.query.empty() ? "*[System[(EventID=4624 or EventID=4625 or EventID=4740)]]"
                               : provider.query);
    while (running_.load(std::memory_order_acquire) && state.active.load(std::memory_order_acquire)) {
        const EVT_HANDLE result = EvtQuery(nullptr, channel.c_str(), query.c_str(),
                                           EvtQueryChannelPath | EvtQueryForwardDirection);
        if (result == nullptr) {
            const DWORD error = GetLastError();
            if (logger_ != nullptr) {
                logger_->error("active directory event source unavailable",
                               Logger::make_context({{"provider", provider.id},
                                                     {"channel", provider.channel},
                                                     {"error", std::to_string(error)}}));
            }
            std::lock_guard<std::mutex> lock(stats_mutex_);
            stats_.errors += 1;
        } else {
            bool exhausted = false;
            while (running_.load(std::memory_order_acquire) &&
                   state.active.load(std::memory_order_acquire) && !exhausted) {
                EVT_HANDLE events[32] = {};
                DWORD returned = 0;
                if (!EvtNext(result, 32, events, 200, 0, &returned)) {
                    const DWORD error = GetLastError();
                    if (error == ERROR_NO_MORE_ITEMS) {
                        exhausted = true;
                    } else if (error != ERROR_TIMEOUT) {
                        if (logger_ != nullptr) {
                            logger_->warn("active directory event query failed",
                                          Logger::make_context({{"provider", provider.id},
                                                                {"error", std::to_string(error)}}));
                        }
                        exhausted = true;
                    }
                }
                for (DWORD i = 0; i < returned; ++i) {
                    DWORD xml_size = 0;
                    DWORD property_count = 0;
                    EvtRender(nullptr, events[i], EvtRenderEventXml, 0, nullptr, &xml_size,
                              &property_count);
                    if (xml_size != 0) {
                        std::wstring xml(xml_size / sizeof(wchar_t), L'\0');
                        if (EvtRender(nullptr, events[i], EvtRenderEventXml, xml_size, xml.data(),
                                      &xml_size, &property_count)) {
                            ingest_windows_event(narrow_utf8(xml.c_str()), provider);
                        }
                    }
                    EvtClose(events[i]);
                }
            }
            EvtClose(result);
        }
        const auto deadline = std::chrono::steady_clock::now() + provider.poll_interval +
                              state.backoff;
        while (running_.load(std::memory_order_acquire) &&
               state.active.load(std::memory_order_acquire) &&
               std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
    }
#else
    (void)provider;
    (void)state;
#endif
}

void IdentitySensor::azure_loop(const IdentityProvider& provider, ProviderState& state) {
#ifdef _WIN32
    if (!ensure_winsock()) {
        return;
    }
    std::string url = provider.url;
    if (url.empty()) {
        url = "https://graph.microsoft.com/v1.0/auditLogs/signIns";
    }
    std::chrono::milliseconds backoff{0};
    while (running_.load(std::memory_order_acquire) && state.active.load(std::memory_order_acquire)) {
        if (provider.token.empty()) {
            if (logger_ != nullptr) {
                logger_->error("azure ad provider unavailable: bearer token is missing",
                               Logger::make_context({{"provider", provider.id}}));
            }
            std::lock_guard<std::mutex> lock(stats_mutex_);
            stats_.errors += 1;
            const auto deadline = std::chrono::steady_clock::now() + provider.poll_interval;
            while (running_.load(std::memory_order_acquire) &&
                   state.active.load(std::memory_order_acquire) &&
                   std::chrono::steady_clock::now() < deadline) {
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
            }
            continue;
        }
        std::map<std::string, std::string> headers = provider.headers;
        headers["authorization"] = "Bearer " + provider.token;
        const HttpResult response =
            http_get(url, headers, static_cast<int>(options_.request_timeout.count()));
        if (response.status == 401 || response.status == 403) {
            if (logger_ != nullptr) {
                logger_->critical("azure ad credentials rejected",
                                  Logger::make_context({{"provider", provider.id},
                                                        {"status", std::to_string(response.status)}}));
            }
            std::lock_guard<std::mutex> lock(stats_mutex_);
            stats_.errors += 1;
        } else if (!response.ok) {
            backoff = backoff.count() == 0 ? std::chrono::milliseconds(2000)
                                           : std::min(backoff * 2, provider.max_backoff);
            if (logger_ != nullptr) {
                logger_->warn("azure ad provider unavailable, will retry",
                              Logger::make_context({{"provider", provider.id},
                                                    {"status", std::to_string(response.status)},
                                                    {"backoff_ms", std::to_string(backoff.count())}}));
            }
            std::lock_guard<std::mutex> lock(stats_mutex_);
            stats_.errors += 1;
        } else {
            backoff = std::chrono::milliseconds(0);
            ingest_json(response.body, provider);
        }
        const auto deadline = std::chrono::steady_clock::now() + provider.poll_interval + backoff;
        while (running_.load(std::memory_order_acquire) &&
               state.active.load(std::memory_order_acquire) &&
               std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
    }
#else
    (void)provider;
    (void)state;
#endif
}

void IdentitySensor::okta_loop(const IdentityProvider& provider, ProviderState& state) {
    if (provider.webhook_port != 0) {
        webhook_loop(provider, state);
        return;
    }
#ifdef _WIN32
    if (!ensure_winsock() || provider.url.empty()) {
        if (logger_ != nullptr) {
            logger_->error("okta provider unavailable: api url is missing",
                           Logger::make_context({{"provider", provider.id}}));
        }
        return;
    }
    std::chrono::milliseconds backoff{0};
    while (running_.load(std::memory_order_acquire) && state.active.load(std::memory_order_acquire)) {
        std::map<std::string, std::string> headers = provider.headers;
        if (!provider.token.empty()) {
            headers["authorization"] = "SSWS " + provider.token;
        }
        const HttpResult response =
            http_get(provider.url, headers, static_cast<int>(options_.request_timeout.count()));
        if (response.status == 401 || response.status == 403) {
            if (logger_ != nullptr) {
                logger_->critical("okta credentials rejected",
                                  Logger::make_context({{"provider", provider.id},
                                                        {"status", std::to_string(response.status)}}));
            }
            std::lock_guard<std::mutex> lock(stats_mutex_);
            stats_.errors += 1;
        } else if (!response.ok) {
            backoff = backoff.count() == 0 ? std::chrono::milliseconds(2000)
                                           : std::min(backoff * 2, provider.max_backoff);
            if (logger_ != nullptr) {
                logger_->warn("okta provider unavailable, will retry",
                              Logger::make_context({{"provider", provider.id},
                                                    {"status", std::to_string(response.status)},
                                                    {"backoff_ms", std::to_string(backoff.count())}}));
            }
            std::lock_guard<std::mutex> lock(stats_mutex_);
            stats_.errors += 1;
        } else {
            backoff = std::chrono::milliseconds(0);
            ingest_json(response.body, provider);
        }
        const auto deadline = std::chrono::steady_clock::now() + provider.poll_interval + backoff;
        while (running_.load(std::memory_order_acquire) &&
               state.active.load(std::memory_order_acquire) &&
               std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
    }
#else
    (void)provider;
    (void)state;
#endif
}

void IdentitySensor::webhook_loop(const IdentityProvider& provider, ProviderState& state) {
#ifdef _WIN32
    if (!ensure_winsock()) {
        return;
    }
    const SOCKET listener = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listener == INVALID_SOCKET) {
        if (logger_ != nullptr) {
            logger_->error("okta webhook listener cannot create socket",
                           Logger::make_context({{"provider", provider.id}}));
        }
        return;
    }
    BOOL reuse = TRUE;
    setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&reuse),
               sizeof(reuse));
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_ANY);
    address.sin_port = htons(provider.webhook_port);
    if (bind(listener, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == SOCKET_ERROR ||
        listen(listener, SOMAXCONN) == SOCKET_ERROR) {
        if (logger_ != nullptr) {
            logger_->error("okta webhook listener cannot bind port",
                           Logger::make_context({{"provider", provider.id},
                                                 {"port", std::to_string(provider.webhook_port)},
                                                 {"error", std::to_string(WSAGetLastError())}}));
        }
        closesocket(listener);
        return;
    }
    while (running_.load(std::memory_order_acquire) && state.active.load(std::memory_order_acquire)) {
        fd_set read_set;
        FD_ZERO(&read_set);
        FD_SET(listener, &read_set);
        timeval wait{};
        wait.tv_sec = 0;
        wait.tv_usec = 200000;
        if (select(0, &read_set, nullptr, nullptr, &wait) <= 0) {
            continue;
        }
        sockaddr_in remote{};
        int remote_size = sizeof(remote);
        const SOCKET client =
            accept(listener, reinterpret_cast<sockaddr*>(&remote), &remote_size);
        if (client == INVALID_SOCKET) {
            continue;
        }
        DWORD timeout = 2000;
        setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout),
                   sizeof(timeout));
        std::string request;
        char buffer[8192] = {};
        std::size_t content_length = 0;
        bool headers_complete = false;
        std::size_t header_end = std::string::npos;
        while (running_.load(std::memory_order_acquire) &&
               state.active.load(std::memory_order_acquire)) {
            const int received = recv(client, buffer, sizeof(buffer), 0);
            if (received <= 0) {
                break;
            }
            request.append(buffer, static_cast<std::size_t>(received));
            if (!headers_complete) {
                header_end = request.find("\r\n\r\n");
                if (header_end != std::string::npos) {
                    headers_complete = true;
                    const std::string head = lowercase(request.substr(0, header_end));
                    const std::size_t length_position = head.find("content-length:");
                    if (length_position != std::string::npos) {
                        try {
                            content_length = static_cast<std::size_t>(
                                std::stoull(head.substr(length_position + 15)));
                        } catch (...) {
                            content_length = 0;
                        }
                    }
                }
            }
            if (headers_complete && header_end != std::string::npos &&
                request.size() >= header_end + 4 + content_length) {
                break;
            }
            if (request.size() > 8 * 1024 * 1024) {
                break;
            }
        }
        if (header_end != std::string::npos) {
            const std::string body = request.substr(header_end + 4);
            if (!body.empty()) {
                ingest_json(body, provider);
            }
        }
        const std::string response =
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n"
            "Connection: close\r\n\r\n{}";
        send(client, response.c_str(), static_cast<int>(response.size()), 0);
        closesocket(client);
    }
    closesocket(listener);
#else
    (void)provider;
    (void)state;
#endif
}

IdentitySensor::Stats IdentitySensor::stats() const {
    std::lock_guard<std::mutex> lock(stats_mutex_);
    return stats_;
}

void IdentitySensor::reset_stats() {
    std::lock_guard<std::mutex> lock(stats_mutex_);
    stats_ = Stats{};
}

} // namespace jarvis::sensors
