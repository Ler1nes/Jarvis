#define _CRT_SECURE_NO_WARNINGS

#include "log_sensor.h"

#include "crypto.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cerrno>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <initializer_list>
#include <sstream>
#include <stdexcept>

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
#elif defined(__linux__)
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace jarvis::sensors {
namespace {

constexpr std::size_t kMaxMessage = 65536;
constexpr std::size_t kMaxSyslogDatagram = 65536;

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

std::vector<std::string> split(const std::string& text, char separator, std::size_t limit = 0) {
    std::vector<std::string> result;
    std::size_t start = 0;
    while (start <= text.size()) {
        const std::size_t position = text.find(separator, start);
        if (position == std::string::npos) {
            result.push_back(text.substr(start));
            break;
        }
        result.push_back(text.substr(start, position - start));
        start = position + 1;
        if (limit != 0 && result.size() >= limit) {
            result.push_back(text.substr(start));
            break;
        }
    }
    return result;
}

std::string severity_name(int value) {
    switch (value) {
    case 0: return "emergency";
    case 1: return "alert";
    case 2: return "critical";
    case 3: return "error";
    case 4: return "warning";
    case 5: return "notice";
    case 6: return "info";
    case 7: return "debug";
    default: return "unknown";
    }
}

std::string facility_name(int value) {
    switch (value) {
    case 0: return "kern";
    case 1: return "user";
    case 2: return "mail";
    case 3: return "daemon";
    case 4: return "auth";
    case 5: return "syslog";
    case 6: return "lpr";
    case 7: return "news";
    case 8: return "uucp";
    case 9: return "cron";
    case 10: return "authpriv";
    case 11: return "ftp";
    case 12: return "ntp";
    case 13: return "audit";
    case 14: return "alert";
    case 15: return "clock";
    case 16: return "local0";
    case 17: return "local1";
    case 18: return "local2";
    case 19: return "local3";
    case 20: return "local4";
    case 21: return "local5";
    case 22: return "local6";
    case 23: return "local7";
    default: return "unknown";
    }
}

std::time_t make_utc(std::tm& tm) {
#ifdef _WIN32
    return _mkgmtime(&tm);
#else
    return timegm(&tm);
#endif
}

int month_index(const std::string& name) {
    static const char* months[] = {"jan", "feb", "mar", "apr", "may", "jun",
                                   "jul", "aug", "sep", "oct", "nov", "dec"};
    const std::string lower = lowercase(name);
    for (int i = 0; i < 12; ++i) {
        if (lower == months[i]) {
            return i;
        }
    }
    return -1;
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
        if (std::sscanf(text.c_str(), "%4d-%2d-%2d %2d:%2d:%2d", &year, &month, &day, &hour,
                        &minute, &second) < 6) {
            return std::chrono::system_clock::now();
        }
    }
    std::tm tm{};
    tm.tm_year = year - 1900;
    tm.tm_mon = month - 1;
    tm.tm_mday = day;
    tm.tm_hour = hour;
    tm.tm_min = minute;
    tm.tm_sec = second;
    const std::time_t value = make_utc(tm);
    if (value < 0) {
        return std::chrono::system_clock::now();
    }
    return std::chrono::system_clock::from_time_t(value);
}

std::chrono::system_clock::time_point parse_rfc3164(const std::string& text) {
    char month[4] = {};
    int day = 0;
    int hour = 0;
    int minute = 0;
    int second = 0;
    if (std::sscanf(text.c_str(), "%3s %d %d:%d:%d", month, &day, &hour, &minute, &second) < 5) {
        return std::chrono::system_clock::now();
    }
    const int index = month_index(month);
    if (index < 0) {
        return std::chrono::system_clock::now();
    }
    const std::time_t now = std::time(nullptr);
    std::tm current{};
#ifdef _WIN32
    gmtime_s(&current, &now);
#else
    gmtime_r(&now, &current);
#endif
    std::tm tm{};
    tm.tm_year = current.tm_year;
    tm.tm_mon = index;
    tm.tm_mday = day;
    tm.tm_hour = hour;
    tm.tm_min = minute;
    tm.tm_sec = second;
    const std::time_t value = make_utc(tm);
    if (value < 0) {
        return std::chrono::system_clock::now();
    }
    return std::chrono::system_clock::from_time_t(value);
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
        case 'b': result.push_back('\b'); break;
        case 'f': result.push_back('\f'); break;
        case '"': result.push_back('"'); break;
        case '\\': result.push_back('\\'); break;
        case '/': result.push_back('/'); break;
        case 'u': {
            if (i + 4 < text.size()) {
                const std::string hex = text.substr(i + 1, 4);
                unsigned code = 0;
                try {
                    code = static_cast<unsigned>(std::stoul(hex, nullptr, 16));
                } catch (...) {
                    code = 0;
                }
                i += 4;
                if (code < 0x80) {
                    result.push_back(static_cast<char>(code));
                } else if (code < 0x800) {
                    result.push_back(static_cast<char>(0xC0 | (code >> 6)));
                    result.push_back(static_cast<char>(0x80 | (code & 0x3F)));
                } else {
                    result.push_back(static_cast<char>(0xE0 | (code >> 12)));
                    result.push_back(static_cast<char>(0x80 | ((code >> 6) & 0x3F)));
                    result.push_back(static_cast<char>(0x80 | (code & 0x3F)));
                }
            }
            break;
        }
        default: result.push_back(next); break;
        }
    }
    return result;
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

class JsonObjectReader {
public:
    JsonObjectReader(const std::string& text, std::size_t start)
        : text_(text), position_(start) {}

    bool parse(std::map<std::string, std::string>& out) {
        skip_space();
        if (!consume('{')) {
            return false;
        }
        skip_space();
        if (consume('}')) {
            return true;
        }
        for (;;) {
            skip_space();
            std::string key;
            if (!parse_string(key)) {
                return false;
            }
            skip_space();
            if (!consume(':')) {
                return false;
            }
            skip_space();
            std::string value;
            if (!parse_value(value)) {
                return false;
            }
            out[key] = value;
            skip_space();
            if (consume(',')) {
                continue;
            }
            if (consume('}')) {
                return true;
            }
            return false;
        }
    }

    std::size_t position() const { return position_; }

private:
    void skip_space() {
        while (position_ < text_.size() &&
               std::isspace(static_cast<unsigned char>(text_[position_]))) {
            ++position_;
        }
    }

    bool consume(char expected) {
        if (position_ < text_.size() && text_[position_] == expected) {
            ++position_;
            return true;
        }
        return false;
    }

    bool parse_string(std::string& out) {
        if (!consume('"')) {
            return false;
        }
        const std::size_t start = position_;
        bool escaped = false;
        while (position_ < text_.size()) {
            const char c = text_[position_];
            if (escaped) {
                escaped = false;
                ++position_;
                continue;
            }
            if (c == '\\') {
                escaped = true;
                ++position_;
                continue;
            }
            if (c == '"') {
                out = json_unescape(text_.substr(start, position_ - start));
                ++position_;
                return true;
            }
            ++position_;
        }
        return false;
    }

    bool parse_value(std::string& out) {
        if (position_ >= text_.size()) {
            return false;
        }
        const char c = text_[position_];
        if (c == '"') {
            return parse_string(out);
        }
        if (c == '{' || c == '[') {
            const std::size_t start = position_;
            const char open = c;
            const char close = c == '{' ? '}' : ']';
            int depth = 0;
            bool in_string = false;
            bool escaped = false;
            while (position_ < text_.size()) {
                const char current = text_[position_];
                if (in_string) {
                    if (escaped) {
                        escaped = false;
                    } else if (current == '\\') {
                        escaped = true;
                    } else if (current == '"') {
                        in_string = false;
                    }
                } else if (current == '"') {
                    in_string = true;
                } else if (current == open) {
                    ++depth;
                } else if (current == close) {
                    --depth;
                    if (depth == 0) {
                        ++position_;
                        out = text_.substr(start, position_ - start);
                        return true;
                    }
                }
                ++position_;
            }
            return false;
        }
        const std::size_t start = position_;
        while (position_ < text_.size() && text_[position_] != ',' && text_[position_] != '}' &&
               text_[position_] != ']') {
            ++position_;
        }
        out = trim(text_.substr(start, position_ - start));
        return !out.empty();
    }

    const std::string& text_;
    std::size_t position_;
};

std::vector<std::string> extract_xml_elements(const std::string& text, const std::string& name) {
    std::vector<std::string> result;
    const std::string open = "<" + name;
    const std::string close = "</" + name + ">";
    std::size_t position = 0;
    while ((position = text.find(open, position)) != std::string::npos) {
        const std::size_t start = text.find('>', position);
        if (start == std::string::npos) {
            break;
        }
        const std::size_t end = text.find(close, start + 1);
        if (end == std::string::npos) {
            break;
        }
        result.push_back(text.substr(start + 1, end - start - 1));
        position = end + close.size();
    }
    return result;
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

std::string xml_text(const std::string& text, const std::string& element) {
    const auto values = extract_xml_elements(text, element);
    return values.empty() ? std::string() : trim(values.front());
}

bool is_octet_counted(const std::string& buffer) {
    if (buffer.empty() || !std::isdigit(static_cast<unsigned char>(buffer.front()))) {
        return false;
    }
    const std::size_t space = buffer.find(' ');
    if (space == std::string::npos || space == 0 || space > 10) {
        return false;
    }
    for (std::size_t i = 0; i < space; ++i) {
        if (!std::isdigit(static_cast<unsigned char>(buffer[i]))) {
            return false;
        }
    }
    return true;
}

bool next_message(std::string& buffer, std::string& message) {
    if (buffer.empty()) {
        return false;
    }
    if (is_octet_counted(buffer)) {
        const std::size_t space = buffer.find(' ');
        std::size_t length = 0;
        try {
            length = static_cast<std::size_t>(std::stoull(buffer.substr(0, space)));
        } catch (...) {
            buffer.clear();
            return false;
        }
        if (buffer.size() < space + 1 + length) {
            return false;
        }
        message = buffer.substr(space + 1, length);
        buffer.erase(0, space + 1 + length);
        return true;
    }
    const std::size_t newline = buffer.find('\n');
    if (newline == std::string::npos) {
        if (buffer.size() > kMaxMessage) {
            message.swap(buffer);
            buffer.clear();
            return true;
        }
        return false;
    }
    message = buffer.substr(0, newline);
    buffer.erase(0, newline + 1);
    if (!message.empty() && message.back() == '\r') {
        message.pop_back();
    }
    return true;
}

std::vector<std::string> split_json_array(const std::string& text) {
    std::vector<std::string> result;
    std::size_t position = text.find('[');
    if (position == std::string::npos) {
        return result;
    }
    ++position;
    while (position < text.size()) {
        while (position < text.size() &&
               (std::isspace(static_cast<unsigned char>(text[position])) || text[position] == ',')) {
            ++position;
        }
        if (position >= text.size() || text[position] == ']') {
            break;
        }
        if (text[position] != '{') {
            ++position;
            continue;
        }
        const std::size_t start = position;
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
                    result.push_back(text.substr(start, position - start));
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

#ifdef _WIN32
std::string widen_to_utf8(const std::wstring& text) {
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

bool ensure_winsock() {
    static const bool ready = [] {
        WSADATA data{};
        return WSAStartup(MAKEWORD(2, 2), &data) == 0;
    }();
    return ready;
}

struct ParsedUrl {
    bool secure = false;
    std::wstring host;
    std::wstring path;
    std::uint16_t port = 0;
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
    const std::string path = slash == std::string::npos ? "/" : rest.substr(slash);
    const std::size_t colon = authority.find(':');
    if (colon != std::string::npos) {
        try {
            result.port = static_cast<std::uint16_t>(std::stoi(authority.substr(colon + 1)));
        } catch (...) {
            result.port = 0;
        }
        authority = authority.substr(0, colon);
    }
    result.host = widen_utf8(authority);
    result.path = widen_utf8(path);
    if (result.port == 0) {
        result.port = result.secure ? INTERNET_DEFAULT_HTTPS_PORT : INTERNET_DEFAULT_HTTP_PORT;
    }
    return result;
}

bool http_get(const std::string& url, const std::map<std::string, std::string>& headers,
              std::string& body) {
    if (!ensure_winsock()) {
        return false;
    }
    const ParsedUrl parsed = parse_url(url);
    if (parsed.host.empty()) {
        return false;
    }
    HINTERNET session = WinHttpOpen(L"JarvisLogSensor/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY,
                                    WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (session == nullptr) {
        return false;
    }
    WinHttpSetTimeouts(session, 5000, 5000, 10000, 10000);
    HINTERNET connection = WinHttpConnect(session, parsed.host.c_str(), parsed.port, 0);
    if (connection == nullptr) {
        WinHttpCloseHandle(session);
        return false;
    }
    HINTERNET request = WinHttpOpenRequest(
        connection, L"GET", parsed.path.c_str(), nullptr, WINHTTP_NO_REFERER,
        WINHTTP_DEFAULT_ACCEPT_TYPES, parsed.secure ? WINHTTP_FLAG_SECURE : 0);
    if (request == nullptr) {
        WinHttpCloseHandle(connection);
        WinHttpCloseHandle(session);
        return false;
    }
    std::wstring header_block;
    for (const auto& [key, value] : headers) {
        header_block += widen_utf8(key) + L": " + widen_utf8(value) + L"\r\n";
    }
    if (!header_block.empty()) {
        WinHttpAddRequestHeaders(request, header_block.c_str(),
                                 static_cast<DWORD>(header_block.size()), WINHTTP_ADDREQ_FLAG_ADD);
    }
    bool ok = WinHttpSendRequest(request, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                                 WINHTTP_NO_REQUEST_DATA, 0, 0, 0) != 0;
    if (ok) {
        ok = WinHttpReceiveResponse(request, nullptr) != 0;
    }
    if (ok) {
        DWORD status = 0;
        DWORD status_size = sizeof(status);
        WinHttpQueryHeaders(request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                            WINHTTP_HEADER_NAME_BY_INDEX, &status, &status_size,
                            WINHTTP_NO_HEADER_INDEX);
        if (status < 200 || status >= 300) {
            ok = false;
        }
    }
    if (ok) {
        body.clear();
        for (;;) {
            DWORD available = 0;
            if (!WinHttpQueryDataAvailable(request, &available) || available == 0) {
                break;
            }
            std::string chunk(available, '\0');
            DWORD read = 0;
            if (!WinHttpReadData(request, chunk.data(), available, &read)) {
                ok = false;
                break;
            }
            if (read == 0) {
                break;
            }
            body.append(chunk.data(), read);
            if (body.size() > 16 * 1024 * 1024) {
                break;
            }
        }
    }
    WinHttpCloseHandle(request);
    WinHttpCloseHandle(connection);
    WinHttpCloseHandle(session);
    return ok;
}
#endif

} // namespace

const char* to_string(LogSourceType type) {
    switch (type) {
    case LogSourceType::Syslog: return "syslog";
    case LogSourceType::WindowsEvent: return "windows_event";
    case LogSourceType::File: return "file";
    case LogSourceType::Api: return "api";
    }
    return "unknown";
}

const char* to_string(LogFormat format) {
    switch (format) {
    case LogFormat::Auto: return "auto";
    case LogFormat::Syslog: return "syslog";
    case LogFormat::Json: return "json";
    case LogFormat::Xml: return "xml";
    case LogFormat::Cef: return "cef";
    case LogFormat::Leef: return "leef";
    }
    return "unknown";
}

const char* to_string(LogProtocol protocol) {
    switch (protocol) {
    case LogProtocol::Udp: return "udp";
    case LogProtocol::Tcp: return "tcp";
    }
    return "unknown";
}

std::optional<LogSourceType> parse_source_type(const std::string& text) {
    const std::string value = lowercase(trim(text));
    if (value == "syslog") return LogSourceType::Syslog;
    if (value == "windows" || value == "windows_event" || value == "event_log" ||
        value == "eventlog") {
        return LogSourceType::WindowsEvent;
    }
    if (value == "file" || value == "tail") return LogSourceType::File;
    if (value == "api" || value == "http") return LogSourceType::Api;
    return std::nullopt;
}

std::optional<LogFormat> parse_log_format(const std::string& text) {
    const std::string value = lowercase(trim(text));
    if (value == "auto") return LogFormat::Auto;
    if (value == "syslog" || value == "rfc3164" || value == "rfc5424") return LogFormat::Syslog;
    if (value == "json") return LogFormat::Json;
    if (value == "xml") return LogFormat::Xml;
    if (value == "cef") return LogFormat::Cef;
    if (value == "leef") return LogFormat::Leef;
    return std::nullopt;
}

std::optional<LogProtocol> parse_log_protocol(const std::string& text) {
    const std::string value = lowercase(trim(text));
    if (value == "udp") return LogProtocol::Udp;
    if (value == "tcp") return LogProtocol::Tcp;
    return std::nullopt;
}

bool LogFilter::empty() const {
    return facility.empty() && severity.empty() && host.empty() && application.empty() &&
           pattern.empty();
}

bool LogFilter::matches(const LogEntry& entry) const {
    if (!facility.empty() && lowercase(entry.facility) != lowercase(facility)) {
        return false;
    }
    if (!severity.empty() && lowercase(entry.severity) != lowercase(severity)) {
        return false;
    }
    if (!host.empty() && lowercase(entry.host) != lowercase(host)) {
        return false;
    }
    if (!application.empty() && lowercase(entry.application) != lowercase(application)) {
        return false;
    }
    if (!pattern.empty()) {
        const bool found = entry.raw.find(pattern) != std::string::npos ||
                           entry.message.find(pattern) != std::string::npos;
        if (found == invert_pattern) {
            return false;
        }
    }
    return true;
}

std::string LogEntry::summary() const {
    std::ostringstream os;
    os << '[' << to_string(source_type) << "] " << severity << " " << application;
    if (!host.empty()) {
        os << " host=" << host;
    }
    os << ": " << message.substr(0, 200);
    return os.str();
}

std::string LogEntry::json() const {
    std::ostringstream os;
    os << '{';
    os << "\"id\":\"" << json_escape(id) << "\",";
    os << "\"timestamp\":\"" << timestamp_iso(timestamp) << "\",";
    os << "\"source_id\":\"" << json_escape(source_id) << "\",";
    os << "\"source_name\":\"" << json_escape(source_name) << "\",";
    os << "\"source_type\":\"" << to_string(source_type) << "\",";
    os << "\"host\":\"" << json_escape(host) << "\",";
    os << "\"application\":\"" << json_escape(application) << "\",";
    os << "\"process\":\"" << json_escape(process) << "\",";
    os << "\"pid\":" << pid << ',';
    os << "\"facility\":\"" << json_escape(facility) << "\",";
    os << "\"severity\":\"" << json_escape(severity) << "\",";
    os << "\"format\":\"" << json_escape(format) << "\",";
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

std::optional<LogEntry> LogSensor::parse_syslog(const std::string& text) {
    if (text.size() < 4 || text.front() != '<') {
        return std::nullopt;
    }
    const std::size_t close = text.find('>');
    if (close == std::string::npos || close < 2 || close > 5) {
        return std::nullopt;
    }
    int priority = 0;
    try {
        priority = std::stoi(text.substr(1, close - 1));
    } catch (...) {
        return std::nullopt;
    }
    if (priority < 0 || priority > 191) {
        return std::nullopt;
    }
    LogEntry entry;
    entry.format = "syslog";
    entry.severity = severity_name(priority & 7);
    entry.facility = facility_name(priority >> 3);
    entry.raw = text;
    const std::string rest = text.substr(close + 1);
    const std::vector<std::string> parts = split(rest, ' ');
    bool parsed = false;
    if (!parts.empty() && parts[0] == "1") {
        // RFC 5424: VERSION TIMESTAMP HOST APP PROCID MSGID SD MSG
        if (parts.size() >= 6) {
            entry.timestamp = parse_iso8601(parts[1]);
            entry.host = parts[2] == "-" ? "" : parts[2];
            entry.application = parts[3] == "-" ? "" : parts[3];
            entry.process = parts[4] == "-" ? "" : parts[4];
            if (parts[4] != "-") {
                try {
                    entry.pid = static_cast<std::uint32_t>(std::stoul(parts[4]));
                } catch (...) {
                    entry.pid = 0;
                }
            }
            entry.fields["msgid"] = parts[5] == "-" ? "" : parts[5];
            std::size_t position = close + 1;
            for (int i = 0; i < 6 && position < text.size(); ++i) {
                position = text.find(' ', position);
                if (position == std::string::npos) {
                    break;
                }
                ++position;
            }
            if (position != std::string::npos && position < text.size()) {
                std::size_t structured_start = position;
                if (text[structured_start] == '-') {
                    structured_start += 1;
                } else if (text[structured_start] == '[') {
                    std::size_t depth = 0;
                    std::size_t index = structured_start;
                    for (; index < text.size(); ++index) {
                        if (text[index] == '[') {
                            ++depth;
                        } else if (text[index] == ']') {
                            --depth;
                            if (depth == 0) {
                                ++index;
                                break;
                            }
                        }
                    }
                    structured_start = index;
                }
                if (structured_start < text.size() && text[structured_start] == ' ') {
                    ++structured_start;
                }
                entry.message = text.substr(structured_start);
            }
            parsed = true;
        }
    }
    if (!parsed) {
        // RFC 3164: TIMESTAMP HOST TAG: MSG
        if (parts.size() >= 5) {
            entry.timestamp = parse_rfc3164(rest);
            std::string host;
            std::size_t position = 0;
            for (int i = 0; i < 3; ++i) {
                position = rest.find(' ', position);
                if (position == std::string::npos) {
                    break;
                }
                ++position;
            }
            if (position != std::string::npos && position < rest.size()) {
                const std::size_t host_end = rest.find(' ', position);
                host = host_end == std::string::npos ? rest.substr(position)
                                                     : rest.substr(position, host_end - position);
                entry.host = host;
                if (host_end != std::string::npos) {
                    std::string tag = rest.substr(host_end + 1);
                    const std::size_t colon = tag.find(':');
                    if (colon != std::string::npos) {
                        const std::string prefix = tag.substr(0, colon);
                        const std::size_t bracket = prefix.find('[');
                        if (bracket != std::string::npos) {
                            entry.application = prefix.substr(0, bracket);
                            const std::size_t end = prefix.find(']', bracket);
                            if (end != std::string::npos) {
                                try {
                                    entry.pid = static_cast<std::uint32_t>(std::stoul(
                                        prefix.substr(bracket + 1, end - bracket - 1)));
                                } catch (...) {
                                    entry.pid = 0;
                                }
                            }
                        } else {
                            entry.application = prefix;
                        }
                        entry.message = trim(tag.substr(colon + 1));
                    } else {
                        entry.message = trim(tag);
                    }
                }
            }
            parsed = true;
        }
    }
    if (!parsed) {
        entry.message = rest;
    }
    return entry;
}

bool LogSensor::parse_json(const std::string& text, LogEntry& entry, std::string& error) {
    std::map<std::string, std::string> values;
    JsonObjectReader reader(text, 0);
    if (!reader.parse(values)) {
        error = "invalid JSON object";
        return false;
    }
    entry.format = "json";
    entry.raw = text;
    auto take = [&](std::initializer_list<const char*> keys) {
        for (const char* key : keys) {
            const auto found = values.find(key);
            if (found != values.end() && !found->second.empty()) {
                const std::string value = found->second;
                values.erase(found);
                return value;
            }
        }
        return std::string();
    };
    entry.message = take({"message", "msg", "event", "description"});
    entry.severity = lowercase(take({"severity", "level", "sev"}));
    entry.host = take({"host", "hostname", "computer"});
    entry.application = take({"application", "app", "service", "logger", "provider"});
    entry.process = take({"process", "process_name"});
    const std::string pid = take({"pid", "process_id"});
    if (!pid.empty()) {
        try {
            entry.pid = static_cast<std::uint32_t>(std::stoul(pid));
        } catch (...) {
            entry.pid = 0;
        }
    }
    const std::string timestamp = take({"timestamp", "time", "@timestamp", "datetime"});
    if (!timestamp.empty()) {
        entry.timestamp = parse_iso8601(timestamp);
    }
    entry.facility = take({"facility"});
    for (auto& [key, value] : values) {
        entry.fields[key] = value;
    }
    if (entry.message.empty()) {
        entry.message = text;
    }
    return true;
}

bool LogSensor::parse_xml(const std::string& text, LogEntry& entry, std::string& error) {
    if (text.empty()) {
        error = "empty XML document";
        return false;
    }
    entry.format = "xml";
    entry.raw = text;
    entry.message = xml_text(text, "Message");
    if (entry.message.empty()) {
        entry.message = xml_text(text, "Data");
    }
    entry.host = xml_text(text, "Computer");
    entry.application = xml_attribute(text, "Provider", "Name");
    const std::string event_id = xml_text(text, "EventID");
    if (!event_id.empty()) {
        entry.fields["event_id"] = event_id;
        try {
            entry.pid = static_cast<std::uint32_t>(std::stoul(event_id));
        } catch (...) {
            entry.pid = 0;
        }
    }
    const std::string level = xml_text(text, "Level");
    if (!level.empty()) {
        entry.severity = level;
    }
    const std::string time = xml_attribute(text, "TimeCreated", "SystemTime");
    if (!time.empty()) {
        entry.timestamp = parse_iso8601(time);
    }
    const std::string open = "<Data Name=\"";
    std::size_t position = 0;
    while ((position = text.find(open, position)) != std::string::npos) {
        const std::size_t name_start = position + open.size();
        const std::size_t name_end = text.find('"', name_start);
        if (name_end == std::string::npos) {
            break;
        }
        const std::size_t value_start = text.find('>', name_end);
        const std::size_t value_end = text.find("</Data>", value_start);
        if (value_start == std::string::npos || value_end == std::string::npos) {
            break;
        }
        entry.fields[text.substr(name_start, name_end - name_start)] =
            trim(text.substr(value_start + 1, value_end - value_start - 1));
        position = value_end + 7;
    }
    if (entry.message.empty() && !text.empty()) {
        entry.message = text.substr(0, std::min<std::size_t>(text.size(), 512));
    }
    return true;
}

bool LogSensor::parse_cef(const std::string& text, LogEntry& entry, std::string& error) {
    if (text.rfind("CEF:", 0) != 0) {
        error = "missing CEF prefix";
        return false;
    }
    std::vector<std::string> fields;
    std::string current;
    bool escaped = false;
    for (char c : text) {
        if (escaped) {
            current.push_back(c);
            escaped = false;
            continue;
        }
        if (c == '\\') {
            escaped = true;
            continue;
        }
        if (c == '|') {
            fields.push_back(current);
            current.clear();
            continue;
        }
        current.push_back(c);
    }
    fields.push_back(current);
    if (fields.size() < 7) {
        error = "CEF header is incomplete";
        return false;
    }
    entry.format = "cef";
    entry.raw = text;
    entry.application = fields[1];
    entry.fields["vendor"] = fields[1];
    entry.fields["product"] = fields[2];
    entry.fields["version"] = fields[3];
    entry.fields["signature"] = fields[4];
    entry.fields["name"] = fields[5];
    entry.severity = lowercase(fields[6]);
    entry.message = fields[5];
    if (fields.size() > 7) {
        const std::vector<std::string> pairs = split(fields[7], ' ');
        for (const auto& pair : pairs) {
            const std::size_t equals = pair.find('=');
            if (equals == std::string::npos) {
                continue;
            }
            entry.fields[pair.substr(0, equals)] = pair.substr(equals + 1);
        }
    }
    return true;
}

bool LogSensor::parse_leef(const std::string& text, LogEntry& entry, std::string& error) {
    if (text.rfind("LEEF:", 0) != 0) {
        error = "missing LEEF prefix";
        return false;
    }
    const std::vector<std::string> sections = split(text, '|', 5);
    if (sections.size() < 5) {
        error = "LEEF header is incomplete";
        return false;
    }
    entry.format = "leef";
    entry.raw = text;
    entry.fields["leef_version"] = sections[0].substr(5);
    entry.application = sections[1];
    entry.fields["vendor"] = sections[1];
    entry.fields["product"] = sections[2];
    entry.fields["version"] = sections[3];
    entry.fields["event_id"] = sections[4];
    entry.message = sections[4];
    if (sections.size() > 5) {
        const std::vector<std::string> pairs = split(sections[5], '\t');
        for (const auto& pair : pairs) {
            const std::size_t equals = pair.find('=');
            if (equals == std::string::npos) {
                continue;
            }
            entry.fields[pair.substr(0, equals)] = pair.substr(equals + 1);
        }
    }
    return true;
}

LogFormat LogSensor::detect_format(const std::string& text) {
    const std::string head = trim(text);
    if (head.rfind("CEF:", 0) == 0) {
        return LogFormat::Cef;
    }
    if (head.rfind("LEEF:", 0) == 0) {
        return LogFormat::Leef;
    }
    if (!head.empty() && head.front() == '<') {
        if (head.rfind("<Event", 0) == 0 || head.rfind("<Events", 0) == 0 ||
            head.rfind("<?xml", 0) == 0) {
            return LogFormat::Xml;
        }
        if (head.size() > 1 && std::isdigit(static_cast<unsigned char>(head[1]))) {
            return LogFormat::Syslog;
        }
        return LogFormat::Xml;
    }
    if (!head.empty() && (head.front() == '{' || head.front() == '[')) {
        return LogFormat::Json;
    }
    return LogFormat::Syslog;
}

bool LogSensor::parse_entry(const std::string& text, LogFormat format, LogEntry& entry,
                            std::string& error) {
    if (format == LogFormat::Auto) {
        format = detect_format(text);
    }
    switch (format) {
    case LogFormat::Syslog: {
        const auto parsed = parse_syslog(text);
        if (!parsed) {
            error = "unrecognized syslog message";
            return false;
        }
        entry = *parsed;
        return true;
    }
    case LogFormat::Json:
        return parse_json(text, entry, error);
    case LogFormat::Xml:
        return parse_xml(text, entry, error);
    case LogFormat::Cef:
        return parse_cef(text, entry, error);
    case LogFormat::Leef:
        return parse_leef(text, entry, error);
    case LogFormat::Auto:
        break;
    }
    error = "unsupported log format";
    return false;
}

LogSensor::LogSensor(EventBus* bus, Logger* logger)
    : LogSensor(bus, logger, Options{}) {}

LogSensor::LogSensor(EventBus* bus, Logger* logger, Options options)
    : bus_(bus), logger_(logger), options_(std::move(options)) {
    if (logger_ == nullptr) {
        logger_ = &Logger::instance();
    }
}

LogSensor::~LogSensor() {
    stop();
}

bool LogSensor::start() {
    std::lock_guard<std::mutex> lifecycle_lock(lifecycle_mutex_);
    if (running_.load(std::memory_order_acquire)) {
        return true;
    }
    running_.store(true, std::memory_order_release);
    std::vector<LogSource> to_start;
    {
        std::lock_guard<std::mutex> lock(sources_mutex_);
        for (const auto& [id, source] : sources_) {
            if (source.enabled) {
                to_start.push_back(source);
            }
        }
    }
    for (const auto& source : to_start) {
        spawn(source);
    }
    if (logger_ != nullptr) {
        logger_->info("log sensor started",
                      Logger::make_context({{"sources", std::to_string(to_start.size())}}));
    }
    return true;
}

void LogSensor::stop() {
    std::lock_guard<std::mutex> lifecycle_lock(lifecycle_mutex_);
    if (!running_.exchange(false, std::memory_order_acq_rel)) {
        return;
    }
    std::vector<std::shared_ptr<SourceState>> states;
    {
        std::lock_guard<std::mutex> lock(sources_mutex_);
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
        std::lock_guard<std::mutex> lock(sources_mutex_);
        states_.clear();
    }
    if (logger_ != nullptr) {
        logger_->info("log sensor stopped");
    }
}

bool LogSensor::running() const noexcept {
    return running_.load(std::memory_order_acquire);
}

bool LogSensor::add_source(const LogSource& source) {
    LogSource normalized = source;
    if (normalized.id.empty()) {
        normalized.id = core::Crypto::generate_random_uuid();
    }
    if (normalized.name.empty()) {
        normalized.name = normalized.id;
    }
    if (normalized.type == LogSourceType::Syslog && normalized.port == 0) {
        normalized.port = 514;
    }
    if (normalized.type == LogSourceType::File && normalized.path.empty()) {
        if (logger_ != nullptr) {
            logger_->error("log source rejected: file path is empty",
                           Logger::make_context({{"source", normalized.id}}));
        }
        return false;
    }
    if (normalized.type == LogSourceType::Api && normalized.url.empty()) {
        if (logger_ != nullptr) {
            logger_->error("log source rejected: api url is empty",
                           Logger::make_context({{"source", normalized.id}}));
        }
        return false;
    }
    {
        std::lock_guard<std::mutex> lock(sources_mutex_);
        if (sources_.size() >= options_.max_sources) {
            if (logger_ != nullptr) {
                logger_->error("log source rejected: source limit reached",
                               Logger::make_context({{"source", normalized.id}}));
            }
            return false;
        }
        if (sources_.count(normalized.id) != 0) {
            if (logger_ != nullptr) {
                logger_->warn("log source already exists",
                              Logger::make_context({{"source", normalized.id}}));
            }
            return false;
        }
        sources_[normalized.id] = normalized;
    }
    if (running_.load(std::memory_order_acquire) && normalized.enabled) {
        spawn(normalized);
    }
    if (logger_ != nullptr) {
        logger_->info("log source added",
                      Logger::make_context({{"source", normalized.id},
                                            {"type", to_string(normalized.type)}}));
    }
    return true;
}

bool LogSensor::remove_source(const std::string& id) {
    stop_source(id);
    std::lock_guard<std::mutex> lock(sources_mutex_);
    const auto erased = sources_.erase(id);
    if (erased != 0 && logger_ != nullptr) {
        logger_->info("log source removed", Logger::make_context({{"source", id}}));
    }
    return erased != 0;
}

std::vector<LogSource> LogSensor::sources() const {
    std::lock_guard<std::mutex> lock(sources_mutex_);
    std::vector<LogSource> result;
    result.reserve(sources_.size());
    for (const auto& [id, source] : sources_) {
        (void)id;
        result.push_back(source);
    }
    return result;
}

std::optional<LogSource> LogSensor::source(const std::string& id) const {
    std::lock_guard<std::mutex> lock(sources_mutex_);
    const auto found = sources_.find(id);
    if (found == sources_.end()) {
        return std::nullopt;
    }
    return found->second;
}

LogSensor::Stats LogSensor::stats() const {
    std::lock_guard<std::mutex> lock(stats_mutex_);
    return stats_;
}

void LogSensor::reset_stats() {
    std::lock_guard<std::mutex> lock(stats_mutex_);
    stats_ = Stats{};
}

std::shared_ptr<LogSensor::SourceState> LogSensor::spawn(const LogSource& source) {
    auto state = std::make_shared<SourceState>();
    state->active.store(true, std::memory_order_release);
    {
        std::lock_guard<std::mutex> lock(sources_mutex_);
        states_[source.id] = state;
    }
    state->worker = std::thread(&LogSensor::run_source, this, source.id, state);
    return state;
}

void LogSensor::stop_source(const std::string& id) {
    std::shared_ptr<SourceState> state;
    {
        std::lock_guard<std::mutex> lock(sources_mutex_);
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

void LogSensor::run_source(std::string id, std::shared_ptr<SourceState> state) {
    LogSource source;
    {
        std::lock_guard<std::mutex> lock(sources_mutex_);
        const auto found = sources_.find(id);
        if (found == sources_.end()) {
            return;
        }
        source = found->second;
    }
    try {
        switch (source.type) {
        case LogSourceType::Syslog: syslog_loop(source, *state); break;
        case LogSourceType::File: file_loop(source, *state); break;
        case LogSourceType::WindowsEvent: windows_loop(source, *state); break;
        case LogSourceType::Api: api_loop(source, *state); break;
        }
    } catch (const std::exception& e) {
        if (logger_ != nullptr) {
            logger_->error("log source failed: " + std::string(e.what()),
                           Logger::make_context({{"source", id}}));
        }
        std::lock_guard<std::mutex> lock(stats_mutex_);
        stats_.errors += 1;
    }
    if (logger_ != nullptr && state->active.load(std::memory_order_acquire)) {
        logger_->warn("log source stopped unexpectedly",
                      Logger::make_context({{"source", id},
                                            {"type", to_string(source.type)}}));
    }
}

void LogSensor::ingest(const LogSource& source, const std::string& raw, const std::string& host) {
    if (raw.empty()) {
        return;
    }
    {
        std::lock_guard<std::mutex> lock(stats_mutex_);
        stats_.received += 1;
    }
    LogEntry entry;
    std::string error;
    const bool parsed = parse_entry(raw, source.format, entry, error);
    entry.source_id = source.id;
    entry.source_name = source.name;
    entry.source_type = source.type;
    if (host.empty()) {
        entry.host = source.host == "0.0.0.0" ? std::string() : source.host;
    } else if (entry.host.empty()) {
        entry.host = host;
    }
    if (entry.id.empty()) {
        entry.id = core::Crypto::generate_random_uuid();
    }
    if (parsed) {
        entry.raw = raw;
        std::lock_guard<std::mutex> lock(stats_mutex_);
        stats_.parsed += 1;
    } else {
        entry.raw = raw;
        entry.message = trim(raw);
        entry.format = "raw";
        if (logger_ != nullptr) {
            logger_->warn("unrecognized log format, stored as raw",
                          Logger::make_context({{"source", source.id},
                                                {"format", to_string(source.format)},
                                                {"error", error}}));
        }
        std::lock_guard<std::mutex> lock(stats_mutex_);
        stats_.unparsed += 1;
    }
    if (!source.filter.empty() && !source.filter.matches(entry)) {
        std::lock_guard<std::mutex> lock(stats_mutex_);
        stats_.filtered += 1;
        return;
    }
    publish(std::move(entry));
}

void LogSensor::publish(LogEntry entry) {
    std::string topic = "log.file";
    switch (entry.source_type) {
    case LogSourceType::Syslog: topic = "log.syslog"; break;
    case LogSourceType::WindowsEvent: topic = "log.windows"; break;
    case LogSourceType::File: topic = "log.file"; break;
    case LogSourceType::Api: topic = "log.api"; break;
    }
    bool debug = false;
    {
        std::lock_guard<std::mutex> lock(stats_mutex_);
        stats_.published += 1;
    }
    debug = options_.debug_logging;
    if (logger_ != nullptr && debug) {
        logger_->debug("log entry", Logger::make_context({{"summary", entry.summary()}}));
    }
    if (bus_ == nullptr) {
        return;
    }
    auto event = EventBus::make_event(topic, "log_sensor", 0, std::move(entry));
    if (bus_->running()) {
        bus_->publish_async(std::move(event));
    } else {
        bus_->publish(event);
    }
}

void LogSensor::syslog_loop(const LogSource& source, SourceState& state) {
#ifdef _WIN32
    if (!ensure_winsock()) {
        if (logger_ != nullptr) {
            logger_->error("syslog source failed: winsock initialization",
                           Logger::make_context({{"source", source.id}}));
        }
        return;
    }
    const bool tcp = source.protocol == LogProtocol::Tcp;
    SOCKET socket = ::socket(AF_INET, tcp ? SOCK_STREAM : SOCK_DGRAM, tcp ? IPPROTO_TCP : IPPROTO_UDP);
    if (socket == INVALID_SOCKET) {
        if (logger_ != nullptr) {
            logger_->error("syslog source failed: cannot create socket",
                           Logger::make_context({{"source", source.id},
                                                 {"error", std::to_string(WSAGetLastError())}}));
        }
        return;
    }
    BOOL reuse = TRUE;
    setsockopt(socket, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&reuse),
               sizeof(reuse));
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(source.port);
    if (source.host.empty() || source.host == "0.0.0.0") {
        address.sin_addr.s_addr = htonl(INADDR_ANY);
    } else if (inet_pton(AF_INET, source.host.c_str(), &address.sin_addr) != 1) {
        address.sin_addr.s_addr = htonl(INADDR_ANY);
    }
    if (bind(socket, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == SOCKET_ERROR) {
        if (logger_ != nullptr) {
            logger_->error("syslog source failed: cannot bind port",
                           Logger::make_context({{"source", source.id},
                                                 {"port", std::to_string(source.port)},
                                                 {"error", std::to_string(WSAGetLastError())}}));
        }
        closesocket(socket);
        std::lock_guard<std::mutex> lock(stats_mutex_);
        stats_.errors += 1;
        return;
    }
    if (tcp && listen(socket, SOMAXCONN) == SOCKET_ERROR) {
        if (logger_ != nullptr) {
            logger_->error("syslog source failed: cannot listen",
                           Logger::make_context({{"source", source.id},
                                                 {"error", std::to_string(WSAGetLastError())}}));
        }
        closesocket(socket);
        return;
    }
    DWORD timeout = 200;
    setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout),
               sizeof(timeout));
    std::vector<char> buffer(kMaxSyslogDatagram);
    std::string pending;
    while (running_.load(std::memory_order_acquire) && state.active.load(std::memory_order_acquire)) {
        if (!tcp) {
            sockaddr_in remote{};
            int remote_size = sizeof(remote);
            const int received = recvfrom(socket, buffer.data(), static_cast<int>(buffer.size()), 0,
                                          reinterpret_cast<sockaddr*>(&remote), &remote_size);
            if (received == SOCKET_ERROR) {
                const int error = WSAGetLastError();
                if (error != WSAETIMEDOUT && error != WSAEWOULDBLOCK && error != WSAEINTR) {
                    if (logger_ != nullptr) {
                        logger_->error("syslog udp receive failed",
                                       Logger::make_context({{"source", source.id},
                                                             {"error", std::to_string(error)}}));
                    }
                    std::lock_guard<std::mutex> lock(stats_mutex_);
                    stats_.errors += 1;
                }
                continue;
            }
            if (received <= 0) {
                continue;
            }
            char host_text[INET_ADDRSTRLEN] = {};
            inet_ntop(AF_INET, &remote.sin_addr, host_text, sizeof(host_text));
            pending.assign(buffer.data(), static_cast<std::size_t>(received));
            std::string message;
            while (next_message(pending, message)) {
                ingest(source, trim(message), host_text);
            }
            pending.clear();
        } else {
            fd_set read_set;
            FD_ZERO(&read_set);
            FD_SET(socket, &read_set);
            timeval wait{};
            wait.tv_sec = 0;
            wait.tv_usec = 200000;
            const int ready = select(0, &read_set, nullptr, nullptr, &wait);
            if (ready <= 0) {
                continue;
            }
            sockaddr_in remote{};
            int remote_size = sizeof(remote);
            const SOCKET client = accept(socket, reinterpret_cast<sockaddr*>(&remote), &remote_size);
            if (client == INVALID_SOCKET) {
                continue;
            }
            char host_text[INET_ADDRSTRLEN] = {};
            inet_ntop(AF_INET, &remote.sin_addr, host_text, sizeof(host_text));
            DWORD client_timeout = 200;
            setsockopt(client, SOL_SOCKET, SO_RCVTIMEO,
                       reinterpret_cast<const char*>(&client_timeout), sizeof(client_timeout));
            std::string client_buffer;
            while (running_.load(std::memory_order_acquire) &&
                   state.active.load(std::memory_order_acquire)) {
                const int received = recv(client, buffer.data(), static_cast<int>(buffer.size()), 0);
                if (received == SOCKET_ERROR) {
                    const int error = WSAGetLastError();
                    if (error == WSAETIMEDOUT || error == WSAEWOULDBLOCK || error == WSAEINTR) {
                        continue;
                    }
                    break;
                }
                if (received == 0) {
                    break;
                }
                client_buffer.append(buffer.data(), static_cast<std::size_t>(received));
                std::string message;
                while (next_message(client_buffer, message)) {
                    ingest(source, trim(message), host_text);
                }
                if (client_buffer.size() > 4 * kMaxMessage) {
                    client_buffer.clear();
                }
            }
            closesocket(client);
        }
    }
    closesocket(socket);
#else
    const int socket = ::socket(AF_INET, source.protocol == LogProtocol::Tcp ? SOCK_STREAM : SOCK_DGRAM, 0);
    if (socket < 0) {
        return;
    }
    int reuse = 1;
    setsockopt(socket, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(source.port);
    address.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(socket, reinterpret_cast<sockaddr*>(&address), sizeof(address)) < 0) {
        close(socket);
        return;
    }
    timeval timeout{};
    timeout.tv_sec = 0;
    timeout.tv_usec = 200000;
    setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    std::vector<char> buffer(kMaxSyslogDatagram);
    std::string pending;
    while (running_.load(std::memory_order_acquire) && state.active.load(std::memory_order_acquire)) {
        const ssize_t received = recv(socket, buffer.data(), buffer.size(), 0);
        if (received <= 0) {
            continue;
        }
        pending.assign(buffer.data(), static_cast<std::size_t>(received));
        std::string message;
        while (next_message(pending, message)) {
            ingest(source, trim(message));
        }
        pending.clear();
    }
    close(socket);
#endif
}

void LogSensor::file_loop(const LogSource& source, SourceState& state) {
    if (logger_ != nullptr) {
        logger_->info("log file source started",
                      Logger::make_context({{"source", source.id}, {"path", source.path}}));
    }
    std::ifstream input;
    bool seeded = false;
    while (running_.load(std::memory_order_acquire) && state.active.load(std::memory_order_acquire)) {
        if (!input.is_open()) {
            input.open(source.path, std::ios::binary);
            if (!input.is_open()) {
                if (logger_ != nullptr) {
                    logger_->warn("log file source unavailable",
                                  Logger::make_context({{"source", source.id},
                                                        {"path", source.path}}));
                }
                std::lock_guard<std::mutex> lock(stats_mutex_);
                stats_.errors += 1;
                const auto deadline = std::chrono::steady_clock::now() + source.poll_interval;
                while (running_.load(std::memory_order_acquire) &&
                       state.active.load(std::memory_order_acquire) &&
                       std::chrono::steady_clock::now() < deadline) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(50));
                }
                continue;
            }
            input.seekg(0, std::ios::end);
            const std::streampos end = input.tellg();
            if (!seeded && end > 0) {
                state.file_offset = static_cast<std::uint64_t>(end);
                seeded = true;
            }
            input.seekg(static_cast<std::streamoff>(state.file_offset), std::ios::beg);
        }
        input.clear();
        input.seekg(0, std::ios::end);
        const std::streampos end = input.tellg();
        if (end < 0) {
            input.close();
            continue;
        }
        const std::uint64_t size = static_cast<std::uint64_t>(end);
        if (size < state.file_offset) {
            state.file_offset = 0;
            input.seekg(0, std::ios::beg);
        } else {
            input.seekg(static_cast<std::streamoff>(state.file_offset), std::ios::beg);
        }
        std::string line;
        while (std::getline(input, line)) {
            const std::size_t raw_length = line.size();
            if (!line.empty() && line.back() == '\r') {
                line.pop_back();
            }
            state.file_offset += raw_length + 1;
            if (!line.empty()) {
                ingest(source, line);
            }
        }
        if (!input.eof()) {
            input.close();
        }
        const auto deadline = std::chrono::steady_clock::now() + source.poll_interval;
        while (running_.load(std::memory_order_acquire) &&
               state.active.load(std::memory_order_acquire) &&
               std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
    }
    if (input.is_open()) {
        input.close();
    }
}

void LogSensor::windows_loop(const LogSource& source, SourceState& state) {
#ifdef _WIN32
    const std::wstring channel = widen_utf8(source.channel.empty() ? "Security" : source.channel);
    const std::wstring query = widen_utf8(source.query.empty() ? "*" : source.query);
    while (running_.load(std::memory_order_acquire) && state.active.load(std::memory_order_acquire)) {
        const EVT_HANDLE result = EvtQuery(nullptr, channel.c_str(), query.c_str(),
                                           EvtQueryChannelPath | EvtQueryForwardDirection);
        if (result == nullptr) {
            const DWORD error = GetLastError();
            if (logger_ != nullptr) {
                logger_->error("windows event source unavailable",
                               Logger::make_context({{"source", source.id},
                                                     {"channel", source.channel},
                                                     {"error", std::to_string(error)}}));
            }
            std::lock_guard<std::mutex> lock(stats_mutex_);
            stats_.errors += 1;
            const auto deadline = std::chrono::steady_clock::now() + source.poll_interval;
            while (running_.load(std::memory_order_acquire) &&
                   state.active.load(std::memory_order_acquire) &&
                   std::chrono::steady_clock::now() < deadline) {
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
            }
            continue;
        }
        bool exhausted = false;
        while (running_.load(std::memory_order_acquire) &&
               state.active.load(std::memory_order_acquire) && !exhausted) {
            EVT_HANDLE events[16] = {};
            DWORD returned = 0;
            if (!EvtNext(result, 16, events, 200, 0, &returned)) {
                const DWORD error = GetLastError();
                if (error == ERROR_NO_MORE_ITEMS) {
                    exhausted = true;
                } else if (error != ERROR_TIMEOUT) {
                    if (logger_ != nullptr) {
                        logger_->warn("windows event query failed",
                                      Logger::make_context({{"source", source.id},
                                                            {"error", std::to_string(error)}}));
                    }
                    exhausted = true;
                }
            }
            for (DWORD i = 0; i < returned; ++i) {
                DWORD buffer_size = 0;
                DWORD property_count = 0;
                EvtRender(nullptr, events[i], EvtRenderEventXml, 0, nullptr, &buffer_size,
                          &property_count);
                if (buffer_size == 0) {
                    EvtClose(events[i]);
                    continue;
                }
                std::wstring xml(buffer_size / sizeof(wchar_t), L'\0');
                if (EvtRender(nullptr, events[i], EvtRenderEventXml, buffer_size, xml.data(),
                              &buffer_size, &property_count)) {
                    ingest(source, widen_to_utf8(xml.c_str()));
                }
                EvtClose(events[i]);
            }
        }
        EvtClose(result);
        if (!running_.load(std::memory_order_acquire) ||
            !state.active.load(std::memory_order_acquire)) {
            break;
        }
        const auto deadline = std::chrono::steady_clock::now() + source.poll_interval;
        while (running_.load(std::memory_order_acquire) &&
               state.active.load(std::memory_order_acquire) &&
               std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
    }
#else
    (void)source;
    (void)state;
    if (logger_ != nullptr) {
        logger_->error("windows event log is not supported on this platform");
    }
#endif
}

void LogSensor::api_loop(const LogSource& source, SourceState& state) {
#ifdef _WIN32
    std::chrono::milliseconds backoff{0};
    while (running_.load(std::memory_order_acquire) && state.active.load(std::memory_order_acquire)) {
        if (backoff.count() > 0) {
            const auto deadline = std::chrono::steady_clock::now() + backoff;
            while (running_.load(std::memory_order_acquire) &&
                   state.active.load(std::memory_order_acquire) &&
                   std::chrono::steady_clock::now() < deadline) {
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
            }
            if (!running_.load(std::memory_order_acquire) ||
                !state.active.load(std::memory_order_acquire)) {
                break;
            }
        }
        std::string body;
        if (!http_get(source.url, source.headers, body)) {
            backoff = backoff.count() == 0 ? std::chrono::milliseconds(1000)
                                           : std::min(backoff * 2, source.max_backoff);
            if (logger_ != nullptr) {
                logger_->warn("api log source request failed, backing off",
                              Logger::make_context({{"source", source.id},
                                                    {"url", source.url},
                                                    {"backoff_ms", std::to_string(backoff.count())}}));
            }
            std::lock_guard<std::mutex> lock(stats_mutex_);
            stats_.errors += 1;
            continue;
        }
        backoff = std::chrono::milliseconds(0);
        const std::string trimmed = trim(body);
        if (trimmed.empty()) {
            // keep polling
        } else if (source.format == LogFormat::Json && !trimmed.empty() &&
                   trimmed.front() == '[') {
            for (const auto& item : split_json_array(trimmed)) {
                ingest(source, item);
            }
        } else if (trimmed.find('\n') != std::string::npos &&
                   trimmed.find("<Event") == std::string::npos) {
            for (const auto& line : split(trimmed, '\n')) {
                if (!trim(line).empty()) {
                    ingest(source, trim(line));
                }
            }
        } else {
            ingest(source, trimmed);
        }
        const auto deadline = std::chrono::steady_clock::now() + source.poll_interval;
        while (running_.load(std::memory_order_acquire) &&
               state.active.load(std::memory_order_acquire) &&
               std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
    }
#else
    (void)source;
    (void)state;
    if (logger_ != nullptr) {
        logger_->error("api log source is not supported on this platform");
    }
#endif
}

} // namespace jarvis::sensors
