#include "logger.h"
#include "crypto.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <iostream>
#include <sstream>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winhttp.h>
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "winhttp.lib")
#endif

namespace jarvis::core {
namespace {

std::string lowercase(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return value;
}

std::string json_or_object(const std::string& context) {
    if (context.empty()) {
        return "{}";
    }
    std::size_t first = context.find_first_not_of(" \t\r\n");
    if (first != std::string::npos && context[first] == '{') {
        return context;
    }
    return "{\"detail\":\"" + json_escape(context) + "\"}";
}

std::string local_timestamp_file_suffix() {
    const auto now = std::chrono::system_clock::now();
    const std::time_t value = std::chrono::system_clock::to_time_t(now);
    std::tm tm{};
#ifdef _WIN32
    localtime_s(&tm, &value);
#else
    localtime_r(&value, &tm);
#endif
    char buffer[32] = {};
    std::strftime(buffer, sizeof(buffer), "%Y%m%d-%H%M%S", &tm);
    return std::string(buffer);
}

const char* level_color(LogLevel level) {
    switch (level) {
    case LogLevel::Trace: return "\x1b[90m";
    case LogLevel::Debug: return "\x1b[36m";
    case LogLevel::Info: return "\x1b[32m";
    case LogLevel::Warn: return "\x1b[33m";
    case LogLevel::Error: return "\x1b[31m";
    case LogLevel::Critical: return "\x1b[1;31m";
    case LogLevel::Security: return "\x1b[1;35m";
    case LogLevel::Audit: return "\x1b[1;34m";
    }
    return "";
}

const std::array<std::uint32_t, 256>& crc32_table() {
    static const std::array<std::uint32_t, 256> table = [] {
        std::array<std::uint32_t, 256> result{};
        for (std::uint32_t i = 0; i < 256; ++i) {
            std::uint32_t crc = i;
            for (int bit = 0; bit < 8; ++bit) {
                crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1u)));
            }
            result[i] = crc;
        }
        return result;
    }();
    return table;
}

std::uint32_t crc32_update(std::uint32_t crc, const std::uint8_t* data, std::size_t size) {
    const auto& table = crc32_table();
    for (std::size_t i = 0; i < size; ++i) {
        crc = (crc >> 8) ^ table[(crc ^ data[i]) & 0xFFu];
    }
    return crc;
}

} // namespace

const char* to_string(LogLevel level) {
    switch (level) {
    case LogLevel::Trace: return "TRACE";
    case LogLevel::Debug: return "DEBUG";
    case LogLevel::Info: return "INFO";
    case LogLevel::Warn: return "WARN";
    case LogLevel::Error: return "ERROR";
    case LogLevel::Critical: return "CRITICAL";
    case LogLevel::Security: return "SECURITY";
    case LogLevel::Audit: return "AUDIT";
    }
    return "INFO";
}

bool parse_log_level(const std::string& text, LogLevel& out) {
    const std::string value = lowercase(text);
    if (value == "trace") { out = LogLevel::Trace; return true; }
    if (value == "debug") { out = LogLevel::Debug; return true; }
    if (value == "info") { out = LogLevel::Info; return true; }
    if (value == "warn" || value == "warning") { out = LogLevel::Warn; return true; }
    if (value == "error") { out = LogLevel::Error; return true; }
    if (value == "critical" || value == "fatal") { out = LogLevel::Critical; return true; }
    if (value == "security") { out = LogLevel::Security; return true; }
    if (value == "audit") { out = LogLevel::Audit; return true; }
    return false;
}

std::string format_timestamp_utc(std::chrono::system_clock::time_point tp) {
    const std::time_t seconds = std::chrono::system_clock::to_time_t(tp);
    const auto millis = std::chrono::duration_cast<std::chrono::milliseconds>(
                            tp.time_since_epoch()).count() % 1000;
    std::tm tm{};
#ifdef _WIN32
    gmtime_s(&tm, &seconds);
#else
    gmtime_r(&seconds, &tm);
#endif
    char buffer[32] = {};
    std::strftime(buffer, sizeof(buffer), "%Y-%m-%dT%H:%M:%S", &tm);
    char result[48] = {};
    std::snprintf(result, sizeof(result), "%s.%03lldZ", buffer, static_cast<long long>(millis));
    return std::string(result);
}

std::string json_escape(const std::string& input) {
    std::string out;
    out.reserve(input.size() + 8);
    for (unsigned char c : input) {
        switch (c) {
        case '"': out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\b': out += "\\b"; break;
        case '\f': out += "\\f"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:
            if (c < 0x20) {
                char buffer[8];
                std::snprintf(buffer, sizeof(buffer), "\\u%04x", c);
                out += buffer;
            } else {
                out.push_back(static_cast<char>(c));
            }
            break;
        }
    }
    return out;
}

std::string format_log_record_json(const LogRecord& record) {
    std::ostringstream os;
    os << "{\"timestamp\":\"" << format_timestamp_utc(record.timestamp) << "\""
       << ",\"level\":\"" << to_string(record.level) << "\""
       << ",\"module\":\"" << json_escape(record.module) << "\""
       << ",\"message\":\"" << json_escape(record.message) << "\""
       << ",\"context\":" << json_or_object(record.context)
       << ",\"thread_id\":" << record.thread_id
       << ",\"request_id\":\"" << json_escape(record.request_id) << "\""
       << ",\"host\":\"" << json_escape(record.host) << "\"}";
    return os.str();
}

// ---------------------------------------------------------------------------
// ConsoleSink
// ---------------------------------------------------------------------------

ConsoleSink::ConsoleSink(bool colors) : colors_(colors) {
#ifdef _WIN32
    if (colors_) {
        HANDLE handle = GetStdHandle(STD_OUTPUT_HANDLE);
        DWORD mode = 0;
        if (handle != INVALID_HANDLE_VALUE && GetConsoleMode(handle, &mode)) {
            SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
        }
    }
#endif
}

void ConsoleSink::write(const LogRecord& record) {
    std::ostringstream os;
    const char* color = colors_ ? level_color(record.level) : "";
    const char* reset = colors_ ? "\x1b[0m" : "";
    os << color << "[" << format_timestamp_utc(record.timestamp) << "] ["
       << to_string(record.level) << "] [" << record.module << "] "
       << record.message << reset;
    if (!record.context.empty() && record.context != "{}") {
        os << " " << record.context;
    }
    std::string line = os.str();
    line.push_back('\n');
    std::lock_guard<std::mutex> lock(write_mutex_);
    std::fwrite(line.data(), 1, line.size(), stdout);
    std::fflush(stdout);
}

void ConsoleSink::flush() {
    std::lock_guard<std::mutex> lock(write_mutex_);
    std::fflush(stdout);
}

// ---------------------------------------------------------------------------
// FileSink
// ---------------------------------------------------------------------------

FileSink::FileSink(Options options) : options_(std::move(options)) {
    std::lock_guard<std::mutex> lock(mutex_);
    open_current();
}

FileSink::~FileSink() {
    std::lock_guard<std::mutex> lock(mutex_);
    close_current();
}

std::string FileSink::format(const LogRecord& record) const {
    return format_log_record_json(record);
}

void FileSink::write(const LogRecord& record) {
    if (!accepts(record.level)) {
        return;
    }
    const std::string line = format(record) + "\n";
    write_line(line);
}

void FileSink::flush() {
    std::lock_guard<std::mutex> lock(mutex_);
    if (file_.is_open()) {
        file_.flush();
    }
}

void FileSink::rotate() {
    std::lock_guard<std::mutex> lock(mutex_);
    rotate_locked();
}

void FileSink::open_current() {
    const std::filesystem::path path(options_.path);
    std::error_code ec;
    if (path.has_parent_path()) {
        std::filesystem::create_directories(path.parent_path(), ec);
    }
    file_.open(path, std::ios::out | std::ios::app | std::ios::binary);
    current_size_ = 0;
    if (file_.is_open()) {
        const auto existing = std::filesystem::file_size(path, ec);
        if (!ec) {
            current_size_ = static_cast<std::size_t>(existing);
        }
    }
    opened_at_ = std::chrono::system_clock::now();
    cleanup_locked();
}

void FileSink::close_current() {
    if (file_.is_open()) {
        file_.flush();
        file_.close();
    }
}

void FileSink::write_line(const std::string& line) {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto now = std::chrono::system_clock::now();
    const bool by_size = options_.max_size_bytes > 0 &&
                         current_size_ + line.size() > options_.max_size_bytes;
    const bool by_time = options_.rotate_interval.count() > 0 &&
                         (now - opened_at_) >= options_.rotate_interval;
    if (file_.is_open() && (by_size || by_time) && current_size_ > 0) {
        rotate_locked();
    }
    if (!file_.is_open()) {
        open_current();
    }
    if (file_.is_open()) {
        file_.write(line.data(), static_cast<std::streamsize>(line.size()));
        if (file_.good()) {
            current_size_ += line.size();
        } else {
            // Disk full or write error: free space by dropping old logs and retry.
            file_.clear();
            close_current();
            cleanup_locked();
            std::error_code ec;
            std::filesystem::remove(options_.path, ec);
            open_current();
            if (file_.is_open()) {
                file_.write(line.data(), static_cast<std::streamsize>(line.size()));
                current_size_ += line.size();
            }
        }
    }
}

void FileSink::rotate_locked() {
    if (!file_.is_open()) {
        return;
    }
    close_current();
    const std::filesystem::path base(options_.path);
    std::string rotated = (base.parent_path() / (base.stem().string() + "." +
                          local_timestamp_file_suffix() + base.extension().string())).string();
    std::error_code ec;
    int suffix = 1;
    while (std::filesystem::exists(rotated, ec) || std::filesystem::exists(rotated + ".gz", ec)) {
        rotated = (base.parent_path() / (base.stem().string() + "." +
                  local_timestamp_file_suffix() + "-" + std::to_string(suffix++) +
                  base.extension().string())).string();
    }
    std::filesystem::rename(options_.path, rotated, ec);
    if (!ec && options_.gzip_archive) {
        if (gzip_file(rotated, rotated + ".gz")) {
            std::filesystem::remove(rotated, ec);
        }
    }
    open_current();
}

void FileSink::cleanup_locked() {
    if (options_.retention_days <= 0) {
        return;
    }
    const std::filesystem::path base(options_.path);
    const std::filesystem::path dir = base.parent_path().empty() ? std::filesystem::path(".") : base.parent_path();
    const std::string prefix = base.stem().string() + ".";
    std::error_code ec;
    const auto cutoff = std::filesystem::file_time_type::clock::now() -
                        std::chrono::hours(24 * options_.retention_days);
    for (const auto& entry : std::filesystem::directory_iterator(dir, ec)) {
        if (ec) {
            break;
        }
        if (!entry.is_regular_file(ec)) {
            continue;
        }
        const std::string name = entry.path().filename().string();
        if (name == base.filename().string() || name.rfind(prefix, 0) != 0) {
            continue;
        }
        const auto write_time = entry.last_write_time(ec);
        if (!ec && write_time < cutoff) {
            std::filesystem::remove(entry.path(), ec);
        }
    }
}

bool FileSink::gzip_file(const std::string& source, const std::string& target) {
    std::ifstream in(source, std::ios::binary);
    if (!in.is_open()) {
        return false;
    }
    std::ofstream out(target, std::ios::binary | std::ios::trunc);
    if (!out.is_open()) {
        return false;
    }
    static const std::uint8_t header[10] = {0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff};
    out.write(reinterpret_cast<const char*>(header), sizeof(header));

    std::vector<std::uint8_t> chunk(65535);
    std::uint32_t crc = 0xFFFFFFFFu;
    std::uint64_t total = 0;
    bool failed = false;
    for (;;) {
        in.read(reinterpret_cast<char*>(chunk.data()), static_cast<std::streamsize>(chunk.size()));
        const std::streamsize got = in.gcount();
        const bool last = in.eof() || in.peek() == std::char_traits<char>::eof();
        if (got > 0) {
            crc = crc32_update(crc, chunk.data(), static_cast<std::size_t>(got));
            total += static_cast<std::uint64_t>(got);
            const auto len = static_cast<std::uint16_t>(got);
            const auto nlen = static_cast<std::uint16_t>(~len);
            const std::uint8_t block_header[5] = {
                static_cast<std::uint8_t>(last ? 0x01 : 0x00),
                static_cast<std::uint8_t>(len & 0xFF), static_cast<std::uint8_t>((len >> 8) & 0xFF),
                static_cast<std::uint8_t>(nlen & 0xFF), static_cast<std::uint8_t>((nlen >> 8) & 0xFF)};
            out.write(reinterpret_cast<const char*>(block_header), sizeof(block_header));
            out.write(reinterpret_cast<const char*>(chunk.data()), got);
        } else if (last && total == 0) {
            const std::uint8_t empty_block[5] = {0x01, 0x00, 0x00, 0xff, 0xff};
            out.write(reinterpret_cast<const char*>(empty_block), sizeof(empty_block));
        }
        if (last || failed) {
            break;
        }
    }
    const std::uint32_t final_crc = crc ^ 0xFFFFFFFFu;
    const std::uint32_t size_low = static_cast<std::uint32_t>(total & 0xFFFFFFFFu);
    std::uint8_t trailer[8] = {
        static_cast<std::uint8_t>(final_crc & 0xFF), static_cast<std::uint8_t>((final_crc >> 8) & 0xFF),
        static_cast<std::uint8_t>((final_crc >> 16) & 0xFF), static_cast<std::uint8_t>((final_crc >> 24) & 0xFF),
        static_cast<std::uint8_t>(size_low & 0xFF), static_cast<std::uint8_t>((size_low >> 8) & 0xFF),
        static_cast<std::uint8_t>((size_low >> 16) & 0xFF), static_cast<std::uint8_t>((size_low >> 24) & 0xFF)};
    out.write(reinterpret_cast<const char*>(trailer), sizeof(trailer));
    out.flush();
    return in.eof() && !failed && out.good();
}

// ---------------------------------------------------------------------------
// Security / Audit sinks
// ---------------------------------------------------------------------------

SecuritySink::SecuritySink(Options options) : FileSink(std::move(options)) {}

std::string SecuritySink::format(const LogRecord& record) const {
    return format_log_record_json(record);
}

AuditSink::AuditSink(Options options, std::vector<std::uint8_t> signing_key)
    : FileSink(std::move(options)), signing_key_(std::move(signing_key)),
      prev_hash_(std::string(64, '0')) {}

std::string AuditSink::format(const LogRecord& record) const {
    const std::string body = format_log_record_json(record);
    const std::string previous = prev_hash_;
    const std::string payload = previous + "|" + body;
    const auto hash = Crypto::hash_sha256(std::string_view(payload));
    std::string signature;
    if (!signing_key_.empty()) {
        const auto mac = Crypto::hmac_sha256(std::string_view(payload), signing_key_);
        signature = Crypto::to_hex(mac);
    }
    prev_hash_ = Crypto::to_hex(hash);

    std::ostringstream os;
    os << body.substr(0, body.size() - 1)
       << ",\"prev_hash\":\"" << json_escape(previous) << "\""
       << ",\"hash\":\"" << json_escape(prev_hash_) << "\""
       << ",\"signature\":\"" << json_escape(signature) << "\"}";
    return os.str();
}

// ---------------------------------------------------------------------------
// Приёмник системного журнала (RFC 5424 через UDP или TCP)
// ---------------------------------------------------------------------------

SyslogSink::SyslogSink(Options options) : options_(std::move(options)) {}

SyslogSink::~SyslogSink() {
    close_socket();
}

void SyslogSink::close_socket() {
    std::lock_guard<std::mutex> lock(mutex_);
#ifdef _WIN32
    if (socket_ != static_cast<std::uintptr_t>(-1)) {
        closesocket(static_cast<SOCKET>(socket_));
        socket_ = static_cast<std::uintptr_t>(-1);
    }
#endif
}

bool SyslogSink::ensure_connected() {
    std::lock_guard<std::mutex> lock(mutex_);
#ifdef _WIN32
    if (socket_ != static_cast<std::uintptr_t>(-1)) {
        return true;
    }
    static std::once_flag wsa_once;
    std::call_once(wsa_once, [] {
        WSADATA data{};
        WSAStartup(MAKEWORD(2, 2), &data);
    });
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = options_.tcp ? SOCK_STREAM : SOCK_DGRAM;
    hints.ai_protocol = options_.tcp ? IPPROTO_TCP : IPPROTO_UDP;
    addrinfo* result = nullptr;
    const std::string port = std::to_string(options_.port);
    if (getaddrinfo(options_.host.c_str(), port.c_str(), &hints, &result) != 0) {
        return false;
    }
    SOCKET sock = INVALID_SOCKET;
    for (addrinfo* it = result; it != nullptr; it = it->ai_next) {
        sock = ::socket(it->ai_family, it->ai_socktype, it->ai_protocol);
        if (sock == INVALID_SOCKET) {
            continue;
        }
        if (options_.tcp) {
            if (::connect(sock, it->ai_addr, static_cast<int>(it->ai_addrlen)) == 0) {
                break;
            }
            closesocket(sock);
            sock = INVALID_SOCKET;
        } else {
            break;
        }
    }
    freeaddrinfo(result);
    if (sock == INVALID_SOCKET) {
        return false;
    }
    if (options_.tcp) {
        int timeout = static_cast<int>(options_.timeout.count());
        setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout));
    }
    socket_ = static_cast<std::uintptr_t>(sock);
    return true;
#else
    return false;
#endif
}

void SyslogSink::write(const LogRecord& record) {
    if (!ensure_connected()) {
        return;
    }
    int severity = 6;
    switch (record.level) {
    case LogLevel::Trace: severity = 7; break;
    case LogLevel::Debug: severity = 7; break;
    case LogLevel::Info: severity = 6; break;
    case LogLevel::Warn: severity = 4; break;
    case LogLevel::Error: severity = 3; break;
    case LogLevel::Critical: severity = 2; break;
    case LogLevel::Security: severity = 4; break;
    case LogLevel::Audit: severity = 5; break;
    }
    std::ostringstream os;
    os << "<" << (options_.facility * 8 + severity) << ">1 "
       << format_timestamp_utc(record.timestamp) << " " << record.host << " "
       << record.module << " - - "
       << "{\"level\":\"" << to_string(record.level) << "\",\"message\":\""
       << json_escape(record.message) << "\",\"context\":" << json_or_object(record.context) << "}";
    const std::string message = os.str();
#ifdef _WIN32
    std::lock_guard<std::mutex> lock(mutex_);
    SOCKET sock = static_cast<SOCKET>(socket_);
    if (sock == INVALID_SOCKET) {
        return;
    }
    if (options_.tcp) {
        ::send(sock, message.data(), static_cast<int>(message.size()), 0);
    } else {
        sockaddr_storage addr{};
        int addr_len = sizeof(addr);
        if (getpeername(sock, reinterpret_cast<sockaddr*>(&addr), &addr_len) != 0) {
            // UDP socket is not connected: resolve and send to the configured host.
            addrinfo hints{};
            hints.ai_family = AF_UNSPEC;
            hints.ai_socktype = SOCK_DGRAM;
            hints.ai_protocol = IPPROTO_UDP;
            addrinfo* result = nullptr;
            const std::string port = std::to_string(options_.port);
            if (getaddrinfo(options_.host.c_str(), port.c_str(), &hints, &result) == 0) {
                for (addrinfo* it = result; it != nullptr; it = it->ai_next) {
                    if (::sendto(sock, message.data(), static_cast<int>(message.size()), 0,
                                 it->ai_addr, static_cast<int>(it->ai_addrlen)) >= 0) {
                        break;
                    }
                }
                freeaddrinfo(result);
            }
        } else {
            ::send(sock, message.data(), static_cast<int>(message.size()), 0);
        }
    }
#else
    (void)message;
#endif
}

// ---------------------------------------------------------------------------
// SIEMSink
// ---------------------------------------------------------------------------

#ifdef _WIN32
namespace {

std::wstring widen(const std::string& text) {
    if (text.empty()) {
        return {};
    }
    const int size = MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0);
    std::wstring out(static_cast<std::size_t>(size), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), out.data(), size);
    return out;
}

bool http_post_json(const std::string& url, const std::string& token, const std::string& body,
                    DWORD timeout_ms) {
    const std::size_t scheme_end = url.find("://");
    if (scheme_end == std::string::npos) {
        return false;
    }
    const std::string scheme = lowercase(url.substr(0, scheme_end));
    const bool secure = scheme == "https";
    std::string rest = url.substr(scheme_end + 3);
    const std::size_t slash = rest.find('/');
    const std::string host_port = slash == std::string::npos ? rest : rest.substr(0, slash);
    const std::string path = slash == std::string::npos ? "/" : rest.substr(slash);
    std::string host = host_port;
    INTERNET_PORT port = secure ? INTERNET_DEFAULT_HTTPS_PORT : INTERNET_DEFAULT_HTTP_PORT;
    const std::size_t colon = host_port.rfind(':');
    if (colon != std::string::npos && host_port.find(']') == std::string::npos) {
        host = host_port.substr(0, colon);
        try {
            port = static_cast<INTERNET_PORT>(std::stoi(host_port.substr(colon + 1)));
        } catch (...) {
            return false;
        }
    }

    HINTERNET session = WinHttpOpen(L"Jarvis/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                    WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (session == nullptr) {
        return false;
    }
    WinHttpSetTimeouts(session, static_cast<int>(timeout_ms), static_cast<int>(timeout_ms),
                       static_cast<int>(timeout_ms), static_cast<int>(timeout_ms));
    HINTERNET connection = WinHttpConnect(session, widen(host).c_str(), port, 0);
    if (connection == nullptr) {
        WinHttpCloseHandle(session);
        return false;
    }
    const DWORD flags = secure ? WINHTTP_FLAG_SECURE : 0;
    HINTERNET request = WinHttpOpenRequest(connection, L"POST", widen(path).c_str(), nullptr,
                                           WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
    if (request == nullptr) {
        WinHttpCloseHandle(connection);
        WinHttpCloseHandle(session);
        return false;
    }
    std::wstring headers = L"Content-Type: application/json\r\n";
    if (!token.empty()) {
        headers += L"Authorization: Bearer " + widen(token) + L"\r\n";
    }
    BOOL ok = WinHttpSendRequest(request, headers.c_str(), static_cast<DWORD>(-1),
                                 const_cast<char*>(body.data()), static_cast<DWORD>(body.size()),
                                 static_cast<DWORD>(body.size()), 0);
    if (ok) {
        ok = WinHttpReceiveResponse(request, nullptr);
    }
    DWORD status = 0;
    DWORD status_size = sizeof(status);
    bool success = false;
    if (ok && WinHttpQueryHeaders(request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                  WINHTTP_HEADER_NAME_BY_INDEX, &status, &status_size,
                                  WINHTTP_NO_HEADER_INDEX)) {
        success = status >= 200 && status < 300;
    }
    WinHttpCloseHandle(request);
    WinHttpCloseHandle(connection);
    WinHttpCloseHandle(session);
    return success;
}

} // namespace
#endif

SIEMSink::SIEMSink(Options options) : options_(std::move(options)) {
    worker_ = std::thread(&SIEMSink::worker_loop, this);
}

SIEMSink::~SIEMSink() {
    {
        std::lock_guard<std::mutex> lock(mutex_);
        stop_ = true;
    }
    cv_.notify_all();
    if (worker_.joinable()) {
        worker_.join();
    }
}

void SIEMSink::write(const LogRecord& record) {
    std::lock_guard<std::mutex> lock(mutex_);
    buffer_.push_back(format_log_record_json(record));
    while (buffer_.size() > options_.max_buffer) {
        buffer_.pop_front();
    }
    if (buffer_.size() >= options_.batch_size) {
        cv_.notify_one();
    }
}

void SIEMSink::flush() {
    std::unique_lock<std::mutex> lock(mutex_);
    if (buffer_.empty()) {
        return;
    }
    flush_requested_ = true;
    send_finished_ = false;
    cv_.notify_one();
    done_cv_.wait_for(lock, options_.flush_interval + options_.timeout, [this] {
        return buffer_.empty() || send_finished_;
    });
    flush_requested_ = false;
}

bool SIEMSink::send_batch(const std::vector<std::string>& lines) {
#ifdef _WIN32
    std::string body = "[";
    for (std::size_t i = 0; i < lines.size(); ++i) {
        if (i > 0) {
            body += ",";
        }
        body += lines[i];
    }
    body += "]";
    return http_post_json(options_.url, options_.token, body, static_cast<DWORD>(options_.timeout.count()));
#else
    (void)lines;
    return false;
#endif
}

void SIEMSink::worker_loop() {
    for (;;) {
        std::vector<std::string> batch;
        bool do_flush = false;
        {
            std::unique_lock<std::mutex> lock(mutex_);
            cv_.wait_for(lock, options_.flush_interval, [this] {
                return stop_ || flush_requested_ || buffer_.size() >= options_.batch_size;
            });
            if (buffer_.empty()) {
                if (stop_) {
                    break;
                }
                if (flush_requested_) {
                    send_finished_ = true;
                    done_cv_.notify_all();
                }
                continue;
            }
            const std::size_t count = flush_requested_ || stop_
                                          ? buffer_.size()
                                          : (std::min)(buffer_.size(), (std::max)(options_.batch_size, std::size_t{1}));
            batch.reserve(count);
            for (std::size_t i = 0; i < count; ++i) {
                batch.push_back(std::move(buffer_.front()));
                buffer_.pop_front();
            }
            do_flush = flush_requested_;
        }
        const bool ok = send_batch(batch);
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (!ok) {
                // SIEM is unreachable: keep lines buffered and retry later.
                for (auto it = batch.rbegin(); it != batch.rend(); ++it) {
                    buffer_.push_front(std::move(*it));
                }
                while (buffer_.size() > options_.max_buffer) {
                    buffer_.pop_back();
                }
            }
            if (do_flush || buffer_.empty()) {
                send_finished_ = true;
                done_cv_.notify_all();
            }
        }
        if (!ok && !stop_) {
            std::unique_lock<std::mutex> lock(mutex_);
            cv_.wait_for(lock, options_.flush_interval, [this] { return stop_; });
        }
    }
}

// ---------------------------------------------------------------------------
// Logger
// ---------------------------------------------------------------------------

namespace {

std::string detect_host_name() {
    char buffer[256] = {};
#ifdef _WIN32
    DWORD size = static_cast<DWORD>(sizeof(buffer));
    if (GetComputerNameA(buffer, &size) != 0) {
        return std::string(buffer, size);
    }
#else
    if (gethostname(buffer, sizeof(buffer) - 1) == 0) {
        return std::string(buffer);
    }
#endif
    return "unknown-host";
}

std::uint64_t current_thread_id() {
    return static_cast<std::uint64_t>(std::hash<std::thread::id>{}(std::this_thread::get_id()));
}

thread_local std::string tls_request_id;

} // namespace

Logger::Logger() : Logger(Options{}) {}

Logger::Logger(Options options)
    : options_(std::move(options)),
      level_(options_.level) {
    if (options_.host.empty()) {
        options_.host = detect_host_name();
    }
    if (options_.buffer_size == 0) {
        options_.buffer_size = 1;
    }
    if (options_.async) {
        worker_ = std::thread(&Logger::worker_loop, this);
    }
}

Logger::~Logger() {
    shutdown();
}

Logger& Logger::instance() {
    static Logger logger;
    return logger;
}

void Logger::log(LogLevel level, const std::string& message, const std::string& context) {
    if (!should_log(level)) {
        return;
    }
    LogRecord record;
    record.timestamp = std::chrono::system_clock::now();
    record.level = level;
    {
        std::lock_guard<std::mutex> lock(state_mutex_);
        record.module = options_.module;
        record.host = options_.host;
    }
    record.message = message;
    record.context = json_or_object(context);
    record.thread_id = current_thread_id();
    record.request_id = tls_request_id;

    if (!options_.async) {
        std::lock_guard<std::mutex> lock(write_mutex_);
        write_one(record);
        return;
    }
    {
        std::lock_guard<std::mutex> lock(queue_mutex_);
        if (stop_) {
            return;
        }
        buffer_.push_back(BufferedRecord{std::move(record), ++enqueued_seq_});
        if (buffer_.size() >= options_.buffer_size) {
            queue_cv_.notify_one();
        }
    }
}

void Logger::trace(const std::string& message, const std::string& context) {
    log(LogLevel::Trace, message, context);
}

void Logger::debug(const std::string& message, const std::string& context) {
    log(LogLevel::Debug, message, context);
}

void Logger::info(const std::string& message, const std::string& context) {
    log(LogLevel::Info, message, context);
}

void Logger::warn(const std::string& message, const std::string& context) {
    log(LogLevel::Warn, message, context);
}

void Logger::error(const std::string& message, const std::string& context) {
    log(LogLevel::Error, message, context);
}

void Logger::critical(const std::string& message, const std::string& context) {
    log(LogLevel::Critical, message, context);
}

void Logger::security(const std::string& event_type, const std::string& details) {
    log(LogLevel::Security, event_type,
        make_context({{"event_type", event_type}, {"details", details}}));
}

void Logger::audit(const std::string& action, const std::string& user, const std::string& details) {
    log(LogLevel::Audit, action,
        make_context({{"action", action}, {"user", user}, {"details", details}}));
}

void Logger::set_level(LogLevel level) {
    level_.store(level, std::memory_order_relaxed);
}

LogLevel Logger::level() const {
    return level_.load(std::memory_order_relaxed);
}

bool Logger::should_log(LogLevel level) const {
    if (level == LogLevel::Security || level == LogLevel::Audit) {
        return true;
    }
    const LogLevel threshold = level_.load(std::memory_order_relaxed);
    if (threshold == LogLevel::Security || threshold == LogLevel::Audit) {
        return false;
    }
    return static_cast<std::uint8_t>(level) >= static_cast<std::uint8_t>(threshold);
}

void Logger::set_module(const std::string& module) {
    std::lock_guard<std::mutex> lock(state_mutex_);
    options_.module = module;
}

std::string Logger::module() const {
    std::lock_guard<std::mutex> lock(state_mutex_);
    return options_.module;
}

void Logger::add_sink(std::shared_ptr<Sink> sink) {
    if (!sink) {
        return;
    }
    std::unique_lock<std::shared_mutex> lock(sinks_mutex_);
    sinks_.push_back(std::move(sink));
}

void Logger::clear_sinks() {
    std::unique_lock<std::shared_mutex> lock(sinks_mutex_);
    sinks_.clear();
}

std::vector<std::shared_ptr<Sink>> Logger::snapshot_sinks() const {
    std::shared_lock<std::shared_mutex> lock(sinks_mutex_);
    return sinks_;
}

void Logger::flush() {
    if (!options_.async) {
        std::lock_guard<std::mutex> lock(write_mutex_);
        for (const auto& sink : snapshot_sinks()) {
            try {
                sink->flush();
            } catch (...) {
            }
        }
        return;
    }
    {
        std::unique_lock<std::mutex> lock(queue_mutex_);
        const std::uint64_t target = enqueued_seq_;
        if (written_seq_ < target) {
            flush_requested_ = true;
            queue_cv_.notify_one();
            flush_cv_.wait(lock, [this, target] { return written_seq_ >= target || stop_; });
        }
    }
    std::lock_guard<std::mutex> lock(write_mutex_);
    for (const auto& sink : snapshot_sinks()) {
        try {
            sink->flush();
        } catch (...) {
        }
    }
}

void Logger::shutdown() {
    if (options_.async) {
        flush();
        {
            std::lock_guard<std::mutex> lock(queue_mutex_);
            if (stop_) {
                return;
            }
            stop_ = true;
        }
        queue_cv_.notify_all();
        if (worker_.joinable()) {
            worker_.join();
        }
    }
    std::lock_guard<std::mutex> lock(write_mutex_);
    for (const auto& sink : snapshot_sinks()) {
        try {
            sink->flush();
        } catch (...) {
        }
    }
}

void Logger::write_one(const LogRecord& record) {
    for (const auto& sink : snapshot_sinks()) {
        try {
            sink->write(record);
        } catch (const std::exception& e) {
            std::fprintf(stderr, "[logger] sink %s failed: %s\n", sink->name(), e.what());
            const std::string fallback = "[" + format_timestamp_utc(record.timestamp) + "] [" +
                                         to_string(record.level) + "] " + record.module + ": " +
                                         record.message + "\n";
            std::fwrite(fallback.data(), 1, fallback.size(), stderr);
        } catch (...) {
            const std::string fallback = "[" + format_timestamp_utc(record.timestamp) + "] [" +
                                         to_string(record.level) + "] " + record.module + ": " +
                                         record.message + "\n";
            std::fwrite(fallback.data(), 1, fallback.size(), stderr);
        }
    }
}

void Logger::write_batch(std::deque<BufferedRecord>& batch) {
    std::lock_guard<std::mutex> lock(write_mutex_);
    for (const auto& item : batch) {
        write_one(item.record);
    }
}

void Logger::worker_loop() {
    for (;;) {
        std::deque<BufferedRecord> batch;
        {
            std::unique_lock<std::mutex> lock(queue_mutex_);
            queue_cv_.wait_for(lock, options_.flush_interval, [this] {
                return stop_ || flush_requested_ || buffer_.size() >= options_.buffer_size;
            });
            if (buffer_.empty()) {
                if (stop_) {
                    break;
                }
                if (flush_requested_) {
                    flush_requested_ = false;
                    flush_cv_.notify_all();
                }
                continue;
            }
            batch.swap(buffer_);
            flush_requested_ = false;
            busy_ = true;
        }
        write_batch(batch);
        {
            std::lock_guard<std::mutex> lock(queue_mutex_);
            busy_ = false;
            written_seq_ = batch.back().seq;
            flush_cv_.notify_all();
        }
    }
}

void Logger::set_request_id(const std::string& request_id) {
    tls_request_id = request_id;
}

std::string Logger::request_id() {
    return tls_request_id;
}

void Logger::clear_request_id() {
    tls_request_id.clear();
}

std::string Logger::make_context(std::initializer_list<std::pair<std::string, std::string>> fields) {
    return make_context(std::vector<std::pair<std::string, std::string>>(fields));
}

std::string Logger::make_context(const std::vector<std::pair<std::string, std::string>>& fields) {
    std::ostringstream os;
    os << "{";
    bool first = true;
    for (const auto& [key, value] : fields) {
        if (!first) {
            os << ",";
        }
        first = false;
        os << "\"" << json_escape(key) << "\":\"" << json_escape(value) << "\"";
    }
    os << "}";
    return os.str();
}

} // namespace jarvis::core
