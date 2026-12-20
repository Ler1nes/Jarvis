#include "feature_extractor.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <ctime>
#include <fstream>
#include <iomanip>
#include <limits>
#include <set>
#include <sstream>
#include <string_view>
#include <utility>

namespace jarvis::features {

namespace {

constexpr double kPi = 3.14159265358979323846;
constexpr double kEarthRadiusKm = 6371.0;

std::string lower_copy(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(), [](unsigned char ch) {
        return static_cast<char>(std::tolower(ch));
    });
    return value;
}

bool contains_any(const std::string& text, std::initializer_list<const char*> needles) {
    for (const char* needle : needles) {
        if (text.find(needle) != std::string::npos) {
            return true;
        }
    }
    return false;
}

int count_occurrences(const std::string& text, std::initializer_list<const char*> needles) {
    int count = 0;
    for (const char* needle : needles) {
        std::size_t position = 0;
        const std::string_view view(needle);
        if (view.empty()) {
            continue;
        }
        while ((position = text.find(view, position)) != std::string::npos) {
            ++count;
            position += view.size();
        }
    }
    return count;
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

std::string extension_of(const std::string& path) {
    const std::size_t slash = path.find_last_of("\\/");
    const std::size_t dot = path.find_last_of('.');
    if (dot == std::string::npos || (slash != std::string::npos && dot < slash)) {
        return {};
    }
    return lower_copy(path.substr(dot + 1));
}

int severity_code(const std::string& severity) {
    const std::string value = lower_copy(severity);
    if (value == "emerg" || value == "emergency" || value == "panic" || value == "0") return 0;
    if (value == "alert" || value == "1") return 1;
    if (value == "crit" || value == "critical" || value == "fatal" || value == "2") return 2;
    if (value == "err" || value == "error" || value == "3") return 3;
    if (value == "warning" || value == "warn" || value == "4") return 4;
    if (value == "notice" || value == "5") return 5;
    if (value == "info" || value == "information" || value == "informational" || value == "6") return 6;
    if (value == "debug" || value == "7") return 7;
    return 8;
}

int facility_code(const std::string& facility) {
    const std::string value = lower_copy(facility);
    if (value == "kern") return 0;
    if (value == "user") return 1;
    if (value == "mail") return 2;
    if (value == "daemon") return 3;
    if (value == "auth") return 4;
    if (value == "syslog") return 5;
    if (value == "lpr") return 6;
    if (value == "news") return 7;
    if (value == "uucp") return 8;
    if (value == "cron") return 9;
    if (value == "authpriv") return 10;
    if (value == "ftp") return 11;
    if (value == "local0") return 16;
    if (value == "local1") return 17;
    if (value == "local2") return 18;
    if (value == "local3") return 19;
    if (value == "local4") return 20;
    if (value == "local5") return 21;
    if (value == "local6") return 22;
    if (value == "local7") return 23;
    return -1;
}

double haversine_km(double lat1, double lon1, double lat2, double lon2) {
    const double dlat = (lat2 - lat1) * kPi / 180.0;
    const double dlon = (lon2 - lon1) * kPi / 180.0;
    const double a = std::sin(dlat / 2.0) * std::sin(dlat / 2.0) +
                     std::cos(lat1 * kPi / 180.0) * std::cos(lat2 * kPi / 180.0) *
                         std::sin(dlon / 2.0) * std::sin(dlon / 2.0);
    const double c = 2.0 * std::atan2(std::sqrt(std::max(0.0, a)), std::sqrt(std::max(0.0, 1.0 - a)));
    return kEarthRadiusKm * c;
}

int parse_ipv4(const std::string& address, std::array<int, 4>& octets) {
    int index = 0;
    int value = 0;
    int digits = 0;
    for (char ch : address) {
        if (ch == '.') {
            if (digits == 0 || index >= 3) {
                return 0;
            }
            octets[static_cast<std::size_t>(index++)] = value;
            value = 0;
            digits = 0;
        } else if (ch >= '0' && ch <= '9') {
            value = value * 10 + (ch - '0');
            ++digits;
            if (value > 255 || digits > 3) {
                return 0;
            }
        } else {
            return 0;
        }
    }
    if (digits == 0 || index != 3) {
        return 0;
    }
    octets[3] = value;
    return 1;
}

} // namespace

bool Features::empty() const {
    return network.empty() && endpoint.empty() && user.empty() && temporal.empty() && log.empty();
}

std::size_t Features::size() const {
    return network.size() + endpoint.size() + user.size() + temporal.size() + log.size();
}

std::map<std::string, double> Features::flattened() const {
    std::map<std::string, double> result;
    auto append = [&result](const char* prefix, const std::map<std::string, double>& section) {
        for (const auto& [key, value] : section) {
            result[std::string(prefix) + "." + key] = value;
        }
    };
    append("network", network);
    append("endpoint", endpoint);
    append("user", user);
    append("temporal", temporal);
    append("log", log);
    return result;
}

std::vector<double> Features::to_vector(const std::vector<std::string>& names) const {
    const auto flat = flattened();
    std::vector<double> result;
    result.reserve(names.size());
    for (const auto& name : names) {
        const auto found = flat.find(name);
        result.push_back(found == flat.end() ? 0.0 : found->second);
    }
    return result;
}

std::vector<std::string> Features::names() const {
    const auto flat = flattened();
    std::vector<std::string> result;
    result.reserve(flat.size());
    for (const auto& [key, value] : flat) {
        (void)value;
        result.push_back(key);
    }
    return result;
}

std::string Features::json() const {
    std::ostringstream out;
    out << "{\"source\":\"" << json_escape(source) << "\",\"timestamp\":"
        << std::chrono::duration_cast<std::chrono::milliseconds>(timestamp.time_since_epoch()).count();
    auto append = [&out](const char* name, const std::map<std::string, double>& section) {
        out << ",\"" << name << "\":{";
        bool first = true;
        for (const auto& [key, value] : section) {
            if (!first) {
                out << ',';
            }
            first = false;
            out << '"' << json_escape(key) << "\":" << format_number(value);
        }
        out << '}';
    };
    append("network", network);
    append("endpoint", endpoint);
    append("user", user);
    append("temporal", temporal);
    append("log", log);
    out << '}';
    return out.str();
}

void Features::merge(const Features& other) {
    auto merge_section = [](std::map<std::string, double>& target,
                            const std::map<std::string, double>& source) {
        for (const auto& [key, value] : source) {
            target[key] = value;
        }
    };
    merge_section(network, other.network);
    merge_section(endpoint, other.endpoint);
    merge_section(user, other.user);
    merge_section(temporal, other.temporal);
    merge_section(log, other.log);
    if (source.empty()) {
        source = other.source;
    }
    if (other.timestamp > timestamp) {
        timestamp = other.timestamp;
    }
}

FeatureExtractor::FeatureExtractor() : FeatureExtractor(Options{}) {}

FeatureExtractor::FeatureExtractor(Options options) : options_(std::move(options)) {}

double FeatureExtractor::entropy(const std::uint8_t* data, std::size_t size) {
    if (data == nullptr || size == 0) {
        return 0.0;
    }
    std::array<std::uint64_t, 256> counts{};
    for (std::size_t i = 0; i < size; ++i) {
        ++counts[data[i]];
    }
    const double total = static_cast<double>(size);
    double result = 0.0;
    for (const std::uint64_t count : counts) {
        if (count == 0) {
            continue;
        }
        const double probability = static_cast<double>(count) / total;
        result -= probability * std::log2(probability);
    }
    return result;
}

double FeatureExtractor::entropy(const std::string& text) {
    return entropy(reinterpret_cast<const std::uint8_t*>(text.data()), text.size());
}

double FeatureExtractor::shannon_entropy(const std::string& text) {
    return entropy(text);
}

bool FeatureExtractor::is_private_address(const std::string& address) {
    const std::string trimmed = address.substr(0, address.find('%'));
    std::array<int, 4> octets{};
    if (parse_ipv4(trimmed, octets)) {
        if (octets[0] == 10 || octets[0] == 127 || octets[0] == 0) return true;
        if (octets[0] == 172 && octets[1] >= 16 && octets[1] <= 31) return true;
        if (octets[0] == 192 && octets[1] == 168) return true;
        if (octets[0] == 169 && octets[1] == 254) return true;
        if (octets[0] == 100 && octets[1] >= 64 && octets[1] <= 127) return true;
        return false;
    }
    if (address.find(':') == std::string::npos) {
        return false;
    }
    const std::string lower = lower_copy(trimmed);
    if (lower == "::1" || lower == "::") return true;
    if (lower.rfind("fe80:", 0) == 0 || lower.rfind("fc", 0) == 0 || lower.rfind("fd", 0) == 0 ||
        lower.rfind("ff", 0) == 0) {
        return true;
    }
    if (lower.rfind("::ffff:", 0) == 0) {
        return is_private_address(lower.substr(7));
    }
    return false;
}

std::uint64_t FeatureExtractor::hash_text(const std::string& text) {
    std::uint64_t hash = 1469598103934665603ull;
    for (unsigned char ch : text) {
        hash ^= static_cast<std::uint64_t>(ch);
        hash *= 1099511628211ull;
    }
    return hash;
}

void FeatureExtractor::add_temporal(Features& features,
                                    std::chrono::system_clock::time_point timestamp) const {
    const std::time_t seconds = std::chrono::system_clock::to_time_t(timestamp);
    std::tm local{};
#ifdef _WIN32
    localtime_s(&local, &seconds);
#else
    localtime_r(&seconds, &local);
#endif
    auto& t = features.temporal;
    const double hour = static_cast<double>(local.tm_hour);
    const double day = static_cast<double>(local.tm_wday);
    t["epoch_seconds"] = static_cast<double>(seconds);
    t["hour"] = hour;
    t["minute"] = static_cast<double>(local.tm_min);
    t["second"] = static_cast<double>(local.tm_sec);
    t["day_of_week"] = day;
    t["day_of_month"] = static_cast<double>(local.tm_mday);
    t["month"] = static_cast<double>(local.tm_mon + 1);
    t["is_weekend"] = (local.tm_wday == 0 || local.tm_wday == 6) ? 1.0 : 0.0;
    t["is_night"] = (local.tm_hour < 6 || local.tm_hour >= 22) ? 1.0 : 0.0;
    t["is_business_hours"] =
        (local.tm_wday >= 1 && local.tm_wday <= 5 && local.tm_hour >= 9 && local.tm_hour < 18) ? 1.0
                                                                                             : 0.0;
    t["hour_sin"] = std::sin(2.0 * kPi * hour / 24.0);
    t["hour_cos"] = std::cos(2.0 * kPi * hour / 24.0);
    t["day_sin"] = std::sin(2.0 * kPi * day / 7.0);
    t["day_cos"] = std::cos(2.0 * kPi * day / 7.0);
    t["business_hour"] = hour;
}

Features FeatureExtractor::extract_network_features(const NetworkPacket& packet) const {
    Features features;
    features.source = "network";
    features.timestamp = packet.timestamp;
    auto& n = features.network;
    const auto& headers = packet.headers;

    const std::size_t payload_size = std::min(packet.payload.size(), options_.max_payload);
    const std::size_t viewed_payload = payload_size;
    n["length"] = static_cast<double>(packet.length != 0 ? packet.length : packet.raw_data.size());
    n["raw_length"] = static_cast<double>(packet.raw_data.size());
    n["payload_length"] = static_cast<double>(packet.payload.size());
    n["header_length"] =
        static_cast<double>(packet.raw_data.size() > packet.payload.size()
                                ? packet.raw_data.size() - packet.payload.size()
                                : 0);
    n["payload_truncated"] = packet.payload.size() > options_.max_payload ? 1.0 : 0.0;
    n["malformed"] = headers.malformed ? 1.0 : 0.0;
    n["ethernet"] = headers.has_ethernet ? 1.0 : 0.0;
    n["ipv4"] = headers.has_ipv4 ? 1.0 : 0.0;
    n["ipv6"] = headers.has_ipv6 ? 1.0 : 0.0;
    n["ip_version"] = headers.has_ipv6 ? 6.0 : (headers.has_ipv4 ? 4.0 : 0.0);
    n["protocol_tcp"] = headers.has_tcp ? 1.0 : 0.0;
    n["protocol_udp"] = headers.has_udp ? 1.0 : 0.0;
    n["protocol_icmp"] =
        (headers.has_icmp || (headers.ipv4 && headers.ipv4->protocol == sensors::IpProtocol::Icmpv6))
            ? 1.0
            : 0.0;
    double protocol_code = 0.0;
    if (headers.has_tcp) {
        protocol_code = 6.0;
    } else if (headers.has_udp) {
        protocol_code = 17.0;
    } else if (headers.has_icmp) {
        protocol_code = 1.0;
    } else if (headers.ipv4) {
        protocol_code = static_cast<double>(static_cast<int>(headers.ipv4->protocol));
    } else if (headers.ipv6) {
        protocol_code = static_cast<double>(headers.ipv6->next_header);
    }
    n["protocol_code"] = protocol_code;

    n["source_port"] = static_cast<double>(packet.source_port());
    n["destination_port"] = static_cast<double>(packet.destination_port());
    n["source_port_ephemeral"] =
        (packet.source_port() >= 49152 || (packet.source_port() >= 32768 && packet.source_port() <= 60999))
            ? 1.0
            : 0.0;
    n["destination_port_well_known"] =
        (packet.destination_port() > 0 && packet.destination_port() < 1024) ? 1.0 : 0.0;
    n["destination_port_suspicious"] =
        (packet.destination_port() == 23 || packet.destination_port() == 21 ||
         packet.destination_port() == 445 || packet.destination_port() == 3389 ||
         packet.destination_port() == 1433 || packet.destination_port() == 3306 ||
         packet.destination_port() == 6379 || packet.destination_port() == 4444 ||
         packet.destination_port() == 1337)
            ? 1.0
            : 0.0;

    const std::string source = packet.source_address();
    const std::string destination = packet.destination_address();
    n["source_private"] = is_private_address(source) ? 1.0 : 0.0;
    n["destination_private"] = is_private_address(destination) ? 1.0 : 0.0;
    n["source_loopback"] = (source.rfind("127.", 0) == 0 || source == "::1") ? 1.0 : 0.0;
    n["destination_loopback"] = (destination.rfind("127.", 0) == 0 || destination == "::1") ? 1.0 : 0.0;
    const std::string direction = lower_copy(packet.metadata.direction);
    n["direction_inbound"] = direction == "inbound" ? 1.0 : 0.0;
    n["direction_outbound"] = direction == "outbound" ? 1.0 : 0.0;

    n["tcp_syn"] = 0.0;
    n["tcp_ack"] = 0.0;
    n["tcp_fin"] = 0.0;
    n["tcp_rst"] = 0.0;
    n["tcp_psh"] = 0.0;
    n["tcp_urg"] = 0.0;
    n["tcp_window"] = 0.0;
    n["ttl"] = 0.0;
    n["hop_limit"] = 0.0;
    if (headers.tcp) {
        const auto& tcp = *headers.tcp;
        n["tcp_syn"] = tcp.has(sensors::TcpFlag::Syn) ? 1.0 : 0.0;
        n["tcp_ack"] = tcp.has(sensors::TcpFlag::Ack) ? 1.0 : 0.0;
        n["tcp_fin"] = tcp.has(sensors::TcpFlag::Fin) ? 1.0 : 0.0;
        n["tcp_rst"] = tcp.has(sensors::TcpFlag::Rst) ? 1.0 : 0.0;
        n["tcp_psh"] = tcp.has(sensors::TcpFlag::Psh) ? 1.0 : 0.0;
        n["tcp_urg"] = tcp.has(sensors::TcpFlag::Urg) ? 1.0 : 0.0;
        n["tcp_window"] = static_cast<double>(tcp.window);
        n["tcp_flags"] = static_cast<double>(tcp.flags);
        n["tcp_syn_only"] = (tcp.flags == 0x02) ? 1.0 : 0.0;
        n["tcp_scan_pattern"] =
            (tcp.flags == 0x00 || tcp.flags == 0x01 || tcp.flags == 0x04 || tcp.flags == 0x29 ||
             (tcp.has(sensors::TcpFlag::Syn) && tcp.has(sensors::TcpFlag::Fin)))
                ? 1.0
                : 0.0;
    }
    if (headers.ipv4) {
        n["ttl"] = static_cast<double>(headers.ipv4->ttl);
        n["fragment"] = (headers.ipv4->more_fragments || headers.ipv4->fragment_offset != 0) ? 1.0 : 0.0;
        n["dont_fragment"] = headers.ipv4->dont_fragment ? 1.0 : 0.0;
    } else {
        n["fragment"] = 0.0;
        n["dont_fragment"] = 0.0;
    }
    if (headers.ipv6) {
        n["hop_limit"] = static_cast<double>(headers.ipv6->hop_limit);
    }

    std::array<bool, 256> seen{};
    std::size_t unique_chars = 0;
    std::size_t printable = 0;
    for (std::size_t i = 0; i < viewed_payload; ++i) {
        const std::uint8_t byte = packet.payload[i];
        if (!seen[byte]) {
            seen[byte] = true;
            ++unique_chars;
        }
        if ((byte >= 0x20 && byte <= 0x7e) || byte == '\t' || byte == '\r' || byte == '\n') {
            ++printable;
        }
    }
    n["payload_entropy"] =
        entropy(packet.payload.empty() ? nullptr : packet.payload.data(), viewed_payload);
    n["payload_unique_chars"] = static_cast<double>(unique_chars);
    n["payload_unique_ratio"] =
        viewed_payload > 0 ? static_cast<double>(unique_chars) / static_cast<double>(viewed_payload) : 0.0;
    n["payload_printable_ratio"] =
        viewed_payload > 0 ? static_cast<double>(printable) / static_cast<double>(viewed_payload) : 0.0;
    n["payload_printable"] = (viewed_payload > 0 && printable == viewed_payload) ? 1.0 : 0.0;
    n["payload_high_entropy"] = (viewed_payload >= 16 && n["payload_entropy"] > 7.0) ? 1.0 : 0.0;

    n["http_present"] = 0.0;
    n["dns_present"] = 0.0;
    n["tls_present"] = 0.0;

    if (headers.http) {
        const auto& http = *headers.http;
        const std::string method = lower_copy(http.method);
        const std::string url = lower_copy(http.url);
        n["http_present"] = 1.0;
        n["http_is_request"] = http.is_request ? 1.0 : 0.0;
        double method_code = 0.0;
        if (method == "get") method_code = 1.0;
        else if (method == "post") method_code = 2.0;
        else if (method == "put") method_code = 3.0;
        else if (method == "delete") method_code = 4.0;
        else if (method == "head") method_code = 5.0;
        else if (method == "options") method_code = 6.0;
        else if (method == "patch") method_code = 7.0;
        else if (method == "connect") method_code = 8.0;
        else if (method == "trace") method_code = 9.0;
        n["http_method"] = method_code;
        n["http_method_get"] = method == "get" ? 1.0 : 0.0;
        n["http_method_post"] = method == "post" ? 1.0 : 0.0;
        n["http_url_length"] = static_cast<double>(http.url.size());
        n["http_url_entropy"] = entropy(http.url);
        const std::size_t question = http.url.find('?');
        n["http_has_query"] = question == std::string::npos ? 0.0 : 1.0;
        int query_params = 0;
        if (question != std::string::npos) {
            query_params = 1 + count_occurrences(http.url.substr(question + 1), {"&"});
        }
        n["http_query_params"] = static_cast<double>(query_params);
        n["http_path_depth"] = static_cast<double>(std::count(http.url.begin(), http.url.end(), '/'));
        const std::string malicious_tokens = url;
        n["http_suspicious_params"] = static_cast<double>(count_occurrences(
            malicious_tokens,
            {"select", "union", "drop", "insert", "script", "<", ">", "'", "\"", "../", "..\\",
             "%00", "cmd=", "exec", "eval", "/etc/passwd", "onload", "javascript:", "sleep(",
             "waitfor", "benchmark(", "base64", "whoami", "powershell"}));
        n["http_has_suspicious"] = n["http_suspicious_params"] > 0 ? 1.0 : 0.0;
        n["http_body_length"] = static_cast<double>(http.body_preview.size());
        n["http_host_length"] = static_cast<double>(http.host.size());
        n["http_user_agent_length"] = static_cast<double>(http.user_agent.size());
        const std::string agent = lower_copy(http.user_agent);
        n["http_user_agent_suspicious"] =
            (agent.empty() || contains_any(agent, {"curl", "wget", "python", "powershell", "nikto",
                                                   "sqlmap", "nmap", "masscan", "bot"}))
                ? 1.0
                : 0.0;
        n["http_header_count"] = static_cast<double>(http.headers.size());
        n["http_version"] = http.version == "HTTP/1.0" ? 1.0 : (http.version == "HTTP/1.1" ? 1.1 : 2.0);
    }

    if (headers.dns) {
        const auto& dns = *headers.dns;
        n["dns_present"] = 1.0;
        n["dns_is_response"] = dns.is_response ? 1.0 : 0.0;
        n["dns_opcode"] = static_cast<double>(dns.opcode);
        n["dns_response_code"] = static_cast<double>(dns.response_code);
        n["dns_question_count"] = static_cast<double>(dns.questions.size());
        if (!dns.questions.empty()) {
            const auto& question = dns.questions.front();
            const std::string name = lower_copy(question.name);
            n["dns_query_length"] = static_cast<double>(name.size());
            n["dns_query_entropy"] = entropy(name);
            n["dns_qtype"] = static_cast<double>(question.type);
            n["dns_qtype_a"] = question.type == 1 ? 1.0 : 0.0;
            n["dns_qtype_ns"] = question.type == 2 ? 1.0 : 0.0;
            n["dns_qtype_cname"] = question.type == 5 ? 1.0 : 0.0;
            n["dns_qtype_mx"] = question.type == 15 ? 1.0 : 0.0;
            n["dns_qtype_txt"] = question.type == 16 ? 1.0 : 0.0;
            n["dns_qtype_aaaa"] = question.type == 28 ? 1.0 : 0.0;
            n["dns_qtype_any"] = question.type == 255 ? 1.0 : 0.0;
            int labels = 0;
            std::size_t longest_label = 0;
            std::size_t current = 0;
            int digits = 0;
            int hyphens = 0;
            for (char ch : name) {
                if (ch == '.') {
                    if (current > 0) {
                        ++labels;
                        longest_label = std::max(longest_label, current);
                    }
                    current = 0;
                } else {
                    ++current;
                    if (ch >= '0' && ch <= '9') ++digits;
                    if (ch == '-') ++hyphens;
                }
            }
            n["dns_labels"] = static_cast<double>(std::max(labels, 1));
            n["dns_longest_label"] = static_cast<double>(std::max(longest_label, current));
            n["dns_digit_ratio"] =
                !name.empty() ? static_cast<double>(digits) / static_cast<double>(name.size()) : 0.0;
            n["dns_hyphen_count"] = static_cast<double>(hyphens);
            n["dns_long_query"] = name.size() > 50 ? 1.0 : 0.0;
            n["dns_dga_suspicious"] =
                (name.size() > 50 || (name.size() >= 12 && n["dns_query_entropy"] > 3.8 &&
                                      n["dns_longest_label"] >= 16))
                    ? 1.0
                    : 0.0;
        }
    }

    if (headers.tls) {
        const auto& tls = *headers.tls;
        n["tls_present"] = 1.0;
        n["tls_content_type"] = static_cast<double>(tls.content_type);
        n["tls_version"] = static_cast<double>(tls.version);
        n["tls_handshake_type"] = static_cast<double>(tls.handshake_type);
        n["tls_client_version"] = static_cast<double>(tls.client_version);
        n["tls_cipher_suite"] = static_cast<double>(tls.cipher_suite);
        n["tls_cipher_count"] = static_cast<double>(tls.cipher_suites.size());
        n["tls_sni_length"] = static_cast<double>(tls.sni.size());
        n["tls_sni_entropy"] = entropy(tls.sni);
        n["tls_sni_present"] = tls.sni.empty() ? 0.0 : 1.0;
        const std::uint16_t version = tls.client_version != 0 ? tls.client_version : tls.version;
        n["tls_version_ssl3"] = version == 0x0300 ? 1.0 : 0.0;
        n["tls_version_1_0"] = version == 0x0301 ? 1.0 : 0.0;
        n["tls_version_1_1"] = version == 0x0302 ? 1.0 : 0.0;
        n["tls_version_1_2"] = version == 0x0303 ? 1.0 : 0.0;
        n["tls_version_1_3"] = version == 0x0304 ? 1.0 : 0.0;
        n["tls_deprecated_version"] =
            (version == 0x0300 || version == 0x0301 || version == 0x0302) ? 1.0 : 0.0;
    }

    add_temporal(features, packet.timestamp);
    return features;
}

Features FeatureExtractor::extract_endpoint_features(const EndpointEvent& event) const {
    Features features;
    features.source = "endpoint";
    features.timestamp = event.timestamp;
    auto& e = features.endpoint;
    const bool is_process =
        event.type == sensors::EndpointEventType::ProcessStart ||
        event.type == sensors::EndpointEventType::ProcessStop;
    const bool is_file = event.type == sensors::EndpointEventType::FileCreate ||
                         event.type == sensors::EndpointEventType::FileModify ||
                         event.type == sensors::EndpointEventType::FileDelete ||
                         event.type == sensors::EndpointEventType::FileRename;
    const bool is_registry = event.type == sensors::EndpointEventType::RegistryCreate ||
                             event.type == sensors::EndpointEventType::RegistrySet ||
                             event.type == sensors::EndpointEventType::RegistryDelete;
    const bool is_network = event.type == sensors::EndpointEventType::NetworkConnection;

    e["event_type"] = static_cast<double>(static_cast<int>(event.type));
    e["is_process_event"] = is_process ? 1.0 : 0.0;
    e["is_file_event"] = is_file ? 1.0 : 0.0;
    e["is_registry_event"] = is_registry ? 1.0 : 0.0;
    e["is_network_event"] = is_network ? 1.0 : 0.0;
    e["process_stop"] = event.type == sensors::EndpointEventType::ProcessStop ? 1.0 : 0.0;

    const auto& process = event.process;
    const std::string process_path = lower_copy(process.path);
    const std::string command_line = lower_copy(process.command_line);
    const std::string process_name = lower_copy(process.name);
    e["process_present"] =
        (!process.name.empty() || !process.path.empty() || process.pid != 0) ? 1.0 : 0.0;
    e["pid"] = static_cast<double>(process.pid);
    e["parent_pid"] = static_cast<double>(process.parent_pid);
    e["has_parent"] = process.parent_pid != 0 ? 1.0 : 0.0;
    e["process_name_length"] = static_cast<double>(process.name.size());
    e["process_name_entropy"] = entropy(process.name);
    e["process_path_length"] = static_cast<double>(process.path.size());
    e["process_path_entropy"] = entropy(process.path);
    e["process_path_is_temp"] =
        contains_any(process_path, {"\\temp\\", "/temp/", "\\appdata\\local\\temp", "\\windows\\temp"})
            ? 1.0
            : 0.0;
    e["process_path_is_system"] =
        contains_any(process_path, {"\\system32\\", "\\syswow64\\", "\\windows\\system"}) ? 1.0 : 0.0;
    e["process_path_is_user"] =
        contains_any(process_path, {"\\users\\", "\\appdata\\"}) ? 1.0 : 0.0;
    e["process_path_is_program_files"] =
        contains_any(process_path, {"\\program files\\", "\\program files (x86)\\"}) ? 1.0 : 0.0;
    const std::string process_ext = extension_of(process.path);
    e["process_extension_hash"] = static_cast<double>(hash_text(process_ext) % 1000003ull);
    e["process_is_exe"] = (process_ext == "exe" || process_ext == "com") ? 1.0 : 0.0;
    e["process_is_script"] =
        (process_ext == "bat" || process_ext == "cmd" || process_ext == "ps1" || process_ext == "vbs" ||
         process_ext == "js" || process_ext == "hta" || process_ext == "wsf")
            ? 1.0
            : 0.0;
    e["command_line_length"] = static_cast<double>(process.command_line.size());
    e["command_line_entropy"] = entropy(process.command_line);
    int tokens = 0;
    bool in_token = false;
    for (char ch : process.command_line) {
        const bool space = ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n';
        if (!space && !in_token) {
            ++tokens;
            in_token = true;
        } else if (space) {
            in_token = false;
        }
    }
    e["command_line_tokens"] = static_cast<double>(tokens);
    e["command_line_has_powershell"] =
        contains_any(command_line, {"powershell", "pwsh"}) ? 1.0 : 0.0;
    e["command_line_has_encoded"] =
        contains_any(command_line, {"-enc", "-encodedcommand", "-e ", "base64"}) ? 1.0 : 0.0;
    e["command_line_has_hidden"] =
        contains_any(command_line, {"-windowstyle hidden", "-w hidden", " hidden", "/hidden"}) ? 1.0 : 0.0;
    e["command_line_has_bypass"] =
        contains_any(command_line, {"bypass", "executionpolicy", "unrestricted", "-nop", "-noprofile"})
            ? 1.0
            : 0.0;
    e["command_line_has_download"] =
        contains_any(command_line,
                     {"http://", "https://", "downloadstring", "downloadfile", "invoke-webrequest",
                      "iwr ", "curl ", "wget ", "bitsadmin", "certutil -urlcache", "ftp://"})
            ? 1.0
            : 0.0;
    e["command_line_has_lolbin"] =
        contains_any(command_line,
                     {"rundll32", "regsvr32", "mshta", "wscript", "cscript", "bitsadmin", "certutil",
                      "msbuild", "installutil", "regasm", "cmstp", "forfiles", "schtasks", "wmic",
                      "installutil"})
            ? 1.0
            : 0.0;
    e["command_line_has_cmd"] =
        contains_any(command_line, {"cmd.exe", "cmd /c", "cmd /k", "powershell -"}) ? 1.0 : 0.0;
    e["command_line_has_recon"] =
        contains_any(command_line, {"whoami", "net user", "net group", "ipconfig", "systeminfo",
                                    "nltest", "dsquery", "tasklist", "netstat", "arp -a", "nslookup"})
            ? 1.0
            : 0.0;
    e["command_line_has_persistence"] =
        contains_any(command_line, {"schtasks", "reg add", "sc create", "new-service", "startup",
                                    "currentversion\\run", "wmic process call create"})
            ? 1.0
            : 0.0;
    const double suspicious_count =
        e["command_line_has_powershell"] + e["command_line_has_encoded"] +
        e["command_line_has_hidden"] + e["command_line_has_bypass"] + e["command_line_has_download"] +
        e["command_line_has_lolbin"] + e["command_line_has_recon"] + e["command_line_has_persistence"];
    e["command_line_suspicious_score"] = suspicious_count;
    e["command_line_suspicious"] = suspicious_count > 0 ? 1.0 : 0.0;
    e["process_user_length"] = static_cast<double>(process.user.size());
    e["process_signed"] = 0.0;
    e["process_unsigned"] = 0.0;
    if (process.signed_binary.has_value()) {
        e["process_signed"] = *process.signed_binary ? 1.0 : 0.0;
        e["process_unsigned"] = *process.signed_binary ? 0.0 : 1.0;
    }
    e["process_has_hash"] = process.sha256.empty() ? 0.0 : 1.0;
    e["process_hash"] = static_cast<double>(hash_text(process.sha256) % 1000003ull);

    const auto& file = event.file;
    const std::string file_path = lower_copy(file.path);
    const std::string file_ext = extension_of(file.path);
    e["file_present"] = (!file.path.empty() || is_file) ? 1.0 : 0.0;
    e["file_path_length"] = static_cast<double>(file.path.size());
    e["file_path_entropy"] = entropy(file.path);
    e["file_extension_hash"] = static_cast<double>(hash_text(file_ext) % 1000003ull);
    e["file_extension_length"] = static_cast<double>(file_ext.size());
    e["file_extension_exe"] = (file_ext == "exe" || file_ext == "com" || file_ext == "scr") ? 1.0 : 0.0;
    e["file_extension_dll"] = file_ext == "dll" ? 1.0 : 0.0;
    e["file_extension_script"] =
        (file_ext == "ps1" || file_ext == "bat" || file_ext == "cmd" || file_ext == "vbs" ||
         file_ext == "js" || file_ext == "wsf" || file_ext == "hta")
            ? 1.0
            : 0.0;
    e["file_extension_archive"] =
        (file_ext == "zip" || file_ext == "rar" || file_ext == "7z" || file_ext == "tar" ||
         file_ext == "gz")
            ? 1.0
            : 0.0;
    e["file_extension_document"] =
        (file_ext == "doc" || file_ext == "docx" || file_ext == "pdf" || file_ext == "xls" ||
         file_ext == "xlsx")
            ? 1.0
            : 0.0;
    e["file_extension_suspicious"] =
        (file_ext == "exe" || file_ext == "dll" || file_ext == "scr" || file_ext == "bat" ||
         file_ext == "cmd" || file_ext == "ps1" || file_ext == "vbs" || file_ext == "js" ||
         file_ext == "hta" || file_ext == "lnk" || file_ext == "msi" || file_ext == "pif")
            ? 1.0
            : 0.0;
    e["file_size"] = static_cast<double>(file.size);
    e["file_size_log"] = std::log1p(static_cast<double>(file.size));
    e["file_size_large"] = file.size > 10ull * 1024ull * 1024ull ? 1.0 : 0.0;
    e["file_path_is_temp"] =
        contains_any(file_path, {"\\temp\\", "/temp/", "\\appdata\\local\\temp", "\\windows\\temp"})
            ? 1.0
            : 0.0;
    e["file_path_is_system"] =
        contains_any(file_path, {"\\system32\\", "\\syswow64\\", "\\windows\\system"}) ? 1.0 : 0.0;
    e["file_path_is_user"] = contains_any(file_path, {"\\users\\", "\\appdata\\"}) ? 1.0 : 0.0;
    e["file_hash_present"] = file.sha256.empty() ? 0.0 : 1.0;
    e["file_hash"] = static_cast<double>(hash_text(file.sha256) % 1000003ull);
    double file_entropy = 0.0;
    if (!file.path.empty() && is_file) {
        constexpr std::size_t max_sample = 4096;
        std::ifstream input(file.path, std::ios::binary);
        if (input) {
            std::array<std::uint8_t, max_sample> buffer{};
            input.read(reinterpret_cast<char*>(buffer.data()), static_cast<std::streamsize>(buffer.size()));
            const std::streamsize read = input.gcount();
            if (read > 0) {
                file_entropy = entropy(buffer.data(), static_cast<std::size_t>(read));
            }
        }
    }
    e["file_entropy"] = file_entropy;
    e["file_high_entropy"] = (file_entropy > 7.0 && file.size > 1024) ? 1.0 : 0.0;

    const auto& registry = event.registry;
    const std::string key = lower_copy(registry.key);
    e["registry_present"] = (!registry.key.empty() || is_registry) ? 1.0 : 0.0;
    e["registry_key_length"] = static_cast<double>(registry.key.size());
    e["registry_key_entropy"] = entropy(registry.key);
    e["registry_value_name_length"] = static_cast<double>(registry.value_name.size());
    e["registry_data_length"] = static_cast<double>(registry.data.size());
    e["registry_data_entropy"] = entropy(registry.data);
    e["registry_value_type"] = static_cast<double>(registry.value_type);
    e["registry_persistence"] =
        contains_any(key, {"\\run\\", "\\runonce\\", "\\winlogon\\", "\\services\\",
                           "currentversion\\run", "image file execution options", "appinit_dlls",
                           "lsa\\", "sam\\", "policies\\explorer\\run"})
            ? 1.0
            : 0.0;
    e["registry_autorun"] = contains_any(key, {"\\run", "\\runonce"}) ? 1.0 : 0.0;
    const std::string reg_op = lower_copy(registry.operation);
    e["registry_operation_set"] =
        (reg_op == "set" || reg_op == "create" ||
         event.type == sensors::EndpointEventType::RegistrySet ||
         event.type == sensors::EndpointEventType::RegistryCreate)
            ? 1.0
            : 0.0;
    e["registry_operation_delete"] =
        (reg_op == "delete" || event.type == sensors::EndpointEventType::RegistryDelete) ? 1.0 : 0.0;

    const auto& network = event.network;
    e["network_present"] = (!network.remote_address.empty() || is_network) ? 1.0 : 0.0;
    const std::string net_protocol = lower_copy(network.protocol);
    e["network_protocol_tcp"] = net_protocol == "tcp" ? 1.0 : (net_protocol == "tcpv6" ? 1.0 : 0.0);
    e["network_protocol_udp"] = net_protocol == "udp" ? 1.0 : (net_protocol == "udpv6" ? 1.0 : 0.0);
    e["network_local_port"] = static_cast<double>(network.local_port);
    e["network_remote_port"] = static_cast<double>(network.remote_port);
    e["network_remote_private"] = is_private_address(network.remote_address) ? 1.0 : 0.0;
    e["network_remote_has_address"] = network.remote_address.empty() ? 0.0 : 1.0;
    e["network_remote_port_suspicious"] =
        (network.remote_port == 23 || network.remote_port == 21 || network.remote_port == 445 ||
         network.remote_port == 3389 || network.remote_port == 4444 || network.remote_port == 1337)
            ? 1.0
            : 0.0;
    const std::string state = lower_copy(network.state);
    e["network_state_listen"] = state == "listen" ? 1.0 : 0.0;
    e["network_state_established"] = state == "established" ? 1.0 : 0.0;
    e["network_process_name_length"] = static_cast<double>(network.process_name.size());

    add_temporal(features, event.timestamp);
    return features;
}

Features FeatureExtractor::extract_log_features(const LogEntry& entry) const {
    Features features;
    features.source = "log";
    features.timestamp = entry.timestamp;
    auto& l = features.log;
    const std::string& message = entry.message;
    const std::size_t size = message.size();

    std::array<bool, 256> seen{};
    std::size_t unique = 0;
    std::size_t digits = 0;
    std::size_t alpha = 0;
    std::size_t upper = 0;
    std::size_t printable = 0;
    std::size_t whitespace = 0;
    std::size_t special = 0;
    for (unsigned char ch : message) {
        if (!seen[ch]) {
            seen[ch] = true;
            ++unique;
        }
        if (ch >= '0' && ch <= '9') ++digits;
        if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')) ++alpha;
        if (ch >= 'A' && ch <= 'Z') ++upper;
        if (ch >= 0x20 && ch <= 0x7e) ++printable;
        if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n') ++whitespace;
        if (ch >= 0x21 && ch <= 0x2f) ++special;
        else if (ch >= 0x3a && ch <= 0x40) ++special;
        else if (ch >= 0x5b && ch <= 0x60) ++special;
        else if (ch >= 0x7b && ch <= 0x7e) ++special;
    }
    const double total = static_cast<double>(size);
    l["message_length"] = total;
    l["message_length_log"] = std::log1p(total);
    l["message_entropy"] = entropy(message);
    l["message_unique_chars"] = static_cast<double>(unique);
    l["message_unique_ratio"] = size > 0 ? static_cast<double>(unique) / total : 0.0;
    l["printable_ratio"] = size > 0 ? static_cast<double>(printable) / total : 0.0;
    l["digit_ratio"] = size > 0 ? static_cast<double>(digits) / total : 0.0;
    l["alpha_ratio"] = size > 0 ? static_cast<double>(alpha) / total : 0.0;
    l["uppercase_ratio"] = alpha > 0 ? static_cast<double>(upper) / static_cast<double>(alpha) : 0.0;
    l["special_char_ratio"] = size > 0 ? static_cast<double>(special) / total : 0.0;
    l["whitespace_ratio"] = size > 0 ? static_cast<double>(whitespace) / total : 0.0;

    int words = 0;
    int longest_token = 0;
    int current_token = 0;
    bool in_token = false;
    for (unsigned char ch : message) {
        if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n') {
            in_token = false;
            current_token = 0;
        } else {
            if (!in_token) {
                ++words;
                in_token = true;
            }
            ++current_token;
            if (current_token > longest_token) longest_token = current_token;
        }
    }
    l["word_count"] = static_cast<double>(words);
    l["longest_token"] = static_cast<double>(longest_token);

    const std::string lower = lower_copy(message);
    const double suspicious = static_cast<double>(count_occurrences(
        lower,
        {"error", "fail", "failed", "failure", "denied", "unauthorized", "attack", "malware",
         "ransomware", "intrusion", "exploit", "privilege", "sql injection", "sqli", "xss",
         "traversal", "brute", "compromised", "blocked", "rejected", "invalid", "forbidden",
         "suspicious", "overflow", "injection", "rootkit", "trojan", "backdoor", "c2", "exfil"}));
    l["suspicious_keyword_count"] = suspicious;
    l["suspicious_keyword"] = suspicious > 0 ? 1.0 : 0.0;
    l["has_url"] = lower.find("http://") != std::string::npos || lower.find("https://") != std::string::npos
                        ? 1.0
                        : 0.0;
    l["url_count"] = static_cast<double>(count_occurrences(lower, {"http://", "https://"}));
    int ip_like = 0;
    for (std::size_t i = 0; i + 7 <= lower.size(); ++i) {
        const unsigned char a = static_cast<unsigned char>(lower[i]);
        if (a < '0' || a > '9') continue;
        const bool left_ok = i == 0 || !(std::isdigit(static_cast<unsigned char>(lower[i - 1])) ||
                                         lower[i - 1] == '.');
        if (!left_ok) continue;
        int dots = 0;
        int length = 0;
        for (std::size_t j = i; j < lower.size(); ++j) {
            const unsigned char b = static_cast<unsigned char>(lower[j]);
            if (b >= '0' && b <= '9') {
                ++length;
            } else if (b == '.' && j + 1 < lower.size() &&
                       std::isdigit(static_cast<unsigned char>(lower[j + 1]))) {
                ++dots;
                length = 0;
            } else {
                break;
            }
        }
        if (dots == 3 && length > 0) {
            ++ip_like;
            i += 6;
        }
    }
    l["ip_like_count"] = static_cast<double>(ip_like);
    l["has_ip"] = ip_like > 0 ? 1.0 : 0.0;
    l["has_path"] = (lower.find("c:\\") != std::string::npos || lower.find("\\\\") != std::string::npos ||
                     lower.find("/etc/") != std::string::npos || lower.find("/usr/") != std::string::npos)
                        ? 1.0
                        : 0.0;

    l["severity_code"] = static_cast<double>(severity_code(entry.severity));
    l["facility_code"] = static_cast<double>(facility_code(entry.facility));
    l["has_host"] = entry.host.empty() ? 0.0 : 1.0;
    l["host_length"] = static_cast<double>(entry.host.size());
    l["has_application"] = entry.application.empty() ? 0.0 : 1.0;
    l["application_length"] = static_cast<double>(entry.application.size());
    l["has_process"] = entry.process.empty() ? 0.0 : 1.0;
    l["process_length"] = static_cast<double>(entry.process.size());
    l["has_pid"] = entry.pid != 0 ? 1.0 : 0.0;
    l["pid"] = static_cast<double>(entry.pid);
    l["raw_length"] = static_cast<double>(entry.raw.size());
    l["field_count"] = static_cast<double>(entry.fields.size());
    double value_length = 0.0;
    int numeric_fields = 0;
    for (const auto& [key, value] : entry.fields) {
        (void)key;
        value_length += static_cast<double>(value.size());
        if (!value.empty() &&
            std::all_of(value.begin(), value.end(), [](unsigned char ch) {
                return std::isdigit(ch) || ch == '-' || ch == '+' || ch == '.';
            })) {
            ++numeric_fields;
        }
    }
    l["field_value_length"] = value_length;
    l["numeric_field_count"] = static_cast<double>(numeric_fields);
    l["numeric_field_ratio"] =
        entry.fields.empty() ? 0.0
                             : static_cast<double>(numeric_fields) /
                                   static_cast<double>(entry.fields.size());

    const std::string format = lower_copy(entry.format);
    l["format_syslog"] = format == "syslog" ? 1.0 : 0.0;
    l["format_json"] = format == "json" ? 1.0 : 0.0;
    l["format_xml"] = format == "xml" ? 1.0 : 0.0;
    l["format_cef"] = format == "cef" ? 1.0 : 0.0;
    l["format_leef"] = format == "leef" ? 1.0 : 0.0;
    l["format_unknown"] = format.empty() ? 1.0 : 0.0;
    const std::string source_type = lower_copy(sensors::to_string(entry.source_type));
    l["source_syslog"] = source_type == "syslog" ? 1.0 : 0.0;
    l["source_windows_event"] = source_type == "windows_event" ? 1.0 : 0.0;
    l["source_file"] = source_type == "file" ? 1.0 : 0.0;
    l["source_api"] = source_type == "api" ? 1.0 : 0.0;

    add_temporal(features, entry.timestamp);
    return features;
}

void FeatureExtractor::prune_history(std::deque<AuthRecord>& history) const {
    if (history.empty()) {
        return;
    }
    const auto cutoff = history.back().timestamp - options_.history_window;
    while (!history.empty() && history.front().timestamp < cutoff) {
        history.pop_front();
    }
    while (options_.max_history > 0 && history.size() > options_.max_history) {
        history.pop_front();
    }
}

void FeatureExtractor::add_user_aggregates(Features& features, const std::string& user,
                                           const AuthRecord& current) {
    std::lock_guard<std::mutex> lock(history_mutex_);
    auto& history = history_[user];
    history.push_back(current);
    prune_history(history);

    struct WindowSpec {
        const char* suffix;
        std::chrono::milliseconds span;
    };
    const std::array<WindowSpec, 3> windows = {{
        {"5m", std::chrono::minutes(5)},
        {"1h", std::chrono::hours(1)},
        {"24h", std::chrono::hours(24)},
    }};

    for (const auto& window : windows) {
        std::uint64_t successes = 0;
        std::uint64_t failures = 0;
        std::set<std::string> ips;
        std::set<std::string> devices;
        std::set<std::string> countries;
        double sum_lat = 0.0;
        double sum_lon = 0.0;
        std::size_t located_prior = 0;
        for (std::size_t i = 0; i < history.size(); ++i) {
            const auto& record = history[i];
            if (record.timestamp > current.timestamp) {
                continue;
            }
            if (current.timestamp - record.timestamp > window.span) {
                continue;
            }
            if (record.success) {
                ++successes;
            } else {
                ++failures;
            }
            if (!record.ip.empty()) ips.insert(record.ip);
            if (!record.device.empty()) devices.insert(record.device);
            if (!record.country.empty()) countries.insert(record.country);
            const bool is_current = i + 1 == history.size();
            if (!is_current && record.has_location) {
                sum_lat += record.latitude;
                sum_lon += record.longitude;
                ++located_prior;
            }
        }
        const double distance_from_usual = [&]() -> double {
            if (!current.has_location || located_prior == 0) {
                return 0.0;
            }
            const double usual_lat = sum_lat / static_cast<double>(located_prior);
            const double usual_lon = sum_lon / static_cast<double>(located_prior);
            return haversine_km(current.latitude, current.longitude, usual_lat, usual_lon);
        }();
        double max_distance = 0.0;
        if (current.has_location) {
            for (std::size_t i = 0; i + 1 < history.size(); ++i) {
                const auto& record = history[i];
                if (!record.has_location) continue;
                if (record.timestamp > current.timestamp) continue;
                if (current.timestamp - record.timestamp > window.span) continue;
                max_distance = std::max(
                    max_distance,
                    haversine_km(current.latitude, current.longitude, record.latitude, record.longitude));
            }
        }
        auto& u = features.user;
        const std::string suffix = window.suffix;
        u["logins_success_" + suffix] = static_cast<double>(successes);
        u["logins_failure_" + suffix] = static_cast<double>(failures);
        u["unique_ips_" + suffix] = static_cast<double>(ips.size());
        u["unique_devices_" + suffix] = static_cast<double>(devices.size());
        u["unique_countries_" + suffix] = static_cast<double>(countries.size());
        u["distance_from_usual_" + suffix] = distance_from_usual;
        u["max_distance_" + suffix] = max_distance;
        u["location_anomaly_" + suffix] = max_distance > 500.0 ? 1.0 : 0.0;
    }
}

Features FeatureExtractor::extract_user_features(const IdentityEvent& event) {
    Features features;
    features.source = "user";
    features.timestamp = event.timestamp;
    auto& u = features.user;

    const std::string domain = lower_copy(event.domain);
    const std::string ip = event.source_ip;
    u["has_user"] = event.user.empty() ? 0.0 : 1.0;
    u["user_length"] = static_cast<double>(event.user.size());
    u["user_hash"] = static_cast<double>(hash_text(lower_copy(event.user)) % 1000003ull);
    u["user_has_domain"] = event.user.find('@') != std::string::npos || event.user.find('\\') != std::string::npos
                               ? 1.0
                               : 0.0;
    u["has_domain"] = domain.empty() ? 0.0 : 1.0;
    u["domain_length"] = static_cast<double>(event.domain.size());
    u["domain_hash"] = static_cast<double>(hash_text(domain) % 1000003ull);
    u["has_source_ip"] = ip.empty() ? 0.0 : 1.0;
    u["source_ip_length"] = static_cast<double>(ip.size());
    u["ip_is_private"] = is_private_address(ip) ? 1.0 : 0.0;
    u["ip_is_ipv6"] = ip.find(':') != std::string::npos ? 1.0 : 0.0;
    u["ip_hash"] = static_cast<double>(hash_text(ip) % 1000003ull);

    const auto& location = event.location;
    const bool has_location = location.resolved && (location.latitude != 0.0 || location.longitude != 0.0);
    u["location_resolved"] = location.resolved ? 1.0 : 0.0;
    u["has_country"] = location.country.empty() ? 0.0 : 1.0;
    u["has_city"] = location.city.empty() ? 0.0 : 1.0;
    u["country_hash"] = static_cast<double>(hash_text(lower_copy(location.country)) % 1000003ull);
    u["city_hash"] = static_cast<double>(hash_text(lower_copy(location.city)) % 1000003ull);
    u["latitude"] = location.latitude;
    u["longitude"] = location.longitude;
    u["has_location"] = has_location ? 1.0 : 0.0;
    u["location_external"] = (location.resolved && !is_private_address(ip) && !location.country.empty() &&
                              lower_copy(location.country) != "private")
                                 ? 1.0
                                 : 0.0;

    const auto& device = event.device;
    u["has_device"] = (!device.name.empty() || !device.id.empty()) ? 1.0 : 0.0;
    u["device_name_length"] = static_cast<double>(device.name.size());
    u["device_id_length"] = static_cast<double>(device.id.size());
    u["device_name_hash"] = static_cast<double>(hash_text(lower_copy(device.name)) % 1000003ull);
    u["device_id_hash"] = static_cast<double>(hash_text(lower_copy(device.id)) % 1000003ull);
    u["device_os_length"] = static_cast<double>(device.os.size());
    u["device_os_hash"] = static_cast<double>(hash_text(lower_copy(device.os)) % 1000003ull);
    u["device_browser_hash"] = static_cast<double>(hash_text(lower_copy(device.browser)) % 1000003ull);
    u["device_managed"] = device.managed ? 1.0 : 0.0;
    u["device_compliant"] = device.compliant ? 1.0 : 0.0;
    u["device_unmanaged"] = device.managed ? 0.0 : 1.0;
    u["device_noncompliant"] = device.compliant ? 0.0 : 1.0;

    u["provider"] = static_cast<double>(static_cast<int>(event.provider));
    u["provider_ad"] = event.provider == sensors::IdentityProviderType::ActiveDirectory ? 1.0 : 0.0;
    u["provider_azure_ad"] = event.provider == sensors::IdentityProviderType::AzureAd ? 1.0 : 0.0;
    u["provider_okta"] = event.provider == sensors::IdentityProviderType::Okta ? 1.0 : 0.0;
    u["event_type"] = static_cast<double>(static_cast<int>(event.type));
    u["event_logon_success"] = event.type == sensors::IdentityEventType::LogonSuccess ? 1.0 : 0.0;
    u["event_logon_failure"] = event.type == sensors::IdentityEventType::LogonFailure ? 1.0 : 0.0;
    u["event_account_locked"] = event.type == sensors::IdentityEventType::AccountLocked ? 1.0 : 0.0;
    u["event_signin_success"] = event.type == sensors::IdentityEventType::SignInSuccess ? 1.0 : 0.0;
    u["event_signin_failure"] = event.type == sensors::IdentityEventType::SignInFailure ? 1.0 : 0.0;
    u["event_mfa_challenge"] = event.type == sensors::IdentityEventType::MfaChallenge ? 1.0 : 0.0;
    u["event_password_reset"] = event.type == sensors::IdentityEventType::PasswordReset ? 1.0 : 0.0;
    u["event_suspicious"] = event.type == sensors::IdentityEventType::SuspiciousActivity ? 1.0 : 0.0;
    const bool success = event.result == sensors::IdentityResult::Success ||
                         event.type == sensors::IdentityEventType::LogonSuccess ||
                         event.type == sensors::IdentityEventType::SignInSuccess;
    const bool failure = event.result == sensors::IdentityResult::Failure ||
                         event.type == sensors::IdentityEventType::LogonFailure ||
                         event.type == sensors::IdentityEventType::SignInFailure;
    u["success"] = success ? 1.0 : 0.0;
    u["failure"] = failure ? 1.0 : 0.0;
    u["result"] = event.result == sensors::IdentityResult::Success
                      ? 1.0
                      : (event.result == sensors::IdentityResult::Failure ? -1.0 : 0.0);
    u["has_failure_reason"] = event.failure_reason.empty() ? 0.0 : 1.0;
    u["failure_reason_length"] = static_cast<double>(event.failure_reason.size());
    u["application_length"] = static_cast<double>(event.application.size());
    u["has_application"] = event.application.empty() ? 0.0 : 1.0;
    u["has_session"] = event.session_id.empty() ? 0.0 : 1.0;
    u["field_count"] = static_cast<double>(event.fields.size());

    add_temporal(features, event.timestamp);
    u["hour"] = features.temporal["hour"];
    u["day_of_week"] = features.temporal["day_of_week"];
    u["is_weekend"] = features.temporal["is_weekend"];
    u["is_night"] = features.temporal["is_night"];
    u["is_business_hours"] = features.temporal["is_business_hours"];

    AuthRecord record;
    record.timestamp = event.timestamp;
    record.ip = event.source_ip;
    record.device = !event.device.id.empty() ? event.device.id : event.device.name;
    record.country = lower_copy(event.location.country);
    record.success = success && !failure;
    record.latitude = event.location.latitude;
    record.longitude = event.location.longitude;
    record.has_location = has_location;
    add_user_aggregates(features, event.user, record);
    return features;
}

Features FeatureExtractor::extract(const NetworkPacket& packet) const {
    return extract_network_features(packet);
}

Features FeatureExtractor::extract(const EndpointEvent& event) const {
    return extract_endpoint_features(event);
}

Features FeatureExtractor::extract(const LogEntry& entry) const {
    return extract_log_features(entry);
}

Features FeatureExtractor::extract(const IdentityEvent& event) {
    return extract_user_features(event);
}

void FeatureExtractor::reset_history() {
    std::lock_guard<std::mutex> lock(history_mutex_);
    history_.clear();
}

std::size_t FeatureExtractor::history_size() const {
    std::lock_guard<std::mutex> lock(history_mutex_);
    std::size_t total = 0;
    for (const auto& [user, records] : history_) {
        (void)user;
        total += records.size();
    }
    return total;
}

} // namespace jarvis::features
