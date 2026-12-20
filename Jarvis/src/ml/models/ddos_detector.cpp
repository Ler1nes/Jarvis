#include "ddos_detector.h"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <iomanip>
#include <sstream>

namespace jarvis::ml {

namespace {

double safe_div(double numerator, double denominator) {
    if (denominator <= 0.0) {
        return 0.0;
    }
    return numerator / denominator;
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

double baseline_bps(const NetworkStats& stats) {
    if (stats.baseline.bytes_per_second > 0.0)  return stats.baseline.bytes_per_second;
    if (stats.baseline_bps > 0.0) return stats.baseline_bps;
    return 0.0;
}

double baseline_pps(const NetworkStats& stats) {
    if (stats.baseline.packets_per_second > 0.0) return stats.baseline.packets_per_second;
    if (stats.baseline_pps > 0.0) return stats.baseline_pps;
    return 0.0;
}

double baseline_cps(const NetworkStats& stats) {
    if (stats.baseline.connections_per_second > 0.0) return stats.baseline.connections_per_second;
    if (stats.baseline_cps > 0.0) return stats.baseline_cps;
    return 0.0;
}

double baseline_rps(const NetworkStats& stats) {
    if (stats.baseline.requests_per_second > 0.0) return stats.baseline.requests_per_second;
    if (stats.baseline_rps > 0.0) return stats.baseline_rps;
    return 0.0;
}

double baseline_http(const NetworkStats& stats) {
    if (stats.baseline.http_requests_per_second > 0.0) return stats.baseline.http_requests_per_second;
    if (stats.baseline_http_rps > 0.0) return stats.baseline_http_rps;
    return 0.0;
}

double baseline_dns(const NetworkStats& stats) {
    if (stats.baseline.dns_queries_per_second > 0.0) return stats.baseline.dns_queries_per_second;
    if (stats.baseline_dns_qps > 0.0) return stats.baseline_dns_qps;
    return 0.0;
}

double baseline_ntp(const NetworkStats& stats) {
    if (stats.baseline.ntp_requests_per_second > 0.0) return stats.baseline.ntp_requests_per_second;
    if (stats.baseline_ntp_rps > 0.0) return stats.baseline_ntp_rps;
    return 0.0;
}

double baseline_ssdp(const NetworkStats& stats) {
    if (stats.baseline.ssdp_requests_per_second > 0.0) return stats.baseline.ssdp_requests_per_second;
    if (stats.baseline_ssdp_rps > 0.0) return stats.baseline_ssdp_rps;
    return 0.0;
}

double flag_fraction(const std::map<std::string, double>& flags, const std::string& name,
                     double pps) {
    if (flags.empty()) {
        return 0.0;
    }
    double total = 0.0;
    for (const auto& [key, value] : flags) {
        (void)key;
        total += value;
    }
    const auto found = flags.find(name);
    if (found == flags.end()) {
        return 0.0;
    }
    return total <= 1.5 ? found->second * pps : found->second;
}

double port_value(const std::map<std::uint16_t, double>& ports, std::uint16_t port, double pps) {
    if (ports.empty()) {
        return 0.0;
    }
    double total = 0.0;
    for (const auto& [key, value] : ports) {
        (void)key;
        total += value;
    }
    const auto found = ports.find(port);
    if (found == ports.end()) {
        return 0.0;
    }
    return total <= 1.5 ? found->second * pps : found->second;
}

double effective_syn_pps(const TrafficPattern& pattern) {
    double value = pattern.syn_packets_per_second;
    if (value <= 0.0) {
        value = flag_fraction(pattern.tcp_flags, "syn", pattern.packets_per_second) +
                flag_fraction(pattern.tcp_flags, "SYN", pattern.packets_per_second);
    }
    return value;
}

double effective_ack_pps(const TrafficPattern& pattern) {
    double value = pattern.ack_packets_per_second;
    if (value <= 0.0) {
        value = flag_fraction(pattern.tcp_flags, "ack", pattern.packets_per_second) +
                flag_fraction(pattern.tcp_flags, "ACK", pattern.packets_per_second);
    }
    return value;
}

double effective_rst_pps(const TrafficPattern& pattern) {
    double value = pattern.rst_packets_per_second;
    if (value <= 0.0) {
        value = flag_fraction(pattern.tcp_flags, "rst", pattern.packets_per_second) +
                flag_fraction(pattern.tcp_flags, "RST", pattern.packets_per_second);
    }
    return value;
}

double effective_dns_qps(const TrafficPattern& pattern) {
    if (pattern.dns_queries_per_second > 0.0) {
        return pattern.dns_queries_per_second;
    }
    return port_value(pattern.destination_ports, 53, pattern.packets_per_second);
}

double effective_ntp_rps(const TrafficPattern& pattern) {
    if (pattern.ntp_requests_per_second > 0.0) {
        return pattern.ntp_requests_per_second;
    }
    return port_value(pattern.destination_ports, 123, pattern.packets_per_second);
}

double effective_ssdp_rps(const TrafficPattern& pattern) {
    if (pattern.ssdp_requests_per_second > 0.0) {
        return pattern.ssdp_requests_per_second;
    }
    return port_value(pattern.destination_ports, 1900, pattern.packets_per_second);
}

bool has_any_baseline(const NetworkStats& stats) {
    return baseline_bps(stats) > 0.0 || baseline_pps(stats) > 0.0 || baseline_cps(stats) > 0.0 ||
           baseline_rps(stats) > 0.0 || baseline_http(stats) > 0.0 || baseline_dns(stats) > 0.0;
}

std::vector<std::string> mitigation_for(AttackType type, double severity_scale) {
    std::vector<std::string> recommendations;
    switch (type) {
        case AttackType::Volumetric:
            recommendations = {
                "Enable upstream traffic scrubbing and anycast/blackhole routing",
                "Rate limit or drop oversized UDP/ICMP fragments at the network edge",
                "Engage ISP or DDoS mitigation provider to divert attack traffic",
                "Apply per-source and per-subnet bandwidth policies",
                "Enable connection and bandwidth limiting on border routers"};
            break;
        case AttackType::Protocol:
            recommendations = {
                "Enable SYN cookies on all internet-facing servers",
                "Drop malformed TCP packets and enforce strict TCP state validation",
                "Rate limit SYN/ACK/RST packets per source and enable firewall SYN flood protection",
                "Increase listen backlog and tune TCP timeouts",
                "Block spoofed source addresses at the network edge (BCP38)"};
            break;
        case AttackType::Application:
            recommendations = {
                "Enable WAF rate limiting and bot mitigation",
                "Challenge suspicious clients with CAPTCHA or JavaScript validation",
                "Block offending URIs, user agents and source IPs at the reverse proxy",
                "Cache static content and offload TLS at the edge",
                "Apply per-session request rate limits"};
            break;
        case AttackType::Amplification:
            recommendations = {
                "Apply response rate limiting (RRL) on DNS, NTP and SSDP services",
                "Disable open resolvers and restrict amplification protocols from the internet",
                "Block spoofed source addresses at the network edge (BCP38)",
                "Filter inbound UDP ports 53, 123 and 1900 from untrusted networks",
                "Drop oversized DNS/NTP/SSDP responses at the edge"};
            break;
        case AttackType::SlowRate:
            recommendations = {
                "Set strict header and body read timeouts on reverse proxies and web servers",
                "Limit concurrent connections per source IP and per session",
                "Drop idle or incomplete HTTP connections aggressively",
                "Enable reverse proxy connection limits and request queue controls",
                "Require complete requests within a bounded time window"};
            break;
        case AttackType::None:
            recommendations = {
                "Continue monitoring traffic against the learned baseline"};
            break;
    }
    if (severity_scale >= 0.8) {
        recommendations.push_back("Activate incident response and notify the on-call security team");
    }
    if (severity_scale >= 0.6) {
        recommendations.push_back("Preserve traffic captures and logs for post-incident analysis");
    }
    return recommendations;
}

struct AttackDecision {
    AttackType type = AttackType::None;
    std::vector<std::string> indicators;
    double amplification = 0.0;
    double syn_pps = 0.0;
    double http_rps = 0.0;
};

AttackDecision decide_attack(const TrafficPattern& current, const NetworkStats& stats,
                             const DDoSDetector::Options& options, bool standalone) {
    AttackDecision decision;
    const double pps = std::max(0.0, current.packets_per_second);
    const double bps = std::max(0.0, current.bytes_per_second);
    const double cps = std::max(0.0, current.connections_per_second);
    const double rps = std::max({0.0, current.requests_per_second, current.http_requests_per_second});
    const double dns = effective_dns_qps(current);
    const double ntp = effective_ntp_rps(current);
    const double ssdp = effective_ssdp_rps(current);
    const double amp_total = dns + ntp + ssdp;

    const double base_bps = std::max(baseline_bps(stats), options.min_baseline_bps);
    const double base_pps = std::max(baseline_pps(stats), options.min_baseline_pps);
    const double base_cps = std::max(baseline_cps(stats), options.min_baseline_cps);
    const double base_rps = std::max(baseline_rps(stats), options.min_baseline_rps);
    const double base_http = std::max(baseline_http(stats), options.min_baseline_http_rps);
    const double base_dns = std::max(baseline_dns(stats), options.min_baseline_dns_qps);
    const double base_ntp = std::max(baseline_ntp(stats), options.min_baseline_ntp_rps);
    const double base_ssdp = std::max(baseline_ssdp(stats), options.min_baseline_ssdp_rps);

    const double bps_ratio = safe_div(bps, base_bps);
    const double pps_ratio = safe_div(pps, base_pps);
    const double cps_ratio = safe_div(cps, base_cps);
    const double rps_ratio = safe_div(rps, base_rps);
    const double http_ratio = safe_div(rps, base_http);
    const double dns_ratio = safe_div(dns, base_dns);
    const double ntp_ratio = safe_div(ntp, base_ntp);
    const double ssdp_ratio = safe_div(ssdp, base_ssdp);
    const double amp_ratio = std::max({dns_ratio, ntp_ratio, ssdp_ratio});
    decision.amplification = amp_ratio;

    const double syn_pps = effective_syn_pps(current);
    const double ack_pps = effective_ack_pps(current);
    const double rst_pps = effective_rst_pps(current);
    const double base_syn = standalone
                                ? 10.0
                                : std::max({stats.baseline.syn_packets_per_second, 10.0});
    const double base_ack = standalone
                                ? 10.0
                                : std::max({stats.baseline.ack_packets_per_second, 10.0});
    const double base_rst = standalone
                                ? 10.0
                                : std::max({stats.baseline.rst_packets_per_second, 10.0});
    decision.syn_pps = syn_pps;
    decision.http_rps = rps;

    const bool amp_dominant =
        amp_total >= 50.0 &&
        (amp_total >= 0.15 * std::max(pps, 1.0) || pps <= amp_total * 1.5) &&
        amp_ratio >= options.amplification_factor_threshold;
    if (amp_dominant) {
        decision.type = AttackType::Amplification;
        decision.indicators.push_back("amplification traffic " + format_number(amp_total) +
                                      " req/s (" + format_number(amp_ratio) + "x baseline)");
        if (dns_ratio >= options.amplification_factor_threshold) {
            decision.indicators.push_back("DNS amplification: " + format_number(dns) + " queries/s");
        }
        if (ntp_ratio >= options.amplification_factor_threshold) {
            decision.indicators.push_back("NTP amplification: " + format_number(ntp) + " requests/s");
        }
        if (ssdp_ratio >= options.amplification_factor_threshold) {
            decision.indicators.push_back("SSDP amplification: " + format_number(ssdp) + " requests/s");
        }
        return decision;
    }

    const bool slow_connections =
        current.slow_connections >= options.slow_connections_threshold &&
        (current.average_connection_duration_seconds >= options.slow_connection_duration_seconds ||
         current.average_requests_per_connection <= options.slow_max_requests_per_connection ||
         current.average_requests_per_connection == 0.0);
    if (slow_connections) {
        decision.type = AttackType::SlowRate;
        decision.indicators.push_back("slow connections: " + format_number(current.slow_connections) +
                                      ", avg duration " +
                                      format_number(current.average_connection_duration_seconds) + "s");
        if (current.average_requests_per_connection > 0.0 &&
            current.average_requests_per_connection <= options.slow_max_requests_per_connection) {
            decision.indicators.push_back("low requests per connection: " +
                                          format_number(current.average_requests_per_connection));
        }
        return decision;
    }

    const bool syn_flood =
        syn_pps >= 100.0 && pps > 0.0 && safe_div(syn_pps, pps) >= options.syn_ratio_threshold &&
        safe_div(syn_pps, base_syn) >= options.spike_multiplier;
    const bool rst_flood =
        rst_pps >= 100.0 && pps > 0.0 && safe_div(rst_pps, pps) >= 0.5 &&
        safe_div(rst_pps, base_rst) >= options.spike_multiplier;
    const bool ack_flood =
        ack_pps >= 100.0 && pps > 0.0 && safe_div(ack_pps, pps) >= 0.8 &&
        safe_div(ack_pps, base_ack) >= options.spike_multiplier &&
        current.average_packet_size > 0.0 && current.average_packet_size < 200.0;
    const bool icmp_flood =
        current.icmp_packets_per_second >= 100.0 && pps > 0.0 &&
        safe_div(current.icmp_packets_per_second, pps) >= 0.5 &&
        (standalone || pps_ratio >= options.spike_multiplier);
    if (syn_flood || rst_flood || ack_flood || icmp_flood) {
        decision.type = AttackType::Protocol;
        if (syn_flood) {
            decision.indicators.push_back("SYN flood: " + format_number(syn_pps) + " SYN/s (" +
                                          format_number(safe_div(syn_pps, pps) * 100.0) + "% of packets)");
        }
        if (rst_flood) {
            decision.indicators.push_back("RST flood: " + format_number(rst_pps) + " RST/s");
        }
        if (ack_flood) {
            decision.indicators.push_back("ACK flood: " + format_number(ack_pps) + " ACK/s");
        }
        if (icmp_flood) {
            decision.indicators.push_back("ICMP flood: " +
                                          format_number(current.icmp_packets_per_second) + " ICMP/s");
        }
        return decision;
    }

    const bool application_flood =
        rps >= options.application_rps_threshold &&
        (rps_ratio >= options.spike_multiplier || http_ratio >= options.spike_multiplier) &&
        (pps <= 0.0 || rps >= 0.1 * pps || current.connections_per_second > 0.0);
    if (application_flood) {
        decision.type = AttackType::Application;
        decision.indicators.push_back("HTTP/application request flood: " + format_number(rps) +
                                      " req/s (" + format_number(std::max(rps_ratio, http_ratio)) +
                                      "x baseline)");
        return decision;
    }

    const double volume_ratio = std::max({bps_ratio, pps_ratio, cps_ratio});
    const bool volume_spike =
        volume_ratio >= options.spike_multiplier &&
        (bps >= options.min_bps || pps >= options.min_pps || cps >= options.min_baseline_cps * 2.0) &&
        (standalone || pps_ratio >= options.spike_multiplier || bps_ratio >= options.spike_multiplier ||
         cps_ratio >= options.spike_multiplier);
    if (volume_spike) {
        decision.type = AttackType::Volumetric;
        decision.indicators.push_back("traffic volume spike: " + format_number(bps / 1e9) +
                                      " Gbps (" + format_number(bps_ratio) + "x baseline), " +
                                      format_number(pps) + " pps (" + format_number(pps_ratio) +
                                      "x baseline)");
        if (current.udp_packets_per_second > 0.0 && pps > 0.0 &&
            safe_div(current.udp_packets_per_second, pps) >= 0.5) {
            decision.indicators.push_back("UDP-dominant flood: " +
                                          format_number(current.udp_packets_per_second) + " UDP/s");
        }
        return decision;
    }
    return decision;
}

} // namespace

const char* to_string(AttackType type) {
    switch (type) {
        case AttackType::None: return "none";
        case AttackType::Volumetric: return "volumetric";
        case AttackType::Protocol: return "protocol";
        case AttackType::Application: return "application";
        case AttackType::Amplification: return "amplification";
        case AttackType::SlowRate: return "slow_rate";
    }
    return "none";
}

std::optional<AttackType> parse_attack_type(const std::string& text) {
    const std::string value = lower_copy(text);
    if (value == "none" || value.empty()) return AttackType::None;
    if (value == "volumetric" || value == "volume" || value == "bandwidth") return AttackType::Volumetric;
    if (value == "protocol" || value == "tcp" || value == "syn_flood" || value == "syn-flood") {
        return AttackType::Protocol;
    }
    if (value == "application" || value == "app" || value == "http_flood" || value == "http-flood") {
        return AttackType::Application;
    }
    if (value == "amplification" || value == "amp" || value == "reflection") {
        return AttackType::Amplification;
    }
    if (value == "slow_rate" || value == "slow-rate" || value == "slowloris" || value == "slow") {
        return AttackType::SlowRate;
    }
    return std::nullopt;
}

const char* to_string(AttackSeverity severity) {
    switch (severity) {
        case AttackSeverity::None: return "none";
        case AttackSeverity::Low: return "low";
        case AttackSeverity::Medium: return "medium";
        case AttackSeverity::High: return "high";
        case AttackSeverity::Critical: return "critical";
    }
    return "none";
}

std::optional<AttackSeverity> parse_attack_severity(const std::string& text) {
    const std::string value = lower_copy(text);
    if (value == "none" || value.empty()) return AttackSeverity::None;
    if (value == "low") return AttackSeverity::Low;
    if (value == "medium" || value == "moderate") return AttackSeverity::Medium;
    if (value == "high") return AttackSeverity::High;
    if (value == "critical" || value == "severe") return AttackSeverity::Critical;
    return std::nullopt;
}

std::string DDoSResult::json() const {
    std::ostringstream out;
    out << "{\"is_ddos\":" << (is_ddos ? "true" : "false") << ",\"attack_type\":\""
        << json_escape(attack_type) << "\",\"severity\":\"" << json_escape(severity)
        << "\",\"estimated_bandwidth_gbps\":" << format_number(estimated_bandwidth_gbps)
        << ",\"estimated_pps\":" << format_number(estimated_pps) << ",\"estimated_cps\":"
        << format_number(estimated_cps) << ",\"estimated_rps\":" << format_number(estimated_rps)
        << ",\"deviation_ratio\":" << format_number(deviation_ratio) << ",\"amplification_factor\":"
        << format_number(amplification_factor) << ",\"confidence\":" << format_number(confidence)
        << ",\"source_concentration\":" << format_number(source_concentration)
        << ",\"source_distribution\":{";
    bool first = true;
    for (const auto& [source, share] : source_distribution) {
        if (!first) out << ',';
        first = false;
        out << '"' << json_escape(source) << "\":" << format_number(share);
    }
    out << "},\"indicators\":[";
    for (std::size_t i = 0; i < indicators.size(); ++i) {
        if (i != 0) out << ',';
        out << '"' << json_escape(indicators[i]) << '"';
    }
    out << "],\"mitigation_recommendations\":[";
    for (std::size_t i = 0; i < mitigation_recommendations.size(); ++i) {
        if (i != 0) out << ',';
        out << '"' << json_escape(mitigation_recommendations[i]) << '"';
    }
    out << "]}";
    return out.str();
}

DDoSDetector::DDoSDetector() : DDoSDetector(nullptr, Options{}) {}

DDoSDetector::DDoSDetector(Logger* logger) : DDoSDetector(logger, Options{}) {}

DDoSDetector::DDoSDetector(Logger* logger, Options options)
    : logger_(logger), options_(std::move(options)) {}

DDoSDetector::~DDoSDetector() = default;

void DDoSDetector::set_logger(Logger* logger) {
    std::lock_guard<std::mutex> lock(mutex_);
    logger_ = logger;
}

void DDoSDetector::set_options(Options options) {
    std::lock_guard<std::mutex> lock(mutex_);
    options_ = std::move(options);
}

DDoSDetector::Options DDoSDetector::options() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return options_;
}

double DDoSDetector::amplification_factor(const TrafficPattern& pattern) {
    const double pps = std::max(1.0, pattern.packets_per_second);
    const double amp = effective_dns_qps(pattern) + effective_ntp_rps(pattern) +
                       effective_ssdp_rps(pattern);
    if (amp <= 0.0) {
        return 0.0;
    }
    const double other = std::max(0.0, pps - amp);
    if (other <= 0.0) {
        return 100.0;
    }
    return amp / other;
}

std::map<std::string, double> DDoSDetector::source_distribution(const TrafficPattern& pattern,
                                                                 std::size_t max_entries) {
    std::map<std::string, double> result;
    if (!pattern.source_ips.empty()) {
        double total = 0.0;
        for (const auto& [source, value] : pattern.source_ips) {
            (void)source;
            total += std::max(0.0, value);
        }
        if (total > 0.0) {
            std::vector<std::pair<std::string, double>> sorted(pattern.source_ips.begin(),
                                                               pattern.source_ips.end());
            std::sort(sorted.begin(), sorted.end(), [](const auto& left, const auto& right) {
                return left.second > right.second;
            });
            if (sorted.size() > max_entries) {
                sorted.resize(max_entries);
            }
            double kept = 0.0;
            for (const auto& [source, value] : sorted) {
                const double share = std::max(0.0, value) / total;
                result[source] = share;
                kept += share;
            }
            const double other = std::max(0.0, 1.0 - kept);
            if (other > 0.0001) {
                result["other"] = other;
            }
            return result;
        }
    }
    if (pattern.top_source_share > 0.0) {
        const double top = clamp01(pattern.top_source_share);
        result["top_source"] = top;
        if (top < 1.0) {
            result["distributed_other_sources"] = 1.0 - top;
        }
        return result;
    }
    if (pattern.unique_source_ips > 0) {
        result["distributed"] = 1.0;
    }
    return result;
}

DDoSDetector::Ratios DDoSDetector::compute_ratios(const NetworkStats& stats) const {
    Ratios ratios;
    const TrafficPattern& current = stats.current;
    ratios.bps = safe_div(current.bytes_per_second,
                          std::max(baseline_bps(stats), options_.min_baseline_bps));
    ratios.pps = safe_div(current.packets_per_second,
                          std::max(baseline_pps(stats), options_.min_baseline_pps));
    ratios.cps = safe_div(current.connections_per_second,
                          std::max(baseline_cps(stats), options_.min_baseline_cps));
    ratios.rps = safe_div(std::max(current.requests_per_second, current.http_requests_per_second),
                          std::max(baseline_rps(stats), options_.min_baseline_rps));
    ratios.http = safe_div(std::max(current.requests_per_second, current.http_requests_per_second),
                           std::max(baseline_http(stats), options_.min_baseline_http_rps));
    ratios.dns = safe_div(effective_dns_qps(current),
                          std::max(baseline_dns(stats), options_.min_baseline_dns_qps));
    ratios.ntp = safe_div(effective_ntp_rps(current),
                          std::max(baseline_ntp(stats), options_.min_baseline_ntp_rps));
    ratios.ssdp = safe_div(effective_ssdp_rps(current),
                           std::max(baseline_ssdp(stats), options_.min_baseline_ssdp_rps));
    ratios.syn = safe_div(effective_syn_pps(current),
                          std::max(stats.baseline.syn_packets_per_second, 10.0));
    ratios.max_value = std::max({ratios.bps, ratios.pps, ratios.cps, ratios.rps, ratios.dns,
                                 ratios.ntp, ratios.ssdp, ratios.http, ratios.syn});
    return ratios;
}

AttackType DDoSDetector::classify_attack(const TrafficPattern& traffic_pattern) const {
    Options options;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        options = options_;
    }
    NetworkStats stats;
    stats.current = traffic_pattern;
    return decide_attack(traffic_pattern, stats, options, true).type;
}

AttackType DDoSDetector::classify_attack(const NetworkStats& network_stats) const {
    Options options;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        options = options_;
    }
    return decide_attack(network_stats.current, network_stats, options, false).type;
}

std::string DDoSDetector::classify_attack_name(const TrafficPattern& traffic_pattern) const {
    return to_string(classify_attack(traffic_pattern));
}

AttackSeverity DDoSDetector::estimate_severity(const NetworkStats& stats) const {
    Options options;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        options = options_;
    }
    const TrafficPattern& current = stats.current;
    const double bps_gbps = std::max(0.0, current.bytes_per_second) / 1e9;
    const double link = stats.link_capacity_gbps > 0.0 ? stats.link_capacity_gbps : 1.0;
    const double util = bps_gbps / link;
    const double pps_load = safe_div(current.packets_per_second, stats.server_capacity_pps);
    const double cps_load = safe_div(current.connections_per_second, stats.server_capacity_cps);
    double deviation = 1.0;
    if (has_any_baseline(stats)) {
        deviation = std::max({
            safe_div(bps_gbps * 1e9, std::max(baseline_bps(stats), options.min_baseline_bps)),
            safe_div(current.packets_per_second,
                     std::max(baseline_pps(stats), options.min_baseline_pps)),
            safe_div(current.connections_per_second,
                     std::max(baseline_cps(stats), options.min_baseline_cps))});
    }
    const double load = std::max({util, pps_load, cps_load});
    if (util >= 0.9 || pps_load >= 5.0 || cps_load >= 5.0 || deviation >= 100.0 ||
        (load >= 1.0 && bps_gbps >= 50.0)) {
        return AttackSeverity::Critical;
    }
    if (util >= 0.5 || pps_load >= 2.0 || cps_load >= 2.0 || deviation >= 50.0) {
        return AttackSeverity::High;
    }
    if (util >= 0.25 || pps_load >= 1.0 || cps_load >= 1.0 || deviation >= 20.0) {
        return AttackSeverity::Medium;
    }
    if (util >= 0.05 || pps_load >= 0.2 || cps_load >= 0.2 || deviation >= 10.0) {
        return AttackSeverity::Low;
    }
    return AttackSeverity::None;
}

std::vector<std::string> DDoSDetector::get_mitigation_recommendation(AttackType attack_type) const {
    double scale = 0.0;
    if (attack_type == AttackType::Volumetric || attack_type == AttackType::Amplification) {
        scale = 0.6;
    } else if (attack_type == AttackType::Protocol || attack_type == AttackType::Application ||
               attack_type == AttackType::SlowRate) {
        scale = 0.5;
    }
    return mitigation_for(attack_type, scale);
}

std::vector<std::string> DDoSDetector::get_mitigation_recommendation(
    const std::string& attack_type) const {
    const auto parsed = parse_attack_type(attack_type);
    return get_mitigation_recommendation(parsed.value_or(AttackType::None));
}

DDoSResult DDoSDetector::detect(const NetworkStats& network_stats) const {
    Logger* logger = nullptr;
    Options options;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        logger = logger_;
        options = options_;
    }
    const auto started = std::chrono::steady_clock::now();
    DDoSResult result;
    const TrafficPattern& current = network_stats.current;
    const Ratios ratios = compute_ratios(network_stats);
    const AttackDecision decision = decide_attack(current, network_stats, options, false);

    result.attack_type = to_string(decision.type);
    result.type = decision.type;
    result.is_ddos = decision.type != AttackType::None;
    result.estimated_bandwidth_gbps = std::max(0.0, current.bytes_per_second) / 1e9;
    result.estimated_pps = std::max(0.0, current.packets_per_second);
    result.estimated_cps = std::max(0.0, current.connections_per_second);
    result.estimated_rps = std::max(current.requests_per_second, current.http_requests_per_second);
    result.deviation_ratio = ratios.max_value;
    result.amplification_factor = decision.amplification;
    result.indicators = decision.indicators;
    result.source_distribution = source_distribution(current, options.max_distribution_entries);
    result.source_concentration = current.top_source_share;
    if (result.source_distribution.count("top_source")) {
        result.source_concentration =
            std::max(result.source_concentration, result.source_distribution["top_source"]);
    }
    if (!current.source_ips.empty() && !result.source_distribution.empty()) {
        double top = 0.0;
        for (const auto& [source, share] : result.source_distribution) {
            if (source != "other") {
                top = std::max(top, share);
            }
        }
        result.source_concentration = std::max(result.source_concentration, top);
    }

    if (result.source_concentration >= options.source_concentration_alert) {
        result.indicators.push_back("traffic concentrated from a single source (" +
                                    format_number(result.source_concentration * 100.0) + "%)");
    }
    if (current.unique_source_ips > 0) {
        result.indicators.push_back("unique source IPs: " + std::to_string(current.unique_source_ips));
    }
    if (current.top_source_share > 0.0) {
        result.indicators.push_back("top source share: " +
                                    format_number(current.top_source_share * 100.0) + "%");
    }
    if (current.destination_ports.count(80) || current.destination_ports.count(443)) {
        result.indicators.push_back("web ports targeted (80/443)");
    }
    if (current.destination_ports.count(53) || current.destination_ports.count(123) ||
        current.destination_ports.count(1900)) {
        result.indicators.push_back("amplification ports targeted (53/123/1900)");
    }

    AttackSeverity severity = estimate_severity(network_stats);
    if (result.is_ddos && severity == AttackSeverity::None) {
        severity = AttackSeverity::Low;
    }
    if (result.is_ddos && severity == AttackSeverity::Low && result.deviation_ratio >= 50.0) {
        severity = AttackSeverity::Medium;
    }
    if (!result.is_ddos) {
        severity = AttackSeverity::None;
    }
    result.severity_level = severity;
    result.severity = to_string(severity);

    const double severity_scale =
        severity == AttackSeverity::Critical ? 1.0
        : severity == AttackSeverity::High ? 0.8
        : severity == AttackSeverity::Medium ? 0.5
        : severity == AttackSeverity::Low ? 0.25
                                          : 0.0;
    result.confidence = result.is_ddos
                            ? clamp01(0.55 + 0.4 * std::min(1.0, result.deviation_ratio / 100.0) +
                                      0.05 * static_cast<double>(decision.indicators.size()))
                            : clamp01(0.9 - 0.1 * std::min(1.0, result.deviation_ratio / 10.0));
    result.mitigation_recommendations =
        result.is_ddos ? mitigation_for(decision.type, severity_scale)
                       : mitigation_for(AttackType::None, 0.0);

    if (logger != nullptr) {
        const double elapsed_ms =
            std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - started).count();
        if (result.is_ddos) {
            logger->warn("ddos attack detected", result.json());
        }
        if (elapsed_ms > 50.0) {
            logger->warn("slow ddos detection",
                         Logger::make_context({{"latency_ms", format_number(elapsed_ms)}}));
        }
    }
    return result;
}

} // namespace jarvis::ml
