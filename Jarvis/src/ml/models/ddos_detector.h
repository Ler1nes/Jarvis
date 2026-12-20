#pragma once

#include "../inference_engine.h"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

namespace jarvis::ml {

using core::Logger;

enum class AttackType {
    None,
    Volumetric,
    Protocol,
    Application,
    Amplification,
    SlowRate
};

const char* to_string(AttackType type);
std::optional<AttackType> parse_attack_type(const std::string& text);

enum class AttackSeverity {
    None,
    Low,
    Medium,
    High,
    Critical
};

const char* to_string(AttackSeverity severity);
std::optional<AttackSeverity> parse_attack_severity(const std::string& text);

struct TrafficPattern {
    double duration_seconds = 1.0;
    double bytes_per_second = 0.0;
    double packets_per_second = 0.0;
    double connections_per_second = 0.0;
    double requests_per_second = 0.0;

    double syn_packets_per_second = 0.0;
    double ack_packets_per_second = 0.0;
    double rst_packets_per_second = 0.0;
    double fin_packets_per_second = 0.0;
    double udp_packets_per_second = 0.0;
    double icmp_packets_per_second = 0.0;

    double dns_queries_per_second = 0.0;
    double ntp_requests_per_second = 0.0;
    double ssdp_requests_per_second = 0.0;
    double http_requests_per_second = 0.0;

    double slow_connections = 0.0;
    double average_connection_duration_seconds = 0.0;
    double average_requests_per_connection = 0.0;
    double average_packet_size = 0.0;

    std::size_t unique_source_ips = 0;
    double top_source_share = 0.0;
    std::map<std::string, double> source_ips;
    std::map<std::uint16_t, double> destination_ports;
    std::map<std::string, double> protocol_distribution;
    std::map<std::string, double> tcp_flags;
    double error_rate = 0.0;
    double latency_ms = 0.0;
    double cpu_utilization = 0.0;
};

struct NetworkStats {
    std::chrono::system_clock::time_point timestamp = std::chrono::system_clock::now();
    TrafficPattern current;
    TrafficPattern baseline;

    double link_capacity_gbps = 10.0;
    double server_capacity_pps = 1000000.0;
    double server_capacity_cps = 50000.0;

    double baseline_dns_qps = 0.0;
    double baseline_ntp_rps = 0.0;
    double baseline_ssdp_rps = 0.0;
    double baseline_http_rps = 0.0;
    double baseline_bps = 0.0;
    double baseline_pps = 0.0;
    double baseline_cps = 0.0;
    double baseline_rps = 0.0;

    std::size_t healthy_source_ips = 0;
    std::map<std::uint16_t, double> baseline_destination_ports;
};

struct DDoSResult {
    bool is_ddos = false;
    AttackType type = AttackType::None;
    std::string attack_type = "none";
    AttackSeverity severity_level = AttackSeverity::None;
    std::string severity = "none";
    double estimated_bandwidth_gbps = 0.0;
    double estimated_pps = 0.0;
    double estimated_cps = 0.0;
    double estimated_rps = 0.0;
    double deviation_ratio = 0.0;
    double amplification_factor = 0.0;
    double confidence = 0.0;
    double source_concentration = 0.0;
    std::map<std::string, double> source_distribution;
    std::vector<std::string> indicators;
    std::vector<std::string> mitigation_recommendations;

    std::string json() const;
};

class DDoSDetector {
public:
    struct Options {
        double spike_multiplier = 10.0;
        double amplification_factor_threshold = 10.0;
        double slow_connections_threshold = 50.0;
        double slow_connection_duration_seconds = 10.0;
        double slow_max_requests_per_connection = 1.5;
        double syn_ratio_threshold = 0.5;
        double application_rps_threshold = 500.0;
        double min_pps = 100.0;
        double min_bps = 1000000.0;
        double min_baseline_pps = 1000.0;
        double min_baseline_bps = 10000000.0;
        double min_baseline_cps = 50.0;
        double min_baseline_rps = 50.0;
        double min_baseline_dns_qps = 10.0;
        double min_baseline_ntp_rps = 1.0;
        double min_baseline_ssdp_rps = 1.0;
        double min_baseline_http_rps = 50.0;
        double source_concentration_alert = 0.9;
        std::size_t max_distribution_entries = 20;
    };

    DDoSDetector();
    explicit DDoSDetector(Logger* logger);
    DDoSDetector(Logger* logger, Options options);
    ~DDoSDetector();

    DDoSDetector(const DDoSDetector&) = delete;
    DDoSDetector& operator=(const DDoSDetector&) = delete;

    void set_logger(Logger* logger);
    void set_options(Options options);
    Options options() const;

    DDoSResult detect(const NetworkStats& network_stats) const;
    AttackType classify_attack(const TrafficPattern& traffic_pattern) const;
    AttackType classify_attack(const NetworkStats& network_stats) const;
    std::string classify_attack_name(const TrafficPattern& traffic_pattern) const;
    AttackSeverity estimate_severity(const NetworkStats& stats) const;
    std::vector<std::string> get_mitigation_recommendation(AttackType attack_type) const;
    std::vector<std::string> get_mitigation_recommendation(const std::string& attack_type) const;

    static double amplification_factor(const TrafficPattern& pattern);
    static std::map<std::string, double> source_distribution(const TrafficPattern& pattern,
                                                             std::size_t max_entries);

private:
    struct Ratios {
        double bps = 0.0;
        double pps = 0.0;
        double cps = 0.0;
        double rps = 0.0;
        double dns = 0.0;
        double ntp = 0.0;
        double ssdp = 0.0;
        double http = 0.0;
        double syn = 0.0;
        double max_value = 0.0;
    };

    Ratios compute_ratios(const NetworkStats& stats) const;

    Logger* logger_ = nullptr;
    Options options_;
    mutable std::mutex mutex_;
};

} // namespace jarvis::ml
