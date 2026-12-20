#pragma once

#include "event_bus.h"

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace jarvis::sensors {

using core::EventBus;
using core::Logger;

struct MacAddress {
    std::array<std::uint8_t, 6> bytes{};

    std::string to_string() const;
    static std::optional<MacAddress> parse(const std::string& text);
};

enum class IpProtocol : std::uint8_t {
    Unknown = 0,
    Icmp = 1,
    Igmp = 2,
    Tcp = 6,
    Udp = 17,
    Icmpv6 = 58,
    Other = 255
};

enum class TcpFlag : std::uint16_t {
    Fin = 0x01,
    Syn = 0x02,
    Rst = 0x04,
    Psh = 0x08,
    Ack = 0x10,
    Urg = 0x20,
    Ece = 0x40,
    Cwr = 0x80
};

struct EthernetHeader {
    MacAddress destination;
    MacAddress source;
    std::uint16_t ether_type = 0;
};

struct Ipv4Header {
    std::uint8_t version = 4;
    std::uint8_t header_length = 20;
    std::uint8_t dscp = 0;
    std::uint16_t total_length = 0;
    std::uint16_t identification = 0;
    bool dont_fragment = false;
    bool more_fragments = false;
    std::uint16_t fragment_offset = 0;
    std::uint8_t ttl = 0;
    IpProtocol protocol = IpProtocol::Unknown;
    std::uint16_t checksum = 0;
    std::string source;
    std::string destination;
};

struct Ipv6Header {
    std::uint8_t traffic_class = 0;
    std::uint32_t flow_label = 0;
    std::uint16_t payload_length = 0;
    std::uint8_t next_header = 0;
    std::uint8_t hop_limit = 0;
    std::string source;
    std::string destination;
};

struct TcpHeader {
    std::uint16_t source_port = 0;
    std::uint16_t destination_port = 0;
    std::uint32_t sequence_number = 0;
    std::uint32_t acknowledgment_number = 0;
    std::uint8_t data_offset = 20;
    std::uint16_t flags = 0;
    std::uint16_t window = 0;
    std::uint16_t checksum = 0;
    std::uint16_t urgent_pointer = 0;

    bool has(TcpFlag flag) const {
        return (flags & static_cast<std::uint16_t>(flag)) != 0;
    }
};

struct UdpHeader {
    std::uint16_t source_port = 0;
    std::uint16_t destination_port = 0;
    std::uint16_t length = 0;
    std::uint16_t checksum = 0;
};

struct IcmpHeader {
    std::uint8_t type = 0;
    std::uint8_t code = 0;
    std::uint16_t checksum = 0;
};

struct HttpInfo {
    bool is_request = false;
    std::string method;
    std::string url;
    std::string version;
    std::string host;
    std::string user_agent;
    std::vector<std::pair<std::string, std::string>> headers;
    std::string body_preview;
};

struct DnsQuestion {
    std::string name;
    std::uint16_t type = 0;
    std::uint16_t klass = 0;
};

struct DnsInfo {
    std::uint16_t id = 0;
    bool is_response = false;
    std::uint8_t opcode = 0;
    std::uint8_t response_code = 0;
    std::vector<DnsQuestion> questions;
};

struct TlsInfo {
    std::uint8_t content_type = 0;
    std::uint16_t version = 0;
    std::uint16_t handshake_type = 0;
    std::uint16_t client_version = 0;
    std::uint16_t cipher_suite = 0;
    std::string sni;
    std::vector<std::uint16_t> cipher_suites;
};

struct ParsedHeaders {
    bool has_ethernet = false;
    bool has_ipv4 = false;
    bool has_ipv6 = false;
    bool has_tcp = false;
    bool has_udp = false;
    bool has_icmp = false;
    bool malformed = false;

    std::optional<EthernetHeader> ethernet;
    std::optional<Ipv4Header> ipv4;
    std::optional<Ipv6Header> ipv6;
    std::optional<TcpHeader> tcp;
    std::optional<UdpHeader> udp;
    std::optional<IcmpHeader> icmp;
    std::optional<HttpInfo> http;
    std::optional<DnsInfo> dns;
    std::optional<TlsInfo> tls;
};

struct PacketMetadata {
    std::string interface_name;
    std::string direction = "unknown";
    std::uint64_t capture_index = 0;
};

struct NetworkPacket {
    std::chrono::system_clock::time_point timestamp = std::chrono::system_clock::now();
    std::uint32_t length = 0;
    std::vector<std::uint8_t> raw_data;
    ParsedHeaders headers;
    std::vector<std::uint8_t> payload;
    PacketMetadata metadata;

    std::string source_address() const;
    std::string destination_address() const;
    std::uint16_t source_port() const;
    std::uint16_t destination_port() const;
    std::string protocol_name() const;
    std::string summary() const;
};

class NetworkSensor {
public:
    struct Options {
        std::string interface_name;
        std::string bpf_filter;
        bool promiscuous_mode = true;
        bool debug_logging = false;
        std::size_t snaplen = 65535;
        std::size_t max_packets = 0;
    };

    struct Stats {
        std::uint64_t captured = 0;
        std::uint64_t filtered = 0;
        std::uint64_t malformed = 0;
        std::uint64_t published = 0;
        std::uint64_t bytes = 0;
    };

    using PacketCallback = std::function<void(const NetworkPacket&)>;

    explicit NetworkSensor(EventBus* bus, Logger* logger = nullptr);
    NetworkSensor(EventBus* bus, Logger* logger, Options options);
    ~NetworkSensor();

    NetworkSensor(const NetworkSensor&) = delete;
    NetworkSensor& operator=(const NetworkSensor&) = delete;

    bool start();
    void stop();
    bool running() const noexcept;

    void set_interface(const std::string& interface_name);
    std::string interface_name() const;

    void set_bpf_filter(const std::string& filter);
    std::string bpf_filter() const;

    void set_promiscuous_mode(bool enabled);
    bool promiscuous_mode() const;

    void set_debug_logging(bool enabled);
    void set_callback(PacketCallback callback);

    bool process_packet(const std::uint8_t* data, std::size_t size,
                        const std::string& interface_name = "offline",
                        const std::string& direction = "unknown");

    Stats stats() const;
    void reset_stats();

    static std::vector<std::string> list_interfaces();
    static bool interface_exists(const std::string& interface_name);
    static std::string validate_filter(const std::string& filter);

private:
    void capture_loop();
    bool open_capture();
    void close_capture();
    void publish_packet(NetworkPacket& packet);
    bool filter_matches(const NetworkPacket& packet) const;
    std::string resolve_direction(const std::string& fallback,
                                  const ParsedHeaders& headers) const;

    EventBus* bus_;
    Logger* logger_;
    Options options_;

    mutable std::mutex options_mutex_;
    mutable std::mutex callback_mutex_;
    PacketCallback callback_;

    std::atomic<bool> running_{false};
    std::thread capture_thread_;
    std::mutex lifecycle_mutex_;

    std::uintptr_t socket_ = static_cast<std::uintptr_t>(-1);
    std::uint32_t local_address_ = 0;
    std::string active_interface_;

    mutable std::mutex stats_mutex_;
    Stats stats_;
    std::atomic<std::uint64_t> capture_index_{0};

    std::shared_ptr<void> filter_;
};

} // namespace jarvis::sensors
