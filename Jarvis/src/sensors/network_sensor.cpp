#include "network_sensor.h"

#include "crypto.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <sstream>
#include <stdexcept>
#include <unordered_map>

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
#include <iphlpapi.h>
#include <mstcpip.h>
#include <windows.h>
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "iphlpapi.lib")
#elif defined(__linux__)
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <linux/if_packet.h>
#include <linux/if_ether.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace jarvis::sensors {
namespace {

constexpr std::uint16_t kEtherTypeIpv4 = 0x0800;
constexpr std::uint16_t kEtherTypeIpv6 = 0x86DD;
constexpr std::uint16_t kEtherTypeArp = 0x0806;
constexpr std::uint16_t kEtherTypeVlan = 0x8100;
constexpr std::size_t kMaxPayloadPreview = 4096;

std::uint16_t read_be16(const std::uint8_t* data) {
    return static_cast<std::uint16_t>((static_cast<std::uint16_t>(data[0]) << 8) |
                                      static_cast<std::uint16_t>(data[1]));
}

std::uint32_t read_be32(const std::uint8_t* data) {
    return (static_cast<std::uint32_t>(data[0]) << 24) |
           (static_cast<std::uint32_t>(data[1]) << 16) |
           (static_cast<std::uint32_t>(data[2]) << 8) |
           static_cast<std::uint32_t>(data[3]);
}

std::string ipv4_to_string(const std::uint8_t* data) {
    std::ostringstream os;
    os << static_cast<int>(data[0]) << '.' << static_cast<int>(data[1]) << '.'
       << static_cast<int>(data[2]) << '.' << static_cast<int>(data[3]);
    return os.str();
}

std::string ipv6_to_string(const std::uint8_t* data) {
    std::array<std::uint16_t, 8> groups{};
    for (std::size_t i = 0; i < groups.size(); ++i) {
        groups[i] = read_be16(data + i * 2);
    }
    std::ostringstream os;
    bool compressed = false;
    for (std::size_t i = 0; i < groups.size(); ++i) {
        if (groups[i] == 0 && !compressed) {
            std::size_t j = i;
            while (j < groups.size() && groups[j] == 0) {
                ++j;
            }
            if (j - i >= 2) {
                os << "::";
                compressed = true;
                i = j - 1;
                continue;
            }
        }
        if (i > 0 && !(compressed && os.str().back() == ':')) {
            os << ':';
        }
        os << std::hex << groups[i];
    }
    return os.str();
}

std::string lowercase(std::string text) {
    for (char& c : text) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return text;
}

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

bool starts_with_ci(const std::string& text, const std::string& prefix) {
    if (text.size() < prefix.size()) {
        return false;
    }
    return lowercase(text.substr(0, prefix.size())) == lowercase(prefix);
}

std::string normalize_address(const std::string& text) {
    in_addr v4{};
    if (inet_pton(AF_INET, text.c_str(), &v4) == 1) {
        return ipv4_to_string(reinterpret_cast<const std::uint8_t*>(&v4));
    }
    in6_addr v6{};
    if (inet_pton(AF_INET6, text.c_str(), &v6) == 1) {
        return ipv6_to_string(reinterpret_cast<const std::uint8_t*>(&v6));
    }
    return {};
}

struct Cidr {
    std::uint32_t network = 0;
    std::uint32_t mask = 0;
    bool valid = false;

    bool contains(const std::string& address) const {
        in_addr addr{};
        if (!valid || inet_pton(AF_INET, address.c_str(), &addr) != 1) {
            return false;
        }
        const std::uint32_t value = ntohl(addr.s_addr);
        return (value & mask) == network;
    }
};

Cidr parse_cidr(const std::string& text) {
    Cidr cidr;
    const std::size_t slash = text.find('/');
    const std::string address = slash == std::string::npos ? text : text.substr(0, slash);
    in_addr addr{};
    if (inet_pton(AF_INET, address.c_str(), &addr) != 1) {
        return cidr;
    }
    int prefix = 32;
    if (slash != std::string::npos) {
        try {
            prefix = std::stoi(text.substr(slash + 1));
        } catch (...) {
            return cidr;
        }
    }
    if (prefix < 0 || prefix > 32) {
        return cidr;
    }
    cidr.mask = prefix == 0 ? 0 : (0xFFFFFFFFu << (32 - prefix));
    cidr.network = ntohl(addr.s_addr) & cidr.mask;
    cidr.valid = true;
    return cidr;
}

struct TlsCursor {
    const std::uint8_t* data = nullptr;
    std::size_t size = 0;
    std::size_t pos = 0;

    bool available(std::size_t count) const { return pos + count <= size; }
    bool u8(std::uint8_t& value) {
        if (!available(1)) return false;
        value = data[pos++];
        return true;
    }
    bool u16(std::uint16_t& value) {
        if (!available(2)) return false;
        value = read_be16(data + pos);
        pos += 2;
        return true;
    }
    bool u24(std::uint32_t& value) {
        if (!available(3)) return false;
        value = (static_cast<std::uint32_t>(data[pos]) << 16) |
                (static_cast<std::uint32_t>(data[pos + 1]) << 8) |
                static_cast<std::uint32_t>(data[pos + 2]);
        pos += 3;
        return true;
    }
    bool skip(std::size_t count) {
        if (!available(count)) return false;
        pos += count;
        return true;
    }
};

void parse_tls(const std::vector<std::uint8_t>& payload, ParsedHeaders& headers) {
    if (payload.size() < 6) {
        return;
    }
    const std::uint8_t type = payload[0];
    const std::uint16_t version = read_be16(payload.data() + 1);
    if (type < 20 || type > 23 || version < 0x0300 || version > 0x0304) {
        return;
    }
    if (payload[5] != 1) {
        return;
    }
    TlsInfo info;
    info.content_type = type;
    info.version = version;
    info.handshake_type = 1;
    TlsCursor cursor{payload.data() + 5, payload.size() - 5, 0};
    std::uint32_t handshake_length = 0;
    std::uint8_t handshake_type = 0;
    if (!cursor.u8(handshake_type) || !cursor.u24(handshake_length)) {
        return;
    }
    (void)handshake_length;
    if (!cursor.u16(info.client_version) || !cursor.skip(32)) {
        return;
    }
    std::uint8_t session_length = 0;
    if (!cursor.u8(session_length) || !cursor.skip(session_length)) {
        return;
    }
    std::uint16_t cipher_length = 0;
    if (!cursor.u16(cipher_length) || !cursor.available(cipher_length)) {
        return;
    }
    for (std::size_t i = 0; i + 1 < cipher_length; i += 2) {
        info.cipher_suites.push_back(read_be16(cursor.data + cursor.pos + i));
    }
    if (!info.cipher_suites.empty()) {
        info.cipher_suite = info.cipher_suites.front();
    }
    if (!cursor.skip(cipher_length)) {
        return;
    }
    std::uint8_t compression_length = 0;
    if (!cursor.u8(compression_length) || !cursor.skip(compression_length)) {
        return;
    }
    if (!cursor.available(2)) {
        headers.tls = std::move(info);
        return;
    }
    std::uint16_t extensions_length = 0;
    if (!cursor.u16(extensions_length)) {
        return;
    }
    const std::size_t extensions_end = std::min(cursor.size, cursor.pos + extensions_length);
    while (cursor.pos + 4 <= extensions_end) {
        const std::uint16_t extension_type = read_be16(cursor.data + cursor.pos);
        const std::uint16_t extension_size = read_be16(cursor.data + cursor.pos + 2);
        cursor.pos += 4;
        if (cursor.pos + extension_size > extensions_end) {
            break;
        }
        if (extension_type == 0 && extension_size >= 5) {
            std::size_t offset = cursor.pos + 2;
            const std::uint8_t name_type = cursor.data[offset];
            const std::uint16_t name_length = read_be16(cursor.data + offset + 1);
            offset += 3;
            if (name_type == 0 && offset + name_length <= cursor.pos + extension_size) {
                info.sni.assign(reinterpret_cast<const char*>(cursor.data + offset), name_length);
            }
        }
        cursor.pos += extension_size;
    }
    headers.tls = std::move(info);
}

std::string read_dns_name(const std::uint8_t* data, std::size_t size, std::size_t& offset) {
    std::string name;
    std::size_t position = offset;
    std::size_t jumps = 0;
    bool jumped = false;
    for (;;) {
        if (position >= size || jumps > 16) {
            return name;
        }
        const std::uint8_t length = data[position];
        if ((length & 0xC0) == 0xC0) {
            if (position + 1 >= size) {
                return name;
            }
            const std::size_t target = ((length & 0x3F) << 8) | data[position + 1];
            if (!jumped) {
                offset = position + 2;
            }
            position = target;
            jumped = true;
            ++jumps;
            continue;
        }
        if (length == 0) {
            if (!jumped) {
                offset = position + 1;
            }
            return name;
        }
        if (position + 1 + length > size) {
            return name;
        }
        if (!name.empty()) {
            name.push_back('.');
        }
        name.append(reinterpret_cast<const char*>(data + position + 1), length);
        position += 1 + length;
    }
}

void parse_dns(const std::vector<std::uint8_t>& payload, ParsedHeaders& headers) {
    if (payload.size() < 12) {
        return;
    }
    DnsInfo info;
    info.id = read_be16(payload.data());
    const std::uint16_t flags = read_be16(payload.data() + 2);
    info.is_response = (flags & 0x8000) != 0;
    info.opcode = static_cast<std::uint8_t>((flags >> 11) & 0x0F);
    info.response_code = static_cast<std::uint8_t>(flags & 0x000F);
    const std::uint16_t question_count = read_be16(payload.data() + 4);
    if (question_count == 0 || question_count > 16) {
        return;
    }
    std::size_t offset = 12;
    for (std::uint16_t i = 0; i < question_count; ++i) {
        DnsQuestion question;
        question.name = read_dns_name(payload.data(), payload.size(), offset);
        if (offset + 4 > payload.size()) {
            return;
        }
        question.type = read_be16(payload.data() + offset);
        question.klass = read_be16(payload.data() + offset + 2);
        offset += 4;
        if (question.name.empty()) {
            return;
        }
        info.questions.push_back(std::move(question));
    }
    headers.dns = std::move(info);
}

void parse_http(const std::vector<std::uint8_t>& payload, std::uint16_t source_port,
                std::uint16_t destination_port, ParsedHeaders& headers) {
    if (payload.empty() || payload.size() > (1u << 20)) {
        return;
    }
    const std::string text(reinterpret_cast<const char*>(payload.data()),
                           std::min(payload.size(), kMaxPayloadPreview));
    const std::size_t header_end = text.find("\r\n\r\n");
    const std::string head = header_end == std::string::npos ? text : text.substr(0, header_end);
    std::istringstream stream(head);
    std::string first_line;
    if (!std::getline(stream, first_line)) {
        return;
    }
    if (!first_line.empty() && first_line.back() == '\r') {
        first_line.pop_back();
    }
    HttpInfo http;
    std::istringstream first(first_line);
    std::string a;
    std::string b;
    std::string c;
    first >> a >> b >> c;
    const bool looks_request =
        !c.empty() && (starts_with_ci(a, "GET") || starts_with_ci(a, "POST") ||
                       starts_with_ci(a, "PUT") || starts_with_ci(a, "DELETE") ||
                       starts_with_ci(a, "HEAD") || starts_with_ci(a, "OPTIONS") ||
                       starts_with_ci(a, "PATCH") || starts_with_ci(a, "CONNECT") ||
                       starts_with_ci(a, "TRACE"));
    const bool looks_response = starts_with_ci(a, "HTTP/");
    if (!looks_request && !looks_response) {
        return;
    }
    if (!looks_request && source_port == 0 && destination_port == 0) {
        return;
    }
    http.is_request = looks_request;
    if (looks_request) {
        http.method = a;
        http.url = b;
        http.version = c;
    } else {
        http.version = a;
        http.url = b;
    }
    std::string line;
    while (std::getline(stream, line)) {
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        if (line.empty()) {
            break;
        }
        const std::size_t colon = line.find(':');
        if (colon == std::string::npos) {
            continue;
        }
        const std::string name = trim(line.substr(0, colon));
        const std::string value = trim(line.substr(colon + 1));
        http.headers.emplace_back(name, value);
        const std::string lower = lowercase(name);
        if (lower == "host") {
            http.host = value;
        } else if (lower == "user-agent") {
            http.user_agent = value;
        }
    }
    if (header_end != std::string::npos) {
        const std::size_t body_start = header_end + 4;
        if (body_start < payload.size()) {
            http.body_preview.assign(
                reinterpret_cast<const char*>(payload.data() + body_start),
                std::min(payload.size() - body_start, kMaxPayloadPreview));
        }
    }
    headers.http = std::move(http);
}

void parse_transport(const std::uint8_t* data, std::size_t size, std::uint8_t protocol,
                     ParsedHeaders& headers, std::vector<std::uint8_t>& payload) {
    if (protocol == static_cast<std::uint8_t>(IpProtocol::Tcp)) {
        if (size < 20) {
            headers.malformed = true;
            return;
        }
        TcpHeader tcp;
        tcp.source_port = read_be16(data);
        tcp.destination_port = read_be16(data + 2);
        tcp.sequence_number = read_be32(data + 4);
        tcp.acknowledgment_number = read_be32(data + 8);
        tcp.data_offset = static_cast<std::uint8_t>((data[12] >> 4) * 4);
        tcp.flags = static_cast<std::uint16_t>(data[13] & 0x3F);
        tcp.window = read_be16(data + 14);
        tcp.checksum = read_be16(data + 16);
        tcp.urgent_pointer = read_be16(data + 18);
        if (tcp.data_offset < 20 || tcp.data_offset > size) {
            headers.malformed = true;
            return;
        }
        headers.has_tcp = true;
        const std::uint16_t sport = tcp.source_port;
        const std::uint16_t dport = tcp.destination_port;
        headers.tcp = tcp;
        payload.assign(data + tcp.data_offset, data + size);
        if (sport == 80 || dport == 80 || sport == 8080 || dport == 8080 ||
            sport == 8000 || dport == 8000 || sport == 8888 || dport == 8888) {
            parse_http(payload, sport, dport, headers);
        }
        if (sport == 443 || dport == 443 || sport == 8443 || dport == 8443 ||
            (payload.size() >= 6 && payload[0] >= 20 && payload[0] <= 23 &&
             payload[5] == 1)) {
            parse_tls(payload, headers);
        }
    } else if (protocol == static_cast<std::uint8_t>(IpProtocol::Udp)) {
        if (size < 8) {
            headers.malformed = true;
            return;
        }
        UdpHeader udp;
        udp.source_port = read_be16(data);
        udp.destination_port = read_be16(data + 2);
        udp.length = read_be16(data + 4);
        udp.checksum = read_be16(data + 6);
        std::size_t payload_size = size - 8;
        if (udp.length >= 8) {
            payload_size = std::min<std::size_t>(payload_size, udp.length - 8);
        }
        headers.has_udp = true;
        headers.udp = udp;
        payload.assign(data + 8, data + 8 + payload_size);
        if (udp.source_port == 53 || udp.destination_port == 53 ||
            udp.source_port == 5353 || udp.destination_port == 5353) {
            parse_dns(payload, headers);
        }
        if ((udp.source_port == 443 || udp.destination_port == 443) && payload.size() >= 6) {
            parse_tls(payload, headers);
        }
    } else if (protocol == static_cast<std::uint8_t>(IpProtocol::Icmp) ||
               protocol == static_cast<std::uint8_t>(IpProtocol::Icmpv6)) {
        if (size < 4) {
            headers.malformed = true;
            return;
        }
        IcmpHeader icmp;
        icmp.type = data[0];
        icmp.code = data[1];
        icmp.checksum = read_be16(data + 2);
        headers.has_icmp = true;
        headers.icmp = icmp;
        payload.assign(data + 4, data + size);
    } else {
        payload.assign(data, data + size);
    }
}

void parse_packet(const std::uint8_t* data, std::size_t size, ParsedHeaders& headers,
                  std::vector<std::uint8_t>& payload) {
    if (data == nullptr || size == 0) {
        headers.malformed = true;
        return;
    }
    const std::uint8_t* network = data;
    std::size_t network_size = size;
    std::uint16_t ether_type = 0;

    if (size >= 14) {
        const std::uint16_t candidate = read_be16(data + 12);
        if (candidate == kEtherTypeIpv4 || candidate == kEtherTypeIpv6 ||
            candidate == kEtherTypeArp || candidate == kEtherTypeVlan) {
            EthernetHeader ethernet;
            for (std::size_t i = 0; i < 6; ++i) {
                ethernet.destination.bytes[i] = data[i];
                ethernet.source.bytes[i] = data[6 + i];
            }
            ethernet.ether_type = candidate;
            headers.has_ethernet = true;
            headers.ethernet = ethernet;
            network = data + 14;
            network_size = size - 14;
            ether_type = candidate;
            if (candidate == kEtherTypeVlan && network_size >= 4) {
                ether_type = read_be16(network + 2);
                network += 4;
                network_size -= 4;
            }
        }
    }
    if (network_size == 0) {
        headers.malformed = true;
        return;
    }
    const std::uint8_t version = static_cast<std::uint8_t>(network[0] >> 4);
    if (version == 4) {
        if (network_size < 20) {
            headers.malformed = true;
            return;
        }
        Ipv4Header ip;
        ip.version = 4;
        ip.header_length = static_cast<std::uint8_t>((network[0] & 0x0F) * 4);
        ip.dscp = static_cast<std::uint8_t>(network[1] >> 2);
        ip.total_length = read_be16(network + 2);
        ip.identification = read_be16(network + 4);
        const std::uint16_t flags_fragment = read_be16(network + 6);
        ip.dont_fragment = (flags_fragment & 0x4000) != 0;
        ip.more_fragments = (flags_fragment & 0x2000) != 0;
        ip.fragment_offset = static_cast<std::uint16_t>(flags_fragment & 0x1FFF);
        ip.ttl = network[8];
        ip.protocol = static_cast<IpProtocol>(network[9]);
        ip.checksum = read_be16(network + 10);
        ip.source = ipv4_to_string(network + 12);
        ip.destination = ipv4_to_string(network + 16);
        if (ip.header_length < 20 || ip.header_length > network_size) {
            headers.malformed = true;
            return;
        }
        std::size_t total = network_size;
        if (ip.total_length >= ip.header_length) {
            total = std::min<std::size_t>(network_size, ip.total_length);
        }
        headers.has_ipv4 = true;
        headers.ipv4 = ip;
        if (ip.fragment_offset != 0) {
            return;
        }
        parse_transport(network + ip.header_length, total - ip.header_length,
                        static_cast<std::uint8_t>(ip.protocol), headers, payload);
    } else if (version == 6) {
        if (network_size < 40) {
            headers.malformed = true;
            return;
        }
        Ipv6Header ip;
        ip.traffic_class = static_cast<std::uint8_t>(((network[0] & 0x0F) << 4) | (network[1] >> 4));
        ip.flow_label = (static_cast<std::uint32_t>(network[1] & 0x0F) << 16) |
                        (static_cast<std::uint32_t>(network[2]) << 8) |
                        static_cast<std::uint32_t>(network[3]);
        ip.payload_length = read_be16(network + 4);
        ip.next_header = network[6];
        ip.hop_limit = network[7];
        ip.source = ipv6_to_string(network + 8);
        ip.destination = ipv6_to_string(network + 24);
        std::size_t offset = 40;
        std::uint8_t next = ip.next_header;
        while ((next == 0 || next == 43 || next == 44 || next == 60) && offset + 8 <= network_size) {
            const std::uint8_t extension_length = network[offset + 1];
            next = network[offset];
            offset += (static_cast<std::size_t>(extension_length) + 1) * 8;
        }
        if (offset >= network_size) {
            headers.has_ipv6 = true;
            headers.ipv6 = ip;
            return;
        }
        std::size_t total = network_size - offset;
        if (ip.payload_length >= (network_size - 40)) {
            total = std::min<std::size_t>(total, ip.payload_length - (offset - 40));
        }
        headers.has_ipv6 = true;
        headers.ipv6 = ip;
        parse_transport(network + offset, total, next, headers, payload);
    } else {
        if (ether_type == kEtherTypeArp) {
            payload.assign(network, network + network_size);
            return;
        }
        headers.malformed = true;
    }
}

enum class FilterKind {
    All,
    Protocol,
    Port,
    Host,
    Net,
    Flags,
    Length,
    Negate,
    And,
    Or
};

struct FilterNode {
    FilterKind kind = FilterKind::All;
    IpProtocol protocol = IpProtocol::Unknown;
    bool source_only = false;
    bool destination_only = false;
    std::uint16_t port = 0;
    std::string host;
    Cidr cidr;
    std::uint16_t flags = 0;
    bool flags_nonzero = true;
    std::size_t length = 0;
    bool length_greater = true;
    std::shared_ptr<FilterNode> left;
    std::shared_ptr<FilterNode> right;
};

bool evaluate_filter(const FilterNode& node, const NetworkPacket& packet) {
    const ParsedHeaders& headers = packet.headers;
    switch (node.kind) {
    case FilterKind::All:
        return true;
    case FilterKind::Protocol:
        if (node.protocol == IpProtocol::Tcp) return headers.has_tcp;
        if (node.protocol == IpProtocol::Udp) return headers.has_udp;
        if (node.protocol == IpProtocol::Icmp) {
            return headers.has_icmp || (headers.ipv4 && headers.ipv4->protocol == IpProtocol::Icmpv6);
        }
        if (node.protocol == IpProtocol::Other) return headers.has_ipv4 || headers.has_ipv6;
        return false;
    case FilterKind::Port: {
        const std::uint16_t source = packet.source_port();
        const std::uint16_t destination = packet.destination_port();
        if (node.source_only) return source == node.port;
        if (node.destination_only) return destination == node.port;
        return source == node.port || destination == node.port;
    }
    case FilterKind::Host:
        if (node.source_only) return packet.source_address() == node.host;
        if (node.destination_only) return packet.destination_address() == node.host;
        return packet.source_address() == node.host || packet.destination_address() == node.host;
    case FilterKind::Net:
        if (node.source_only) return node.cidr.contains(packet.source_address());
        if (node.destination_only) return node.cidr.contains(packet.destination_address());
        return node.cidr.contains(packet.source_address()) ||
               node.cidr.contains(packet.destination_address());
    case FilterKind::Flags:
        if (!headers.tcp) return false;
        return node.flags_nonzero ? (headers.tcp->flags & node.flags) != 0
                                  : (headers.tcp->flags & node.flags) == 0;
    case FilterKind::Length:
        return node.length_greater ? packet.length > node.length : packet.length < node.length;
    case FilterKind::Negate:
        return node.left && !evaluate_filter(*node.left, packet);
    case FilterKind::And:
        return node.left && node.right && evaluate_filter(*node.left, packet) &&
               evaluate_filter(*node.right, packet);
    case FilterKind::Or:
        return node.left && node.right && (evaluate_filter(*node.left, packet) ||
                                           evaluate_filter(*node.right, packet));
    }
    return false;
}

class FilterParser {
public:
    explicit FilterParser(std::string text) : text_(std::move(text)) {}

    std::shared_ptr<FilterNode> parse() {
        if (trim(text_).empty()) {
            auto node = std::make_shared<FilterNode>();
            node->kind = FilterKind::All;
            return node;
        }
        tokenize();
        auto node = parse_or();
        if (position_ != tokens_.size()) {
            throw std::invalid_argument("unexpected token '" + tokens_[position_] + "'");
        }
        return node;
    }

private:
    void tokenize() {
        std::string normalized;
        normalized.reserve(text_.size() + 8);
        for (char c : text_) {
            const char lower = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            if (lower == '[' || lower == ']') {
                normalized.push_back(' ');
                continue;
            }
            if (lower == '(' || lower == ')' ||
                lower == '&' || lower == '|' || lower == '!' || lower == '=' ||
                std::isspace(static_cast<unsigned char>(lower))) {
                normalized.push_back(' ');
                normalized.push_back(lower);
                normalized.push_back(' ');
            } else {
                normalized.push_back(lower);
            }
        }
        std::istringstream stream(normalized);
        std::string token;
        while (stream >> token) {
            if (token == "&&") token = "and";
            else if (token == "||") token = "or";
            else if (token == "&") token = "and";
            else if (token == "|") token = "or";
            tokens_.push_back(token);
        }
        merge_operators();
    }

    void merge_operators() {
        std::vector<std::string> merged;
        for (std::size_t i = 0; i < tokens_.size(); ++i) {
            if (tokens_[i] == "!" && i + 1 < tokens_.size() && tokens_[i + 1] == "=") {
                merged.push_back("!=");
                ++i;
            } else if (tokens_[i] == "=" && i + 1 < tokens_.size() && tokens_[i + 1] == "=") {
                merged.push_back("=");
                ++i;
            } else {
                merged.push_back(tokens_[i] == "!" ? "not" : tokens_[i]);
            }
        }
        tokens_ = std::move(merged);
    }

    bool accept(const std::string& token) {
        if (position_ < tokens_.size() && tokens_[position_] == token) {
            ++position_;
            return true;
        }
        return false;
    }

    std::string peek() const {
        return position_ < tokens_.size() ? tokens_[position_] : std::string();
    }

    std::string expect_value(const std::string& what) {
        if (position_ >= tokens_.size() || tokens_[position_] == "(" || tokens_[position_] == ")") {
            throw std::invalid_argument("expected " + what);
        }
        return tokens_[position_++];
    }

    std::shared_ptr<FilterNode> parse_or() {
        auto left = parse_and();
        while (accept("or")) {
            auto node = std::make_shared<FilterNode>();
            node->kind = FilterKind::Or;
            node->left = left;
            node->right = parse_and();
            left = node;
        }
        return left;
    }

    std::shared_ptr<FilterNode> parse_and() {
        auto left = parse_unary();
        while (accept("and")) {
            auto node = std::make_shared<FilterNode>();
            node->kind = FilterKind::And;
            node->left = left;
            node->right = parse_unary();
            left = node;
        }
        return left;
    }

    std::shared_ptr<FilterNode> parse_unary() {
        if (accept("not")) {
            auto node = std::make_shared<FilterNode>();
            node->kind = FilterKind::Negate;
            node->left = parse_unary();
            return node;
        }
        return parse_primitive();
    }

    std::shared_ptr<FilterNode> parse_primitive() {
        if (accept("(")) {
            auto node = parse_or();
            if (!accept(")")) {
                throw std::invalid_argument("missing ')'");
            }
            return node;
        }
        const std::string token = peek();
        if (token.empty()) {
            throw std::invalid_argument("unexpected end of filter");
        }
        if (token == "tcp" || token == "udp" || token == "icmp" || token == "icmp6" ||
            token == "ip" || token == "ip6" || token == "arp") {
            ++position_;
            IpProtocol protocol = IpProtocol::Unknown;
            if (token == "tcp") protocol = IpProtocol::Tcp;
            else if (token == "udp") protocol = IpProtocol::Udp;
            else if (token == "icmp" || token == "icmp6") protocol = IpProtocol::Icmp;
            else protocol = IpProtocol::Other;
            if (peek() == "port" || peek() == "host" || peek() == "net" ||
                peek() == "tcpflags") {
                auto qualifier = parse_qualified();
                if (qualifier) {
                    auto protocol_node = std::make_shared<FilterNode>();
                    protocol_node->kind = FilterKind::Protocol;
                    protocol_node->protocol = protocol;
                    auto node = std::make_shared<FilterNode>();
                    node->kind = FilterKind::And;
                    node->left = protocol_node;
                    node->right = qualifier;
                    return node;
                }
            }
            if (peek() == "[" || peek() == "tcpflags") {
                throw std::invalid_argument("use 'tcp[tcpflags] & tcp-syn != 0' form");
            }
            auto node = std::make_shared<FilterNode>();
            node->kind = FilterKind::Protocol;
            node->protocol = protocol;
            return node;
        }
        if (token == "src" || token == "dst") {
            return parse_qualified();
        }
        if (token == "port" || token == "host" || token == "net" || token == "greater" ||
            token == "less" || token == "tcpflags") {
            return parse_qualified();
        }
        throw std::invalid_argument("unknown filter token '" + token + "'");
    }

    std::shared_ptr<FilterNode> parse_qualified() {
        bool source_only = false;
        bool destination_only = false;
        if (accept("src")) {
            source_only = true;
        } else if (accept("dst")) {
            destination_only = true;
        }
        const std::string kind = peek();
        if (kind == "port" || kind == "greater" || kind == "less") {
            ++position_;
            const std::string value = expect_value("port number");
            int port = 0;
            try {
                port = std::stoi(value);
            } catch (...) {
                throw std::invalid_argument("invalid port '" + value + "'");
            }
            if (port < 0 || port > 65535) {
                throw std::invalid_argument("port out of range '" + value + "'");
            }
            if (kind != "port") {
                auto node = std::make_shared<FilterNode>();
                node->kind = FilterKind::Length;
                node->length = static_cast<std::size_t>(port);
                node->length_greater = kind == "greater";
                return node;
            }
            auto node = std::make_shared<FilterNode>();
            node->kind = FilterKind::Port;
            node->port = static_cast<std::uint16_t>(port);
            node->source_only = source_only;
            node->destination_only = destination_only;
            return node;
        }
        if (kind == "host") {
            ++position_;
            const std::string value = expect_value("host address");
            const std::string normalized = normalize_address(value);
            if (normalized.empty()) {
                throw std::invalid_argument("invalid host address '" + value + "'");
            }
            auto node = std::make_shared<FilterNode>();
            node->kind = FilterKind::Host;
            node->host = normalized;
            node->source_only = source_only;
            node->destination_only = destination_only;
            return node;
        }
        if (kind == "net") {
            ++position_;
            const std::string value = expect_value("network");
            const Cidr cidr = parse_cidr(value);
            if (!cidr.valid) {
                throw std::invalid_argument("invalid network '" + value + "'");
            }
            auto node = std::make_shared<FilterNode>();
            node->kind = FilterKind::Net;
            node->cidr = cidr;
            node->source_only = source_only;
            node->destination_only = destination_only;
            return node;
        }
        if (kind == "tcpflags") {
            ++position_;
            std::uint16_t mask = 0;
            bool non_zero = true;
            if (position_ < tokens_.size() && tokens_[position_] == "and") {
                ++position_;
            }
            while (position_ < tokens_.size() &&
                   (tokens_[position_].rfind("tcp-", 0) == 0 || tokens_[position_] == "and" ||
                    tokens_[position_] == "or")) {
                if (tokens_[position_] == "and" || tokens_[position_] == "or") {
                    ++position_;
                    continue;
                }
                const std::string flag = tokens_[position_].substr(4);
                if (flag == "fin") mask |= static_cast<std::uint16_t>(TcpFlag::Fin);
                else if (flag == "syn") mask |= static_cast<std::uint16_t>(TcpFlag::Syn);
                else if (flag == "rst") mask |= static_cast<std::uint16_t>(TcpFlag::Rst);
                else if (flag == "psh") mask |= static_cast<std::uint16_t>(TcpFlag::Psh);
                else if (flag == "ack") mask |= static_cast<std::uint16_t>(TcpFlag::Ack);
                else if (flag == "urg") mask |= static_cast<std::uint16_t>(TcpFlag::Urg);
                else throw std::invalid_argument("unknown tcp flag '" + tokens_[position_] + "'");
                ++position_;
            }
            if (mask == 0) {
                throw std::invalid_argument("tcpflags requires at least one flag");
            }
            if (position_ < tokens_.size() && tokens_[position_] == "!=") {
                ++position_;
                const std::string zero = expect_value("zero");
                if (zero != "0") {
                    throw std::invalid_argument("tcpflags comparison must use 0");
                }
                non_zero = true;
            } else if (position_ < tokens_.size() && tokens_[position_] == "=") {
                ++position_;
                const std::string zero = expect_value("zero");
                if (zero != "0") {
                    throw std::invalid_argument("tcpflags comparison must use 0");
                }
                non_zero = false;
            }
            auto node = std::make_shared<FilterNode>();
            node->kind = FilterKind::Flags;
            node->flags = mask;
            node->flags_nonzero = non_zero;
            return node;
        }
        throw std::invalid_argument("expected 'port', 'host' or 'net' after qualifier");
    }

    std::string text_;
    std::vector<std::string> tokens_;
    std::size_t position_ = 0;
};

std::shared_ptr<FilterNode> compile_filter(const std::string& text) {
    FilterParser parser(text);
    return parser.parse();
}

#ifdef _WIN32
std::string narrow_utf8(const wchar_t* text) {
    if (text == nullptr || *text == L'\0') {
        return {};
    }
    const int size = WideCharToMultiByte(CP_UTF8, 0, text, -1, nullptr, 0, nullptr, nullptr);
    if (size <= 1) {
        return {};
    }
    std::string result(static_cast<std::size_t>(size - 1), '\0');
    WideCharToMultiByte(CP_UTF8, 0, text, -1, result.data(), size, nullptr, nullptr);
    return result;
}

struct AdapterInfo {
    std::string name;
    std::string friendly_name;
    std::string description;
    std::string ipv4;
    std::uint32_t ipv4_address = 0;
    bool up = false;
    bool loopback = false;
};

std::vector<AdapterInfo> enumerate_adapters() {
    std::vector<AdapterInfo> result;
    ULONG size = 16 * 1024;
    std::vector<std::uint8_t> buffer(size);
    for (int attempt = 0; attempt < 3; ++attempt) {
        const ULONG status = GetAdaptersAddresses(
            AF_UNSPEC, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
            nullptr, reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data()), &size);
        if (status == ERROR_BUFFER_OVERFLOW) {
            buffer.resize(size);
            continue;
        }
        if (status != NO_ERROR) {
            return result;
        }
        for (auto* adapter = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data()); adapter != nullptr;
             adapter = adapter->Next) {
            AdapterInfo info;
            if (adapter->AdapterName != nullptr) {
                info.name = adapter->AdapterName;
            }
            if (adapter->FriendlyName != nullptr) {
                info.friendly_name = narrow_utf8(adapter->FriendlyName);
            }
            if (adapter->Description != nullptr) {
                info.description = narrow_utf8(adapter->Description);
            }
            info.up = adapter->OperStatus == IfOperStatusUp;
            info.loopback = adapter->IfType == IF_TYPE_SOFTWARE_LOOPBACK;
            for (auto* address = adapter->FirstUnicastAddress; address != nullptr; address = address->Next) {
                if (address->Address.lpSockaddr == nullptr ||
                    address->Address.lpSockaddr->sa_family != AF_INET) {
                    continue;
                }
                const auto* ipv4 = reinterpret_cast<const sockaddr_in*>(address->Address.lpSockaddr);
                char text[INET_ADDRSTRLEN] = {};
                if (inet_ntop(AF_INET, &ipv4->sin_addr, text, sizeof(text)) != nullptr) {
                    info.ipv4 = text;
                    info.ipv4_address = ipv4->sin_addr.s_addr;
                    break;
                }
            }
            result.push_back(std::move(info));
        }
        break;
    }
    return result;
}

bool ensure_winsock() {
    static const bool ready = [] {
        WSADATA data{};
        return WSAStartup(MAKEWORD(2, 2), &data) == 0;
    }();
    return ready;
}
#endif

} // namespace

std::string MacAddress::to_string() const {
    char buffer[18] = {};
    std::snprintf(buffer, sizeof(buffer), "%02x:%02x:%02x:%02x:%02x:%02x",
                  bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]);
    return buffer;
}

std::optional<MacAddress> MacAddress::parse(const std::string& text) {
    MacAddress address;
    std::size_t position = 0;
    for (std::size_t index = 0; index < 6; ++index) {
        unsigned value = 0;
        std::size_t digits = 0;
        while (position < text.size() && digits < 2 &&
               std::isxdigit(static_cast<unsigned char>(text[position]))) {
            const char c = text[position++];
            value = value * 16 + static_cast<unsigned>(
                c >= '0' && c <= '9' ? c - '0' : std::tolower(static_cast<unsigned char>(c)) - 'a' + 10);
            ++digits;
        }
        if (digits == 0 || value > 0xFF) {
            return std::nullopt;
        }
        address.bytes[index] = static_cast<std::uint8_t>(value);
        if (index + 1 < 6) {
            if (position >= text.size() || (text[position] != ':' && text[position] != '-')) {
                return std::nullopt;
            }
            ++position;
        }
    }
    if (position != text.size()) {
        return std::nullopt;
    }
    return address;
}

std::string NetworkPacket::source_address() const {
    if (headers.ipv4) return headers.ipv4->source;
    if (headers.ipv6) return headers.ipv6->source;
    return {};
}

std::string NetworkPacket::destination_address() const {
    if (headers.ipv4) return headers.ipv4->destination;
    if (headers.ipv6) return headers.ipv6->destination;
    return {};
}

std::uint16_t NetworkPacket::source_port() const {
    if (headers.tcp) return headers.tcp->source_port;
    if (headers.udp) return headers.udp->source_port;
    return 0;
}

std::uint16_t NetworkPacket::destination_port() const {
    if (headers.tcp) return headers.tcp->destination_port;
    if (headers.udp) return headers.udp->destination_port;
    return 0;
}

std::string NetworkPacket::protocol_name() const {
    if (headers.tcp) return "TCP";
    if (headers.udp) return "UDP";
    if (headers.icmp) return "ICMP";
    if (headers.has_ipv4) {
        return "IP/" + std::to_string(static_cast<int>(headers.ipv4->protocol));
    }
    if (headers.has_ipv6) {
        return "IPv6/" + std::to_string(static_cast<int>(headers.ipv6->next_header));
    }
    return "UNKNOWN";
}

std::string NetworkPacket::summary() const {
    std::ostringstream os;
    os << protocol_name() << " " << source_address();
    if (source_port() != 0) os << ':' << source_port();
    os << " -> " << destination_address();
    if (destination_port() != 0) os << ':' << destination_port();
    os << " len=" << length;
    if (headers.http) {
        os << " http=" << (headers.http->is_request ? headers.http->method : std::string("response"))
           << " " << headers.http->url;
    }
    if (headers.dns && !headers.dns->questions.empty()) {
        os << " dns=" << headers.dns->questions.front().name;
    }
    if (headers.tls && !headers.tls->sni.empty()) {
        os << " tls-sni=" << headers.tls->sni;
    }
    return os.str();
}

NetworkSensor::NetworkSensor(EventBus* bus, Logger* logger)
    : NetworkSensor(bus, logger, Options{}) {}

NetworkSensor::NetworkSensor(EventBus* bus, Logger* logger, Options options)
    : bus_(bus), logger_(logger), options_(std::move(options)) {
    if (logger_ == nullptr) {
        logger_ = &Logger::instance();
    }
    if (!options_.bpf_filter.empty()) {
        filter_ = compile_filter(options_.bpf_filter);
    }
}

NetworkSensor::~NetworkSensor() {
    stop();
}

bool NetworkSensor::start() {
    std::lock_guard<std::mutex> lifecycle_lock(lifecycle_mutex_);
    if (running_.load(std::memory_order_acquire)) {
        return true;
    }
    {
        std::lock_guard<std::mutex> lock(options_mutex_);
        try {
            filter_ = options_.bpf_filter.empty() ? nullptr : compile_filter(options_.bpf_filter);
        } catch (const std::exception& e) {
            if (logger_ != nullptr) {
                logger_->error("invalid BPF filter: " + std::string(e.what()),
                               Logger::make_context({{"filter", options_.bpf_filter}}));
            }
            throw;
        }
    }
    if (!open_capture()) {
        return false;
    }
    running_.store(true, std::memory_order_release);
    capture_thread_ = std::thread(&NetworkSensor::capture_loop, this);
    if (logger_ != nullptr) {
        logger_->info("network sensor started",
                      Logger::make_context({{"interface", active_interface_},
                                            {"filter", options_.bpf_filter},
                                            {"promiscuous", options_.promiscuous_mode ? "true" : "false"}}));
    }
    return true;
}

void NetworkSensor::stop() {
    std::thread thread_to_join;
    {
        std::lock_guard<std::mutex> lifecycle_lock(lifecycle_mutex_);
        if (!running_.exchange(false, std::memory_order_acq_rel) && !capture_thread_.joinable()) {
            close_capture();
            return;
        }
        close_capture();
        if (capture_thread_.joinable()) {
            thread_to_join = std::move(capture_thread_);
        }
    }
    if (thread_to_join.joinable()) {
        thread_to_join.join();
    }
    if (logger_ != nullptr && !active_interface_.empty()) {
        logger_->info("network sensor stopped",
                      Logger::make_context({{"interface", active_interface_}}));
    }
}

bool NetworkSensor::running() const noexcept {
    return running_.load(std::memory_order_acquire);
}

void NetworkSensor::set_interface(const std::string& interface_name) {
    std::lock_guard<std::mutex> lock(options_mutex_);
    options_.interface_name = interface_name;
}

std::string NetworkSensor::interface_name() const {
    std::lock_guard<std::mutex> lock(options_mutex_);
    return options_.interface_name;
}

void NetworkSensor::set_bpf_filter(const std::string& filter) {
    auto compiled = filter.empty() ? std::shared_ptr<FilterNode>() : compile_filter(filter);
    std::lock_guard<std::mutex> lock(options_mutex_);
    options_.bpf_filter = filter;
    filter_ = std::move(compiled);
}

std::string NetworkSensor::bpf_filter() const {
    std::lock_guard<std::mutex> lock(options_mutex_);
    return options_.bpf_filter;
}

void NetworkSensor::set_promiscuous_mode(bool enabled) {
    std::lock_guard<std::mutex> lock(options_mutex_);
    options_.promiscuous_mode = enabled;
}

bool NetworkSensor::promiscuous_mode() const {
    std::lock_guard<std::mutex> lock(options_mutex_);
    return options_.promiscuous_mode;
}

void NetworkSensor::set_debug_logging(bool enabled) {
    std::lock_guard<std::mutex> lock(options_mutex_);
    options_.debug_logging = enabled;
}

void NetworkSensor::set_callback(PacketCallback callback) {
    std::lock_guard<std::mutex> lock(callback_mutex_);
    callback_ = std::move(callback);
}

bool NetworkSensor::process_packet(const std::uint8_t* data, std::size_t size,
                                   const std::string& interface_name,
                                   const std::string& direction) {
    if (data == nullptr || size == 0) {
        return false;
    }
    NetworkPacket packet;
    packet.timestamp = std::chrono::system_clock::now();
    packet.length = static_cast<std::uint32_t>(size);
    packet.raw_data.assign(data, data + size);
    parse_packet(data, size, packet.headers, packet.payload);
    packet.metadata.interface_name = interface_name;
    packet.metadata.capture_index = capture_index_.fetch_add(1, std::memory_order_relaxed) + 1;
    packet.metadata.direction = resolve_direction(direction, packet.headers);

    {
        std::lock_guard<std::mutex> lock(stats_mutex_);
        stats_.captured += 1;
        stats_.bytes += size;
        if (packet.headers.malformed) {
            stats_.malformed += 1;
        }
    }
    if (packet.headers.malformed) {
        if (logger_ != nullptr) {
            logger_->warn("malformed network packet skipped",
                          Logger::make_context({{"length", std::to_string(size)},
                                                {"interface", interface_name}}));
        }
        return false;
    }
    if (!filter_matches(packet)) {
        std::lock_guard<std::mutex> lock(stats_mutex_);
        stats_.filtered += 1;
        return false;
    }

    PacketCallback callback;
    {
        std::lock_guard<std::mutex> lock(callback_mutex_);
        callback = callback_;
    }
    if (callback) {
        try {
            callback(packet);
        } catch (const std::exception& e) {
            if (logger_ != nullptr) {
                logger_->error("network packet callback failed: " + std::string(e.what()));
            }
        } catch (...) {
            if (logger_ != nullptr) {
                logger_->error("network packet callback failed with unknown error");
            }
        }
    }

    publish_packet(packet);
    {
        std::lock_guard<std::mutex> lock(stats_mutex_);
        stats_.published += 1;
    }
    return true;
}

NetworkSensor::Stats NetworkSensor::stats() const {
    std::lock_guard<std::mutex> lock(stats_mutex_);
    return stats_;
}

void NetworkSensor::reset_stats() {
    std::lock_guard<std::mutex> lock(stats_mutex_);
    stats_ = Stats{};
}

std::vector<std::string> NetworkSensor::list_interfaces() {
    std::vector<std::string> names;
#ifdef _WIN32
    for (const auto& adapter : enumerate_adapters()) {
        if (adapter.loopback || !adapter.up || adapter.ipv4.empty()) {
            continue;
        }
        names.push_back(adapter.friendly_name.empty() ? adapter.name : adapter.friendly_name);
    }
#elif defined(__linux__)
    ifaddrs* list = nullptr;
    if (getifaddrs(&list) == 0) {
        for (ifaddrs* item = list; item != nullptr; item = item->ifa_next) {
            if (item->ifa_name != nullptr && item->ifa_addr != nullptr &&
                item->ifa_addr->sa_family == AF_INET) {
                names.emplace_back(item->ifa_name);
            }
        }
        freeifaddrs(list);
    }
#endif
    std::sort(names.begin(), names.end());
    names.erase(std::unique(names.begin(), names.end()), names.end());
    return names;
}

bool NetworkSensor::interface_exists(const std::string& interface_name) {
#ifdef _WIN32
    const std::string wanted = lowercase(interface_name);
    for (const auto& adapter : enumerate_adapters()) {
        if (lowercase(adapter.name) == wanted || lowercase(adapter.friendly_name) == wanted ||
            lowercase(adapter.description) == wanted || adapter.ipv4 == interface_name) {
            return true;
        }
    }
    return false;
#elif defined(__linux__)
    return if_nametoindex(interface_name.c_str()) != 0;
#else
    (void)interface_name;
    return false;
#endif
}

std::string NetworkSensor::validate_filter(const std::string& filter) {
    try {
        compile_filter(filter);
        return {};
    } catch (const std::exception& e) {
        return e.what();
    }
}

void NetworkSensor::capture_loop() {
    std::size_t buffer_size = 65536;
    {
        std::lock_guard<std::mutex> lock(options_mutex_);
        buffer_size = std::max<std::size_t>(2048, std::min<std::size_t>(options_.snaplen, 65536));
    }
    std::vector<std::uint8_t> buffer(buffer_size);
    while (running_.load(std::memory_order_acquire)) {
#ifdef _WIN32
        const int received = recv(static_cast<SOCKET>(socket_),
                                  reinterpret_cast<char*>(buffer.data()),
                                  static_cast<int>(buffer.size()), 0);
        if (received == SOCKET_ERROR) {
            const int error = WSAGetLastError();
            if (error == WSAETIMEDOUT || error == WSAEWOULDBLOCK) {
                continue;
            }
            if (!running_.load(std::memory_order_acquire)) {
                break;
            }
            if (logger_ != nullptr) {
                logger_->error("network capture failed",
                               Logger::make_context({{"error", std::to_string(error)},
                                                     {"interface", active_interface_}}));
            }
            break;
        }
#elif defined(__linux__)
        const int received = static_cast<int>(recv(static_cast<int>(socket_),
                                                   buffer.data(), buffer.size(), 0));
        if (received < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
                continue;
            }
            if (!running_.load(std::memory_order_acquire)) {
                break;
            }
            if (logger_ != nullptr) {
                logger_->error("network capture failed: " + std::string(std::strerror(errno)));
            }
            break;
        }
#else
        break;
#endif
        if (received <= 0) {
            continue;
        }
        process_packet(buffer.data(), static_cast<std::size_t>(received), active_interface_,
                       "unknown");
        std::size_t limit = 0;
        {
            std::lock_guard<std::mutex> lock(options_mutex_);
            limit = options_.max_packets;
        }
        if (limit != 0 && stats().captured >= limit) {
            if (logger_ != nullptr) {
                logger_->info("network capture limit reached",
                              Logger::make_context({{"packets", std::to_string(limit)}}));
            }
            running_.store(false, std::memory_order_release);
            break;
        }
    }
}

bool NetworkSensor::open_capture() {
#ifdef _WIN32
    if (!ensure_winsock()) {
        if (logger_ != nullptr) {
            logger_->error("Winsock initialization failed: network sensor not started");
        }
        return false;
    }
    const std::vector<AdapterInfo> adapters = enumerate_adapters();
    const AdapterInfo* selected = nullptr;
    {
        std::lock_guard<std::mutex> lock(options_mutex_);
        const std::string wanted = lowercase(options_.interface_name);
        for (const auto& adapter : adapters) {
            if (adapter.loopback || !adapter.up || adapter.ipv4.empty()) {
                continue;
            }
            if (wanted.empty() || lowercase(adapter.name) == wanted ||
                lowercase(adapter.friendly_name) == wanted ||
                lowercase(adapter.description) == wanted || adapter.ipv4 == options_.interface_name) {
                selected = &adapter;
                break;
            }
        }
    }
    if (selected == nullptr) {
        if (logger_ != nullptr) {
            logger_->error("network interface is unavailable",
                           Logger::make_context({{"interface", interface_name()}}));
        }
        return false;
    }
    const SOCKET socket = ::socket(AF_INET, SOCK_RAW, IPPROTO_IP);
    if (socket == INVALID_SOCKET) {
        if (logger_ != nullptr) {
            logger_->error("cannot open raw socket: administrator privileges are required",
                           Logger::make_context({{"error", std::to_string(WSAGetLastError())}}));
        }
        return false;
    }
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = selected->ipv4_address;
    if (bind(socket, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == SOCKET_ERROR) {
        if (logger_ != nullptr) {
            logger_->error("cannot bind raw socket",
                           Logger::make_context({{"interface", selected->friendly_name},
                                                 {"error", std::to_string(WSAGetLastError())}}));
        }
        closesocket(socket);
        return false;
    }
    DWORD timeout = 200;
    setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout),
               sizeof(timeout));
    int receive_all = RCVALL_ON;
    DWORD returned = 0;
    if (WSAIoctl(socket, SIO_RCVALL, &receive_all, sizeof(receive_all), nullptr, 0, &returned,
                 nullptr, nullptr) == SOCKET_ERROR) {
        if (logger_ != nullptr) {
            logger_->error("cannot enable promiscuous capture (SIO_RCVALL)",
                           Logger::make_context({{"error", std::to_string(WSAGetLastError())}}));
        }
        closesocket(socket);
        return false;
    }
    socket_ = static_cast<std::uintptr_t>(socket);
    local_address_ = selected->ipv4_address;
    active_interface_ = selected->friendly_name.empty() ? selected->name : selected->friendly_name;
    return true;
#elif defined(__linux__)
    std::string name;
    {
        std::lock_guard<std::mutex> lock(options_mutex_);
        name = options_.interface_name;
    }
    if (name.empty()) {
        const auto names = list_interfaces();
        if (!names.empty()) {
            name = names.front();
        }
    }
    if (name.empty() || if_nametoindex(name.c_str()) == 0) {
        if (logger_ != nullptr) {
            logger_->error("network interface is unavailable",
                           Logger::make_context({{"interface", name}}));
        }
        return false;
    }
    const int socket = ::socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (socket < 0) {
        if (logger_ != nullptr) {
            logger_->error("cannot open raw packet socket: root privileges are required");
        }
        return false;
    }
    timeval timeout{};
    timeout.tv_sec = 0;
    timeout.tv_usec = 200000;
    setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    sockaddr_ll address{};
    address.sll_family = AF_PACKET;
    address.sll_protocol = htons(ETH_P_ALL);
    address.sll_ifindex = static_cast<int>(if_nametoindex(name.c_str()));
    if (bind(socket, reinterpret_cast<sockaddr*>(&address), sizeof(address)) < 0) {
        close(socket);
        return false;
    }
    socket_ = static_cast<std::uintptr_t>(socket);
    active_interface_ = name;
    local_address_ = 0;
    return true;
#else
    if (logger_ != nullptr) {
        logger_->error("network capture is not supported on this platform");
    }
    return false;
#endif
}

void NetworkSensor::close_capture() {
#ifdef _WIN32
    if (socket_ != static_cast<std::uintptr_t>(-1)) {
        const SOCKET socket = static_cast<SOCKET>(socket_);
        int receive_all = RCVALL_OFF;
        DWORD returned = 0;
        WSAIoctl(socket, SIO_RCVALL, &receive_all, sizeof(receive_all), nullptr, 0, &returned,
                 nullptr, nullptr);
        shutdown(socket, SD_BOTH);
        closesocket(socket);
        socket_ = static_cast<std::uintptr_t>(-1);
    }
#else
    if (socket_ != static_cast<std::uintptr_t>(-1)) {
        close(static_cast<int>(socket_));
        socket_ = static_cast<std::uintptr_t>(-1);
    }
#endif
}

void NetworkSensor::publish_packet(NetworkPacket& packet) {
    bool debug = false;
    {
        std::lock_guard<std::mutex> lock(options_mutex_);
        debug = options_.debug_logging;
    }
    if (logger_ != nullptr && debug) {
        logger_->debug("network packet captured",
                       Logger::make_context({{"summary", packet.summary()},
                                             {"interface", packet.metadata.interface_name},
                                             {"direction", packet.metadata.direction}}));
    }
    if (bus_ == nullptr) {
        return;
    }
    auto event = EventBus::make_event("network.packet", "network_sensor", 0, packet);
    event.timestamp = packet.timestamp;
    if (bus_->running()) {
        bus_->publish_async(std::move(event));
    } else {
        bus_->publish(event);
    }
}

bool NetworkSensor::filter_matches(const NetworkPacket& packet) const {
    std::shared_ptr<void> compiled;
    {
        std::lock_guard<std::mutex> lock(options_mutex_);
        compiled = filter_;
    }
    if (!compiled) {
        return true;
    }
    const auto node = std::static_pointer_cast<FilterNode>(compiled);
    return node && evaluate_filter(*node, packet);
}

std::string NetworkSensor::resolve_direction(const std::string& fallback,
                                             const ParsedHeaders& headers) const {
    if (local_address_ == 0 || !headers.ipv4) {
        return fallback;
    }
    in_addr address{};
    address.s_addr = local_address_;
    char text[INET_ADDRSTRLEN] = {};
    if (inet_ntop(AF_INET, &address, text, sizeof(text)) == nullptr) {
        return fallback;
    }
    const std::string local(text);
    if (headers.ipv4->source == local) {
        return "outbound";
    }
    if (headers.ipv4->destination == local) {
        return "inbound";
    }
    return fallback;
}

} // namespace jarvis::sensors
