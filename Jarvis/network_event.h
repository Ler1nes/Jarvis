#pragma once
#include <chrono>
#include <vector>
#include <cstdint>

namespace jarvis::sensors {

    struct NetworkEvent {
        std::chrono::system_clock::time_point timestamp;
        size_t length;
        std::vector<uint8_t> data;
        std::string source_ip;
        std::string dest_ip;
        uint16_t source_port;
        uint16_t dest_port;
    };

} // namespace jarvis::sensors