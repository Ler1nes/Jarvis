#include "endpoint_sensor.h"

#include "crypto.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>
#include <fstream>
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
#include <iphlpapi.h>
#include <tcpmib.h>
#include <udpmib.h>
#include <tlhelp32.h>
#include <winternl.h>
#include <softpub.h>
#include <wintrust.h>
#include <aclapi.h>
#include <sddl.h>
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "wintrust.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ntdll.lib")
#pragma comment(lib, "ws2_32.lib")
#elif defined(__linux__)
#include <dirent.h>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#endif

namespace jarvis::sensors {
namespace {

constexpr std::size_t kMaxCommandLine = 32768;
constexpr std::size_t kMaxSnapshotEntries = 200000;

#ifdef _WIN32
std::string narrow_utf8(const wchar_t* text) {
    if (text == nullptr || *text == L'\0') {
        return {};
    }
    const int size = WideCharToMultiByte(CP_UTF8, 0, text, -1, nullptr, 0, nullptr, nullptr);
    if (size <= 1) {
        return {};
    }
    std::vector<char> buffer(static_cast<std::size_t>(size));
    WideCharToMultiByte(CP_UTF8, 0, text, -1, buffer.data(), size, nullptr, nullptr);
    return std::string(buffer.data(), static_cast<std::size_t>(size - 1));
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

struct LocalNtUnicodeString {
    USHORT length;
    USHORT maximum_length;
    PWSTR buffer;
};

using NtQueryInformationProcessFn = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);

std::string query_command_line(HANDLE process) {
    static NtQueryInformationProcessFn query = []() -> NtQueryInformationProcessFn {
        HMODULE module = GetModuleHandleW(L"ntdll.dll");
        if (module == nullptr) {
            return nullptr;
        }
        return reinterpret_cast<NtQueryInformationProcessFn>(
            GetProcAddress(module, "NtQueryInformationProcess"));
    }();
    if (query == nullptr) {
        return {};
    }
    ULONG needed = 0;
    LONG status = query(process, 60, nullptr, 0, &needed);
    if (needed == 0 || needed > kMaxCommandLine * 2) {
        return {};
    }
    std::vector<std::uint8_t> buffer(needed + sizeof(wchar_t) * 2);
    status = query(process, 60, buffer.data(), static_cast<ULONG>(buffer.size()), &needed);
    if (status < 0) {
        return {};
    }
    const auto* unicode = reinterpret_cast<const LocalNtUnicodeString*>(buffer.data());
    if (unicode->length == 0 || unicode->buffer == nullptr) {
        return {};
    }
    const std::size_t characters = unicode->length / sizeof(wchar_t);
    const std::uint8_t* base = buffer.data();
    const std::uint8_t* end = base + buffer.size();
    const auto* text = reinterpret_cast<const wchar_t*>(unicode->buffer);
    std::wstring wide;
    if (reinterpret_cast<const std::uint8_t*>(text) >= base &&
        reinterpret_cast<const std::uint8_t*>(text) + characters * sizeof(wchar_t) <= end) {
        wide.assign(text, characters);
    } else {
        return {};
    }
    return narrow_utf8(wide.c_str());
}

std::string query_user(HANDLE process) {
    HANDLE token = nullptr;
    if (!OpenProcessToken(process, TOKEN_QUERY, &token)) {
        return {};
    }
    DWORD size = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &size);
    if (size == 0) {
        CloseHandle(token);
        return {};
    }
    std::vector<std::uint8_t> buffer(size);
    std::string result;
    if (GetTokenInformation(token, TokenUser, buffer.data(), size, &size)) {
        const auto* user = reinterpret_cast<const TOKEN_USER*>(buffer.data());
        char name[256] = {};
        char domain[256] = {};
        DWORD name_size = sizeof(name);
        DWORD domain_size = sizeof(domain);
        SID_NAME_USE use = SidTypeUnknown;
        if (LookupAccountSidA(nullptr, user->User.Sid, name, &name_size, domain, &domain_size, &use)) {
            result = std::string(domain, domain_size);
            if (!result.empty()) {
                result.push_back('\\');
            }
            result.append(name, name_size);
        }
    }
    CloseHandle(token);
    return result;
}

bool verify_signature(const std::string& path) {
    WINTRUST_FILE_INFO file_info{};
    file_info.cbStruct = sizeof(file_info);
    const std::wstring wide_path = widen_utf8(path);
    file_info.pcwszFilePath = wide_path.c_str();
    WINTRUST_DATA data{};
    data.cbStruct = sizeof(data);
    data.dwUIChoice = WTD_UI_NONE;
    data.fdwRevocationChecks = WTD_REVOKE_NONE;
    data.dwUnionChoice = WTD_CHOICE_FILE;
    data.pFile = &file_info;
    data.dwStateAction = WTD_STATEACTION_VERIFY;
    data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
    GUID policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    const LONG status = WinVerifyTrust(nullptr, &policy, &data);
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(nullptr, &policy, &data);
    return status == ERROR_SUCCESS;
}

ProcessInfo query_process(const PROCESSENTRY32W& entry) {
    ProcessInfo info;
    info.pid = entry.th32ProcessID;
    info.parent_pid = entry.th32ParentProcessID;
    info.name = narrow_utf8(entry.szExeFile);
    const HANDLE process = OpenProcess(
        PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, FALSE, entry.th32ProcessID);
    if (process == nullptr) {
        return info;
    }
    wchar_t path[32768] = {};
    DWORD path_size = static_cast<DWORD>(sizeof(path) / sizeof(path[0]));
    if (QueryFullProcessImageNameW(process, 0, path, &path_size) != 0) {
        info.path = narrow_utf8(path);
    }
    info.command_line = query_command_line(process);
    info.user = query_user(process);
    CloseHandle(process);
    return info;
}
#endif

void fill_file_hash(FileInfo& info, std::size_t max_size) {
    info.sha256 = EndpointSensor::hash_file(info.path, max_size);
}

} // namespace

const char* to_string(EndpointEventType type) {
    switch (type) {
    case EndpointEventType::ProcessStart: return "process_start";
    case EndpointEventType::ProcessStop: return "process_stop";
    case EndpointEventType::FileCreate: return "file_create";
    case EndpointEventType::FileModify: return "file_modify";
    case EndpointEventType::FileDelete: return "file_delete";
    case EndpointEventType::FileRename: return "file_rename";
    case EndpointEventType::RegistryCreate: return "registry_create";
    case EndpointEventType::RegistrySet: return "registry_set";
    case EndpointEventType::RegistryDelete: return "registry_delete";
    case EndpointEventType::NetworkConnection: return "network_connection";
    default: return "unknown";
    }
}

std::string EndpointEvent::summary() const {
    std::ostringstream os;
    os << to_string(type);
    switch (type) {
    case EndpointEventType::ProcessStart:
    case EndpointEventType::ProcessStop:
        os << " pid=" << process.pid << " name=" << process.name << " path=" << process.path;
        break;
    case EndpointEventType::FileCreate:
    case EndpointEventType::FileModify:
    case EndpointEventType::FileDelete:
    case EndpointEventType::FileRename:
        os << " path=" << file.path;
        if (!file.old_path.empty()) os << " from=" << file.old_path;
        os << " operation=" << file.operation;
        break;
    case EndpointEventType::RegistryCreate:
    case EndpointEventType::RegistrySet:
    case EndpointEventType::RegistryDelete:
        os << " key=" << registry.key << " value=" << registry.value_name;
        break;
    case EndpointEventType::NetworkConnection:
        os << " " << network.protocol << " " << network.local_address << ':' << network.local_port
           << " -> " << network.remote_address << ':' << network.remote_port
           << " pid=" << network.pid;
        break;
    default:
        break;
    }
    return os.str();
}

std::string EndpointSensor::hash_file(const std::string& path, std::size_t max_size) {
    std::ifstream input(path, std::ios::binary);
    if (!input.is_open()) {
        return {};
    }
    input.seekg(0, std::ios::end);
    const std::streampos end = input.tellg();
    if (end < 0) {
        return {};
    }
    const std::uint64_t size = static_cast<std::uint64_t>(end);
    if (max_size != 0 && size > max_size) {
        return {};
    }
    input.seekg(0, std::ios::beg);
    std::vector<std::uint8_t> data(static_cast<std::size_t>(size));
    if (size != 0) {
        input.read(reinterpret_cast<char*>(data.data()), static_cast<std::streamsize>(size));
        if (!input) {
            return {};
        }
    }
    return core::Crypto::to_hex(core::Crypto::hash_sha256(data));
}

std::vector<ProcessInfo> EndpointSensor::list_processes() {
    std::vector<ProcessInfo> result;
#ifdef _WIN32
    const HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) {
        return result;
    }
    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    if (Process32FirstW(snapshot, &entry)) {
        do {
            result.push_back(query_process(entry));
            if (result.size() >= kMaxSnapshotEntries) {
                break;
            }
        } while (Process32NextW(snapshot, &entry));
    }
    CloseHandle(snapshot);
#elif defined(__linux__)
    DIR* directory = opendir("/proc");
    if (directory == nullptr) {
        return result;
    }
    while (dirent* item = readdir(directory)) {
        if (item->d_name[0] < '0' || item->d_name[0] > '9') {
            continue;
        }
        ProcessInfo info;
        info.pid = static_cast<std::uint32_t>(std::strtoul(item->d_name, nullptr, 10));
        const std::string base = std::string("/proc/") + item->d_name;
        std::ifstream comm(base + "/comm");
        if (comm.is_open()) {
            std::getline(comm, info.name);
        }
        std::ifstream stat(base + "/stat");
        if (stat.is_open()) {
            std::string content((std::istreambuf_iterator<char>(stat)),
                                std::istreambuf_iterator<char>());
            const std::size_t close_paren = content.rfind(')');
            if (close_paren != std::string::npos) {
                std::istringstream rest(content.substr(close_paren + 2));
                char state = 0;
                rest >> state >> info.parent_pid;
            }
        }
        std::ifstream cmdline(base + "/cmdline", std::ios::binary);
        if (cmdline.is_open()) {
            std::string command((std::istreambuf_iterator<char>(cmdline)),
                                std::istreambuf_iterator<char>());
            for (char& c : command) {
                if (c == '\0') {
                    c = ' ';
                }
            }
            while (!command.empty() && command.back() == ' ') {
                command.pop_back();
            }
            info.command_line = command;
        }
        char link[4096] = {};
        const std::string exe = base + "/exe";
        const ssize_t length = readlink(exe.c_str(), link, sizeof(link) - 1);
        if (length > 0) {
            info.path.assign(link, static_cast<std::size_t>(length));
        }
        result.push_back(std::move(info));
    }
    closedir(directory);
#endif
    return result;
}

std::optional<ProcessInfo> EndpointSensor::process_info(std::uint32_t pid) {
    const auto processes = list_processes();
    for (const auto& process : processes) {
        if (process.pid == pid) {
            return process;
        }
    }
    return std::nullopt;
}

namespace {

void interruptible_sleep(const std::atomic<bool>& running, std::chrono::milliseconds interval) {
    const auto deadline = std::chrono::steady_clock::now() + interval;
    while (running.load(std::memory_order_acquire) &&
           std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
}

#ifdef _WIN32
std::string tcp_state_name(DWORD state) {
    switch (state) {
    case MIB_TCP_STATE_CLOSED: return "closed";
    case MIB_TCP_STATE_LISTEN: return "listen";
    case MIB_TCP_STATE_SYN_SENT: return "syn_sent";
    case MIB_TCP_STATE_SYN_RCVD: return "syn_received";
    case MIB_TCP_STATE_ESTAB: return "established";
    case MIB_TCP_STATE_FIN_WAIT1: return "fin_wait1";
    case MIB_TCP_STATE_FIN_WAIT2: return "fin_wait2";
    case MIB_TCP_STATE_CLOSE_WAIT: return "close_wait";
    case MIB_TCP_STATE_CLOSING: return "closing";
    case MIB_TCP_STATE_LAST_ACK: return "last_ack";
    case MIB_TCP_STATE_TIME_WAIT: return "time_wait";
    case MIB_TCP_STATE_DELETE_TCB: return "delete_tcb";
    default: return "unknown";
    }
}

std::string address_to_string(std::uint32_t address) {
    in_addr value{};
    value.s_addr = address;
    char text[INET_ADDRSTRLEN] = {};
    if (inet_ntop(AF_INET, &value, text, sizeof(text)) == nullptr) {
        return {};
    }
    return text;
}

std::vector<NetworkInfo> collect_connections() {
    std::vector<NetworkInfo> result;
    ULONG size = 0;
    if (GetExtendedTcpTable(nullptr, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) ==
            ERROR_INSUFFICIENT_BUFFER && size != 0) {
        std::vector<std::uint8_t> buffer(size);
        if (GetExtendedTcpTable(buffer.data(), &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) ==
            NO_ERROR) {
            const auto* table = reinterpret_cast<const MIB_TCPTABLE_OWNER_PID*>(buffer.data());
            for (DWORD i = 0; i < table->dwNumEntries; ++i) {
                const MIB_TCPROW_OWNER_PID& row = table->table[i];
                NetworkInfo info;
                info.protocol = "TCP";
                info.local_address = address_to_string(row.dwLocalAddr);
                info.local_port = ntohs(static_cast<std::uint16_t>(row.dwLocalPort));
                info.remote_address = address_to_string(row.dwRemoteAddr);
                info.remote_port = ntohs(static_cast<std::uint16_t>(row.dwRemotePort));
                info.state = tcp_state_name(row.dwState);
                info.pid = row.dwOwningPid;
                result.push_back(std::move(info));
            }
        }
    }
    size = 0;
    if (GetExtendedUdpTable(nullptr, &size, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0) ==
            ERROR_INSUFFICIENT_BUFFER && size != 0) {
        std::vector<std::uint8_t> buffer(size);
        if (GetExtendedUdpTable(buffer.data(), &size, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0) ==
            NO_ERROR) {
            const auto* table = reinterpret_cast<const MIB_UDPTABLE_OWNER_PID*>(buffer.data());
            for (DWORD i = 0; i < table->dwNumEntries; ++i) {
                const MIB_UDPROW_OWNER_PID& row = table->table[i];
                NetworkInfo info;
                info.protocol = "UDP";
                info.local_address = address_to_string(row.dwLocalAddr);
                info.local_port = ntohs(static_cast<std::uint16_t>(row.dwLocalPort));
                info.remote_address = "0.0.0.0";
                info.remote_port = 0;
                info.state = "open";
                info.pid = row.dwOwningPid;
                result.push_back(std::move(info));
            }
        }
    }
    return result;
}

std::string registry_root_name(HKEY root) {
    if (root == HKEY_LOCAL_MACHINE) return "HKLM";
    if (root == HKEY_CURRENT_USER) return "HKCU";
    if (root == HKEY_CLASSES_ROOT) return "HKCR";
    if (root == HKEY_USERS) return "HKU";
    return "HKEY";
}

std::string registry_value_data(HKEY key, const std::wstring& name, DWORD type, DWORD size) {
    if (type == REG_SZ || type == REG_EXPAND_SZ) {
        std::vector<wchar_t> buffer(size / sizeof(wchar_t) + 1);
        DWORD actual = size;
        if (RegQueryValueExW(key, name.c_str(), nullptr, nullptr,
                             reinterpret_cast<LPBYTE>(buffer.data()), &actual) == ERROR_SUCCESS) {
            return narrow_utf8(buffer.data());
        }
        return {};
    }
    if (type == REG_DWORD || type == REG_DWORD_BIG_ENDIAN) {
        DWORD value = 0;
        DWORD actual = sizeof(value);
        if (RegQueryValueExW(key, name.c_str(), nullptr, nullptr,
                             reinterpret_cast<LPBYTE>(&value), &actual) == ERROR_SUCCESS) {
            return std::to_string(type == REG_DWORD ? value : ntohl(value));
        }
        return {};
    }
    if (type == REG_QWORD) {
        ULONGLONG value = 0;
        DWORD actual = sizeof(value);
        if (RegQueryValueExW(key, name.c_str(), nullptr, nullptr,
                             reinterpret_cast<LPBYTE>(&value), &actual) == ERROR_SUCCESS) {
            return std::to_string(value);
        }
        return {};
    }
    std::vector<std::uint8_t> buffer(size);
    DWORD actual = size;
    if (RegQueryValueExW(key, name.c_str(), nullptr, nullptr, buffer.data(), &actual) ==
        ERROR_SUCCESS) {
        return "<binary:" + std::to_string(actual) + ">";
    }
    return {};
}

void collect_registry_key(HKEY root, const std::wstring& subkey, const std::string& display,
                          std::map<std::string, std::string>& out, int depth) {
    HKEY key = nullptr;
    if (RegOpenKeyExW(root, subkey.c_str(), 0, KEY_READ, &key) != ERROR_SUCCESS || key == nullptr) {
        return;
    }
    DWORD index = 0;
    for (;;) {
        wchar_t name[16384] = {};
        DWORD name_length = static_cast<DWORD>(sizeof(name) / sizeof(name[0]));
        DWORD type = 0;
        DWORD size = 0;
        const LONG status = RegEnumValueW(key, index, name, &name_length, nullptr, &type, nullptr,
                                          &size);
        if (status == ERROR_NO_MORE_ITEMS) {
            break;
        }
        if (status == ERROR_SUCCESS || status == ERROR_MORE_DATA) {
            const std::string value_name = narrow_utf8(name);
            const std::string data = registry_value_data(key, name, type, size);
            out[display + "|" + value_name] = data;
        }
        ++index;
    }
    if (depth <= 0) {
        RegCloseKey(key);
        return;
    }
    index = 0;
    for (;;) {
        wchar_t child[16384] = {};
        DWORD child_length = static_cast<DWORD>(sizeof(child) / sizeof(child[0]));
        const LONG status = RegEnumKeyExW(key, index, child, &child_length, nullptr, nullptr,
                                          nullptr, nullptr);
        if (status == ERROR_NO_MORE_ITEMS) {
            break;
        }
        if (status == ERROR_SUCCESS) {
            collect_registry_key(root, subkey + L"\\" + child, display + "\\" + narrow_utf8(child),
                                 out, depth - 1);
        }
        ++index;
    }
    RegCloseKey(key);
}

std::map<std::string, std::string> collect_registry() {
    std::map<std::string, std::string> result;
    const std::pair<HKEY, const wchar_t*> roots[] = {
        {HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion\\Run"},
        {HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce"},
        {HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Run"},
        {HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce"},
        {HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon"},
        {HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services"}};
    for (const auto& [root, path] : roots) {
        const std::string display = registry_root_name(root) + "\\" + narrow_utf8(path);
        collect_registry_key(root, path, display, result, 1);
    }
    return result;
}
#elif defined(__linux__)
std::string hex_address_to_string(const std::string& hex) {
    if (hex.size() != 8) {
        return {};
    }
    const std::uint32_t value = static_cast<std::uint32_t>(std::stoul(hex, nullptr, 16));
    in_addr address{};
    address.s_addr = value;
    char text[INET_ADDRSTRLEN] = {};
    if (inet_ntop(AF_INET, &address, text, sizeof(text)) == nullptr) {
        return {};
    }
    return text;
}

std::vector<NetworkInfo> collect_connections() {
    std::vector<NetworkInfo> result;
    const std::pair<const char*, const char*> files[] = {
        {"/proc/net/tcp", "TCP"}, {"/proc/net/udp", "UDP"}};
    for (const auto& [path, protocol] : files) {
        std::ifstream input(path);
        std::string line;
        std::getline(input, line);
        while (std::getline(input, line)) {
            std::istringstream stream(line);
            std::string slot;
            std::string local;
            std::string remote;
            std::string state;
            stream >> slot >> local >> remote >> state;
            NetworkInfo info;
            info.protocol = protocol;
            const std::size_t local_colon = local.find(':');
            const std::size_t remote_colon = remote.find(':');
            if (local_colon == std::string::npos || remote_colon == std::string::npos) {
                continue;
            }
            info.local_address = hex_address_to_string(local.substr(0, local_colon));
            info.local_port = static_cast<std::uint16_t>(
                std::stoul(local.substr(local_colon + 1), nullptr, 16));
            info.remote_address = hex_address_to_string(remote.substr(0, remote_colon));
            info.remote_port = static_cast<std::uint16_t>(
                std::stoul(remote.substr(remote_colon + 1), nullptr, 16));
            info.state = state == "01" ? "established" : state == "0A" ? "listen" : state;
            result.push_back(std::move(info));
        }
    }
    return result;
}

std::map<std::string, std::string> collect_registry() {
    return {};
}
#endif

std::string connection_key(const NetworkInfo& info) {
    return info.protocol + "|" + info.local_address + ":" + std::to_string(info.local_port) +
           "|" + info.remote_address + ":" + std::to_string(info.remote_port) + "|" +
           std::to_string(info.pid);
}

} // namespace

EndpointSensor::EndpointSensor(EventBus* bus, Logger* logger)
    : EndpointSensor(bus, logger, Options{}) {}

EndpointSensor::EndpointSensor(EventBus* bus, Logger* logger, Options options)
    : bus_(bus), logger_(logger), options_(std::move(options)) {
    if (logger_ == nullptr) {
        logger_ = &Logger::instance();
    }
}

EndpointSensor::~EndpointSensor() {
    stop();
}

bool EndpointSensor::start() {
    std::vector<std::string> paths;
    bool files = false;
    bool monitor_processes = true;
    bool monitor_registry = false;
    bool monitor_network = true;
    {
        std::lock_guard<std::mutex> lifecycle_lock(lifecycle_mutex_);
        if (running_.load(std::memory_order_acquire)) {
            return true;
        }
        seed_state();
        running_.store(true, std::memory_order_release);
        threads_.emplace_back(&EndpointSensor::process_loop, this);
        threads_.emplace_back(&EndpointSensor::network_loop, this);
        threads_.emplace_back(&EndpointSensor::registry_loop, this);
        std::lock_guard<std::mutex> lock(options_mutex_);
        files = options_.monitor_files;
        paths = options_.file_paths;
        monitor_processes = options_.monitor_processes;
        monitor_registry = options_.monitor_registry;
        monitor_network = options_.monitor_network;
    }
    if (files) {
        for (const auto& path : paths) {
            start_file_watch(path);
        }
    }
    if (logger_ != nullptr) {
#if defined(_WIN32)
        logger_->info("endpoint sensor started (ETW fallback: polling)",
                      Logger::make_context({{"processes", monitor_processes ? "true" : "false"},
                                            {"files", files ? "true" : "false"},
                                            {"registry", monitor_registry ? "true" : "false"},
                                            {"network", monitor_network ? "true" : "false"}}));
#else
        logger_->info("endpoint sensor started");
#endif
    }
    return true;
}

void EndpointSensor::stop() {
    std::vector<std::thread> threads;
    std::vector<std::thread> file_threads;
    {
        std::lock_guard<std::mutex> lifecycle_lock(lifecycle_mutex_);
        if (!running_.exchange(false, std::memory_order_acq_rel)) {
            return;
        }
        {
            std::lock_guard<std::mutex> lock(file_handles_mutex_);
            for (const std::uintptr_t handle : file_handles_) {
#ifdef _WIN32
                CancelIoEx(reinterpret_cast<HANDLE>(handle), nullptr);
                CloseHandle(reinterpret_cast<HANDLE>(handle));
#elif defined(__linux__)
                close(static_cast<int>(handle));
#endif
            }
            file_handles_.clear();
        }
        threads.swap(threads_);
        file_threads.swap(file_threads_);
        known_processes_.clear();
        known_connections_.clear();
        known_registry_.clear();
    }
    for (auto& thread : file_threads) {
        if (thread.joinable()) thread.join();
    }
    for (auto& thread : threads) {
        if (thread.joinable()) thread.join();
    }
    if (logger_ != nullptr) {
        logger_->info("endpoint sensor stopped");
    }
}

bool EndpointSensor::running() const noexcept {
    return running_.load(std::memory_order_acquire);
}

void EndpointSensor::monitor_processes(bool enabled) {
    std::lock_guard<std::mutex> lock(options_mutex_);
    options_.monitor_processes = enabled;
}

void EndpointSensor::monitor_files(bool enabled, const std::vector<std::string>& paths) {
    {
        std::lock_guard<std::mutex> lock(options_mutex_);
        options_.monitor_files = enabled;
        options_.file_paths = paths;
    }
    if (running_.load(std::memory_order_acquire) && enabled) {
        for (const auto& path : paths) {
            start_file_watch(path);
        }
    }
}

void EndpointSensor::monitor_registry(bool enabled) {
    std::lock_guard<std::mutex> lock(options_mutex_);
    options_.monitor_registry = enabled;
}

void EndpointSensor::monitor_network(bool enabled) {
    std::lock_guard<std::mutex> lock(options_mutex_);
    options_.monitor_network = enabled;
}

void EndpointSensor::start_file_watch(const std::string& path) {
    if (!running_.load(std::memory_order_acquire)) {
        return;
    }
    {
        std::lock_guard<std::mutex> lock(file_handles_mutex_);
        if (std::find(file_watch_paths_.begin(), file_watch_paths_.end(), path) !=
            file_watch_paths_.end()) {
            return;
        }
        file_watch_paths_.push_back(path);
    }
    std::lock_guard<std::mutex> lock(lifecycle_mutex_);
    if (!running_.load(std::memory_order_acquire)) {
        return;
    }
    file_threads_.emplace_back(&EndpointSensor::file_loop, this, path);
}

void EndpointSensor::seed_state() {
    known_processes_.clear();
    for (auto& process : list_processes()) {
        known_processes_[process.pid] = std::move(process);
    }
    known_connections_.clear();
    for (const auto& connection : collect_connections()) {
        known_connections_.insert(connection_key(connection));
    }
    known_registry_ = collect_registry();
}

bool EndpointSensor::scan_processes() {
    const auto current = list_processes();
    std::unordered_map<std::uint32_t, ProcessInfo> current_map;
    current_map.reserve(current.size());
    for (const auto& process : current) {
        current_map[process.pid] = process;
    }
    std::vector<EndpointEvent> events;
    {
        std::lock_guard<std::mutex> lock(state_mutex_);
        bool hash = false;
        bool signature = false;
        std::size_t max_hash = 0;
        {
            std::lock_guard<std::mutex> options_lock(options_mutex_);
            hash = options_.hash_files;
            signature = options_.verify_signatures;
            max_hash = options_.max_hash_size;
        }
        for (auto& [pid, process] : current_map) {
            if (known_processes_.count(pid) != 0) {
                continue;
            }
            if (hash && !process.path.empty()) {
                process.sha256 = hash_file(process.path, max_hash);
                if (process.sha256.empty() && logger_ != nullptr) {
                    logger_->warn("process file hash unavailable",
                                  Logger::make_context({{"pid", std::to_string(pid)},
                                                        {"path", process.path}}));
                }
            }
            if (signature && !process.path.empty()) {
                process.signed_binary = verify_signature(process.path);
            }
            EndpointEvent event;
            event.type = EndpointEventType::ProcessStart;
            event.timestamp = std::chrono::system_clock::now();
            event.process = process;
            events.push_back(std::move(event));
        }
        for (const auto& [pid, process] : known_processes_) {
            if (current_map.count(pid) == 0) {
                EndpointEvent event;
                event.type = EndpointEventType::ProcessStop;
                event.timestamp = std::chrono::system_clock::now();
                event.process = process;
                events.push_back(std::move(event));
            }
        }
        known_processes_ = std::move(current_map);
    }
    for (auto& event : events) {
        publish(std::move(event));
    }
    return true;
}

std::string EndpointSensor::resolve_process_name(std::uint32_t pid) const {
    if (pid == 0) {
        return {};
    }
    for (const auto& process : list_processes()) {
        if (process.pid == pid) {
            return process.name;
        }
    }
    return {};
}

bool EndpointSensor::scan_network() {
    std::vector<EndpointEvent> events;
    const auto connections = collect_connections();
    std::unordered_map<std::uint32_t, std::string> names;
    {
        std::lock_guard<std::mutex> lock(state_mutex_);
        for (const auto& connection : connections) {
            const std::string key = connection_key(connection);
            if (known_connections_.count(key) != 0) {
                continue;
            }
            known_connections_.insert(key);
            EndpointEvent event;
            event.type = EndpointEventType::NetworkConnection;
            event.timestamp = std::chrono::system_clock::now();
            event.network = connection;
            if (names.count(connection.pid) == 0) {
                names[connection.pid] = resolve_process_name(connection.pid);
            }
            event.network.process_name = names[connection.pid];
            events.push_back(std::move(event));
        }
    }
    for (auto& event : events) {
        publish(std::move(event));
    }
    return true;
}

bool EndpointSensor::scan_registry() {
    std::map<std::string, std::string> current = collect_registry();
    std::vector<EndpointEvent> events;
    {
        std::lock_guard<std::mutex> lock(state_mutex_);
        for (const auto& [entry, data] : current) {
            const auto known = known_registry_.find(entry);
            EndpointEvent event;
            event.timestamp = std::chrono::system_clock::now();
            if (known == known_registry_.end()) {
                event.type = EndpointEventType::RegistryCreate;
            } else if (known->second != data) {
                event.type = EndpointEventType::RegistrySet;
            } else {
                continue;
            }
            const std::size_t separator = entry.rfind('|');
            event.registry.key = separator == std::string::npos ? entry : entry.substr(0, separator);
            event.registry.value_name = separator == std::string::npos ? "" : entry.substr(separator + 1);
            event.registry.operation = to_string(event.type);
            event.registry.data = data;
            events.push_back(std::move(event));
        }
        for (const auto& [entry, data] : known_registry_) {
            if (current.count(entry) != 0) {
                continue;
            }
            (void)data;
            EndpointEvent event;
            event.type = EndpointEventType::RegistryDelete;
            event.timestamp = std::chrono::system_clock::now();
            const std::size_t separator = entry.rfind('|');
            event.registry.key = separator == std::string::npos ? entry : entry.substr(0, separator);
            event.registry.value_name = separator == std::string::npos ? "" : entry.substr(separator + 1);
            event.registry.operation = to_string(event.type);
            events.push_back(std::move(event));
        }
        known_registry_ = std::move(current);
    }
    for (auto& event : events) {
        publish(std::move(event));
    }
    return true;
}

void EndpointSensor::process_loop() {
    while (running_.load(std::memory_order_acquire)) {
        bool enabled = false;
        std::chrono::milliseconds interval{500};
        {
            std::lock_guard<std::mutex> lock(options_mutex_);
            enabled = options_.monitor_processes;
            interval = options_.process_interval;
        }
        if (enabled) {
            scan_processes();
        }
        interruptible_sleep(running_, interval);
    }
}

void EndpointSensor::network_loop() {
    while (running_.load(std::memory_order_acquire)) {
        bool enabled = false;
        std::chrono::milliseconds interval{5000};
        {
            std::lock_guard<std::mutex> lock(options_mutex_);
            enabled = options_.monitor_network;
            interval = options_.network_interval;
        }
        if (enabled) {
            scan_network();
        }
        interruptible_sleep(running_, interval);
    }
}

void EndpointSensor::registry_loop() {
    while (running_.load(std::memory_order_acquire)) {
        bool enabled = false;
        std::chrono::milliseconds interval{5000};
        {
            std::lock_guard<std::mutex> lock(options_mutex_);
            enabled = options_.monitor_registry;
            interval = options_.registry_interval;
        }
        if (enabled) {
            scan_registry();
        }
        interruptible_sleep(running_, interval);
    }
}

void EndpointSensor::publish(EndpointEvent event) {
    std::string topic = "endpoint.unknown";
    switch (event.type) {
    case EndpointEventType::ProcessStart:
    case EndpointEventType::ProcessStop:
        topic = "endpoint.process";
        break;
    case EndpointEventType::FileCreate:
    case EndpointEventType::FileModify:
    case EndpointEventType::FileDelete:
    case EndpointEventType::FileRename:
        topic = "endpoint.file";
        break;
    case EndpointEventType::RegistryCreate:
    case EndpointEventType::RegistrySet:
    case EndpointEventType::RegistryDelete:
        topic = "endpoint.registry";
        break;
    case EndpointEventType::NetworkConnection:
        topic = "endpoint.network";
        break;
    default:
        break;
    }
    {
        std::lock_guard<std::mutex> lock(stats_mutex_);
        switch (event.type) {
        case EndpointEventType::ProcessStart:
        case EndpointEventType::ProcessStop:
            stats_.process_events += 1;
            break;
        case EndpointEventType::FileCreate:
        case EndpointEventType::FileModify:
        case EndpointEventType::FileDelete:
        case EndpointEventType::FileRename:
            stats_.file_events += 1;
            break;
        case EndpointEventType::RegistryCreate:
        case EndpointEventType::RegistrySet:
        case EndpointEventType::RegistryDelete:
            stats_.registry_events += 1;
            break;
        case EndpointEventType::NetworkConnection:
            stats_.network_events += 1;
            break;
        default:
            break;
        }
    }
    bool debug = false;
    {
        std::lock_guard<std::mutex> lock(options_mutex_);
        debug = options_.debug_logging;
    }
    if (logger_ != nullptr && debug) {
        logger_->debug("endpoint event", Logger::make_context({{"summary", event.summary()}}));
    }
    if (bus_ == nullptr) {
        return;
    }
    auto bus_event = EventBus::make_event(topic, "endpoint_sensor", 0, std::move(event));
    if (bus_->running()) {
        bus_->publish_async(std::move(bus_event));
    } else {
        bus_->publish(bus_event);
    }
}

EndpointSensor::Stats EndpointSensor::stats() const {
    std::lock_guard<std::mutex> lock(stats_mutex_);
    return stats_;
}

void EndpointSensor::reset_stats() {
    std::lock_guard<std::mutex> lock(stats_mutex_);
    stats_ = Stats{};
}

void EndpointSensor::file_loop(std::string path) {
#ifdef _WIN32
    const std::wstring wide_path = widen_utf8(path);
    const HANDLE handle = CreateFileW(
        wide_path.c_str(), FILE_LIST_DIRECTORY,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
        if (logger_ != nullptr) {
            logger_->error("file monitor cannot open path",
                           Logger::make_context({{"path", path},
                                                 {"error", std::to_string(GetLastError())}}));
        }
        std::lock_guard<std::mutex> lock(stats_mutex_);
        stats_.errors += 1;
        return;
    }
    {
        std::lock_guard<std::mutex> lock(file_handles_mutex_);
        file_handles_.push_back(reinterpret_cast<std::uintptr_t>(handle));
    }
    std::vector<std::uint8_t> buffer(64 * 1024);
    while (running_.load(std::memory_order_acquire)) {
        DWORD returned = 0;
        const BOOL ok = ReadDirectoryChangesW(
            handle, buffer.data(), static_cast<DWORD>(buffer.size()), TRUE,
            FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_DIR_NAME |
                FILE_NOTIFY_CHANGE_SIZE | FILE_NOTIFY_CHANGE_LAST_WRITE,
            &returned, nullptr, nullptr);
        if (!ok) {
            if (running_.load(std::memory_order_acquire) && logger_ != nullptr) {
                logger_->error("file monitor read failed",
                               Logger::make_context({{"path", path},
                                                     {"error", std::to_string(GetLastError())}}));
            }
            break;
        }
        if (returned == 0) {
            continue;
        }
        std::string pending_old;
        std::size_t offset = 0;
        for (;;) {
            const auto* entry = reinterpret_cast<const FILE_NOTIFY_INFORMATION*>(buffer.data() + offset);
            const std::wstring wide_name(entry->FileName, entry->FileNameLength / sizeof(wchar_t));
            const std::string name = narrow_utf8(wide_name.c_str());
            const std::string full = path + (path.back() == '\\' || path.back() == '/' ? "" : "\\") + name;
            EndpointEvent event;
            event.timestamp = std::chrono::system_clock::now();
            event.file.path = full;
            event.file.pid = 0;
            if (entry->Action == FILE_ACTION_ADDED) {
                event.type = EndpointEventType::FileCreate;
                event.file.operation = "create";
            } else if (entry->Action == FILE_ACTION_REMOVED) {
                event.type = EndpointEventType::FileDelete;
                event.file.operation = "delete";
            } else if (entry->Action == FILE_ACTION_MODIFIED) {
                event.type = EndpointEventType::FileModify;
                event.file.operation = "modify";
            } else if (entry->Action == FILE_ACTION_RENAMED_OLD_NAME) {
                pending_old = full;
            } else if (entry->Action == FILE_ACTION_RENAMED_NEW_NAME) {
                event.type = EndpointEventType::FileRename;
                event.file.old_path = pending_old;
                event.file.operation = "rename";
                pending_old.clear();
            } else {
                event.type = EndpointEventType::Unknown;
            }
            if (event.type == EndpointEventType::FileCreate ||
                event.type == EndpointEventType::FileModify) {
                bool hash = false;
                std::size_t max_hash = 0;
                {
                    std::lock_guard<std::mutex> lock(options_mutex_);
                    hash = options_.hash_files;
                    max_hash = options_.max_hash_size;
                }
                if (hash) {
                    fill_file_hash(event.file, max_hash);
                    if (event.file.sha256.empty() && logger_ != nullptr) {
                        logger_->warn("file hash unavailable (file locked or missing)",
                                      Logger::make_context({{"path", full}}));
                    }
                }
            }
            if (event.type != EndpointEventType::Unknown) {
                publish(std::move(event));
            }
            if (entry->NextEntryOffset == 0) {
                break;
            }
            offset += entry->NextEntryOffset;
        }
        if (!pending_old.empty()) {
            EndpointEvent event;
            event.type = EndpointEventType::FileRename;
            event.timestamp = std::chrono::system_clock::now();
            event.file.path = pending_old;
            event.file.old_path = pending_old;
            event.file.operation = "rename";
            publish(std::move(event));
        }
    }
    {
        std::lock_guard<std::mutex> lock(file_handles_mutex_);
        const auto match = std::find(file_handles_.begin(), file_handles_.end(),
                                     reinterpret_cast<std::uintptr_t>(handle));
        if (match != file_handles_.end()) {
            file_handles_.erase(match);
        }
    }
    CloseHandle(handle);
#elif defined(__linux__)
    const int descriptor = inotify_init1(IN_CLOEXEC);
    if (descriptor < 0) {
        if (logger_ != nullptr) {
            logger_->error("file monitor cannot initialize inotify",
                           Logger::make_context({{"path", path}}));
        }
        return;
    }
    const int watch = inotify_add_watch(descriptor, path.c_str(),
                                        IN_CREATE | IN_MODIFY | IN_DELETE | IN_MOVED_FROM |
                                            IN_MOVED_TO | IN_ATTRIB);
    if (watch < 0) {
        close(descriptor);
        return;
    }
    {
        std::lock_guard<std::mutex> lock(file_handles_mutex_);
        file_handles_.push_back(static_cast<std::uintptr_t>(descriptor));
    }
    std::array<char, 16384> buffer{};
    while (running_.load(std::memory_order_acquire)) {
        const ssize_t length = read(descriptor, buffer.data(), buffer.size());
        if (length <= 0) {
            if (!running_.load(std::memory_order_acquire)) {
                break;
            }
            continue;
        }
        std::size_t offset = 0;
        while (offset < static_cast<std::size_t>(length)) {
            const auto* event = reinterpret_cast<const inotify_event*>(buffer.data() + offset);
            offset += sizeof(inotify_event) + event->len;
            if ((event->mask & IN_ISDIR) != 0 || event->len == 0) {
                continue;
            }
            EndpointEvent item;
            item.timestamp = std::chrono::system_clock::now();
            item.file.path = path + "/" + event->name;
            item.file.operation = (event->mask & IN_CREATE) ? "create"
                                  : (event->mask & IN_DELETE) ? "delete"
                                  : (event->mask & (IN_MOVED_FROM | IN_MOVED_TO)) ? "rename"
                                                                                    : "modify";
            item.type = (event->mask & IN_CREATE) ? EndpointEventType::FileCreate
                        : (event->mask & IN_DELETE) ? EndpointEventType::FileDelete
                        : (event->mask & (IN_MOVED_FROM | IN_MOVED_TO)) ? EndpointEventType::FileRename
                                                                          : EndpointEventType::FileModify;
            publish(std::move(item));
        }
    }
    {
        std::lock_guard<std::mutex> lock(file_handles_mutex_);
        const auto match = std::find(file_handles_.begin(), file_handles_.end(),
                                     static_cast<std::uintptr_t>(descriptor));
        if (match != file_handles_.end()) {
            file_handles_.erase(match);
        }
    }
    close(descriptor);
#else
    (void)path;
    if (logger_ != nullptr) {
        logger_->error("file monitoring is not supported on this platform");
    }
#endif
}

} // namespace jarvis::sensors
