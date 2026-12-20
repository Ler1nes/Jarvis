#include "crypto.h"

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <mutex>
#include <vector>

#ifdef _WIN32
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef NTDDI_VERSION
#define NTDDI_VERSION 0x0A00000C
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <bcrypt.h>
#pragma comment(lib, "bcrypt.lib")
#endif

namespace jarvis::core {
namespace {

constexpr std::size_t kAesGcmNonceSize = 12;
constexpr std::size_t kAesGcmTagSize = 16;
constexpr std::size_t kAesKeySize = 32;

#ifdef _WIN32

void check_status(NTSTATUS status, const char* what) {
    if (!BCRYPT_SUCCESS(status)) {
        throw CryptoError(std::string(what) + " failed (NTSTATUS 0x" +
                          ([&] {
                              char buffer[16];
                              std::snprintf(buffer, sizeof(buffer), "%08lX",
                                            static_cast<unsigned long>(status));
                              return std::string(buffer);
                          }()) + ")");
    }
}

struct AlgHandle {
    BCRYPT_ALG_HANDLE handle = nullptr;
    ~AlgHandle() {
        if (handle != nullptr) {
            BCryptCloseAlgorithmProvider(handle, 0);
        }
    }
    AlgHandle() = default;
    AlgHandle(const AlgHandle&) = delete;
    AlgHandle& operator=(const AlgHandle&) = delete;
};

struct KeyHandle {
    BCRYPT_KEY_HANDLE handle = nullptr;
    ~KeyHandle() {
        if (handle != nullptr) {
            BCryptDestroyKey(handle);
        }
    }
    KeyHandle() = default;
    KeyHandle(const KeyHandle&) = delete;
    KeyHandle& operator=(const KeyHandle&) = delete;
    KeyHandle(KeyHandle&& other) noexcept : handle(other.handle) { other.handle = nullptr; }
    KeyHandle& operator=(KeyHandle&& other) noexcept {
        if (this != &other) {
            if (handle != nullptr) {
                BCryptDestroyKey(handle);
            }
            handle = other.handle;
            other.handle = nullptr;
        }
        return *this;
    }
};

struct SecretHandle {
    BCRYPT_SECRET_HANDLE handle = nullptr;
    ~SecretHandle() {
        if (handle != nullptr) {
            BCryptDestroySecret(handle);
        }
    }
    SecretHandle() = default;
    SecretHandle(const SecretHandle&) = delete;
    SecretHandle& operator=(const SecretHandle&) = delete;
};

void open_algorithm(AlgHandle& alg, LPCWSTR id) {
    check_status(BCryptOpenAlgorithmProvider(&alg.handle, id, nullptr, 0), "BCryptOpenAlgorithmProvider");
}

std::uint8_t* mutable_data(Crypto::Bytes& bytes) {
    return bytes.empty() ? nullptr : bytes.data();
}

PUCHAR input_ptr(const Crypto::Bytes& bytes) {
    static std::uint8_t empty = 0;
    return const_cast<PUCHAR>(bytes.empty() ? &empty : bytes.data());
}

struct SecureBuffer {
    Crypto::Bytes bytes;
    ~SecureBuffer() {
        if (!bytes.empty()) {
            SecureZeroMemory(bytes.data(), bytes.size());
        }
    }
};

Crypto::Bytes hash_with(LPCWSTR alg_id, const Crypto::Bytes& data) {
    AlgHandle alg;
    open_algorithm(alg, alg_id);
    DWORD hash_length = 0;
    DWORD result = 0;
    check_status(BCryptGetProperty(alg.handle, BCRYPT_HASH_LENGTH,
                                   reinterpret_cast<PUCHAR>(&hash_length), sizeof(hash_length),
                                   &result, 0),
                 "BCryptGetProperty");
    Crypto::Bytes output(hash_length);
    check_status(BCryptHash(alg.handle, nullptr, 0, input_ptr(data),
                            static_cast<ULONG>(data.size()), output.data(), hash_length),
                 "BCryptHash");
    return output;
}

Crypto::Bytes aead_encrypt(LPCWSTR alg_id, const Crypto::Bytes& data, const Crypto::Bytes& key,
                           const Crypto::Bytes& aad) {
    if (key.size() != kAesKeySize) {
        throw CryptoError("invalid key size: 32 bytes required");
    }
    AlgHandle alg;
    open_algorithm(alg, alg_id);
    if (std::wcscmp(alg_id, BCRYPT_AES_ALGORITHM) == 0) {
        check_status(BCryptSetProperty(alg.handle, BCRYPT_CHAINING_MODE,
                                       reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_GCM)),
                                       sizeof(BCRYPT_CHAIN_MODE_GCM), 0),
                     "BCryptSetProperty(chaining mode)");
    }
    KeyHandle key_handle;
    check_status(BCryptGenerateSymmetricKey(alg.handle, &key_handle.handle, nullptr, 0,
                                            const_cast<PUCHAR>(key.data()),
                                            static_cast<ULONG>(key.size()), 0),
                 "BCryptGenerateSymmetricKey");
    Crypto::Bytes nonce(kAesGcmNonceSize);
    check_status(BCryptGenRandom(nullptr, nonce.data(), static_cast<ULONG>(nonce.size()),
                                 BCRYPT_USE_SYSTEM_PREFERRED_RNG),
                 "BCryptGenRandom");
    Crypto::Bytes tag(kAesGcmTagSize);

    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
    BCRYPT_INIT_AUTH_MODE_INFO(info);
    info.pbNonce = nonce.data();
    info.cbNonce = static_cast<ULONG>(nonce.size());
    info.pbAuthData = aad.empty() ? nullptr : const_cast<PUCHAR>(aad.data());
    info.cbAuthData = static_cast<ULONG>(aad.size());
    info.pbTag = tag.data();
    info.cbTag = static_cast<ULONG>(tag.size());

    ULONG cipher_length = 0;
    check_status(BCryptEncrypt(key_handle.handle, input_ptr(data), static_cast<ULONG>(data.size()),
                               &info, nullptr, 0, nullptr, 0, &cipher_length, 0),
                 "BCryptEncrypt(size)");
    Crypto::Bytes cipher(cipher_length);
    ULONG written = 0;
    check_status(BCryptEncrypt(key_handle.handle, input_ptr(data), static_cast<ULONG>(data.size()),
                               &info, nullptr, 0, cipher.empty() ? nullptr : cipher.data(),
                               cipher_length, &written, 0),
                 "BCryptEncrypt");
    cipher.resize(written);

    Crypto::Bytes output;
    output.reserve(nonce.size() + cipher.size() + tag.size());
    output.insert(output.end(), nonce.begin(), nonce.end());
    output.insert(output.end(), cipher.begin(), cipher.end());
    output.insert(output.end(), tag.begin(), tag.end());
    return output;
}

Crypto::Bytes aead_decrypt(LPCWSTR alg_id, const Crypto::Bytes& encrypted,
                           const Crypto::Bytes& key, const Crypto::Bytes& aad) {
    if (key.size() != kAesKeySize) {
        throw CryptoError("invalid key size: 32 bytes required");
    }
    if (encrypted.size() < kAesGcmNonceSize + kAesGcmTagSize) {
        throw CryptoError("encrypted data is too short or corrupted");
    }
    const std::size_t cipher_length = encrypted.size() - kAesGcmNonceSize - kAesGcmTagSize;
    AlgHandle alg;
    open_algorithm(alg, alg_id);
    if (std::wcscmp(alg_id, BCRYPT_AES_ALGORITHM) == 0) {
        check_status(BCryptSetProperty(alg.handle, BCRYPT_CHAINING_MODE,
                                       reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_GCM)),
                                       sizeof(BCRYPT_CHAIN_MODE_GCM), 0),
                     "BCryptSetProperty(chaining mode)");
    }
    KeyHandle key_handle;
    check_status(BCryptGenerateSymmetricKey(alg.handle, &key_handle.handle, nullptr, 0,
                                            const_cast<PUCHAR>(key.data()),
                                            static_cast<ULONG>(key.size()), 0),
                 "BCryptGenerateSymmetricKey");

    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
    BCRYPT_INIT_AUTH_MODE_INFO(info);
    info.pbNonce = const_cast<PUCHAR>(encrypted.data());
    info.cbNonce = static_cast<ULONG>(kAesGcmNonceSize);
    info.pbAuthData = aad.empty() ? nullptr : const_cast<PUCHAR>(aad.data());
    info.cbAuthData = static_cast<ULONG>(aad.size());
    info.pbTag = const_cast<PUCHAR>(encrypted.data() + kAesGcmNonceSize + cipher_length);
    info.cbTag = static_cast<ULONG>(kAesGcmTagSize);

    Crypto::Bytes plain(cipher_length);
    ULONG written = 0;
    NTSTATUS status = BCryptDecrypt(key_handle.handle,
                                    const_cast<PUCHAR>(encrypted.data() + kAesGcmNonceSize),
                                    static_cast<ULONG>(cipher_length), &info, nullptr, 0,
                                    plain.empty() ? nullptr : plain.data(),
                                    static_cast<ULONG>(plain.size()), &written, 0);
    if (!BCRYPT_SUCCESS(status)) {
        throw CryptoError("authentication failed: data is corrupted or was tampered with");
    }
    plain.resize(written);
    return plain;
}

#else

[[noreturn]] void unsupported() {
    throw CryptoError("cryptographic backend is not available on this platform");
}

#endif

Crypto::Bytes to_bytes(std::string_view text) {
    return Crypto::Bytes(text.begin(), text.end());
}

std::string to_string_view(const Crypto::Bytes& bytes) {
    return std::string(bytes.begin(), bytes.end());
}

} // namespace

Crypto::Bytes Crypto::generate_random_bytes(std::size_t length) {
    if (length == 0) {
        return {};
    }
#ifdef _WIN32
    Bytes output(length);
    check_status(BCryptGenRandom(nullptr, output.data(), static_cast<ULONG>(output.size()),
                                 BCRYPT_USE_SYSTEM_PREFERRED_RNG),
                 "BCryptGenRandom");
    return output;
#else
    unsupported();
#endif
}

Crypto::Bytes Crypto::generate_random_key(std::size_t length) {
    return generate_random_bytes(length);
}

std::string Crypto::generate_random_uuid() {
    Bytes bytes = generate_random_bytes(16);
    bytes[6] = static_cast<std::uint8_t>((bytes[6] & 0x0F) | 0x40);
    bytes[8] = static_cast<std::uint8_t>((bytes[8] & 0x3F) | 0x80);
    const std::string hex = to_hex(bytes);
    return hex.substr(0, 8) + "-" + hex.substr(8, 4) + "-" + hex.substr(12, 4) + "-" +
           hex.substr(16, 4) + "-" + hex.substr(20, 12);
}

Crypto::Bytes Crypto::hash_sha256(const Bytes& data) {
#ifdef _WIN32
    return hash_with(BCRYPT_SHA256_ALGORITHM, data);
#else
    (void)data;
    unsupported();
#endif
}

Crypto::Bytes Crypto::hash_sha256(std::string_view data) {
    return hash_sha256(to_bytes(data));
}

Crypto::Bytes Crypto::hash_sha512(const Bytes& data) {
#ifdef _WIN32
    return hash_with(BCRYPT_SHA512_ALGORITHM, data);
#else
    (void)data;
    unsupported();
#endif
}

Crypto::Bytes Crypto::hash_sha512(std::string_view data) {
    return hash_sha512(to_bytes(data));
}

namespace {

inline std::uint64_t rotl64(std::uint64_t value, unsigned shift) {
    if (shift == 0) {
        return value;
    }
    return (value << shift) | (value >> (64 - shift));
}

void keccak_f1600(std::uint64_t state[25]) {
    static const std::uint64_t round_constants[24] = {
        0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
        0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
        0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
        0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
        0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
        0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL};
    static const std::uint64_t rho[25] = {
        0, 1, 62, 28, 27,
        36, 44, 6, 55, 20,
        3, 10, 43, 25, 39,
        41, 45, 15, 21, 8,
        18, 2, 61, 56, 14};
    for (int round = 0; round < 24; ++round) {
        std::uint64_t c[5];
        for (int x = 0; x < 5; ++x) {
            c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        std::uint64_t d[5];
        for (int x = 0; x < 5; ++x) {
            d[x] = c[(x + 4) % 5] ^ rotl64(c[(x + 1) % 5], 1);
        }
        for (int y = 0; y < 5; ++y) {
            for (int x = 0; x < 5; ++x) {
                state[x + 5 * y] ^= d[x];
            }
        }
        std::uint64_t b[25];
        for (int y = 0; y < 5; ++y) {
            for (int x = 0; x < 5; ++x) {
                b[y + 5 * ((2 * x + 3 * y) % 5)] = rotl64(state[x + 5 * y], static_cast<unsigned>(rho[x + 5 * y]));
            }
        }
        for (int y = 0; y < 5; ++y) {
            for (int x = 0; x < 5; ++x) {
                state[x + 5 * y] = b[x + 5 * y] ^ ((~b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y]);
            }
        }
        state[0] ^= round_constants[round];
    }
}

inline std::uint64_t load64le(const std::uint8_t* data) {
    std::uint64_t value = 0;
    for (int i = 0; i < 8; ++i) {
        value |= static_cast<std::uint64_t>(data[i]) << (8 * i);
    }
    return value;
}

inline void store64le(std::uint8_t* data, std::uint64_t value) {
    for (int i = 0; i < 8; ++i) {
        data[i] = static_cast<std::uint8_t>((value >> (8 * i)) & 0xFF);
    }
}

Crypto::Bytes sha3_256_software(const Crypto::Bytes& data) {
    constexpr std::size_t kRate = 136;
    std::uint64_t state[25] = {};
    std::uint8_t block[kRate];
    std::size_t offset = 0;
    while (offset < data.size()) {
        const std::size_t take = (std::min)(kRate, data.size() - offset);
        for (std::size_t i = 0; i < take; ++i) {
            block[i] = data[offset + i];
        }
        if (take < kRate) {
            block[take] = 0x06;
            for (std::size_t i = take + 1; i < kRate; ++i) {
                block[i] = 0;
            }
            block[kRate - 1] |= 0x80;
            for (std::size_t i = 0; i < kRate / 8; ++i) {
                state[i] ^= load64le(block + 8 * i);
            }
            keccak_f1600(state);
            offset = data.size();
            break;
        }
        for (std::size_t i = 0; i < kRate / 8; ++i) {
            state[i] ^= load64le(block + 8 * i);
        }
        keccak_f1600(state);
        offset += take;
        if (offset == data.size()) {
            block[0] = 0x06;
            for (std::size_t i = 1; i < kRate; ++i) {
                block[i] = 0;
            }
            block[kRate - 1] |= 0x80;
            for (std::size_t i = 0; i < kRate / 8; ++i) {
                state[i] ^= load64le(block + 8 * i);
            }
            keccak_f1600(state);
        }
    }
    if (data.empty()) {
        for (std::size_t i = 0; i < kRate; ++i) {
            block[i] = 0;
        }
        block[0] = 0x06;
        block[kRate - 1] |= 0x80;
        for (std::size_t i = 0; i < kRate / 8; ++i) {
            state[i] ^= load64le(block + 8 * i);
        }
        keccak_f1600(state);
    }
    Crypto::Bytes output(32);
    for (int i = 0; i < 4; ++i) {
        store64le(output.data() + 8 * i, state[i]);
    }
    return output;
}

} // namespace

Crypto::Bytes Crypto::hash_sha3(const Bytes& data) {
    return sha3_256_software(data);
}

Crypto::Bytes Crypto::hash_sha3(std::string_view data) {
    return hash_sha3(to_bytes(data));
}

Crypto::Bytes Crypto::hmac_sha256(const Bytes& data, const Bytes& key) {
#ifdef _WIN32
    AlgHandle alg;
    check_status(BCryptOpenAlgorithmProvider(&alg.handle, BCRYPT_SHA256_ALGORITHM, nullptr,
                                             BCRYPT_ALG_HANDLE_HMAC_FLAG),
                 "BCryptOpenAlgorithmProvider(HMAC)");
    Bytes output(32);
    check_status(BCryptHash(alg.handle, const_cast<PUCHAR>(key.data()),
                            static_cast<ULONG>(key.size()), input_ptr(data),
                            static_cast<ULONG>(data.size()), output.data(),
                            static_cast<ULONG>(output.size())),
                 "BCryptHash(HMAC)");
    return output;
#else
    (void)data;
    (void)key;
    unsupported();
#endif
}

Crypto::Bytes Crypto::hmac_sha256(std::string_view data, const Bytes& key) {
    return hmac_sha256(to_bytes(data), key);
}

Crypto::Bytes Crypto::hmac_sha256(std::string_view data, std::string_view key) {
    return hmac_sha256(to_bytes(data), to_bytes(key));
}

Crypto::Bytes Crypto::encrypt_aes_gcm(const Bytes& data, const Bytes& key, const Bytes& aad) {
#ifdef _WIN32
    return aead_encrypt(BCRYPT_AES_ALGORITHM, data, key, aad);
#else
    (void)data;
    (void)key;
    (void)aad;
    unsupported();
#endif
}

Crypto::Bytes Crypto::decrypt_aes_gcm(const Bytes& encrypted_data, const Bytes& key, const Bytes& aad) {
#ifdef _WIN32
    return aead_decrypt(BCRYPT_AES_ALGORITHM, encrypted_data, key, aad);
#else
    (void)encrypted_data;
    (void)key;
    (void)aad;
    unsupported();
#endif
}

std::string Crypto::encrypt_aes_gcm(std::string_view data, std::string_view key) {
    if (key.size() != kAesKeySize) {
        throw CryptoError("invalid key size: 32 bytes required");
    }
    return to_string_view(encrypt_aes_gcm(to_bytes(data), to_bytes(key)));
}

std::string Crypto::decrypt_aes_gcm(std::string_view encrypted_data, std::string_view key) {
    if (key.size() != kAesKeySize) {
        throw CryptoError("invalid key size: 32 bytes required");
    }
    return to_string_view(decrypt_aes_gcm(to_bytes(encrypted_data), to_bytes(key)));
}

namespace {

inline std::uint32_t rotl32(std::uint32_t value, int bits) {
    return (value << bits) | (value >> (32 - bits));
}

inline std::uint32_t load32le(const std::uint8_t* data) {
    return static_cast<std::uint32_t>(data[0]) |
           (static_cast<std::uint32_t>(data[1]) << 8) |
           (static_cast<std::uint32_t>(data[2]) << 16) |
           (static_cast<std::uint32_t>(data[3]) << 24);
}

inline void store32le(std::uint8_t* data, std::uint32_t value) {
    data[0] = static_cast<std::uint8_t>(value & 0xFF);
    data[1] = static_cast<std::uint8_t>((value >> 8) & 0xFF);
    data[2] = static_cast<std::uint8_t>((value >> 16) & 0xFF);
    data[3] = static_cast<std::uint8_t>((value >> 24) & 0xFF);
}

void chacha20_quarter_round(std::uint32_t& a, std::uint32_t& b, std::uint32_t& c, std::uint32_t& d) {
    a += b; d ^= a; d = rotl32(d, 16);
    c += d; b ^= c; b = rotl32(b, 12);
    a += b; d ^= a; d = rotl32(d, 8);
    c += d; b ^= c; b = rotl32(b, 7);
}

void chacha20_block(const std::uint8_t key[32], std::uint32_t counter,
                    const std::uint8_t nonce[12], std::uint8_t out[64]) {
    std::uint32_t state[16];
    state[0] = 0x61707865;
    state[1] = 0x3320646e;
    state[2] = 0x79622d32;
    state[3] = 0x6b206574;
    for (int i = 0; i < 8; ++i) {
        state[4 + i] = load32le(key + 4 * i);
    }
    state[12] = counter;
    state[13] = load32le(nonce);
    state[14] = load32le(nonce + 4);
    state[15] = load32le(nonce + 8);
    std::uint32_t working[16];
    std::memcpy(working, state, sizeof(state));
    for (int round = 0; round < 10; ++round) {
        chacha20_quarter_round(working[0], working[4], working[8], working[12]);
        chacha20_quarter_round(working[1], working[5], working[9], working[13]);
        chacha20_quarter_round(working[2], working[6], working[10], working[14]);
        chacha20_quarter_round(working[3], working[7], working[11], working[15]);
        chacha20_quarter_round(working[0], working[5], working[10], working[15]);
        chacha20_quarter_round(working[1], working[6], working[11], working[12]);
        chacha20_quarter_round(working[2], working[7], working[8], working[13]);
        chacha20_quarter_round(working[3], working[4], working[9], working[14]);
    }
    for (int i = 0; i < 16; ++i) {
        store32le(out + 4 * i, working[i] + state[i]);
    }
}

void chacha20_xor(const std::uint8_t key[32], const std::uint8_t nonce[12],
                  const Crypto::Bytes& input, Crypto::Bytes& output) {
    output.assign(input.size(), 0);
    std::uint8_t stream[64];
    std::uint32_t counter = 1;
    for (std::size_t offset = 0; offset < input.size(); offset += 64) {
        chacha20_block(key, counter++, nonce, stream);
        const std::size_t chunk = (std::min)(std::size_t{64}, input.size() - offset);
        for (std::size_t i = 0; i < chunk; ++i) {
            output[offset + i] = static_cast<std::uint8_t>(input[offset + i] ^ stream[i]);
        }
    }
}

struct Poly1305State {
    std::uint32_t r[5];
    std::uint32_t h[5];
    std::uint32_t pad[4];
    std::uint8_t buffer[16];
    std::size_t leftover = 0;
};

void poly1305_blocks(Poly1305State& state, const std::uint8_t* message, std::size_t bytes,
                     std::uint32_t hibit) {
    const std::uint32_t r0 = state.r[0];
    const std::uint32_t r1 = state.r[1];
    const std::uint32_t r2 = state.r[2];
    const std::uint32_t r3 = state.r[3];
    const std::uint32_t r4 = state.r[4];
    const std::uint32_t s1 = r1 * 5;
    const std::uint32_t s2 = r2 * 5;
    const std::uint32_t s3 = r3 * 5;
    const std::uint32_t s4 = r4 * 5;
    std::uint32_t h0 = state.h[0];
    std::uint32_t h1 = state.h[1];
    std::uint32_t h2 = state.h[2];
    std::uint32_t h3 = state.h[3];
    std::uint32_t h4 = state.h[4];
    while (bytes >= 16) {
        h0 += load32le(message) & 0x3ffffff;
        h1 += (load32le(message + 3) >> 2) & 0x3ffffff;
        h2 += (load32le(message + 6) >> 4) & 0x3ffffff;
        h3 += (load32le(message + 9) >> 6) & 0x3ffffff;
        h4 += (load32le(message + 12) >> 8) | hibit;
        const std::uint64_t d0 = static_cast<std::uint64_t>(h0) * r0 +
                                 static_cast<std::uint64_t>(h1) * s4 +
                                 static_cast<std::uint64_t>(h2) * s3 +
                                 static_cast<std::uint64_t>(h3) * s2 +
                                 static_cast<std::uint64_t>(h4) * s1;
        std::uint64_t d1 = static_cast<std::uint64_t>(h0) * r1 +
                           static_cast<std::uint64_t>(h1) * r0 +
                           static_cast<std::uint64_t>(h2) * s4 +
                           static_cast<std::uint64_t>(h3) * s3 +
                           static_cast<std::uint64_t>(h4) * s2;
        std::uint64_t d2 = static_cast<std::uint64_t>(h0) * r2 +
                           static_cast<std::uint64_t>(h1) * r1 +
                           static_cast<std::uint64_t>(h2) * r0 +
                           static_cast<std::uint64_t>(h3) * s4 +
                           static_cast<std::uint64_t>(h4) * s3;
        std::uint64_t d3 = static_cast<std::uint64_t>(h0) * r3 +
                           static_cast<std::uint64_t>(h1) * r2 +
                           static_cast<std::uint64_t>(h2) * r1 +
                           static_cast<std::uint64_t>(h3) * r0 +
                           static_cast<std::uint64_t>(h4) * s4;
        std::uint64_t d4 = static_cast<std::uint64_t>(h0) * r4 +
                           static_cast<std::uint64_t>(h1) * r3 +
                           static_cast<std::uint64_t>(h2) * r2 +
                           static_cast<std::uint64_t>(h3) * r1 +
                           static_cast<std::uint64_t>(h4) * r0;
        std::uint32_t carry = static_cast<std::uint32_t>(d0 >> 26);
        h0 = static_cast<std::uint32_t>(d0) & 0x3ffffff;
        d1 += carry;
        carry = static_cast<std::uint32_t>(d1 >> 26);
        h1 = static_cast<std::uint32_t>(d1) & 0x3ffffff;
        d2 += carry;
        carry = static_cast<std::uint32_t>(d2 >> 26);
        h2 = static_cast<std::uint32_t>(d2) & 0x3ffffff;
        d3 += carry;
        carry = static_cast<std::uint32_t>(d3 >> 26);
        h3 = static_cast<std::uint32_t>(d3) & 0x3ffffff;
        d4 += carry;
        carry = static_cast<std::uint32_t>(d4 >> 26);
        h4 = static_cast<std::uint32_t>(d4) & 0x3ffffff;
        h0 += carry * 5;
        carry = h0 >> 26;
        h0 &= 0x3ffffff;
        h1 += carry;
        message += 16;
        bytes -= 16;
    }
    state.h[0] = h0;
    state.h[1] = h1;
    state.h[2] = h2;
    state.h[3] = h3;
    state.h[4] = h4;
}

void poly1305_init(Poly1305State& state, const std::uint8_t key[32]) {
    state.r[0] = load32le(key) & 0x3ffffff;
    state.r[1] = (load32le(key + 3) >> 2) & 0x3ffff03;
    state.r[2] = (load32le(key + 6) >> 4) & 0x3ffc0ff;
    state.r[3] = (load32le(key + 9) >> 6) & 0x3f03fff;
    state.r[4] = (load32le(key + 12) >> 8) & 0x00fffff;
    for (int i = 0; i < 5; ++i) {
        state.h[i] = 0;
    }
    state.pad[0] = load32le(key + 16);
    state.pad[1] = load32le(key + 20);
    state.pad[2] = load32le(key + 24);
    state.pad[3] = load32le(key + 28);
    state.leftover = 0;
}

void poly1305_update(Poly1305State& state, const std::uint8_t* data, std::size_t size) {
    if (state.leftover != 0) {
        const std::size_t want = (std::min)(std::size_t{16} - state.leftover, size);
        std::memcpy(state.buffer + state.leftover, data, want);
        state.leftover += want;
        data += want;
        size -= want;
        if (state.leftover < 16) {
            return;
        }
        poly1305_blocks(state, state.buffer, 16, 1u << 24);
        state.leftover = 0;
    }
    if (size >= 16) {
        const std::size_t full = size & ~std::size_t{15};
        poly1305_blocks(state, data, full, 1u << 24);
        data += full;
        size -= full;
    }
    if (size != 0) {
        std::memcpy(state.buffer, data, size);
        state.leftover = size;
    }
}

void poly1305_final(Poly1305State& state, std::uint8_t mac[16]) {
    if (state.leftover != 0) {
        state.buffer[state.leftover++] = 1;
        while (state.leftover < 16) {
            state.buffer[state.leftover++] = 0;
        }
        poly1305_blocks(state, state.buffer, 16, 0);
    }
    std::uint32_t h0 = state.h[0];
    std::uint32_t h1 = state.h[1];
    std::uint32_t h2 = state.h[2];
    std::uint32_t h3 = state.h[3];
    std::uint32_t h4 = state.h[4];
    std::uint32_t carry = h1 >> 26;
    h1 &= 0x3ffffff;
    h2 += carry; carry = h2 >> 26; h2 &= 0x3ffffff;
    h3 += carry; carry = h3 >> 26; h3 &= 0x3ffffff;
    h4 += carry; carry = h4 >> 26; h4 &= 0x3ffffff;
    h0 += carry * 5; carry = h0 >> 26; h0 &= 0x3ffffff;
    h1 += carry;

    std::uint32_t g0 = h0 + 5; carry = g0 >> 26; g0 &= 0x3ffffff;
    std::uint32_t g1 = h1 + carry; carry = g1 >> 26; g1 &= 0x3ffffff;
    std::uint32_t g2 = h2 + carry; carry = g2 >> 26; g2 &= 0x3ffffff;
    std::uint32_t g3 = h3 + carry; carry = g3 >> 26; g3 &= 0x3ffffff;
    std::uint32_t g4 = h4 + carry - (1u << 26);
    const std::uint32_t mask = (g4 >> 31) - 1;
    h0 = (h0 & ~mask) | (g0 & mask);
    h1 = (h1 & ~mask) | (g1 & mask);
    h2 = (h2 & ~mask) | (g2 & mask);
    h3 = (h3 & ~mask) | (g3 & mask);
    h4 = (h4 & ~mask) | (g4 & mask);

    h0 = (h0 | (h1 << 26)) & 0xffffffffu;
    h1 = ((h1 >> 6) | (h2 << 20)) & 0xffffffffu;
    h2 = ((h2 >> 12) | (h3 << 14)) & 0xffffffffu;
    h3 = ((h3 >> 18) | (h4 << 8)) & 0xffffffffu;
    std::uint64_t f = static_cast<std::uint64_t>(h0) + state.pad[0];
    h0 = static_cast<std::uint32_t>(f);
    f = static_cast<std::uint64_t>(h1) + state.pad[1] + (f >> 32);
    h1 = static_cast<std::uint32_t>(f);
    f = static_cast<std::uint64_t>(h2) + state.pad[2] + (f >> 32);
    h2 = static_cast<std::uint32_t>(f);
    f = static_cast<std::uint64_t>(h3) + state.pad[3] + (f >> 32);
    h3 = static_cast<std::uint32_t>(f);
    store32le(mac, h0);
    store32le(mac + 4, h1);
    store32le(mac + 8, h2);
    store32le(mac + 12, h3);
}

void wipe(void* data, std::size_t size) {
#if defined(_WIN32)
    SecureZeroMemory(data, size);
#else
    volatile std::uint8_t* bytes = static_cast<volatile std::uint8_t*>(data);
    while (size-- != 0) {
        *bytes++ = 0;
    }
#endif
}

} // namespace

Crypto::Bytes Crypto::encrypt_chacha20(const Bytes& data, const Bytes& key, const Bytes& aad) {
    if (key.size() != kAesKeySize) {
        throw CryptoError("invalid key size: 32 bytes required");
    }
    const Bytes nonce = generate_random_bytes(12);
    Crypto::Bytes cipher;
    chacha20_xor(key.data(), nonce.data(), data, cipher);

    std::uint8_t block0[64];
    chacha20_block(key.data(), 0, nonce.data(), block0);
    Poly1305State poly;
    poly1305_init(poly, block0);
    static const std::uint8_t zeros[16] = {};
    poly1305_update(poly, aad.data(), aad.size());
    if (aad.size() % 16 != 0) {
        poly1305_update(poly, zeros, 16 - (aad.size() % 16));
    }
    poly1305_update(poly, cipher.data(), cipher.size());
    if (cipher.size() % 16 != 0) {
        poly1305_update(poly, zeros, 16 - (cipher.size() % 16));
    }
    std::uint8_t lengths[16];
    const auto aad_size = static_cast<std::uint64_t>(aad.size());
    const auto cipher_length = static_cast<std::uint64_t>(cipher.size());
    store32le(lengths, static_cast<std::uint32_t>(aad_size & 0xFFFFFFFFULL));
    store32le(lengths + 4, static_cast<std::uint32_t>(aad_size >> 32));
    store32le(lengths + 8, static_cast<std::uint32_t>(cipher_length & 0xFFFFFFFFULL));
    store32le(lengths + 12, static_cast<std::uint32_t>(cipher_length >> 32));
    poly1305_update(poly, lengths, 16);
    std::uint8_t tag[16];
    poly1305_final(poly, tag);
    wipe(block0, sizeof(block0));

    Crypto::Bytes output;
    output.reserve(nonce.size() + cipher.size() + sizeof(tag));
    output.insert(output.end(), nonce.begin(), nonce.end());
    output.insert(output.end(), cipher.begin(), cipher.end());
    output.insert(output.end(), tag, tag + sizeof(tag));
    return output;
}

Crypto::Bytes Crypto::decrypt_chacha20(const Bytes& encrypted_data, const Bytes& key, const Bytes& aad) {
    if (key.size() != kAesKeySize) {
        throw CryptoError("invalid key size: 32 bytes required");
    }
    if (encrypted_data.size() < 12 + 16) {
        throw CryptoError("encrypted data is too short or corrupted");
    }
    const std::size_t cipher_size = encrypted_data.size() - 12 - 16;
    Crypto::Bytes nonce(encrypted_data.begin(), encrypted_data.begin() + 12);
    Crypto::Bytes cipher(encrypted_data.begin() + 12,
                         encrypted_data.begin() + 12 + static_cast<std::ptrdiff_t>(cipher_size));
    const std::uint8_t* tag = encrypted_data.data() + 12 + cipher_size;

    std::uint8_t block0[64];
    chacha20_block(key.data(), 0, nonce.data(), block0);
    Poly1305State poly;
    poly1305_init(poly, block0);
    static const std::uint8_t zeros[16] = {};
    poly1305_update(poly, aad.data(), aad.size());
    if (aad.size() % 16 != 0) {
        poly1305_update(poly, zeros, 16 - (aad.size() % 16));
    }
    poly1305_update(poly, cipher.data(), cipher.size());
    if (cipher.size() % 16 != 0) {
        poly1305_update(poly, zeros, 16 - (cipher.size() % 16));
    }
    std::uint8_t lengths[16];
    const auto aad_size = static_cast<std::uint64_t>(aad.size());
    const auto cipher_length = static_cast<std::uint64_t>(cipher.size());
    store32le(lengths, static_cast<std::uint32_t>(aad_size & 0xFFFFFFFFULL));
    store32le(lengths + 4, static_cast<std::uint32_t>(aad_size >> 32));
    store32le(lengths + 8, static_cast<std::uint32_t>(cipher_length & 0xFFFFFFFFULL));
    store32le(lengths + 12, static_cast<std::uint32_t>(cipher_length >> 32));
    poly1305_update(poly, lengths, 16);
    std::uint8_t computed[16];
    poly1305_final(poly, computed);
    wipe(block0, sizeof(block0));
    std::uint8_t diff = 0;
    for (int i = 0; i < 16; ++i) {
        diff |= static_cast<std::uint8_t>(computed[i] ^ tag[i]);
    }
    if (diff != 0) {
        throw CryptoError("authentication failed: data is corrupted or was tampered with");
    }
    Crypto::Bytes plain;
    chacha20_xor(key.data(), nonce.data(), cipher, plain);
    return plain;
}

std::string Crypto::encrypt_chacha20(std::string_view data, std::string_view key) {
    if (key.size() != kAesKeySize) {
        throw CryptoError("invalid key size: 32 bytes required");
    }
    return to_string_view(encrypt_chacha20(to_bytes(data), to_bytes(key)));
}

std::string Crypto::decrypt_chacha20(std::string_view encrypted_data, std::string_view key) {
    if (key.size() != kAesKeySize) {
        throw CryptoError("invalid key size: 32 bytes required");
    }
    return to_string_view(decrypt_chacha20(to_bytes(encrypted_data), to_bytes(key)));
}

Crypto::Bytes Crypto::derive_key_pbkdf2(const std::string& password, const Bytes& salt,
                                        std::uint32_t iterations, std::size_t key_length) {
    if (key_length == 0) {
        throw CryptoError("invalid key length");
    }
#ifdef _WIN32
    AlgHandle alg;
    check_status(BCryptOpenAlgorithmProvider(&alg.handle, BCRYPT_SHA256_ALGORITHM, nullptr,
                                             BCRYPT_ALG_HANDLE_HMAC_FLAG),
                 "BCryptOpenAlgorithmProvider(PBKDF2)");
    Bytes output(key_length);
    check_status(BCryptDeriveKeyPBKDF2(alg.handle,
                                       const_cast<PUCHAR>(reinterpret_cast<const std::uint8_t*>(password.data())),
                                       static_cast<ULONG>(password.size()),
                                       const_cast<PUCHAR>(salt.data()), static_cast<ULONG>(salt.size()),
                                       static_cast<ULONGLONG>(iterations), output.data(),
                                       static_cast<ULONG>(output.size()), 0),
                 "BCryptDeriveKeyPBKDF2");
    return output;
#else
    (void)password;
    (void)salt;
    (void)iterations;
    unsupported();
#endif
}

Crypto::Bytes Crypto::derive_key_hkdf(const Bytes& input_key, const Bytes& salt, const Bytes& info,
                                      std::size_t key_length) {
    if (key_length == 0 || key_length > 255 * 32) {
        throw CryptoError("invalid key length");
    }
    const Bytes actual_salt = salt.empty() ? Bytes(32, 0) : salt;
    const Bytes prk = hmac_sha256(actual_salt, input_key);
    Bytes output;
    output.reserve(key_length);
    Bytes previous;
    std::uint8_t counter = 1;
    while (output.size() < key_length) {
        Bytes block = previous;
        block.insert(block.end(), info.begin(), info.end());
        block.push_back(counter++);
        previous = hmac_sha256(block, prk);
        const std::size_t take = (std::min)(previous.size(), key_length - output.size());
        output.insert(output.end(), previous.begin(), previous.begin() + static_cast<std::ptrdiff_t>(take));
    }
    return output;
}

std::string Crypto::to_hex(const Bytes& data) {
    static const char* digits = "0123456789abcdef";
    std::string out;
    out.reserve(data.size() * 2);
    for (const std::uint8_t byte : data) {
        out.push_back(digits[byte >> 4]);
        out.push_back(digits[byte & 0x0F]);
    }
    return out;
}

Crypto::Bytes Crypto::from_hex(const std::string& hex) {
    if (hex.size() % 2 != 0) {
        throw CryptoError("invalid hex string");
    }
    Bytes out(hex.size() / 2);
    auto value = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        throw CryptoError("invalid hex character");
    };
    for (std::size_t i = 0; i < out.size(); ++i) {
        out[i] = static_cast<std::uint8_t>((value(hex[2 * i]) << 4) | value(hex[2 * i + 1]));
    }
    return out;
}

std::string Crypto::to_base64(const Bytes& data, bool padding) {
    static const char* alphabet =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve((data.size() + 2) / 3 * 4);
    std::size_t i = 0;
    while (i + 3 <= data.size()) {
        const std::uint32_t value = (static_cast<std::uint32_t>(data[i]) << 16) |
                                    (static_cast<std::uint32_t>(data[i + 1]) << 8) |
                                    static_cast<std::uint32_t>(data[i + 2]);
        out.push_back(alphabet[(value >> 18) & 0x3F]);
        out.push_back(alphabet[(value >> 12) & 0x3F]);
        out.push_back(alphabet[(value >> 6) & 0x3F]);
        out.push_back(alphabet[value & 0x3F]);
        i += 3;
    }
    const std::size_t rest = data.size() - i;
    if (rest == 1) {
        const std::uint32_t value = static_cast<std::uint32_t>(data[i]) << 16;
        out.push_back(alphabet[(value >> 18) & 0x3F]);
        out.push_back(alphabet[(value >> 12) & 0x3F]);
        if (padding) {
            out += "==";
        }
    } else if (rest == 2) {
        const std::uint32_t value = (static_cast<std::uint32_t>(data[i]) << 16) |
                                    (static_cast<std::uint32_t>(data[i + 1]) << 8);
        out.push_back(alphabet[(value >> 18) & 0x3F]);
        out.push_back(alphabet[(value >> 12) & 0x3F]);
        out.push_back(alphabet[(value >> 6) & 0x3F]);
        if (padding) {
            out.push_back('=');
        }
    }
    return out;
}

Crypto::Bytes Crypto::from_base64(const std::string& text) {
    auto value = [](char c) -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '+') return 62;
        if (c == '/') return 63;
        return -1;
    };
    std::string clean;
    clean.reserve(text.size());
    for (const char c : text) {
        if (c == '\r' || c == '\n' || c == ' ' || c == '\t') {
            continue;
        }
        clean.push_back(c);
    }
    if (clean.empty()) {
        return {};
    }
    // Длина корректной base64-строки (с паддингом или без) не может быть 4k+1.
    if (clean.size() % 4 == 1) {
        throw CryptoError("invalid base64 length");
    }
    std::size_t padding = 0;
    if (clean.back() == '=') {
        padding = 1;
        if (clean.size() >= 2 && clean[clean.size() - 2] == '=') {
            padding = 2;
        }
        if (clean.size() % 4 != 0) {
            throw CryptoError("invalid base64 padding");
        }
    }
    Bytes out;
    out.reserve((clean.size() * 3) / 4);
    std::uint32_t buffer = 0;
    int bits = 0;
    for (std::size_t i = 0; i < clean.size(); ++i) {
        const char c = clean[i];
        if (c == '=') {
            if (i < clean.size() - padding) {
                throw CryptoError("invalid base64 padding");
            }
            continue;
        }
        if (i >= clean.size() - padding) {
            throw CryptoError("invalid base64 padding");
        }
        const int v = value(c);
        if (v < 0) {
            throw CryptoError("invalid base64 input");
        }
        buffer = (buffer << 6) | static_cast<std::uint32_t>(v);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<std::uint8_t>((buffer >> bits) & 0xFF));
        }
    }
    // Незавершённые биты должны быть нулевыми (каноническое кодирование).
    if (bits > 0 && (buffer & ((1u << bits) - 1u)) != 0) {
        throw CryptoError("invalid base64 trailing bits");
    }
    return out;
}

// ---------------------------------------------------------------------------
// RSA
// ---------------------------------------------------------------------------

namespace {

#ifdef _WIN32

Crypto::Bytes export_key(BCRYPT_KEY_HANDLE key, LPCWSTR blob_type) {
    ULONG size = 0;
    check_status(BCryptExportKey(key, nullptr, blob_type, nullptr, 0, &size, 0), "BCryptExportKey(size)");
    Crypto::Bytes blob(size);
    check_status(BCryptExportKey(key, nullptr, blob_type, blob.data(), size, &size, 0), "BCryptExportKey");
    blob.resize(size);
    return blob;
}

KeyHandle import_key(BCRYPT_ALG_HANDLE alg, LPCWSTR blob_type, const Crypto::Bytes& blob) {
    KeyHandle key;
    check_status(BCryptImportKeyPair(alg, nullptr, blob_type, &key.handle,
                                     const_cast<PUCHAR>(blob.data()),
                                     static_cast<ULONG>(blob.size()), 0),
                 "BCryptImportKeyPair");
    return key;
}

#endif

} // namespace

std::pair<Crypto::Bytes, Crypto::Bytes> Crypto::generate_key_pair_rsa(std::uint32_t bits) {
#ifdef _WIN32
    if (bits != 2048 && bits != 3072 && bits != 4096) {
        throw CryptoError("invalid RSA key size: 2048, 3072 or 4096 bits required");
    }
    AlgHandle alg;
    open_algorithm(alg, BCRYPT_RSA_ALGORITHM);
    KeyHandle key;
    check_status(BCryptGenerateKeyPair(alg.handle, &key.handle, bits, 0), "BCryptGenerateKeyPair");
    check_status(BCryptFinalizeKeyPair(key.handle, 0), "BCryptFinalizeKeyPair");
    Bytes public_key = export_key(key.handle, BCRYPT_RSAPUBLIC_BLOB);
    Bytes private_key = export_key(key.handle, BCRYPT_RSAPRIVATE_BLOB);
    return {std::move(public_key), std::move(private_key)};
#else
    (void)bits;
    unsupported();
#endif
}

Crypto::Bytes Crypto::encrypt_rsa_oaep(const Bytes& data, const Bytes& public_key) {
#ifdef _WIN32
    if (public_key.empty()) {
        throw CryptoError("invalid public key");
    }
    AlgHandle alg;
    open_algorithm(alg, BCRYPT_RSA_ALGORITHM);
    KeyHandle key = import_key(alg.handle, BCRYPT_RSAPUBLIC_BLOB, public_key);
    BCRYPT_OAEP_PADDING_INFO padding{BCRYPT_SHA256_ALGORITHM, nullptr, 0};
    ULONG size = 0;
    check_status(BCryptEncrypt(key.handle, input_ptr(data), static_cast<ULONG>(data.size()),
                               &padding, nullptr, 0, nullptr, 0, &size, BCRYPT_PAD_OAEP),
                 "BCryptEncrypt(RSA size)");
    Bytes output(size);
    ULONG written = 0;
    check_status(BCryptEncrypt(key.handle, input_ptr(data), static_cast<ULONG>(data.size()),
                               &padding, nullptr, 0, output.data(), size, &written, BCRYPT_PAD_OAEP),
                 "BCryptEncrypt(RSA-OAEP)");
    output.resize(written);
    return output;
#else
    (void)data;
    (void)public_key;
    unsupported();
#endif
}

Crypto::Bytes Crypto::decrypt_rsa_oaep(const Bytes& encrypted_data, const Bytes& private_key) {
#ifdef _WIN32
    if (private_key.empty()) {
        throw CryptoError("invalid private key");
    }
    AlgHandle alg;
    open_algorithm(alg, BCRYPT_RSA_ALGORITHM);
    KeyHandle key = import_key(alg.handle, BCRYPT_RSAPRIVATE_BLOB, private_key);
    BCRYPT_OAEP_PADDING_INFO padding{BCRYPT_SHA256_ALGORITHM, nullptr, 0};
    ULONG size = 0;
    check_status(BCryptDecrypt(key.handle, const_cast<PUCHAR>(encrypted_data.data()),
                               static_cast<ULONG>(encrypted_data.size()), &padding, nullptr, 0,
                               nullptr, 0, &size, BCRYPT_PAD_OAEP),
                 "BCryptDecrypt(RSA size)");
    Bytes output(size);
    ULONG written = 0;
    NTSTATUS status = BCryptDecrypt(key.handle, const_cast<PUCHAR>(encrypted_data.data()),
                                    static_cast<ULONG>(encrypted_data.size()), &padding, nullptr, 0,
                                    output.data(), size, &written, BCRYPT_PAD_OAEP);
    if (!BCRYPT_SUCCESS(status)) {
        throw CryptoError("RSA-OAEP decryption failed");
    }
    output.resize(written);
    return output;
#else
    (void)encrypted_data;
    (void)private_key;
    unsupported();
#endif
}

Crypto::Bytes Crypto::sign_rsa_pss(const Bytes& data, const Bytes& private_key) {
#ifdef _WIN32
    if (private_key.empty()) {
        throw CryptoError("invalid private key");
    }
    AlgHandle alg;
    open_algorithm(alg, BCRYPT_RSA_ALGORITHM);
    KeyHandle key = import_key(alg.handle, BCRYPT_RSAPRIVATE_BLOB, private_key);
    const Bytes digest = hash_sha256(data);
    BCRYPT_PSS_PADDING_INFO padding{BCRYPT_SHA256_ALGORITHM, 32};
    ULONG size = 0;
    check_status(BCryptSignHash(key.handle, &padding, const_cast<PUCHAR>(digest.data()),
                                static_cast<ULONG>(digest.size()), nullptr, 0, &size, BCRYPT_PAD_PSS),
                 "BCryptSignHash(size)");
    Bytes signature(size);
    check_status(BCryptSignHash(key.handle, &padding, const_cast<PUCHAR>(digest.data()),
                                static_cast<ULONG>(digest.size()), signature.data(), size, &size,
                                BCRYPT_PAD_PSS),
                 "BCryptSignHash");
    signature.resize(size);
    return signature;
#else
    (void)data;
    (void)private_key;
    unsupported();
#endif
}

bool Crypto::verify_rsa_pss(const Bytes& data, const Bytes& signature, const Bytes& public_key) {
#ifdef _WIN32
    if (public_key.empty() || signature.empty()) {
        return false;
    }
    AlgHandle alg;
    open_algorithm(alg, BCRYPT_RSA_ALGORITHM);
    KeyHandle key = import_key(alg.handle, BCRYPT_RSAPUBLIC_BLOB, public_key);
    const Bytes digest = hash_sha256(data);
    BCRYPT_PSS_PADDING_INFO padding{BCRYPT_SHA256_ALGORITHM, 32};
    const NTSTATUS status = BCryptVerifySignature(
        key.handle, &padding, const_cast<PUCHAR>(digest.data()), static_cast<ULONG>(digest.size()),
        const_cast<PUCHAR>(signature.data()), static_cast<ULONG>(signature.size()), BCRYPT_PAD_PSS);
    return BCRYPT_SUCCESS(status);
#else
    (void)data;
    (void)signature;
    (void)public_key;
    unsupported();
#endif
}

// ---------------------------------------------------------------------------
// Elliptic curves / ECIES
// ---------------------------------------------------------------------------

namespace {

#ifdef _WIN32

struct EcCurve {
    LPCWSTR algorithm;
    ULONG bits;
};

EcCurve ec_curve_for_name(const std::string& curve) {
    if (curve.empty() || curve == "P-256" || curve == "secp256r1" || curve == "prime256v1") {
        return {BCRYPT_ECDH_P256_ALGORITHM, 256};
    }
    if (curve == "P-384" || curve == "secp384r1") {
        return {BCRYPT_ECDH_P384_ALGORITHM, 384};
    }
    if (curve == "P-521" || curve == "secp521r1") {
        return {BCRYPT_ECDH_P521_ALGORITHM, 521};
    }
    throw CryptoError("unsupported elliptic curve: " + curve);
}

LPCWSTR ec_curve_from_blob(const Crypto::Bytes& blob) {
    if (blob.size() < sizeof(BCRYPT_ECCKEY_BLOB)) {
        throw CryptoError("invalid EC key blob");
    }
    BCRYPT_ECCKEY_BLOB header{};
    std::memcpy(&header, blob.data(), sizeof(header));
    switch (header.dwMagic) {
    case BCRYPT_ECDH_PUBLIC_P256_MAGIC:
    case BCRYPT_ECDH_PRIVATE_P256_MAGIC:
        return BCRYPT_ECDH_P256_ALGORITHM;
    case BCRYPT_ECDH_PUBLIC_P384_MAGIC:
    case BCRYPT_ECDH_PRIVATE_P384_MAGIC:
        return BCRYPT_ECDH_P384_ALGORITHM;
    case BCRYPT_ECDH_PUBLIC_P521_MAGIC:
    case BCRYPT_ECDH_PRIVATE_P521_MAGIC:
        return BCRYPT_ECDH_P521_ALGORITHM;
    default:
        throw CryptoError("unsupported EC key blob");
    }
}

Crypto::Bytes derive_ec_shared_secret(BCRYPT_KEY_HANDLE private_key,
                                      BCRYPT_KEY_HANDLE public_key) {
    SecretHandle secret;
    check_status(BCryptSecretAgreement(private_key, public_key, &secret.handle, 0),
                 "BCryptSecretAgreement");
    ULONG size = 0;
    check_status(BCryptDeriveKey(secret.handle, BCRYPT_KDF_RAW_SECRET, nullptr, nullptr, 0, &size, 0),
                 "BCryptDeriveKey(size)");
    Crypto::Bytes output(size);
    check_status(BCryptDeriveKey(secret.handle, BCRYPT_KDF_RAW_SECRET, nullptr, output.data(), size,
                                 &size, 0),
                 "BCryptDeriveKey");
    output.resize(size);
    return output;
}

Crypto::Bytes ecies_key(const Crypto::Bytes& secret) {
    return Crypto::derive_key_hkdf(secret, {}, to_bytes("jarvis-ecies-v1"), 32);
}

#endif

} // namespace

std::pair<Crypto::Bytes, Crypto::Bytes> Crypto::generate_key_pair_ec(const std::string& curve) {
#ifdef _WIN32
    const EcCurve params = ec_curve_for_name(curve);
    AlgHandle alg;
    open_algorithm(alg, params.algorithm);
    KeyHandle key;
    check_status(BCryptGenerateKeyPair(alg.handle, &key.handle, params.bits, 0),
                 "BCryptGenerateKeyPair(EC)");
    check_status(BCryptFinalizeKeyPair(key.handle, 0), "BCryptFinalizeKeyPair(EC)");
    Bytes public_key = export_key(key.handle, BCRYPT_ECCPUBLIC_BLOB);
    Bytes private_key = export_key(key.handle, BCRYPT_ECCPRIVATE_BLOB);
    return {std::move(public_key), std::move(private_key)};
#else
    (void)curve;
    unsupported();
#endif
}

Crypto::Bytes Crypto::encrypt_ecies(const Bytes& data, const Bytes& public_key) {
#ifdef _WIN32
    if (public_key.empty()) {
        throw CryptoError("invalid public key");
    }
    const LPCWSTR algorithm = ec_curve_from_blob(public_key);
    AlgHandle alg;
    open_algorithm(alg, algorithm);
    KeyHandle recipient = import_key(alg.handle, BCRYPT_ECCPUBLIC_BLOB, public_key);

    BCRYPT_ECCKEY_BLOB header{};
    std::memcpy(&header, public_key.data(), sizeof(header));
    KeyHandle ephemeral;
    check_status(BCryptGenerateKeyPair(alg.handle, &ephemeral.handle, header.cbKey * 8, 0),
                 "BCryptGenerateKeyPair(ephemeral)");
    check_status(BCryptFinalizeKeyPair(ephemeral.handle, 0), "BCryptFinalizeKeyPair(ephemeral)");
    Bytes ephemeral_public = export_key(ephemeral.handle, BCRYPT_ECCPUBLIC_BLOB);

    const Bytes secret = derive_ec_shared_secret(ephemeral.handle, recipient.handle);
    const Bytes key = ecies_key(secret);
    const Bytes cipher = encrypt_aes_gcm(data, key);

    Bytes output;
    output.reserve(4 + ephemeral_public.size() + cipher.size());
    const std::uint32_t length = static_cast<std::uint32_t>(ephemeral_public.size());
    output.push_back(static_cast<std::uint8_t>(length & 0xFF));
    output.push_back(static_cast<std::uint8_t>((length >> 8) & 0xFF));
    output.push_back(static_cast<std::uint8_t>((length >> 16) & 0xFF));
    output.push_back(static_cast<std::uint8_t>((length >> 24) & 0xFF));
    output.insert(output.end(), ephemeral_public.begin(), ephemeral_public.end());
    output.insert(output.end(), cipher.begin(), cipher.end());
    return output;
#else
    (void)data;
    (void)public_key;
    unsupported();
#endif
}

Crypto::Bytes Crypto::decrypt_ecies(const Bytes& encrypted_data, const Bytes& private_key) {
#ifdef _WIN32
    if (private_key.empty() || encrypted_data.size() < 5) {
        throw CryptoError("invalid ECIES input");
    }
    const std::uint32_t length = static_cast<std::uint32_t>(encrypted_data[0]) |
                                 (static_cast<std::uint32_t>(encrypted_data[1]) << 8) |
                                 (static_cast<std::uint32_t>(encrypted_data[2]) << 16) |
                                 (static_cast<std::uint32_t>(encrypted_data[3]) << 24);
    if (length == 0 || encrypted_data.size() < 4 + length) {
        throw CryptoError("invalid ECIES ephemeral key");
    }
    const Bytes ephemeral_public(encrypted_data.begin() + 4,
                                 encrypted_data.begin() + 4 + static_cast<std::ptrdiff_t>(length));
    const Bytes cipher(encrypted_data.begin() + 4 + static_cast<std::ptrdiff_t>(length),
                       encrypted_data.end());

    const LPCWSTR algorithm = ec_curve_from_blob(private_key);
    AlgHandle alg;
    open_algorithm(alg, algorithm);
    KeyHandle recipient = import_key(alg.handle, BCRYPT_ECCPRIVATE_BLOB, private_key);
    KeyHandle ephemeral = import_key(alg.handle, BCRYPT_ECCPUBLIC_BLOB, ephemeral_public);

    const Bytes secret = derive_ec_shared_secret(recipient.handle, ephemeral.handle);
    const Bytes key = ecies_key(secret);
    return decrypt_aes_gcm(cipher, key);
#else
    (void)encrypted_data;
    (void)private_key;
    unsupported();
#endif
}

// ---------------------------------------------------------------------------
// Argon2id (reference implementation, RFC 9106)
// ---------------------------------------------------------------------------

namespace {

inline std::uint64_t rotr64(std::uint64_t value, unsigned shift) {
    return (value >> shift) | (value << (64 - shift));
}

inline std::uint64_t load64(const std::uint8_t* data) {
    std::uint64_t value = 0;
    for (int i = 0; i < 8; ++i) {
        value |= static_cast<std::uint64_t>(data[i]) << (8 * i);
    }
    return value;
}

inline void store64(std::uint8_t* data, std::uint64_t value) {
    for (int i = 0; i < 8; ++i) {
        data[i] = static_cast<std::uint8_t>((value >> (8 * i)) & 0xFF);
    }
}

inline void store32(std::uint8_t* data, std::uint32_t value) {
    for (int i = 0; i < 4; ++i) {
        data[i] = static_cast<std::uint8_t>((value >> (8 * i)) & 0xFF);
    }
}

struct Blake2bState {
    std::uint64_t h[8];
    std::uint64_t t[2];
    std::uint8_t buffer[128];
    std::size_t buffer_size;
    std::size_t output_size;
};

const std::uint64_t kBlake2bIv[8] = {
    0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL,
    0xa54ff53a5f1d36f1ULL, 0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
    0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL};

const std::uint8_t kBlake2bSigma[12][16] = {
    {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
    {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
    {11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4},
    {7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
    {9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13},
    {2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
    {12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11},
    {13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
    {6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5},
    {10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0},
    {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
    {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3}};

void blake2b_init(Blake2bState& state, std::size_t output_size) {
    std::memset(&state, 0, sizeof(state));
    for (int i = 0; i < 8; ++i) {
        state.h[i] = kBlake2bIv[i];
    }
    state.h[0] ^= 0x01010000ULL ^ static_cast<std::uint64_t>(output_size);
    state.output_size = output_size;
}

void blake2b_compress(Blake2bState& state, bool last) {
    std::uint64_t m[16];
    std::uint64_t v[16];
    for (int i = 0; i < 16; ++i) {
        m[i] = load64(state.buffer + 8 * i);
    }
    for (int i = 0; i < 8; ++i) {
        v[i] = state.h[i];
        v[i + 8] = kBlake2bIv[i];
    }
    v[12] ^= state.t[0];
    v[13] ^= state.t[1];
    if (last) {
        v[14] = ~v[14];
    }
    auto mix = [&v](int a, int b, int c, int d, std::uint64_t x, std::uint64_t y) {
        v[a] = v[a] + v[b] + x;
        v[d] = rotr64(v[d] ^ v[a], 32);
        v[c] = v[c] + v[d];
        v[b] = rotr64(v[b] ^ v[c], 24);
        v[a] = v[a] + v[b] + y;
        v[d] = rotr64(v[d] ^ v[a], 16);
        v[c] = v[c] + v[d];
        v[b] = rotr64(v[b] ^ v[c], 63);
    };
    for (int round = 0; round < 12; ++round) {
        const std::uint8_t* s = kBlake2bSigma[round];
        mix(0, 4, 8, 12, m[s[0]], m[s[1]]);
        mix(1, 5, 9, 13, m[s[2]], m[s[3]]);
        mix(2, 6, 10, 14, m[s[4]], m[s[5]]);
        mix(3, 7, 11, 15, m[s[6]], m[s[7]]);
        mix(0, 5, 10, 15, m[s[8]], m[s[9]]);
        mix(1, 6, 11, 12, m[s[10]], m[s[11]]);
        mix(2, 7, 8, 13, m[s[12]], m[s[13]]);
        mix(3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    for (int i = 0; i < 8; ++i) {
        state.h[i] ^= v[i] ^ v[i + 8];
    }
}

void blake2b_update(Blake2bState& state, const std::uint8_t* data, std::size_t size) {
    while (size > 0) {
        if (state.buffer_size == sizeof(state.buffer)) {
            state.t[0] += sizeof(state.buffer);
            if (state.t[0] < sizeof(state.buffer)) {
                ++state.t[1];
            }
            blake2b_compress(state, false);
            state.buffer_size = 0;
        }
        const std::size_t take = (std::min)(size, sizeof(state.buffer) - state.buffer_size);
        std::memcpy(state.buffer + state.buffer_size, data, take);
        state.buffer_size += take;
        data += take;
        size -= take;
    }
}

void blake2b_final(Blake2bState& state, std::uint8_t* output) {
    state.t[0] += state.buffer_size;
    if (state.t[0] < state.buffer_size) {
        ++state.t[1];
    }
    std::memset(state.buffer + state.buffer_size, 0, sizeof(state.buffer) - state.buffer_size);
    blake2b_compress(state, true);
    std::uint8_t full[64];
    for (int i = 0; i < 8; ++i) {
        store64(full + 8 * i, state.h[i]);
    }
    std::memcpy(output, full, state.output_size);
}

Crypto::Bytes blake2b_hash(std::size_t output_size, const Crypto::Bytes& input) {
    Blake2bState state;
    blake2b_init(state, output_size);
    blake2b_update(state, input.data(), input.size());
    Crypto::Bytes output(output_size);
    blake2b_final(state, output.data());
    return output;
}

Crypto::Bytes blake2b_long(const Crypto::Bytes& input, std::size_t output_size) {
    Crypto::Bytes prefixed;
    prefixed.reserve(4 + input.size());
    std::uint8_t length[4];
    store32(length, static_cast<std::uint32_t>(output_size));
    prefixed.insert(prefixed.end(), length, length + 4);
    prefixed.insert(prefixed.end(), input.begin(), input.end());
    if (output_size <= 64) {
        return blake2b_hash(output_size, prefixed);
    }
    Crypto::Bytes output(output_size);
    const std::size_t rounds = (output_size + 31) / 32 - 2;
    Crypto::Bytes value = blake2b_hash(64, prefixed);
    std::memcpy(output.data(), value.data(), 32);
    for (std::size_t i = 2; i <= rounds; ++i) {
        value = blake2b_hash(64, value);
        std::memcpy(output.data() + 32 * (i - 1), value.data(), 32);
    }
    const Crypto::Bytes tail = blake2b_hash(output_size - 32 * rounds, value);
    std::memcpy(output.data() + 32 * rounds, tail.data(), tail.size());
    return output;
}

struct Argon2Block {
    std::uint64_t v[128];
};

inline std::uint64_t blamka_f(std::uint64_t x, std::uint64_t y) {
    return x + y + 2ULL * static_cast<std::uint64_t>(static_cast<std::uint32_t>(x)) *
                       static_cast<std::uint64_t>(static_cast<std::uint32_t>(y));
}

void blamka_g(std::uint64_t& a, std::uint64_t& b, std::uint64_t& c, std::uint64_t& d) {
    a = blamka_f(a, b);
    d = rotr64(d ^ a, 32);
    c = blamka_f(c, d);
    b = rotr64(b ^ c, 24);
    a = blamka_f(a, b);
    d = rotr64(d ^ a, 16);
    c = blamka_f(c, d);
    b = rotr64(b ^ c, 63);
}

void blamka_p(std::uint64_t* v) {
    blamka_g(v[0], v[4], v[8], v[12]);
    blamka_g(v[1], v[5], v[9], v[13]);
    blamka_g(v[2], v[6], v[10], v[14]);
    blamka_g(v[3], v[7], v[11], v[15]);
    blamka_g(v[0], v[5], v[10], v[15]);
    blamka_g(v[1], v[6], v[11], v[12]);
    blamka_g(v[2], v[7], v[8], v[13]);
    blamka_g(v[3], v[4], v[9], v[14]);
}

void argon2_compress(const Argon2Block& prev, const Argon2Block& ref, Argon2Block& next,
                     bool with_xor) {
    Argon2Block r;
    for (int i = 0; i < 128; ++i) {
        r.v[i] = prev.v[i] ^ ref.v[i];
    }
    Argon2Block tmp = r;
    if (with_xor) {
        for (int i = 0; i < 128; ++i) {
            tmp.v[i] ^= next.v[i];
        }
    }
    for (int i = 0; i < 8; ++i) {
        blamka_p(&r.v[16 * i]);
    }
    for (int i = 0; i < 8; ++i) {
        std::uint64_t column[16];
        for (int j = 0; j < 8; ++j) {
            column[2 * j] = r.v[16 * j + 2 * i];
            column[2 * j + 1] = r.v[16 * j + 2 * i + 1];
        }
        blamka_p(column);
        for (int j = 0; j < 8; ++j) {
            r.v[16 * j + 2 * i] = column[2 * j];
            r.v[16 * j + 2 * i + 1] = column[2 * j + 1];
        }
    }
    for (int i = 0; i < 128; ++i) {
        next.v[i] = tmp.v[i] ^ r.v[i];
    }
}

Crypto::Bytes argon2id(const std::string& password, const Crypto::Bytes& salt,
                       std::uint32_t t_cost, std::uint32_t m_cost,
                       std::uint32_t parallelism, std::size_t tag_length) {
    if (t_cost < 1 || parallelism < 1 || parallelism > 255 || tag_length < 4) {
        throw CryptoError("invalid Argon2 parameters");
    }
    if (m_cost < 8 * parallelism) {
        m_cost = 8 * parallelism;
    }
    const std::uint32_t memory_blocks = 4 * parallelism * (m_cost / (4 * parallelism));
    const std::uint32_t segment_length = memory_blocks / (parallelism * 4);
    const std::uint32_t lane_length = segment_length * 4;
    constexpr std::uint32_t kVersion = 0x13;
    constexpr std::uint32_t kTypeId = 2;

    Crypto::Bytes h0_input;
    auto append32 = [&h0_input](std::uint32_t value) {
        std::uint8_t bytes[4];
        store32(bytes, value);
        h0_input.insert(h0_input.end(), bytes, bytes + 4);
    };
    append32(parallelism);
    append32(static_cast<std::uint32_t>(tag_length));
    append32(m_cost);
    append32(t_cost);
    append32(kVersion);
    append32(kTypeId);
    append32(static_cast<std::uint32_t>(password.size()));
    h0_input.insert(h0_input.end(), password.begin(), password.end());
    append32(static_cast<std::uint32_t>(salt.size()));
    h0_input.insert(h0_input.end(), salt.begin(), salt.end());
    append32(0); // secret key
    append32(0); // associated data
    const Crypto::Bytes h0 = blake2b_hash(64, h0_input);

    std::vector<Argon2Block> memory(memory_blocks);
    for (std::uint32_t lane = 0; lane < parallelism; ++lane) {
        for (std::uint32_t index = 0; index < 2; ++index) {
            Crypto::Bytes block_input = h0;
            std::uint8_t suffix[8];
            store32(suffix, index);
            store32(suffix + 4, lane);
            block_input.insert(block_input.end(), suffix, suffix + 8);
            const Crypto::Bytes block = blake2b_long(block_input, 1024);
            Argon2Block& destination = memory[lane * lane_length + index];
            for (int i = 0; i < 128; ++i) {
                destination.v[i] = load64(block.data() + 8 * i);
            }
        }
    }

    for (std::uint32_t pass = 0; pass < t_cost; ++pass) {
        for (std::uint32_t slice = 0; slice < 4; ++slice) {
            for (std::uint32_t lane = 0; lane < parallelism; ++lane) {
                const bool independent = pass == 0 && slice < 2;
                Argon2Block zero_block{};
                Argon2Block input_block{};
                Argon2Block address_block{};
                if (independent) {
                    input_block.v[0] = pass;
                    input_block.v[1] = lane;
                    input_block.v[2] = slice;
                    input_block.v[3] = memory_blocks;
                    input_block.v[4] = t_cost;
                    input_block.v[5] = kTypeId;
                    input_block.v[6] = 0;
                }
                auto next_addresses = [&]() {
                    ++input_block.v[6];
                    argon2_compress(zero_block, input_block, address_block, false);
                    argon2_compress(zero_block, address_block, address_block, false);
                };
                const std::uint32_t start_index = (pass == 0 && slice == 0) ? 2 : 0;
                for (std::uint32_t i = start_index; i < segment_length; ++i) {
                    const std::uint32_t curr_index = slice * segment_length + i;
                    const std::uint32_t prev_index = (curr_index == 0) ? lane_length - 1 : curr_index - 1;
                    std::uint64_t pseudo_rand = 0;
                    if (independent) {
                        if (i % 128 == 0 || (pass == 0 && slice == 0 && i == 2)) {
                            next_addresses();
                        }
                        pseudo_rand = address_block.v[i % 128];
                    } else {
                        pseudo_rand = memory[lane * lane_length + prev_index].v[0];
                    }
                    const std::uint32_t ref_lane =
                        (pass == 0 && slice == 0)
                            ? lane
                            : static_cast<std::uint32_t>((pseudo_rand >> 32) % parallelism);
                    std::uint32_t ref_area = 0;
                    if (pass == 0) {
                        if (slice == 0) {
                            ref_area = i - 1;
                        } else if (ref_lane == lane) {
                            ref_area = slice * segment_length + i - 1;
                        } else {
                            ref_area = slice * segment_length - 1;
                        }
                    } else {
                        if (ref_lane == lane) {
                            ref_area = lane_length - segment_length + i - 1;
                        } else {
                            ref_area = lane_length - segment_length - 1;
                        }
                    }
                    std::uint64_t relative = static_cast<std::uint32_t>(pseudo_rand & 0xFFFFFFFFULL);
                    relative = (relative * relative) >> 32;
                    relative = ref_area - 1 - ((static_cast<std::uint64_t>(ref_area) * relative) >> 32);
                    if (pass != 0) {
                        const std::uint32_t start_position =
                            (slice == 3) ? 0 : (slice + 1) * segment_length;
                        relative = (start_position + relative) % lane_length;
                    }
                    const std::uint32_t ref_index =
                        ref_lane * lane_length + static_cast<std::uint32_t>(relative);
                    argon2_compress(memory[lane * lane_length + prev_index], memory[ref_index],
                                    memory[lane * lane_length + curr_index], pass != 0);
                }
            }
        }
    }

    Argon2Block final_block{};
    for (std::uint32_t lane = 0; lane < parallelism; ++lane) {
        const Argon2Block& last = memory[lane * lane_length + lane_length - 1];
        for (int i = 0; i < 128; ++i) {
            final_block.v[i] ^= last.v[i];
        }
    }
    Crypto::Bytes final_bytes(1024);
    for (int i = 0; i < 128; ++i) {
        store64(final_bytes.data() + 8 * i, final_block.v[i]);
    }
    return blake2b_long(final_bytes, tag_length);
}

} // namespace

std::string Crypto::hash_password_argon2(const std::string& password) {
    constexpr std::uint32_t kMemoryKiB = 65536;
    constexpr std::uint32_t kIterations = 3;
    constexpr std::uint32_t kParallelism = 4;
    const Crypto::Bytes salt = generate_random_bytes(16);
    const Crypto::Bytes tag = argon2id(password, salt, kIterations, kMemoryKiB, kParallelism, 32);
    return "$argon2id$v=19$m=65536,t=3,p=4$" + to_base64(salt, false) + "$" + to_base64(tag, false);
}

bool Crypto::verify_password_argon2(const std::string& password, const std::string& hash) {
    const std::string prefix = "$argon2id$v=19$";
    if (hash.rfind(prefix, 0) != 0) {
        return false;
    }
    const std::size_t salt_start = hash.find('$', prefix.size());
    if (salt_start == std::string::npos) {
        return false;
    }
    const std::string params = hash.substr(prefix.size(), salt_start - prefix.size());
    const std::size_t tag_start = hash.find('$', salt_start + 1);
    if (tag_start == std::string::npos) {
        return false;
    }
    std::uint32_t memory = 0;
    std::uint32_t iterations = 0;
    std::uint32_t parallelism = 0;
    int consumed = 0;
#ifdef _WIN32
    if (sscanf_s(params.c_str(), "m=%u,t=%u,p=%u%n", &memory, &iterations, &parallelism, &consumed) != 3) {
#else
    if (std::sscanf(params.c_str(), "m=%u,t=%u,p=%u%n", &memory, &iterations, &parallelism, &consumed) != 3) {
#endif
        return false;
    }
    if (consumed != static_cast<int>(params.size())) {
        return false;
    }
    // Ограничиваем параметры, чтобы вредоносный/битый хеш не вызвал
    // неконтролируемое потребление памяти и CPU (DoS).
    if (memory < 8 || memory > 256u * 1024u || iterations < 1 || iterations > 10 ||
        parallelism < 1 || parallelism > 16) {
        return false;
    }
    try {
        const Bytes salt = from_base64(hash.substr(salt_start + 1, tag_start - salt_start - 1));
        const Bytes expected = from_base64(hash.substr(tag_start + 1));
        if (salt.size() < 8 || salt.size() > 64 || expected.size() < 16 || expected.size() > 128) {
            return false;
        }
        const Bytes actual = argon2id(password, salt, iterations, memory, parallelism, expected.size());
        unsigned char diff = 0;
        for (std::size_t i = 0; i < expected.size(); ++i) {
            diff |= static_cast<unsigned char>(actual[i] ^ expected[i]);
        }
        return diff == 0;
    } catch (const CryptoError&) {
        return false;
    }
}

} // namespace jarvis::core
