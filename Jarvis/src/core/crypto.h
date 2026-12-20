#pragma once

#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace jarvis::core {

class CryptoError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

class Crypto {
public:
    using Bytes = std::vector<std::uint8_t>;

    Crypto() = delete;

    // ---- Symmetric encryption ----
    static Bytes encrypt_aes_gcm(const Bytes& data, const Bytes& key, const Bytes& aad = {});
    static Bytes decrypt_aes_gcm(const Bytes& encrypted_data, const Bytes& key, const Bytes& aad = {});
    static std::string encrypt_aes_gcm(std::string_view data, std::string_view key);
    static std::string decrypt_aes_gcm(std::string_view encrypted_data, std::string_view key);

    static Bytes encrypt_chacha20(const Bytes& data, const Bytes& key, const Bytes& aad = {});
    static Bytes decrypt_chacha20(const Bytes& encrypted_data, const Bytes& key, const Bytes& aad = {});
    static std::string encrypt_chacha20(std::string_view data, std::string_view key);
    static std::string decrypt_chacha20(std::string_view encrypted_data, std::string_view key);

    // ---- Asymmetric encryption and signatures ----
    static Bytes encrypt_rsa_oaep(const Bytes& data, const Bytes& public_key);
    static Bytes decrypt_rsa_oaep(const Bytes& encrypted_data, const Bytes& private_key);
    static Bytes sign_rsa_pss(const Bytes& data, const Bytes& private_key);
    static bool verify_rsa_pss(const Bytes& data, const Bytes& signature, const Bytes& public_key);

    static Bytes encrypt_ecies(const Bytes& data, const Bytes& public_key);
    static Bytes decrypt_ecies(const Bytes& encrypted_data, const Bytes& private_key);

    // ---- Hashing ----
    static Bytes hash_sha256(const Bytes& data);
    static Bytes hash_sha256(std::string_view data);
    static Bytes hash_sha512(const Bytes& data);
    static Bytes hash_sha512(std::string_view data);
    static Bytes hash_sha3(const Bytes& data);
    static Bytes hash_sha3(std::string_view data);
    static Bytes hmac_sha256(const Bytes& data, const Bytes& key);
    static Bytes hmac_sha256(std::string_view data, const Bytes& key);
    static Bytes hmac_sha256(std::string_view data, std::string_view key);

    static std::string hash_password_argon2(const std::string& password);
    static bool verify_password_argon2(const std::string& password, const std::string& hash);

    // ---- Random numbers ----
    static Bytes generate_random_bytes(std::size_t length);
    static std::string generate_random_uuid();
    static Bytes generate_random_key(std::size_t length = 32);

    // ---- Key derivation and generation ----
    static Bytes derive_key_pbkdf2(const std::string& password, const Bytes& salt,
                                   std::uint32_t iterations, std::size_t key_length = 32);
    static Bytes derive_key_hkdf(const Bytes& input_key, const Bytes& salt, const Bytes& info,
                                 std::size_t key_length = 32);
    static std::pair<Bytes, Bytes> generate_key_pair_rsa(std::uint32_t bits = 2048);
    static std::pair<Bytes, Bytes> generate_key_pair_ec(const std::string& curve = "P-256");

    // ---- Encoding helpers ----
    static std::string to_hex(const Bytes& data);
    static Bytes from_hex(const std::string& hex);
    static std::string to_base64(const Bytes& data, bool padding = true);
    static Bytes from_base64(const std::string& text);
};

} // namespace jarvis::core
