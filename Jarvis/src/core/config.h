#pragma once

#include "logger.h"

#include <cctype>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>
#include <variant>
#include <vector>

namespace jarvis::core {

using ConfigValue = std::variant<std::monostate, bool, std::int64_t, double, std::string>;

namespace detail {

inline std::string trim_copy(std::string_view text) {
    std::size_t begin = 0;
    std::size_t end = text.size();
    while (begin < end && std::isspace(static_cast<unsigned char>(text[begin]))) {
        ++begin;
    }
    while (end > begin && std::isspace(static_cast<unsigned char>(text[end - 1]))) {
        --end;
    }
    return std::string(text.substr(begin, end - begin));
}

inline std::string lowercase_copy(std::string text) {
    for (char& c : text) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return text;
}

inline std::string normalize_key(std::string text) {
    for (char& c : text) {
        if (c == '_') {
            c = '.';
        }
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return text;
}

inline std::string value_to_string(const ConfigValue& value) {
    if (const auto* item = std::get_if<std::string>(&value)) {
        return *item;
    }
    if (const auto* item = std::get_if<std::int64_t>(&value)) {
        return std::to_string(*item);
    }
    if (const auto* item = std::get_if<double>(&value)) {
        return std::to_string(*item);
    }
    if (const auto* item = std::get_if<bool>(&value)) {
        return *item ? "true" : "false";
    }
    return {};
}

template <typename T>
const char* type_name() {
    if constexpr (std::is_same_v<T, std::string>) return "string";
    else if constexpr (std::is_same_v<T, bool>) return "bool";
    else if constexpr (std::is_integral_v<T>) return "integer";
    else if constexpr (std::is_floating_point_v<T>) return "number";
    else return "unknown";
}

template <typename T>
T convert_value(const ConfigValue& value, bool& ok) {
    ok = false;
    if (std::holds_alternative<std::monostate>(value)) {
        return T{};
    }
    if constexpr (std::is_same_v<T, std::string>) {
        ok = true;
        return value_to_string(value);
    } else if constexpr (std::is_same_v<T, bool>) {
        if (const auto* bool_item = std::get_if<bool>(&value)) {
            ok = true;
            return *bool_item;
        }
        if (const auto* int_item = std::get_if<std::int64_t>(&value)) {
            ok = true;
            return *int_item != 0;
        }
        if (const auto* double_item = std::get_if<double>(&value)) {
            ok = true;
            return *double_item != 0.0;
        }
        if (const auto* string_item = std::get_if<std::string>(&value)) {
            const std::string text = lowercase_copy(trim_copy(*string_item));
            if (text == "true" || text == "1" || text == "yes" || text == "on") {
                ok = true;
                return true;
            }
            if (text == "false" || text == "0" || text == "no" || text == "off") {
                ok = true;
                return false;
            }
        }
        return T{};
    } else if constexpr (std::is_integral_v<T>) {
        std::int64_t number = 0;
        if (const auto* int_item = std::get_if<std::int64_t>(&value)) {
            number = *int_item;
        } else if (const auto* double_item = std::get_if<double>(&value)) {
            number = static_cast<std::int64_t>(*double_item);
        } else if (const auto* bool_item = std::get_if<bool>(&value)) {
            number = *bool_item ? 1 : 0;
        } else if (const auto* string_item = std::get_if<std::string>(&value)) {
            const std::string text = trim_copy(*string_item);
            char* end = nullptr;
            errno = 0;
            const long long parsed = std::strtoll(text.c_str(), &end, 10);
            if (errno != 0 || end == text.c_str() || *end != '\0') {
                return T{};
            }
            number = parsed;
        } else {
            return T{};
        }
        ok = true;
        return static_cast<T>(number);
    } else if constexpr (std::is_floating_point_v<T>) {
        double number = 0.0;
        if (const auto* double_item = std::get_if<double>(&value)) {
            number = *double_item;
        } else if (const auto* int_item = std::get_if<std::int64_t>(&value)) {
            number = static_cast<double>(*int_item);
        } else if (const auto* string_item = std::get_if<std::string>(&value)) {
            const std::string text = trim_copy(*string_item);
            char* end = nullptr;
            errno = 0;
            const double parsed = std::strtod(text.c_str(), &end);
            if (errno != 0 || end == text.c_str() || *end != '\0') {
                return T{};
            }
            number = parsed;
        } else {
            return T{};
        }
        ok = true;
        return static_cast<T>(number);
    } else {
        static_assert(sizeof(T) == 0, "unsupported configuration value type");
        return T{};
    }
}

} // namespace detail

class ConfigValidationError : public std::runtime_error {
public:
    explicit ConfigValidationError(std::vector<std::string> errors);

    const std::vector<std::string>& errors() const noexcept { return errors_; }

private:
    std::vector<std::string> errors_;
};

class Config {
public:
    using WatcherId = std::uint64_t;
    using Callback = std::function<void(const std::string& key, const std::string& value)>;
    using Value = ConfigValue;

    explicit Config(Logger* logger = nullptr);
    explicit Config(const std::string& path, Logger* logger = nullptr);

    bool load_from_file(const std::string& path);
    std::size_t load_from_env(const std::string& prefix = "JARVIS_");
    bool load_from_vault(const std::string& vault_url, const std::string& token,
                         const std::string& secrets_path = "");
    void load(const std::string& path);

    template <typename T>
    T get(const std::string& key, const T& default_value = T{}) const {
        Value value;
        if (!raw_get(key, value)) {
            return default_value;
        }
        bool ok = false;
        const T converted = detail::convert_value<T>(value, ok);
        if (!ok) {
            if (logger_ != nullptr) {
                logger_->warn("configuration value has invalid type",
                              Logger::make_context({{"key", key},
                                                    {"value", detail::value_to_string(value)},
                                                    {"expected", detail::type_name<T>()}}));
            }
            return default_value;
        }
        return converted;
    }

    bool has(const std::string& key) const;
    std::optional<Value> find(const std::string& key) const;
    std::map<std::string, Value> snapshot() const;
    std::vector<std::string> keys() const;

    void set(const std::string& key, const Value& value);
    void set(const std::string& key, std::string value);
    void set(const std::string& key, const char* value);
    void set(const std::string& key, bool value);
    void set(const std::string& key, int value);
    void set(const std::string& key, std::int64_t value);
    void set(const std::string& key, double value);
    void remove(const std::string& key);

    WatcherId watch(const std::string& key, Callback callback);
    bool unwatch(WatcherId watcher_id);
    std::size_t watcher_count() const;

    void validate() const;
    std::vector<std::string> validation_errors() const;
    bool reload();

    void set_profile(const std::string& profile);
    std::string profile() const;
    std::string dump_json() const;

    static std::string to_string(const Value& value);

private:
    struct Watcher {
        WatcherId id = 0;
        std::string key;
        Callback callback;
    };

    bool raw_get(const std::string& key, Value& out) const;
    void handle_change(const std::string& key, const Value& value);
    void notify(const std::map<std::string, std::string>& changes);
    bool load_file_into(std::map<std::string, Value>& target, const std::string& path,
                        int depth = 0, std::vector<std::string>* chain = nullptr) const;
    void apply_defaults(std::map<std::string, Value>& target) const;
    std::size_t apply_environment(std::map<std::string, Value>& target,
                                  const std::string& prefix) const;
    bool apply_vault(std::map<std::string, Value>& target) const;
    std::vector<std::string> validate_map(const std::map<std::string, Value>& values) const;
    bool rebuild(bool throw_on_validation);

    Logger* logger_;
    mutable std::shared_mutex mutex_;
    std::map<std::string, Value> values_;

    mutable std::mutex watchers_mutex_;
    std::vector<Watcher> watchers_;
    WatcherId next_watcher_id_ = 1;

    mutable std::mutex pipeline_mutex_;
    std::string root_path_;
    std::string profile_;
    std::string vault_url_;
    std::string vault_token_;
    std::string vault_path_;
};

} // namespace jarvis::core
