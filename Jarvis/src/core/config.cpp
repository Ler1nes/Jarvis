#include "config.h"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <sstream>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winhttp.h>
#pragma comment(lib, "winhttp.lib")
#endif

namespace jarvis::core {
namespace {

using detail::lowercase_copy;

struct JsonValue {
    enum class Type { Null, Bool, Number, String, Array, Object };
    Type type = Type::Null;
    bool boolean = false;
    double number = 0.0;
    std::string string;
    std::vector<JsonValue> array;
    std::map<std::string, JsonValue> object;
};

class JsonParser {
public:
    explicit JsonParser(const std::string& text) : text_(text) {}

    JsonValue parse() {
        skip_ws();
        JsonValue value = parse_value();
        skip_ws();
        if (pos_ != text_.size()) {
            fail("unexpected trailing data");
        }
        return value;
    }

private:
    [[noreturn]] void fail(const std::string& message) const {
        throw std::runtime_error("JSON parse error at offset " + std::to_string(pos_) + ": " + message);
    }

    void skip_ws() {
        while (pos_ < text_.size() &&
               (text_[pos_] == ' ' || text_[pos_] == '\t' || text_[pos_] == '\n' || text_[pos_] == '\r')) {
            ++pos_;
        }
    }

    char peek() const {
        return pos_ < text_.size() ? text_[pos_] : '\0';
    }

    JsonValue parse_value() {
        skip_ws();
        const char c = peek();
        if (c == '{') return parse_object();
        if (c == '[') return parse_array();
        if (c == '"') {
            JsonValue value;
            value.type = JsonValue::Type::String;
            value.string = parse_string();
            return value;
        }
        if (c == 't' && text_.compare(pos_, 4, "true") == 0) {
            pos_ += 4;
            JsonValue value;
            value.type = JsonValue::Type::Bool;
            value.boolean = true;
            return value;
        }
        if (c == 'f' && text_.compare(pos_, 5, "false") == 0) {
            pos_ += 5;
            JsonValue value;
            value.type = JsonValue::Type::Bool;
            value.boolean = false;
            return value;
        }
        if (c == 'n' && text_.compare(pos_, 4, "null") == 0) {
            pos_ += 4;
            return JsonValue{};
        }
        if (c == '-' || (c >= '0' && c <= '9')) return parse_number();
        fail("unexpected character");
    }

    JsonValue parse_object() {
        JsonValue value;
        value.type = JsonValue::Type::Object;
        ++pos_;
        skip_ws();
        if (peek() == '}') {
            ++pos_;
            return value;
        }
        for (;;) {
            skip_ws();
            if (peek() != '"') fail("object key expected");
            std::string key = parse_string();
            skip_ws();
            if (peek() != ':') fail("':' expected");
            ++pos_;
            value.object[std::move(key)] = parse_value();
            skip_ws();
            if (peek() == ',') {
                ++pos_;
                continue;
            }
            if (peek() == '}') {
                ++pos_;
                return value;
            }
            fail("',' or '}' expected");
        }
    }

    JsonValue parse_array() {
        JsonValue value;
        value.type = JsonValue::Type::Array;
        ++pos_;
        skip_ws();
        if (peek() == ']') {
            ++pos_;
            return value;
        }
        for (;;) {
            value.array.push_back(parse_value());
            skip_ws();
            if (peek() == ',') {
                ++pos_;
                continue;
            }
            if (peek() == ']') {
                ++pos_;
                return value;
            }
            fail("',' or ']' expected");
        }
    }

    std::string parse_string() {
        ++pos_;
        std::string out;
        while (pos_ < text_.size()) {
            const char c = text_[pos_++];
            if (c == '"') {
                return out;
            }
            if (c != '\\') {
                out.push_back(c);
                continue;
            }
            if (pos_ >= text_.size()) fail("unterminated escape sequence");
            const char escape = text_[pos_++];
            switch (escape) {
            case '"': out.push_back('"'); break;
            case '\\': out.push_back('\\'); break;
            case '/': out.push_back('/'); break;
            case 'b': out.push_back('\b'); break;
            case 'f': out.push_back('\f'); break;
            case 'n': out.push_back('\n'); break;
            case 'r': out.push_back('\r'); break;
            case 't': out.push_back('\t'); break;
            case 'u': {
                if (pos_ + 4 > text_.size()) fail("invalid unicode escape");
                unsigned code = 0;
                for (int i = 0; i < 4; ++i) {
                    const char h = text_[pos_++];
                    code <<= 4;
                    if (h >= '0' && h <= '9') code |= static_cast<unsigned>(h - '0');
                    else if (h >= 'a' && h <= 'f') code |= static_cast<unsigned>(h - 'a' + 10);
                    else if (h >= 'A' && h <= 'F') code |= static_cast<unsigned>(h - 'A' + 10);
                    else fail("invalid unicode escape");
                }
                if (code < 0x80) {
                    out.push_back(static_cast<char>(code));
                } else if (code < 0x800) {
                    out.push_back(static_cast<char>(0xC0 | (code >> 6)));
                    out.push_back(static_cast<char>(0x80 | (code & 0x3F)));
                } else {
                    out.push_back(static_cast<char>(0xE0 | (code >> 12)));
                    out.push_back(static_cast<char>(0x80 | ((code >> 6) & 0x3F)));
                    out.push_back(static_cast<char>(0x80 | (code & 0x3F)));
                }
                break;
            }
            default: fail("invalid escape sequence");
            }
        }
        fail("unterminated string");
    }

    JsonValue parse_number() {
        const std::size_t start = pos_;
        if (peek() == '-') ++pos_;
        while (pos_ < text_.size() && text_[pos_] >= '0' && text_[pos_] <= '9') ++pos_;
        if (peek() == '.') {
            ++pos_;
            while (pos_ < text_.size() && text_[pos_] >= '0' && text_[pos_] <= '9') ++pos_;
        }
        if (peek() == 'e' || peek() == 'E') {
            ++pos_;
            if (peek() == '+' || peek() == '-') ++pos_;
            while (pos_ < text_.size() && text_[pos_] >= '0' && text_[pos_] <= '9') ++pos_;
        }
        const std::string token = text_.substr(start, pos_ - start);
        JsonValue value;
        value.type = JsonValue::Type::Number;
        try {
            value.number = std::stod(token);
        } catch (...) {
            fail("invalid number");
        }
        return value;
    }

    const std::string& text_;
    std::size_t pos_ = 0;
};

std::string json_escape_config(const std::string& input) {
    std::string out;
    out.reserve(input.size() + 8);
    for (const unsigned char c : input) {
        switch (c) {
        case '"': out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:
            if (c < 0x20) {
                char buffer[8];
                std::snprintf(buffer, sizeof(buffer), "\\u%04x", c);
                out += buffer;
            } else {
                out.push_back(static_cast<char>(c));
            }
            break;
        }
    }
    return out;
}

std::string serialize_json(const JsonValue& value) {
    switch (value.type) {
    case JsonValue::Type::Null: return "null";
    case JsonValue::Type::Bool: return value.boolean ? "true" : "false";
    case JsonValue::Type::Number: {
        std::ostringstream os;
        if (value.number == std::floor(value.number) && std::fabs(value.number) < 9.0e15) {
            os << static_cast<std::int64_t>(value.number);
        } else {
            os << value.number;
        }
        return os.str();
    }
    case JsonValue::Type::String: return "\"" + json_escape_config(value.string) + "\"";
    case JsonValue::Type::Array: {
        std::string out = "[";
        for (std::size_t i = 0; i < value.array.size(); ++i) {
            if (i > 0) out += ",";
            out += serialize_json(value.array[i]);
        }
        return out + "]";
    }
    case JsonValue::Type::Object: {
        std::string out = "{";
        bool first = true;
        for (const auto& [key, item] : value.object) {
            if (!first) out += ",";
            first = false;
            out += "\"" + json_escape_config(key) + "\":" + serialize_json(item);
        }
        return out + "}";
    }
    }
    return "null";
}

void flatten_json(const JsonValue& value, const std::string& prefix,
                  std::map<std::string, ConfigValue>& out) {
    switch (value.type) {
    case JsonValue::Type::Object:
        for (const auto& [key, item] : value.object) {
            const std::string path = prefix.empty() ? key : prefix + "." + key;
            flatten_json(item, path, out);
        }
        break;
    case JsonValue::Type::Null:
        out[prefix] = ConfigValue{};
        break;
    case JsonValue::Type::Bool:
        out[prefix] = value.boolean;
        break;
    case JsonValue::Type::Number: {
        if (value.number == std::floor(value.number) && std::fabs(value.number) < 9.0e15) {
            out[prefix] = static_cast<std::int64_t>(value.number);
        } else {
            out[prefix] = value.number;
        }
        break;
    }
    case JsonValue::Type::String:
        out[prefix] = value.string;
        break;
    case JsonValue::Type::Array:
        out[prefix] = serialize_json(value);
        break;
    }
}

// ---------------------------------------------------------------------------
// Минимальный парсер подмножества YAML (отображения, скаляры, встроенные и блочные последовательности)
// ---------------------------------------------------------------------------

std::string strip_yaml_comment(const std::string& line) {
    bool in_single = false;
    bool in_double = false;
    for (std::size_t i = 0; i < line.size(); ++i) {
        const char c = line[i];
        if (c == '\'' && !in_double) {
            in_single = !in_single;
        } else if (c == '"' && !in_single && (i == 0 || line[i - 1] != '\\')) {
            in_double = !in_double;
        } else if (c == '#' && !in_single && !in_double &&
                   (i == 0 || std::isspace(static_cast<unsigned char>(line[i - 1])))) {
            return line.substr(0, i);
        }
    }
    return line;
}

std::size_t yaml_find_colon(const std::string& text) {
    bool in_single = false;
    bool in_double = false;
    for (std::size_t i = 0; i < text.size(); ++i) {
        const char c = text[i];
        if (c == '\'' && !in_double) in_single = !in_single;
        else if (c == '"' && !in_single && (i == 0 || text[i - 1] != '\\')) in_double = !in_double;
        else if (c == ':' && !in_single && !in_double) {
            if (i + 1 == text.size() || std::isspace(static_cast<unsigned char>(text[i + 1]))) {
                return i;
            }
        }
    }
    return std::string::npos;
}

std::string yaml_unquote(const std::string& text) {
    if (text.size() >= 2 && text.front() == '\'' && text.back() == '\'') {
        return text.substr(1, text.size() - 2);
    }
    if (text.size() >= 2 && text.front() == '"' && text.back() == '"') {
        std::string out;
        for (std::size_t i = 1; i + 1 < text.size(); ++i) {
            if (text[i] == '\\' && i + 2 < text.size()) {
                const char next = text[++i];
                switch (next) {
                case 'n': out.push_back('\n'); break;
                case 't': out.push_back('\t'); break;
                case 'r': out.push_back('\r'); break;
                case '"': out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                default: out.push_back(next); break;
                }
            } else {
                out.push_back(text[i]);
            }
        }
        return out;
    }
    return text;
}

bool yaml_is_quoted(const std::string& text) {
    return text.size() >= 2 &&
           ((text.front() == '\'' && text.back() == '\'') ||
            (text.front() == '"' && text.back() == '"'));
}

ConfigValue yaml_parse_scalar(const std::string& raw);

std::string yaml_inline_json(const std::string& text) {
    const std::string trimmed = detail::trim_copy(text);
    if (trimmed.empty()) {
        return "null";
    }
    if (trimmed.front() == '[' && trimmed.back() == ']') {
        const std::string body = trimmed.substr(1, trimmed.size() - 2);
        std::string out = "[";
        std::size_t start = 0;
        int depth = 0;
        bool in_single = false;
        bool in_double = false;
        bool first = true;
        for (std::size_t i = 0; i <= body.size(); ++i) {
            const char c = i < body.size() ? body[i] : ',';
            if (c == '\'' && !in_double) in_single = !in_single;
            else if (c == '"' && !in_single) in_double = !in_double;
            if (!in_single && !in_double) {
                if (c == '[' || c == '{') ++depth;
                else if (c == ']' || c == '}') --depth;
            }
            if (c == ',' && depth == 0 && !in_single && !in_double) {
                const std::string item = detail::trim_copy(body.substr(start, i - start));
                if (!item.empty()) {
                    if (!first) out += ",";
                    first = false;
                    out += yaml_inline_json(item);
                }
                start = i + 1;
            }
        }
        return out + "]";
    }
    if (trimmed.front() == '{' && trimmed.back() == '}') {
        const std::string body = trimmed.substr(1, trimmed.size() - 2);
        std::string out = "{";
        std::size_t start = 0;
        int depth = 0;
        bool first = true;
        for (std::size_t i = 0; i <= body.size(); ++i) {
            const char c = i < body.size() ? body[i] : ',';
            if (c == '[' || c == '{') ++depth;
            if (c == ']' || c == '}') --depth;
            if (c == ',' && depth == 0) {
                const std::string item = detail::trim_copy(body.substr(start, i - start));
                const std::size_t colon = yaml_find_colon(item);
                if (colon != std::string::npos) {
                    if (!first) out += ",";
                    first = false;
                    out += "\"" + json_escape_config(yaml_unquote(detail::trim_copy(item.substr(0, colon)))) +
                           "\":" + yaml_inline_json(item.substr(colon + 1));
                }
                start = i + 1;
            }
        }
        return out + "}";
    }
    if (yaml_is_quoted(trimmed)) {
        return "\"" + json_escape_config(yaml_unquote(trimmed)) + "\"";
    }
    const std::string lower = lowercase_copy(trimmed);
    if (lower == "true") return "true";
    if (lower == "false") return "false";
    if (lower == "null" || lower == "~") return "null";
    return "\"" + json_escape_config(trimmed) + "\"";
}

std::string environment_value(const char* name);

// Подстановка ${ENV_VAR} и ${ENV_VAR:-default} в YAML-значениях.
// Раньше секреты в config/jarvis.yaml (${TIMESCALEDB_PASSWORD} и т.п.)
// оставались в конфиге буквальными строками.
std::string expand_yaml_env(const std::string& text) {
    if (text.find("${") == std::string::npos) {
        return text;
    }
    std::string out;
    out.reserve(text.size());
    std::size_t pos = 0;
    while (pos < text.size()) {
        const std::size_t start = text.find("${", pos);
        if (start == std::string::npos) {
            out.append(text, pos, std::string::npos);
            break;
        }
        out.append(text, pos, start - pos);
        const std::size_t end = text.find('}', start + 2);
        if (end == std::string::npos) {
            out.append(text, start, std::string::npos);
            break;
        }
        const std::string expr = text.substr(start + 2, end - start - 2);
        std::string name = expr;
        std::string fallback;
        bool has_default = false;
        const std::size_t sep = expr.find(":-");
        if (sep != std::string::npos) {
            name = expr.substr(0, sep);
            fallback = expr.substr(sep + 2);
            has_default = true;
        }
        bool valid = !name.empty();
        for (const char c : name) {
            if (!(std::isalnum(static_cast<unsigned char>(c)) || c == '_')) {
                valid = false;
                break;
            }
        }
        if (!valid) {
            out.append(text, start, end - start + 1);
            pos = end + 1;
            continue;
        }
        const std::string value = environment_value(name.c_str());
        if (!value.empty()) {
            out += value;
        } else if (has_default) {
            out += fallback;
        }
        pos = end + 1;
    }
    return out;
}

ConfigValue yaml_parse_scalar(const std::string& raw) {
    const std::string text = detail::trim_copy(expand_yaml_env(raw));
    if (text.empty()) {
        return ConfigValue{};
    }
    if (text.front() == '[' || text.front() == '{') {
        return ConfigValue{yaml_inline_json(text)};
    }
    if (yaml_is_quoted(text)) {
        return ConfigValue{yaml_unquote(text)};
    }
    const std::string lower = lowercase_copy(text);
    if (lower == "true" || lower == "yes" || lower == "on") return ConfigValue{true};
    if (lower == "false" || lower == "no" || lower == "off") return ConfigValue{false};
    if (lower == "null" || lower == "~") return ConfigValue{};
    char* end = nullptr;
    errno = 0;
    const long long integer = std::strtoll(text.c_str(), &end, 10);
    if (errno == 0 && end != text.c_str() && *end == '\0') {
        return ConfigValue{static_cast<std::int64_t>(integer)};
    }
    end = nullptr;
    errno = 0;
    const double number = std::strtod(text.c_str(), &end);
    if (errno == 0 && end != text.c_str() && *end == '\0' &&
        (text.find('.') != std::string::npos || text.find('e') != std::string::npos ||
         text.find('E') != std::string::npos)) {
        return ConfigValue{number};
    }
    return ConfigValue{text};
}

struct YamlLine {
    int indent = 0;
    std::string content;
};

void yaml_parse_mapping(const std::vector<YamlLine>& lines, std::size_t& index, int indent,
                        const std::string& prefix, std::map<std::string, ConfigValue>& out);

void yaml_parse_sequence(const std::vector<YamlLine>& lines, std::size_t& index, int indent,
                         const std::string& prefix, std::map<std::string, ConfigValue>& out) {
    std::string json = "[";
    bool first = true;
    while (index < lines.size() && lines[index].indent == indent &&
           !lines[index].content.empty() && lines[index].content[0] == '-') {
        std::string item = detail::trim_copy(lines[index].content.substr(1));
        ++index;
        if (item.empty()) {
            if (index < lines.size() && lines[index].indent > indent) {
                const std::string child_prefix = prefix + "." + std::to_string(100000 + index);
                if (!lines[index].content.empty() && lines[index].content[0] == '-') {
                    yaml_parse_sequence(lines, index, lines[index].indent, child_prefix, out);
                } else {
                    yaml_parse_mapping(lines, index, lines[index].indent, child_prefix, out);
                }
            }
            continue;
        }
        if (yaml_find_colon(item) != std::string::npos && item.front() != '[' && item.front() != '{') {
            const std::size_t colon = yaml_find_colon(item);
            const std::string key = detail::trim_copy(item.substr(0, colon));
            const std::string value = detail::trim_copy(item.substr(colon + 1));
            if (!first) json += ",";
            first = false;
            json += "{\"" + json_escape_config(yaml_unquote(key)) + "\":" +
                    (value.empty() ? "null" : yaml_inline_json(value));
            // Additional mapping keys belonging to the same sequence item.
            std::string extra;
            while (index < lines.size() && lines[index].indent > indent) {
                const YamlLine& nested = lines[index];
                const std::size_t nested_colon = yaml_find_colon(nested.content);
                if (nested_colon == std::string::npos) {
                    ++index;
                    continue;
                }
                const std::string nested_key = detail::trim_copy(nested.content.substr(0, nested_colon));
                const std::string nested_value = detail::trim_copy(nested.content.substr(nested_colon + 1));
                extra += ",\"" + json_escape_config(yaml_unquote(nested_key)) + "\":" +
                         (nested_value.empty() ? "null" : yaml_inline_json(nested_value));
                ++index;
            }
            json += extra + "}";
        } else {
            if (!first) json += ",";
            first = false;
            json += yaml_inline_json(item);
        }
    }
    json += "]";
    out[prefix] = ConfigValue{json};
}

void yaml_parse_mapping(const std::vector<YamlLine>& lines, std::size_t& index, int indent,
                        const std::string& prefix, std::map<std::string, ConfigValue>& out) {
    while (index < lines.size()) {
        const YamlLine& line = lines[index];
        if (line.indent < indent) {
            return;
        }
        if (line.indent > indent) {
            ++index;
            continue;
        }
        if (!line.content.empty() && line.content[0] == '-') {
            return;
        }
        const std::size_t colon = yaml_find_colon(line.content);
        if (colon == std::string::npos) {
            throw std::runtime_error("YAML parse error: expected 'key: value' near '" + line.content + "'");
        }
        std::string key = detail::trim_copy(line.content.substr(0, colon));
        if (yaml_is_quoted(key)) {
            key = yaml_unquote(key);
        }
        const std::string rest = detail::trim_copy(line.content.substr(colon + 1));
        const std::string full = prefix.empty() ? key : prefix + "." + key;
        ++index;
        if (rest.empty() || rest == "|" || rest == ">") {
            if (index < lines.size() && lines[index].indent > indent) {
                const int child_indent = lines[index].indent;
                if (!lines[index].content.empty() && lines[index].content[0] == '-') {
                    yaml_parse_sequence(lines, index, child_indent, full, out);
                } else {
                    yaml_parse_mapping(lines, index, child_indent, full, out);
                }
            } else {
                out[full] = ConfigValue{};
            }
        } else {
            out[full] = yaml_parse_scalar(rest);
        }
    }
}

std::map<std::string, ConfigValue> parse_yaml_flat(const std::string& text) {
    std::vector<YamlLine> lines;
    std::istringstream input(text);
    std::string raw;
    while (std::getline(input, raw)) {
        if (!raw.empty() && raw.back() == '\r') {
            raw.pop_back();
        }
        const std::string without_comment = strip_yaml_comment(raw);
        int indent = 0;
        std::size_t pos = 0;
        while (pos < without_comment.size() && (without_comment[pos] == ' ' || without_comment[pos] == '\t')) {
            indent += without_comment[pos] == '\t' ? 2 : 1;
            ++pos;
        }
        const std::string content = detail::trim_copy(without_comment.substr(pos));
        if (content.empty() || content == "---" || content == "...") {
            continue;
        }
        lines.push_back(YamlLine{indent, content});
    }
    std::map<std::string, ConfigValue> out;
    std::size_t index = 0;
    if (!lines.empty()) {
        yaml_parse_mapping(lines, index, lines.front().indent, "", out);
    }
    return out;
}

std::map<std::string, ConfigValue> parse_config_text(const std::string& text,
                                                     const std::string& extension) {
    const std::string ext = lowercase_copy(extension);
    std::size_t first = text.find_first_not_of(" \t\r\n");
    const bool looks_json = first != std::string::npos && (text[first] == '{' || text[first] == '[');
    if (ext == ".json" || (ext != ".yaml" && ext != ".yml" && looks_json)) {
        JsonValue root = JsonParser(text).parse();
        if (root.type != JsonValue::Type::Object) {
            throw std::runtime_error("configuration root must be a JSON object");
        }
        std::map<std::string, ConfigValue> out;
        flatten_json(root, "", out);
        return out;
    }
    return parse_yaml_flat(text);
}

#ifdef _WIN32
std::wstring widen_config(const std::string& text) {
    if (text.empty()) {
        return {};
    }
    const int size = MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0);
    std::wstring out(static_cast<std::size_t>(size), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), out.data(), size);
    return out;
}

bool http_get(const std::string& url, const std::string& token, std::string& response,
              int timeout_ms) {
    const std::size_t scheme_end = url.find("://");
    if (scheme_end == std::string::npos) {
        return false;
    }
    const bool secure = lowercase_copy(url.substr(0, scheme_end)) == "https";
    const std::string rest = url.substr(scheme_end + 3);
    const std::size_t slash = rest.find('/');
    const std::string host_port = slash == std::string::npos ? rest : rest.substr(0, slash);
    const std::string path = slash == std::string::npos ? "/" : rest.substr(slash);
    std::string host = host_port;
    INTERNET_PORT port = secure ? INTERNET_DEFAULT_HTTPS_PORT : INTERNET_DEFAULT_HTTP_PORT;
    const std::size_t colon = host_port.rfind(':');
    if (colon != std::string::npos && host_port.find(']') == std::string::npos) {
        host = host_port.substr(0, colon);
        try {
            port = static_cast<INTERNET_PORT>(std::stoi(host_port.substr(colon + 1)));
        } catch (...) {
            return false;
        }
    }
    HINTERNET session = WinHttpOpen(L"Jarvis/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                    WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (session == nullptr) {
        return false;
    }
    WinHttpSetTimeouts(session, timeout_ms, timeout_ms, timeout_ms, timeout_ms);
    HINTERNET connection = WinHttpConnect(session, widen_config(host).c_str(), port, 0);
    if (connection == nullptr) {
        WinHttpCloseHandle(session);
        return false;
    }
    HINTERNET request = WinHttpOpenRequest(connection, L"GET", widen_config(path).c_str(), nullptr,
                                           WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                           secure ? WINHTTP_FLAG_SECURE : 0);
    if (request == nullptr) {
        WinHttpCloseHandle(connection);
        WinHttpCloseHandle(session);
        return false;
    }
    std::wstring headers = L"Accept: application/json\r\n";
    if (!token.empty()) {
        headers += L"X-Vault-Token: " + widen_config(token) + L"\r\n";
    }
    bool ok = WinHttpSendRequest(request, headers.c_str(), static_cast<DWORD>(-1),
                                 WINHTTP_NO_REQUEST_DATA, 0, 0, 0) != FALSE;
    if (ok) {
        ok = WinHttpReceiveResponse(request, nullptr) != FALSE;
    }
    DWORD status = 0;
    DWORD status_size = sizeof(status);
    bool success = false;
    if (ok && WinHttpQueryHeaders(request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                  WINHTTP_HEADER_NAME_BY_INDEX, &status, &status_size,
                                  WINHTTP_NO_HEADER_INDEX)) {
        success = status >= 200 && status < 300;
    }
    if (ok) {
        DWORD available = 0;
        while (WinHttpQueryDataAvailable(request, &available) && available > 0) {
            std::string chunk(available, '\0');
            DWORD read = 0;
            if (!WinHttpReadData(request, chunk.data(), available, &read)) {
                break;
            }
            response.append(chunk.data(), read);
        }
    }
    WinHttpCloseHandle(request);
    WinHttpCloseHandle(connection);
    WinHttpCloseHandle(session);
    return success;
}
#else
bool http_get(const std::string&, const std::string&, std::string&, int) {
    return false;
}
#endif

std::string environment_value(const char* name) {
#ifdef _WIN32
    const DWORD size = GetEnvironmentVariableA(name, nullptr, 0);
    if (size == 0) {
        return {};
    }
    std::string buffer(size, '\0');
    const DWORD written = GetEnvironmentVariableA(name, buffer.data(), size);
    buffer.resize(written);
    return buffer;
#else
    const char* value = std::getenv(name);
    return value != nullptr ? std::string(value) : std::string();
#endif
}

std::vector<std::string> environment_names() {
    std::vector<std::string> names;
#ifdef _WIN32
    LPCH block = GetEnvironmentStringsA();
    if (block == nullptr) {
        return names;
    }
    const char* current = block;
    while (*current != '\0') {
        const std::string entry(current);
        const std::size_t equals = entry.find('=');
        if (equals != std::string::npos && equals > 0) {
            names.push_back(entry.substr(0, equals));
        }
        current += entry.size() + 1;
    }
    FreeEnvironmentStringsA(block);
#else
    extern char** environ;
    for (char** item = environ; item != nullptr && *item != nullptr; ++item) {
        const std::string entry(*item);
        const std::size_t equals = entry.find('=');
        if (equals != std::string::npos) {
            names.push_back(entry.substr(0, equals));
        }
    }
#endif
    return names;
}

ConfigValue infer_env_value(const std::string& text) {
    const std::string trimmed = detail::trim_copy(text);
    const std::string lower = lowercase_copy(trimmed);
    if (lower == "true" || lower == "yes" || lower == "on") return ConfigValue{true};
    if (lower == "false" || lower == "no" || lower == "off") return ConfigValue{false};
    char* end = nullptr;
    errno = 0;
    const long long integer = std::strtoll(trimmed.c_str(), &end, 10);
    if (errno == 0 && end != trimmed.c_str() && *end == '\0') {
        return ConfigValue{static_cast<std::int64_t>(integer)};
    }
    end = nullptr;
    errno = 0;
    const double number = std::strtod(trimmed.c_str(), &end);
    if (errno == 0 && end != trimmed.c_str() && *end == '\0' &&
        (trimmed.find('.') != std::string::npos || trimmed.find('e') != std::string::npos ||
         trimmed.find('E') != std::string::npos)) {
        return ConfigValue{number};
    }
    return ConfigValue{trimmed};
}

bool env_value_matches_type(const ConfigValue& existing, const std::string& text, ConfigValue& out) {
    const std::string trimmed = detail::trim_copy(text);
    if (std::holds_alternative<bool>(existing)) {
        const std::string lower = lowercase_copy(trimmed);
        if (lower == "true" || lower == "1" || lower == "yes" || lower == "on") {
            out = true;
            return true;
        }
        if (lower == "false" || lower == "0" || lower == "no" || lower == "off") {
            out = false;
            return true;
        }
        return false;
    }
    if (std::holds_alternative<std::int64_t>(existing)) {
        char* end = nullptr;
        errno = 0;
        const long long value = std::strtoll(trimmed.c_str(), &end, 10);
        if (errno != 0 || end == trimmed.c_str() || *end != '\0') {
            return false;
        }
        out = static_cast<std::int64_t>(value);
        return true;
    }
    if (std::holds_alternative<double>(existing)) {
        char* end = nullptr;
        errno = 0;
        const double value = std::strtod(trimmed.c_str(), &end);
        if (errno != 0 || end == trimmed.c_str() || *end != '\0') {
            return false;
        }
        out = value;
        return true;
    }
    out = trimmed;
    return true;
}

} // namespace

ConfigValidationError::ConfigValidationError(std::vector<std::string> errors)
    : std::runtime_error([&errors] {
          std::string message = "configuration validation failed:";
          for (const auto& error : errors) {
              message += "\n  - " + error;
          }
          return message;
      }()),
      errors_(std::move(errors)) {}

Config::Config(Logger* logger)
    : logger_(logger != nullptr ? logger : &Logger::instance()) {
    std::map<std::string, ConfigValue> defaults;
    apply_defaults(defaults);
    std::unique_lock<std::shared_mutex> lock(mutex_);
    values_ = std::move(defaults);
}

Config::Config(const std::string& path, Logger* logger)
    : logger_(logger != nullptr ? logger : &Logger::instance()),
      root_path_(path) {
    std::map<std::string, ConfigValue> defaults;
    apply_defaults(defaults);
    {
        std::unique_lock<std::shared_mutex> lock(mutex_);
        values_ = std::move(defaults);
    }
    rebuild(true);
}

std::string Config::to_string(const Value& value) {
    return detail::value_to_string(value);
}

void Config::apply_defaults(std::map<std::string, ConfigValue>& target) const {
    const auto put = [&target](const std::string& key, ConfigValue value) {
        target.emplace(key, std::move(value));
    };
    put("general.name", std::string("jarvis"));
    put("general.version", std::string("1.0.0"));
    put("general.environment", std::string("production"));
    put("general.log_level", std::string("info"));

    put("sensors.network.enabled", true);
    put("sensors.network.interfaces", std::string(""));
    put("sensors.network.bpf_filter", std::string(""));
    put("sensors.endpoint.enabled", false);
    put("sensors.endpoint.edr_integration", std::string(""));
    put("sensors.logs.enabled", true);
    put("sensors.logs.sources", std::string("[]"));

    put("ml.models_path", std::string("models"));
    put("ml.inference_threads", static_cast<std::int64_t>(4));
    put("ml.gpu_enabled", false);
    put("ml.models.anomaly_detector.path", std::string("models/anomaly_detector.onnx"));
    put("ml.models.anomaly_detector.threshold", 0.85);
    put("ml.models.malware_classifier.path", std::string("models/malware_classifier.onnx"));
    put("ml.models.malware_classifier.threshold", 0.90);

    put("response.auto_response", false);
    put("response.require_approval_for", std::string("[]"));
    put("response.playbooks_path", std::string("playbooks"));

    put("security.encryption.algorithm", std::string("aes-256-gcm"));
    put("security.encryption.key_rotation_days", static_cast<std::int64_t>(90));
    put("security.authentication.mfa_required", true);
    put("security.authentication.session_timeout", static_cast<std::int64_t>(3600));
    put("security.audit.enabled", true);
    put("security.audit.retention_days", static_cast<std::int64_t>(365));

    put("integrations.siem.type", std::string(""));
    put("integrations.siem.url", std::string(""));
    put("integrations.siem.credentials", std::string(""));
    put("integrations.firewall.type", std::string(""));
    put("integrations.firewall.url", std::string(""));
    put("integrations.firewall.credentials", std::string(""));
}

bool Config::load_file_into(std::map<std::string, ConfigValue>& target, const std::string& path,
                            int depth, std::vector<std::string>* chain) const {
    if (depth > 8) {
        if (logger_ != nullptr) {
            logger_->error("configuration inheritance is too deep",
                           Logger::make_context({{"path", path}}));
        }
        return false;
    }
    std::error_code ec;
    if (!std::filesystem::exists(path, ec)) {
        if (logger_ != nullptr) {
            logger_->warn("configuration file not found, keeping defaults",
                          Logger::make_context({{"path", path}}));
        }
        return false;
    }
    std::ifstream input(path, std::ios::binary);
    if (!input.is_open()) {
        if (logger_ != nullptr) {
            logger_->error("cannot open configuration file",
                           Logger::make_context({{"path", path}}));
        }
        return false;
    }
    std::ostringstream buffer;
    buffer << input.rdbuf();
    std::map<std::string, ConfigValue> parsed;
    try {
        parsed = parse_config_text(buffer.str(), std::filesystem::path(path).extension().string());
    } catch (const std::exception& e) {
        if (logger_ != nullptr) {
            logger_->error("configuration file is invalid: " + std::string(e.what()),
                           Logger::make_context({{"path", path}}));
        }
        return false;
    }
    const auto base = parsed.find("extends");
    if (base == parsed.end()) {
        const auto include = parsed.find("include");
        if (include != parsed.end()) {
            const std::string parent = detail::value_to_string(include->second);
            if (!parent.empty()) {
                load_file_into(target,
                               (std::filesystem::path(path).parent_path() / parent).string(),
                               depth + 1, chain);
            }
        }
    } else {
        const std::string parent = detail::value_to_string(base->second);
        if (!parent.empty()) {
            load_file_into(target,
                           (std::filesystem::path(path).parent_path() / parent).string(),
                           depth + 1, chain);
        }
        parsed.erase(base);
    }
    parsed.erase("include");
    for (auto& [key, value] : parsed) {
        target[key] = std::move(value);
    }
    if (chain != nullptr) {
        chain->push_back(path);
    }
    return true;
}

bool Config::load_from_file(const std::string& path) {
    std::map<std::string, ConfigValue> parsed;
    apply_defaults(parsed);
    if (!load_file_into(parsed, path)) {
        return false;
    }
    std::map<std::string, std::string> changes;
    {
        std::unique_lock<std::shared_mutex> lock(mutex_);
        for (const auto& [key, value] : parsed) {
            const auto existing = values_.find(key);
            if (existing == values_.end() || detail::value_to_string(existing->second) !=
                                                detail::value_to_string(value)) {
                changes[key] = detail::value_to_string(value);
            }
        }
        for (auto& [key, value] : parsed) {
            values_[key] = std::move(value);
        }
    }
    notify(changes);
    if (logger_ != nullptr) {
        logger_->info("configuration loaded from file",
                      Logger::make_context({{"path", path}}));
    }
    return true;
}

std::size_t Config::apply_environment(std::map<std::string, ConfigValue>& target,
                                      const std::string& prefix) const {
    std::size_t applied = 0;
    for (const std::string& name : environment_names()) {
        if (name.size() <= prefix.size() || name.compare(0, prefix.size(), prefix) != 0) {
            continue;
        }
        const std::string raw = environment_value(name.c_str());
        const std::string candidate = lowercase_copy(name.substr(prefix.size()));

        std::vector<std::string> matches;
        const auto direct = target.find(candidate);
        if (direct != target.end()) {
            matches.push_back(candidate);
        } else {
            const std::string normalized_prefix = detail::normalize_key(candidate) + ".";
            for (const auto& [key, value] : target) {
                (void)value;
                if (detail::normalize_key(key) == normalized_prefix.substr(0, normalized_prefix.size() - 1)) {
                    matches.push_back(key);
                    break;
                }
            }
            if (matches.empty()) {
                for (const auto& [key, value] : target) {
                    (void)value;
                    const std::string normalized_key = detail::normalize_key(key);
                    if (normalized_key.size() > normalized_prefix.size() &&
                        normalized_key.compare(normalized_key.size() - normalized_prefix.size(),
                                               normalized_prefix.size(), normalized_prefix) == 0) {
                        matches.push_back(key);
                    }
                }
            }
        }
        if (matches.empty()) {
            std::string fresh_key = candidate;
            for (char& c : fresh_key) {
                if (c == '_') {
                    c = '.';
                }
            }
            target[fresh_key] = infer_env_value(raw);
            ++applied;
            continue;
        }
        for (const std::string& key : matches) {
            ConfigValue converted;
            const auto existing = target.find(key);
            if (existing != target.end() &&
                env_value_matches_type(existing->second, raw, converted)) {
                if (detail::value_to_string(existing->second) != detail::value_to_string(converted)) {
                    existing->second = std::move(converted);
                    ++applied;
                }
            } else if (existing == target.end()) {
                target[key] = infer_env_value(raw);
                ++applied;
            } else if (logger_ != nullptr) {
                logger_->warn("environment variable has invalid format, default is used",
                              Logger::make_context({{"variable", name},
                                                    {"key", key},
                                                    {"value", raw}}));
            }
        }
    }
    return applied;
}

std::size_t Config::load_from_env(const std::string& prefix) {
    std::map<std::string, ConfigValue> updated;
    {
        std::shared_lock<std::shared_mutex> lock(mutex_);
        updated = values_;
    }
    const std::size_t applied = apply_environment(updated, prefix);
    std::map<std::string, std::string> changes;
    {
        std::unique_lock<std::shared_mutex> lock(mutex_);
        for (const auto& [key, value] : updated) {
            const auto existing = values_.find(key);
            if (existing == values_.end() ||
                detail::value_to_string(existing->second) != detail::value_to_string(value)) {
                changes[key] = detail::value_to_string(value);
            }
        }
        values_.swap(updated);
    }
    notify(changes);
    if (logger_ != nullptr) {
        logger_->info("configuration loaded from environment",
                      Logger::make_context({{"prefix", prefix},
                                            {"applied", std::to_string(applied)}}));
    }
    return applied;
}

bool Config::apply_vault(std::map<std::string, ConfigValue>& target) const {
    if (vault_url_.empty()) {
        return true;
    }
    std::string url = vault_url_;
    if (!vault_path_.empty() && url.find(vault_path_) == std::string::npos) {
        if (!url.empty() && url.back() != '/') {
            url.push_back('/');
        }
        if (!vault_path_.empty() && vault_path_.front() == '/') {
            url += vault_path_.substr(1);
        } else {
            url += vault_path_;
        }
    }
    std::string response;
    if (!http_get(url, vault_token_, response, 5000)) {
        if (logger_ != nullptr) {
            logger_->critical("Vault is unavailable: secrets were not loaded",
                              Logger::make_context({{"url", vault_url_}}));
        }
        return false;
    }
    try {
        JsonValue root = JsonParser(response).parse();
        if (root.type != JsonValue::Type::Object) {
            throw std::runtime_error("vault response is not an object");
        }
        const JsonValue* secrets = &root;
        const auto data = root.object.find("data");
        if (data != root.object.end() && data->second.type == JsonValue::Type::Object) {
            secrets = &data->second;
            const auto inner = data->second.object.find("data");
            if (inner != data->second.object.end() && inner->second.type == JsonValue::Type::Object) {
                secrets = &inner->second;
            }
        }
        std::map<std::string, ConfigValue> flat;
        flatten_json(*secrets, "", flat);
        for (auto& [key, value] : flat) {
            target[key] = std::move(value);
        }
    } catch (const std::exception& e) {
        if (logger_ != nullptr) {
            logger_->critical("Vault response cannot be parsed: " + std::string(e.what()),
                              Logger::make_context({{"url", vault_url_}}));
        }
        return false;
    }
    if (logger_ != nullptr) {
        logger_->info("secrets loaded from Vault", Logger::make_context({{"url", vault_url_}}));
    }
    return true;
}

bool Config::load_from_vault(const std::string& vault_url, const std::string& token,
                             const std::string& secrets_path) {
    std::map<std::string, ConfigValue> updated;
    {
        std::shared_lock<std::shared_mutex> lock(mutex_);
        updated = values_;
    }
    {
        std::lock_guard<std::mutex> lock(pipeline_mutex_);
        vault_url_ = vault_url;
        vault_token_ = token;
        vault_path_ = secrets_path;
    }
    const bool ok = apply_vault(updated);
    std::map<std::string, std::string> changes;
    {
        std::unique_lock<std::shared_mutex> lock(mutex_);
        for (const auto& [key, value] : updated) {
            const auto existing = values_.find(key);
            if (existing == values_.end() ||
                detail::value_to_string(existing->second) != detail::value_to_string(value)) {
                changes[key] = detail::value_to_string(value);
            }
        }
        values_.swap(updated);
    }
    notify(changes);
    return ok;
}

void Config::load(const std::string& path) {
    {
        std::lock_guard<std::mutex> lock(pipeline_mutex_);
        root_path_ = path;
    }
    rebuild(true);
}

bool Config::reload() {
    if (root_path_.empty()) {
        if (logger_ != nullptr) {
            logger_->warn("configuration reload requested but no configuration file is set");
        }
        return false;
    }
    return rebuild(false);
}

bool Config::rebuild(bool throw_on_validation) {
    std::lock_guard<std::mutex> pipeline_lock(pipeline_mutex_);
    std::map<std::string, ConfigValue> fresh;
    apply_defaults(fresh);
    std::vector<std::string> chain;
    if (!root_path_.empty()) {
        load_file_into(fresh, root_path_, 0, &chain);
    }

    std::string profile = profile_;
    if (profile.empty()) {
        profile = environment_value("JARVIS_PROFILE");
    }
    if (profile.empty()) {
        const auto environment_key = fresh.find("general.environment");
        if (environment_key != fresh.end()) {
            const std::string value = lowercase_copy(detail::value_to_string(environment_key->second));
            if (value == "development" || value == "dev" || value == "staging" ||
                value == "production" || value == "test") {
                profile = value;
            }
        }
    }
    if (!profile.empty()) {
        for (const std::string& file : chain) {
            const std::filesystem::path source(file);
            const std::filesystem::path overlay =
                source.parent_path() /
                (source.stem().string() + "." + profile + source.extension().string());
            std::error_code ec;
            if (std::filesystem::exists(overlay, ec)) {
                load_file_into(fresh, overlay.string(), 0);
            }
        }
    }

    apply_environment(fresh, "JARVIS_");
    apply_vault(fresh);

    const std::vector<std::string> errors = validate_map(fresh);
    if (!errors.empty()) {
        if (logger_ != nullptr) {
            logger_->error("configuration validation failed",
                           Logger::make_context({{"errors", std::to_string(errors.size())}}));
            for (const auto& error : errors) {
                logger_->error("validation error: " + error);
            }
        }
        if (throw_on_validation) {
            throw ConfigValidationError(errors);
        }
        return false;
    }

    std::map<std::string, std::string> changes;
    {
        std::unique_lock<std::shared_mutex> lock(mutex_);
        for (const auto& [key, value] : fresh) {
            const auto existing = values_.find(key);
            if (existing == values_.end() ||
                detail::value_to_string(existing->second) != detail::value_to_string(value)) {
                changes[key] = detail::value_to_string(value);
            }
        }
        for (const auto& [key, value] : values_) {
            (void)value;
            if (fresh.count(key) == 0) {
                changes[key] = "";
            }
        }
        values_.swap(fresh);
    }
    notify(changes);
    if (logger_ != nullptr) {
        logger_->info("configuration loaded",
                      Logger::make_context({{"path", root_path_},
                                            {"profile", profile},
                                            {"changed_keys", std::to_string(changes.size())}}));
    }
    return true;
}

std::vector<std::string> Config::validate_map(const std::map<std::string, ConfigValue>& values) const {
    std::vector<std::string> errors;
    const auto contains = [&values](const std::string& key) { return values.count(key) != 0; };
    const auto get_string = [&values](const std::string& key) -> std::optional<std::string> {
        const auto it = values.find(key);
        if (it == values.end() || !std::holds_alternative<std::string>(it->second)) {
            return std::nullopt;
        }
        return std::get<std::string>(it->second);
    };
    const auto get_int = [&values](const std::string& key) -> std::optional<std::int64_t> {
        const auto it = values.find(key);
        if (it == values.end()) {
            return std::nullopt;
        }
        if (const auto* number = std::get_if<std::int64_t>(&it->second)) {
            return *number;
        }
        if (const auto* string = std::get_if<std::string>(&it->second)) {
            char* end = nullptr;
            const long long parsed = std::strtoll(string->c_str(), &end, 10);
            if (end != string->c_str() && *end == '\0') {
                return static_cast<std::int64_t>(parsed);
            }
        }
        return std::nullopt;
    };
    const auto get_double = [&values](const std::string& key) -> std::optional<double> {
        const auto it = values.find(key);
        if (it == values.end()) {
            return std::nullopt;
        }
        if (const auto* number = std::get_if<double>(&it->second)) {
            return *number;
        }
        if (const auto* integer = std::get_if<std::int64_t>(&it->second)) {
            return static_cast<double>(*integer);
        }
        return std::nullopt;
    };
    const auto get_bool = [&values](const std::string& key) -> std::optional<bool> {
        const auto it = values.find(key);
        if (it == values.end()) {
            return std::nullopt;
        }
        if (const auto* flag = std::get_if<bool>(&it->second)) {
            return *flag;
        }
        if (const auto* string = std::get_if<std::string>(&it->second)) {
            const std::string lower = lowercase_copy(detail::trim_copy(*string));
            if (lower == "true") return true;
            if (lower == "false") return false;
        }
        return std::nullopt;
    };

    const auto require_string = [&](const std::string& key, bool allow_empty) {
        if (!contains(key)) {
            errors.push_back("missing required key: " + key);
            return;
        }
        const auto value = get_string(key);
        if (!value) {
            errors.push_back(key + " must be a string");
        } else if (!allow_empty && value->empty()) {
            errors.push_back(key + " must not be empty");
        }
    };
    const auto require_bool = [&](const std::string& key) {
        if (!contains(key)) {
            errors.push_back("missing required key: " + key);
        } else if (!get_bool(key)) {
            errors.push_back(key + " must be a boolean");
        }
    };

    require_string("general.name", false);
    require_string("general.version", false);
    require_string("general.environment", false);
    require_string("general.log_level", false);
    const auto environment = get_string("general.environment");
    if (environment &&
        *environment != "development" && *environment != "dev" && *environment != "staging" &&
        *environment != "production" && *environment != "test") {
        errors.push_back("general.environment must be one of: development, staging, production");
    }
    if (const auto log_level = get_string("general.log_level")) {
        LogLevel parsed{};
        if (!parse_log_level(*log_level, parsed)) {
            errors.push_back("general.log_level must be one of: trace, debug, info, warn, error, critical, security, audit");
        }
    }

    require_bool("sensors.network.enabled");
    require_bool("sensors.endpoint.enabled");
    require_bool("sensors.logs.enabled");
    require_string("sensors.network.interfaces", true);
    require_string("sensors.network.bpf_filter", true);

    require_string("ml.models_path", false);
    if (const auto threads = get_int("ml.inference_threads")) {
        if (*threads < 1 || *threads > 1024) {
            errors.push_back("ml.inference_threads must be in range [1, 1024]");
        }
    } else {
        errors.push_back("ml.inference_threads must be an integer");
    }
    require_bool("ml.gpu_enabled");
    for (const std::string& model : {"anomaly_detector", "malware_classifier"}) {
        const std::string path_key = "ml.models." + model + ".path";
        const std::string threshold_key = "ml.models." + model + ".threshold";
        require_string(path_key, false);
        const auto threshold = get_double(threshold_key);
        if (!threshold) {
            errors.push_back(threshold_key + " must be a number");
        } else if (*threshold < 0.0 || *threshold > 1.0) {
            errors.push_back(threshold_key + " must be in range [0.0, 1.0]");
        }
    }

    require_bool("response.auto_response");
    require_string("response.playbooks_path", false);

    require_string("security.encryption.algorithm", false);
    if (const auto algorithm = get_string("security.encryption.algorithm")) {
        const std::string lower = lowercase_copy(*algorithm);
        if (lower != "aes-256-gcm" && lower != "chacha20-poly1305") {
            errors.push_back("security.encryption.algorithm must be aes-256-gcm or chacha20-poly1305");
        }
    }
    if (const auto days = get_int("security.encryption.key_rotation_days")) {
        if (*days < 1 || *days > 3650) {
            errors.push_back("security.encryption.key_rotation_days must be in range [1, 3650]");
        }
    } else {
        errors.push_back("security.encryption.key_rotation_days must be an integer");
    }
    require_bool("security.authentication.mfa_required");
    if (const auto timeout = get_int("security.authentication.session_timeout")) {
        if (*timeout < 1 || *timeout > 2592000) {
            errors.push_back("security.authentication.session_timeout must be in range [1, 2592000]");
        }
    } else {
        errors.push_back("security.authentication.session_timeout must be an integer");
    }
    require_bool("security.audit.enabled");
    if (const auto days = get_int("security.audit.retention_days")) {
        if (*days < 1) {
            errors.push_back("security.audit.retention_days must be >= 1");
        }
    } else {
        errors.push_back("security.audit.retention_days must be an integer");
    }

    for (const std::string& integration : {"siem", "firewall"}) {
        const std::string type_key = "integrations." + integration + ".type";
        const std::string url_key = "integrations." + integration + ".url";
        require_string(type_key, true);
        require_string(url_key, true);
        const auto type = get_string(type_key);
        const auto url = get_string(url_key);
        if (type && !type->empty() && url && url->empty()) {
            errors.push_back(url_key + " must not be empty when integrations." + integration + ".type is set");
        }
    }
    return errors;
}

std::vector<std::string> Config::validation_errors() const {
    std::map<std::string, ConfigValue> copy;
    {
        std::shared_lock<std::shared_mutex> lock(mutex_);
        copy = values_;
    }
    return validate_map(copy);
}

void Config::validate() const {
    const std::vector<std::string> errors = validation_errors();
    if (!errors.empty()) {
        throw ConfigValidationError(errors);
    }
}

bool Config::has(const std::string& key) const {
    std::shared_lock<std::shared_mutex> lock(mutex_);
    return values_.count(key) != 0;
}

std::optional<Config::Value> Config::find(const std::string& key) const {
    Value value;
    if (!raw_get(key, value)) {
        return std::nullopt;
    }
    return value;
}

bool Config::raw_get(const std::string& key, Value& out) const {
    std::shared_lock<std::shared_mutex> lock(mutex_);
    const auto it = values_.find(key);
    if (it == values_.end()) {
        return false;
    }
    out = it->second;
    return true;
}

std::map<std::string, Config::Value> Config::snapshot() const {
    std::shared_lock<std::shared_mutex> lock(mutex_);
    return values_;
}

std::vector<std::string> Config::keys() const {
    std::shared_lock<std::shared_mutex> lock(mutex_);
    std::vector<std::string> result;
    result.reserve(values_.size());
    for (const auto& [key, value] : values_) {
        (void)value;
        result.push_back(key);
    }
    return result;
}

void Config::set(const std::string& key, const Value& value) {
    {
        std::unique_lock<std::shared_mutex> lock(mutex_);
        values_[key] = value;
    }
    handle_change(key, value);
}

void Config::set(const std::string& key, std::string value) {
    set(key, Value{std::move(value)});
}

void Config::set(const std::string& key, const char* value) {
    set(key, Value{std::string(value != nullptr ? value : "")});
}

void Config::set(const std::string& key, bool value) {
    set(key, Value{value});
}

void Config::set(const std::string& key, int value) {
    set(key, Value{static_cast<std::int64_t>(value)});
}

void Config::set(const std::string& key, std::int64_t value) {
    set(key, Value{value});
}

void Config::set(const std::string& key, double value) {
    set(key, Value{value});
}

void Config::remove(const std::string& key) {
    bool removed = false;
    {
        std::unique_lock<std::shared_mutex> lock(mutex_);
        removed = values_.erase(key) != 0;
    }
    if (removed) {
        notify({{key, ""}});
    }
}

Config::WatcherId Config::watch(const std::string& key, Callback callback) {
    if (!callback) {
        throw std::invalid_argument("configuration watcher callback must not be empty");
    }
    std::lock_guard<std::mutex> lock(watchers_mutex_);
    Watcher watcher;
    watcher.id = next_watcher_id_++;
    watcher.key = key.empty() ? "*" : key;
    watcher.callback = std::move(callback);
    watchers_.push_back(std::move(watcher));
    return watchers_.back().id;
}

bool Config::unwatch(WatcherId watcher_id) {
    std::lock_guard<std::mutex> lock(watchers_mutex_);
    const auto it = std::find_if(watchers_.begin(), watchers_.end(),
                                 [watcher_id](const Watcher& watcher) {
                                     return watcher.id == watcher_id;
                                 });
    if (it == watchers_.end()) {
        return false;
    }
    watchers_.erase(it);
    return true;
}

std::size_t Config::watcher_count() const {
    std::lock_guard<std::mutex> lock(watchers_mutex_);
    return watchers_.size();
}

void Config::handle_change(const std::string& key, const Value& value) {
    notify({{key, detail::value_to_string(value)}});
}

void Config::notify(const std::map<std::string, std::string>& changes) {
    if (changes.empty()) {
        return;
    }
    std::vector<Watcher> watchers;
    {
        std::lock_guard<std::mutex> lock(watchers_mutex_);
        watchers = watchers_;
    }
    for (const auto& [key, value] : changes) {
        for (const auto& watcher : watchers) {
            const bool matches = watcher.key == "*" || watcher.key == key ||
                                 (key.size() > watcher.key.size() &&
                                  key.compare(0, watcher.key.size(), watcher.key) == 0 &&
                                  key[watcher.key.size()] == '.');
            if (!matches) {
                continue;
            }
            try {
                watcher.callback(key, value);
            } catch (const std::exception& e) {
                if (logger_ != nullptr) {
                    logger_->error("configuration watcher failed: " + std::string(e.what()),
                                   Logger::make_context({{"key", key},
                                                         {"watcher_id", std::to_string(watcher.id)}}));
                }
            } catch (...) {
                if (logger_ != nullptr) {
                    logger_->error("configuration watcher failed with unknown exception",
                                   Logger::make_context({{"key", key}}));
                }
            }
        }
    }
}

void Config::set_profile(const std::string& profile) {
    std::lock_guard<std::mutex> lock(pipeline_mutex_);
    profile_ = profile;
}

std::string Config::profile() const {
    std::lock_guard<std::mutex> lock(pipeline_mutex_);
    return profile_;
}

std::string Config::dump_json() const {
    std::map<std::string, Value> copy;
    {
        std::shared_lock<std::shared_mutex> lock(mutex_);
        copy = values_;
    }
    std::string out = "{\n";
    bool first = true;
    for (const auto& [key, value] : copy) {
        if (!first) {
            out += ",\n";
        }
        first = false;
        out += "  \"" + json_escape_config(key) + "\": ";
        if (const auto* text = std::get_if<std::string>(&value)) {
            out += "\"" + json_escape_config(*text) + "\"";
        } else if (const auto* integer = std::get_if<std::int64_t>(&value)) {
            out += std::to_string(*integer);
        } else if (const auto* number = std::get_if<double>(&value)) {
            std::ostringstream os;
            os << *number;
            out += os.str();
        } else if (const auto* flag = std::get_if<bool>(&value)) {
            out += *flag ? "true" : "false";
        } else {
            out += "null";
        }
    }
    out += "\n}";
    return out;
}

} // namespace jarvis::core
