#include "filehunter/filters.hpp"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <limits>

namespace filehunter {

namespace {

inline char to_lower_ascii(char c) noexcept {
    return static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
}

inline bool chars_equal(char a, char b, bool case_sensitive) noexcept {
    if (case_sensitive) {
        return a == b;
    }
    return to_lower_ascii(a) == to_lower_ascii(b);
}

std::string_view trim(std::string_view sv) noexcept {
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.front()))) {
        sv.remove_prefix(1);
    }
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.back()))) {
        sv.remove_suffix(1);
    }
    return sv;
}

} // namespace

bool has_glob_chars(std::string_view pattern) {
    for (char c : pattern) {
        if (c == '*' || c == '?' || c == '[') {
            return true;
        }
    }
    return false;
}

bool is_hidden_name(std::string_view name) {
    return !name.empty() && name[0] == '.' && name != "." && name != "..";
}

bool glob_match(std::string_view pattern, std::string_view text, bool case_sensitive) {
    std::size_t p = 0;
    std::size_t t = 0;
    std::size_t star_p = std::string_view::npos;
    std::size_t star_t = 0;

    while (t < text.size()) {
        if (p < pattern.size() && pattern[p] == '*') {
            // Collapse consecutive '*'
            while (p < pattern.size() && pattern[p] == '*') {
                ++p;
            }
            if (p == pattern.size()) {
                return true;
            }
            star_p = p;
            star_t = t;
            continue;
        }

        if (p < pattern.size() && pattern[p] == '?') {
            ++p;
            ++t;
            continue;
        }

        if (p < pattern.size() && pattern[p] == '\\' && p + 1 < pattern.size()) {
            if (chars_equal(pattern[p + 1], text[t], case_sensitive)) {
                p += 2;
                ++t;
                continue;
            }
        } else if (p < pattern.size() && pattern[p] == '[') {
            // Parse character class [...]
            std::size_t close = p + 1;
            bool negate = false;
            if (close < pattern.size() && (pattern[close] == '!' || pattern[close] == '^')) {
                negate = true;
                ++close;
            }
            if (close < pattern.size() && pattern[close] == ']') {
                ++close; // literal ']' as first char in class
            }
            while (close < pattern.size() && pattern[close] != ']') {
                ++close;
            }
            if (close < pattern.size()) {
                char tc = case_sensitive ? text[t] : to_lower_ascii(text[t]);
                bool matched = false;
                std::size_t idx = p + 1 + (negate ? 1 : 0);
                while (idx < close) {
                    char start_c = case_sensitive ? pattern[idx] : to_lower_ascii(pattern[idx]);
                    if (idx + 2 < close && pattern[idx + 1] == '-') {
                        char end_c = case_sensitive ? pattern[idx + 2] : to_lower_ascii(pattern[idx + 2]);
                        if (start_c <= tc && tc <= end_c) {
                            matched = true;
                        }
                        idx += 3;
                    } else {
                        if (start_c == tc) {
                            matched = true;
                        }
                        ++idx;
                    }
                }
                if (negate) {
                    matched = !matched;
                }
                if (matched) {
                    p = close + 1;
                    ++t;
                    continue;
                }
            } else {
                // Unclosed '[', treat literally
                if (chars_equal('[', text[t], case_sensitive)) {
                    ++p;
                    ++t;
                    continue;
                }
            }
        } else if (p < pattern.size() && chars_equal(pattern[p], text[t], case_sensitive)) {
            ++p;
            ++t;
            continue;
        }

        if (star_p != std::string_view::npos) {
            ++star_t;
            t = star_t;
            p = star_p;
            continue;
        }
        return false;
    }

    while (p < pattern.size() && pattern[p] == '*') {
        ++p;
    }
    return p == pattern.size();
}

std::string normalize_extension(std::string_view ext) {
    ext = trim(ext);
    while (!ext.empty() && ext.front() == '.') {
        ext.remove_prefix(1);
    }
    std::string result;
    result.reserve(ext.size());
    for (char c : ext) {
        result.push_back(to_lower_ascii(c));
    }
    return result;
}

std::optional<std::uintmax_t> parse_size(std::string_view input) {
    input = trim(input);
    if (input.empty()) {
        return std::nullopt;
    }

    std::size_t num_end = 0;
    bool seen_dot = false;
    bool seen_digit = false;
    while (num_end < input.size()) {
        char c = input[num_end];
        if (std::isdigit(static_cast<unsigned char>(c))) {
            seen_digit = true;
            ++num_end;
        } else if (c == '.' && !seen_dot) {
            seen_dot = true;
            ++num_end;
        } else {
            break;
        }
    }

    if (!seen_digit) {
        return std::nullopt;
    }

    std::string num_str(input.substr(0, num_end));
    char* end_ptr = nullptr;
    double value = std::strtod(num_str.c_str(), &end_ptr);
    if (end_ptr != num_str.c_str() + num_str.size() || value < 0.0 || !std::isfinite(value)) {
        return std::nullopt;
    }

    std::string_view unit_sv = trim(input.substr(num_end));
    std::string unit;
    unit.reserve(unit_sv.size());
    for (char c : unit_sv) {
        unit.push_back(to_lower_ascii(c));
    }

    std::uintmax_t multiplier = 1;
    if (unit.empty() || unit == "b") {
        multiplier = 1ULL;
    } else if (unit == "k" || unit == "kb" || unit == "kib") {
        multiplier = 1024ULL;
    } else if (unit == "m" || unit == "mb" || unit == "mib") {
        multiplier = 1024ULL * 1024ULL;
    } else if (unit == "g" || unit == "gb" || unit == "gib") {
        multiplier = 1024ULL * 1024ULL * 1024ULL;
    } else if (unit == "t" || unit == "tb" || unit == "tib") {
        multiplier = 1024ULL * 1024ULL * 1024ULL * 1024ULL;
    } else {
        return std::nullopt;
    }

    double bytes = value * static_cast<double>(multiplier);
    if (bytes > static_cast<double>(std::numeric_limits<std::uintmax_t>::max())) {
        return std::nullopt;
    }
    return static_cast<std::uintmax_t>(std::llround(bytes));
}

std::optional<std::time_t> parse_time_spec(std::string_view input, std::time_t now) {
    input = trim(input);
    if (input.empty()) {
        return std::nullopt;
    }

    // Check relative duration: e.g. "30m", "24h", "7d", "2w", "1y", "60s"
    if (input.size() >= 2 && std::isdigit(static_cast<unsigned char>(input.front())) &&
        std::isalpha(static_cast<unsigned char>(input.back()))) {
        bool all_digits = true;
        for (std::size_t i = 0; i + 1 < input.size(); ++i) {
            if (!std::isdigit(static_cast<unsigned char>(input[i]))) {
                all_digits = false;
                break;
            }
        }
        if (all_digits) {
            std::string num_str(input.substr(0, input.size() - 1));
            unsigned long long amount = 0;
            try {
                amount = std::stoull(num_str);
            } catch (...) {
                return std::nullopt;
            }
            char unit = to_lower_ascii(input.back());
            unsigned long long seconds = 0;
            switch (unit) {
                case 's': seconds = amount; break;
                case 'm': seconds = amount * 60ULL; break;
                case 'h': seconds = amount * 3600ULL; break;
                case 'd': seconds = amount * 86400ULL; break;
                case 'w': seconds = amount * 86400ULL * 7ULL; break;
                case 'y': seconds = amount * 86400ULL * 365ULL; break;
                default: return std::nullopt;
            }
            return now - static_cast<std::time_t>(seconds);
        }
    }

    // Check ISO date / datetime: YYYY-MM-DD[T| ]HH:MM[:SS]
    std::string s(input);
    int year = 0, month = 0, day = 0, hour = 0, minute = 0, second = 0;
    int parsed = 0;
    char sep = 0;

    if (s.size() == 10) {
        parsed = std::sscanf(s.c_str(), "%4d-%2d-%2d", &year, &month, &day);
        if (parsed != 3) {
            return std::nullopt;
        }
    } else if (s.size() == 16) {
        parsed = std::sscanf(s.c_str(), "%4d-%2d-%2d%c%2d:%2d", &year, &month, &day, &sep, &hour, &minute);
        if (parsed != 6 || (sep != ' ' && sep != 'T' && sep != 't')) {
            return std::nullopt;
        }
    } else if (s.size() == 19) {
        parsed = std::sscanf(s.c_str(), "%4d-%2d-%2d%c%2d:%2d:%2d", &year, &month, &day, &sep, &hour, &minute, &second);
        if (parsed != 7 || (sep != ' ' && sep != 'T' && sep != 't')) {
            return std::nullopt;
        }
    } else {
        return std::nullopt;
    }

    if (year < 1970 || month < 1 || month > 12 || day < 1 || day > 31 ||
        hour < 0 || hour > 23 || minute < 0 || minute > 59 || second < 0 || second > 60) {
        return std::nullopt;
    }

    std::tm tm_val{};
    tm_val.tm_year = year - 1900;
    tm_val.tm_mon = month - 1;
    tm_val.tm_mday = day;
    tm_val.tm_hour = hour;
    tm_val.tm_min = minute;
    tm_val.tm_sec = second;
    tm_val.tm_isdst = -1;

    std::time_t result = std::mktime(&tm_val);
    if (result == static_cast<std::time_t>(-1)) {
        return std::nullopt;
    }
    return result;
}

FilterEngine::FilterEngine(FilterConfig config) : config_(std::move(config)) {
    for (auto& ext : config_.extensions) {
        ext = normalize_extension(ext);
    }
    config_.extensions.erase(
        std::remove_if(config_.extensions.begin(), config_.extensions.end(),
                       [](const std::string& e) { return e.empty(); }),
        config_.extensions.end());

    exclude_rules_.reserve(config_.exclude_patterns.size());
    for (const auto& pat : config_.exclude_patterns) {
        if (pat.empty()) {
            continue;
        }
        ExcludeRule rule;
        rule.pattern = pat;
        // Strip trailing slashes for directory exclude convenience (e.g. "build/")
        while (rule.pattern.size() > 1 && rule.pattern.back() == '/') {
            rule.pattern.pop_back();
        }
        rule.is_glob = has_glob_chars(rule.pattern);
        rule.match_path = (rule.pattern.find('/') != std::string::npos);
        exclude_rules_.push_back(std::move(rule));
    }
}

bool FilterEngine::is_excluded(std::string_view name, std::string_view rel_path) const {
    if (!config_.include_hidden && is_hidden_name(name)) {
        return true;
    }

    for (const auto& rule : exclude_rules_) {
        std::string_view target = rule.match_path ? rel_path : name;
        if (rule.is_glob) {
            if (glob_match(rule.pattern, target, config_.case_sensitive)) {
                return true;
            }
        } else {
            if (config_.case_sensitive) {
                if (target == rule.pattern) {
                    return true;
                }
            } else {
                if (target.size() == rule.pattern.size() &&
                    glob_match(rule.pattern, target, false)) {
                    return true;
                }
            }
        }
    }
    return false;
}

bool FilterEngine::matches_type(bool is_directory) const {
    switch (config_.entry_type) {
        case EntryType::All:
            return true;
        case EntryType::FilesOnly:
            return !is_directory;
        case EntryType::DirsOnly:
            return is_directory;
    }
    return true;
}

bool FilterEngine::matches_extension(std::string_view name, bool is_directory) const {
    if (config_.extensions.empty()) {
        return true;
    }
    if (is_directory) {
        return false;
    }

    auto dot_pos = name.rfind('.');
    if (dot_pos == std::string_view::npos || dot_pos == 0 || dot_pos + 1 >= name.size()) {
        return false;
    }
    std::string_view ext_sv = name.substr(dot_pos + 1);
    for (const auto& allowed : config_.extensions) {
        if (ext_sv.size() != allowed.size()) {
            continue;
        }
        bool match = true;
        for (std::size_t i = 0; i < ext_sv.size(); ++i) {
            if (to_lower_ascii(ext_sv[i]) != allowed[i]) {
                match = false;
                break;
            }
        }
        if (match) {
            return true;
        }
    }
    return false;
}

bool FilterEngine::matches_metadata(const FileEntry& entry) const {
    if (!matches_type(entry.is_directory)) {
        return false;
    }
    if (!matches_extension(entry.name, entry.is_directory)) {
        return false;
    }
    if (config_.min_size.has_value()) {
        if (entry.is_directory || entry.size < *config_.min_size) {
            return false;
        }
    }
    if (config_.max_size.has_value()) {
        if (entry.is_directory || entry.size > *config_.max_size) {
            return false;
        }
    }
    if (config_.modified_after.has_value()) {
        if (entry.modified_time < *config_.modified_after) {
            return false;
        }
    }
    if (config_.modified_before.has_value()) {
        if (entry.modified_time > *config_.modified_before) {
            return false;
        }
    }
    return true;
}

} // namespace filehunter
