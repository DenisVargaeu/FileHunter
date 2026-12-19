#include "filehunter/search.hpp"
#include "filehunter/filters.hpp"

#include <algorithm>
#include <cctype>

namespace filehunter {

namespace {

inline char to_lower_ascii(char c) noexcept {
    return static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
}

bool contains_case_insensitive(std::string_view haystack, std::string_view needle_lower) noexcept {
    if (needle_lower.empty()) {
        return true;
    }
    if (needle_lower.size() > haystack.size()) {
        return false;
    }
    const std::size_t limit = haystack.size() - needle_lower.size();
    for (std::size_t i = 0; i <= limit; ++i) {
        std::size_t j = 0;
        while (j < needle_lower.size() && to_lower_ascii(haystack[i + j]) == needle_lower[j]) {
            ++j;
        }
        if (j == needle_lower.size()) {
            return true;
        }
    }
    return false;
}

bool equals_case_insensitive(std::string_view a, std::string_view b_lower) noexcept {
    if (a.size() != b_lower.size()) {
        return false;
    }
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (to_lower_ascii(a[i]) != b_lower[i]) {
            return false;
        }
    }
    return true;
}

} // namespace

SearchMatcher::SearchMatcher(std::vector<std::string> patterns,
                             bool case_sensitive,
                             bool exact_match)
    : case_sensitive_(case_sensitive), exact_match_(exact_match) {
    patterns_.reserve(patterns.size());
    for (auto& pat : patterns) {
        if (pat.empty()) {
            continue;
        }
        CompiledPattern cp;
        cp.is_glob = has_glob_chars(pat);
        if (!case_sensitive_ && !cp.is_glob) {
            cp.folded.reserve(pat.size());
            for (char c : pat) {
                cp.folded.push_back(to_lower_ascii(c));
            }
        }
        cp.raw = std::move(pat);
        patterns_.push_back(std::move(cp));
    }
}

bool SearchMatcher::matches(std::string_view name) const {
    if (patterns_.empty()) {
        return true;
    }

    for (const auto& pat : patterns_) {
        if (pat.is_glob) {
            if (glob_match(pat.raw, name, case_sensitive_)) {
                return true;
            }
        } else if (exact_match_) {
            if (case_sensitive_) {
                if (name == pat.raw) {
                    return true;
                }
            } else {
                if (equals_case_insensitive(name, pat.folded)) {
                    return true;
                }
            }
        } else {
            if (case_sensitive_) {
                if (name.find(pat.raw) != std::string_view::npos) {
                    return true;
                }
            } else {
                if (contains_case_insensitive(name, pat.folded)) {
                    return true;
                }
            }
        }
    }
    return false;
}

std::string SearchMatcher::summary() const {
    if (patterns_.empty()) {
        return "*";
    }
    std::string out;
    for (std::size_t i = 0; i < patterns_.size(); ++i) {
        if (i > 0) {
            out += ", ";
        }
        out += patterns_[i].raw;
    }
    return out;
}

} // namespace filehunter
