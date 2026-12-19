#pragma once

#include <string>
#include <string_view>
#include <vector>

namespace filehunter {

class SearchMatcher {
public:
    SearchMatcher(std::vector<std::string> patterns,
                  bool case_sensitive = true,
                  bool exact_match = false);

    // Returns true if `name` matches any configured pattern (or if no patterns were provided).
    bool matches(std::string_view name) const;

    bool empty() const noexcept { return patterns_.empty(); }

    // Human-readable summary of active search patterns.
    std::string summary() const;

private:
    struct CompiledPattern {
        std::string raw;
        std::string folded; // lowercase copy when case-insensitive
        bool is_glob = false;
    };

    std::vector<CompiledPattern> patterns_;
    bool case_sensitive_ = true;
    bool exact_match_ = false;
};

} // namespace filehunter
