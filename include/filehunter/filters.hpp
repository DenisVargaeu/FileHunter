#pragma once

#include <cstdint>
#include <ctime>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace filehunter {

enum class EntryType {
    All,
    FilesOnly,
    DirsOnly
};

enum class SortField {
    None,
    Name,
    Path,
    Size,
    Modified
};

struct FileEntry {
    std::filesystem::path full_path;
    std::string display_path;
    std::string name;
    std::uintmax_t size = 0;
    std::time_t modified_time = 0;
    bool is_directory = false;
    bool is_symlink = false;
};

struct FilterConfig {
    std::vector<std::string> extensions; // lowercase, without leading '.'
    std::optional<std::uintmax_t> min_size;
    std::optional<std::uintmax_t> max_size;
    std::optional<std::time_t> modified_after;
    std::optional<std::time_t> modified_before;
    EntryType entry_type = EntryType::All;
    bool include_hidden = false;
    bool case_sensitive = true;
    std::vector<std::string> exclude_patterns;
};

// Glob matching supporting '*', '?', '[abc]', '[a-z]', '[!a-z]' and '\' escapes.
bool glob_match(std::string_view pattern, std::string_view text, bool case_sensitive = true);

// Returns true if pattern contains glob metacharacters ('*', '?', '[').
bool has_glob_chars(std::string_view pattern);

// Returns true if a filename is hidden (starts with '.' and is not "." or "..").
bool is_hidden_name(std::string_view name);

// Parses human-readable byte sizes such as "512", "10KB", "1.5MB", "2GiB".
std::optional<std::uintmax_t> parse_size(std::string_view input);

// Parses ISO dates ("YYYY-MM-DD", "YYYY-MM-DD HH:MM:SS", "YYYY-MM-DDTHH:MM:SS")
// or relative durations ("30m", "24h", "7d", "2w", "1y") relative to `now`.
std::optional<std::time_t> parse_time_spec(std::string_view input, std::time_t now = std::time(nullptr));

// Strips leading '.' and converts extension to lowercase.
std::string normalize_extension(std::string_view ext);

class FilterEngine {
public:
    explicit FilterEngine(FilterConfig config);

    // Checks if a file or directory should be excluded (and pruned during traversal).
    bool is_excluded(std::string_view name, std::string_view rel_path) const;

    // Checks type, extension, size, and modification time filters.
    bool matches_metadata(const FileEntry& entry) const;

    // Checks extension filter only (can be evaluated before stat/size).
    bool matches_extension(std::string_view name, bool is_directory) const;

    // Checks entry type filter only.
    bool matches_type(bool is_directory) const;

    const FilterConfig& config() const noexcept { return config_; }

private:
    FilterConfig config_;
    struct ExcludeRule {
        std::string pattern;
        bool is_glob = false;
        bool match_path = false;
    };
    std::vector<ExcludeRule> exclude_rules_;
};

} // namespace filehunter
