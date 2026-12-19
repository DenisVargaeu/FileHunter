#pragma once

#include "filehunter/filters.hpp"
#include "filehunter/search.hpp"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <optional>
#include <string>
#include <vector>

namespace filehunter {

struct ScanOptions {
    std::filesystem::path root_path = ".";
    std::string display_root;
    std::vector<std::string> patterns;
    FilterConfig filters;
    SortField sort_by = SortField::None;
    bool reverse_sort = false;
    std::optional<std::size_t> limit;
    std::optional<std::size_t> max_depth;
    std::size_t threads = 0; // 0 = auto-detect hardware concurrency
    bool follow_symlinks = false;
    bool absolute_paths = false;
    bool exact_match = false;
};

struct ScanStats {
    std::uint64_t scanned_files = 0;
    std::uint64_t scanned_dirs = 0;
    std::uint64_t total_matches = 0;
    std::uint64_t errors = 0;
    double duration_seconds = 0.0;
    bool truncated = false;
};

struct ScanProgress {
    std::uint64_t scanned_files = 0;
    std::uint64_t scanned_dirs = 0;
    std::uint64_t matches = 0;
    double elapsed_seconds = 0.0;
};

struct ScanResult {
    std::vector<FileEntry> entries;
    ScanStats stats;
    std::string search_description;
    std::string display_root;
};

using ProgressCallback = std::function<void(const ScanProgress&)>;

class Scanner {
public:
    explicit Scanner(ScanOptions options);

    ScanResult scan(const ProgressCallback& progress_cb = nullptr);

    void cancel() noexcept { cancelled_.store(true, std::memory_order_relaxed); }

private:
    ScanOptions options_;
    std::atomic<bool> cancelled_{false};
};

} // namespace filehunter
