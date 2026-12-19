#pragma once

#include "filehunter/scanner.hpp"

#include <filesystem>
#include <optional>
#include <string>
#include <vector>

namespace filehunter {

struct TuiOptions {
    ScanOptions initial_scan;
    bool start_in_search_mode = false;
    bool use_color = true;
};

struct TuiResult {
    int exit_code = 0;
    std::optional<std::filesystem::path> printed_path; // populated when user presses 'p'
};

// Pure helper functions (also unit-tested)
struct FilePreview {
    bool is_binary = false;
    bool is_directory = false;
    std::string header_info;
    std::vector<std::string> lines;
};

FilePreview build_file_preview(const std::filesystem::path& path,
                               bool include_hidden,
                               std::size_t max_lines = 120,
                               std::size_t max_bytes = 32768);

std::vector<FileEntry> list_directory_entries(const std::filesystem::path& dir,
                                              bool include_hidden,
                                              SortField sort_by,
                                              bool reverse_sort);

class TuiBrowser {
public:
    explicit TuiBrowser(TuiOptions options);

    // Runs the interactive full-screen TUI until the user exits.
    TuiResult run();

private:
    TuiOptions options_;
};

} // namespace filehunter
