#include "filehunter/filters.hpp"
#include "filehunter/formatter.hpp"
#include "filehunter/scanner.hpp"
#include "filehunter/search.hpp"
#include "filehunter/tui.hpp"

#include <atomic>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <sstream>
#include <string>
#include <string_view>
#include <unistd.h>
#include <vector>

namespace fs = std::filesystem;

namespace {

constexpr int kExitOk = 0;
constexpr int kExitRuntimeError = 1;
constexpr int kExitUsageError = 2;

std::atomic<filehunter::Scanner*> g_active_scanner{nullptr};

void handle_sigint(int) {
    auto* scanner = g_active_scanner.load(std::memory_order_relaxed);
    if (scanner != nullptr) {
        scanner->cancel();
    }
}

std::string expand_tilde(const std::string& path_str) {
    if (path_str.empty() || path_str[0] != '~') {
        return path_str;
    }
    if (path_str.size() == 1 || path_str[1] == '/') {
        const char* home = std::getenv("HOME");
        if (home != nullptr && home[0] != '\0') {
            return std::string(home) + path_str.substr(1);
        }
    }
    return path_str;
}

std::string shorten_home_display(const std::string& path_str) {
    const char* home = std::getenv("HOME");
    if (home == nullptr || home[0] == '\0') {
        return path_str;
    }
    std::string home_str(home);
    while (home_str.size() > 1 && home_str.back() == '/') {
        home_str.pop_back();
    }
    if (path_str == home_str) {
        return "~";
    }
    if (path_str.size() > home_str.size() &&
        path_str.compare(0, home_str.size(), home_str) == 0 &&
        path_str[home_str.size()] == '/') {
        return "~" + path_str.substr(home_str.size());
    }
    return path_str;
}

void split_and_append_extensions(std::string_view arg, std::vector<std::string>& out) {
    std::size_t start = 0;
    while (start <= arg.size()) {
        std::size_t comma = arg.find(',', start);
        std::string_view token = (comma == std::string_view::npos)
                                     ? arg.substr(start)
                                     : arg.substr(start, comma - start);
        std::string norm = filehunter::normalize_extension(token);
        if (!norm.empty()) {
            out.push_back(std::move(norm));
        }
        if (comma == std::string_view::npos) {
            break;
        }
        start = comma + 1;
    }
}

bool parse_size_t(std::string_view sv, std::size_t& out) {
    if (sv.empty()) {
        return false;
    }
    for (char c : sv) {
        if (c < '0' || c > '9') {
            return false;
        }
    }
    try {
        std::size_t pos = 0;
        unsigned long long val = std::stoull(std::string(sv), &pos);
        if (pos != sv.size()) {
            return false;
        }
        out = static_cast<std::size_t>(val);
        return true;
    } catch (...) {
        return false;
    }
}

void print_version() {
    std::cout << "filehunter " << FILEHUNTER_VERSION << "\n";
}

void print_help() {
    std::cout <<
R"(FileHunter - High-Performance CLI File Search Engine

USAGE:
    filehunter [OPTIONS] [PATTERN...] [DIRECTORY]

EXAMPLES:
    filehunter "main.cpp" ~/Projects
    filehunter "*.cpp" ~/Projects
    filehunter --ext cpp ~/Projects
    filehunter --min-size 1MB ~/
    filehunter --sort size ~/Projects
    filehunter --hidden "config" ~/
    filehunter "*.cpp" ~/Projects --json
    filehunter --tui ~/Projects
    filehunter --tui "*.cpp" ~/Projects

SEARCH OPTIONS:
    -p, --pattern <PATTERN>     Add search pattern (glob or substring; repeatable)
    -i, --ignore-case           Case-insensitive matching
    -s, --case-sensitive        Case-sensitive matching (default)
        --exact                 Require exact filename match for non-glob patterns
    -H, --hidden                Include hidden files and directories (starting with '.')
    -d, --dir <PATH>            Explicit root directory to search (default: .)
        --max-depth <N>         Maximum directory traversal depth
    -L, --follow                Follow symbolic links (disabled by default)

FILTER OPTIONS:
    -e, --ext <EXT>             Filter by file extension (repeatable or comma-separated)
        --min-size <SIZE>       Minimum file size (e.g. 512B, 10KB, 1.5MB, 2GB)
        --max-size <SIZE>       Maximum file size (e.g. 100KB, 50MB)
        --modified-after <SPEC> Modified after date (YYYY-MM-DD) or duration (30m, 24h, 7d, 2w, 1y)
        --modified-before <SPEC>Modified before date (YYYY-MM-DD) or duration (30m, 24h, 7d, 2w, 1y)
    -t, --type <TYPE>           Filter by entry type: file, dir, all (default: all)
    -f, --files-only            Return only files (shorthand for --type file)
    -D, --dirs-only             Return only directories (shorthand for --type dir)
    -x, --exclude <PATTERN>     Exclude directory or file pattern (repeatable)

OUTPUT & PERFORMANCE OPTIONS:
        --sort <FIELD>          Sort results by: name, path, size, mtime
    -r, --reverse               Reverse sort order
    -l, --limit <N>             Limit maximum number of displayed results
    -j, --threads <N>           Number of worker threads (default: auto)
        --absolute              Display absolute file paths
        --json                  Output machine-readable JSON to stdout
    -T, --tui, --browse         Launch interactive TUI file browser & previewer
        --no-color              Disable ANSI color output
    -q, --quiet                 Suppress scanning progress indicator
    -h, --help                  Show this help message and exit
    -v, --version               Show version information and exit

EXIT CODES:
    0   Search completed successfully
    1   Runtime or filesystem error (e.g. target directory not found)
    2   Invalid command-line arguments
)";
}

} // namespace

int main(int argc, char* argv[]) {
    filehunter::ScanOptions scan_opts;
    filehunter::FormatOptions fmt_opts;
    bool json_output = false;
    bool tui_mode = false;
    bool no_color = false;
    bool quiet = false;
    bool explicit_dir_set = false;
    std::string explicit_dir;
    std::vector<std::string> positional;
    bool end_of_options = false;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];

        if (!end_of_options && arg == "--") {
            end_of_options = true;
            continue;
        }

        if (end_of_options || arg.empty() || arg[0] != '-' || arg == "-") {
            positional.push_back(std::move(arg));
            continue;
        }

        // Split --opt=val if present
        std::string opt = arg;
        std::string inline_val;
        bool has_inline_val = false;
        if (arg.rfind("--", 0) == 0) {
            auto eq = arg.find('=');
            if (eq != std::string::npos) {
                opt = arg.substr(0, eq);
                inline_val = arg.substr(eq + 1);
                has_inline_val = true;
            }
        }

        auto need_value = [&](const std::string& flag_name) -> std::optional<std::string> {
            if (has_inline_val) {
                return inline_val;
            }
            if (i + 1 >= argc) {
                std::cerr << "filehunter: error: option '" << flag_name << "' requires a value\n";
                return std::nullopt;
            }
            return std::string(argv[++i]);
        };

        if (opt == "-h" || opt == "--help") {
            print_help();
            return kExitOk;
        } else if (opt == "-v" || opt == "--version") {
            print_version();
            return kExitOk;
        } else if (opt == "-H" || opt == "--hidden") {
            scan_opts.filters.include_hidden = true;
        } else if (opt == "-i" || opt == "--ignore-case") {
            scan_opts.filters.case_sensitive = false;
        } else if (opt == "-s" || opt == "--case-sensitive") {
            scan_opts.filters.case_sensitive = true;
        } else if (opt == "--exact") {
            scan_opts.exact_match = true;
        } else if (opt == "-f" || opt == "--files-only") {
            scan_opts.filters.entry_type = filehunter::EntryType::FilesOnly;
        } else if (opt == "-D" || opt == "--dirs-only") {
            scan_opts.filters.entry_type = filehunter::EntryType::DirsOnly;
        } else if (opt == "-r" || opt == "--reverse") {
            scan_opts.reverse_sort = true;
        } else if (opt == "-L" || opt == "--follow") {
            scan_opts.follow_symlinks = true;
        } else if (opt == "--absolute") {
            scan_opts.absolute_paths = true;
        } else if (opt == "--json") {
            json_output = true;
        } else if (opt == "-T" || opt == "--tui" || opt == "--browse") {
            tui_mode = true;
        } else if (opt == "--no-color") {
            no_color = true;
        } else if (opt == "-q" || opt == "--quiet") {
            quiet = true;
        } else if (opt == "-p" || opt == "--pattern") {
            auto val = need_value(opt);
            if (!val) return kExitUsageError;
            scan_opts.patterns.push_back(std::move(*val));
        } else if (opt == "-d" || opt == "--dir") {
            auto val = need_value(opt);
            if (!val) return kExitUsageError;
            explicit_dir_set = true;
            explicit_dir = std::move(*val);
        } else if (opt == "-e" || opt == "--ext") {
            auto val = need_value(opt);
            if (!val) return kExitUsageError;
            split_and_append_extensions(*val, scan_opts.filters.extensions);
        } else if (opt == "-x" || opt == "--exclude") {
            auto val = need_value(opt);
            if (!val) return kExitUsageError;
            scan_opts.filters.exclude_patterns.push_back(std::move(*val));
        } else if (opt == "--min-size") {
            auto val = need_value(opt);
            if (!val) return kExitUsageError;
            auto parsed = filehunter::parse_size(*val);
            if (!parsed) {
                std::cerr << "filehunter: error: invalid --min-size value: '" << *val << "'\n";
                return kExitUsageError;
            }
            scan_opts.filters.min_size = *parsed;
        } else if (opt == "--max-size") {
            auto val = need_value(opt);
            if (!val) return kExitUsageError;
            auto parsed = filehunter::parse_size(*val);
            if (!parsed) {
                std::cerr << "filehunter: error: invalid --max-size value: '" << *val << "'\n";
                return kExitUsageError;
            }
            scan_opts.filters.max_size = *parsed;
        } else if (opt == "--modified-after") {
            auto val = need_value(opt);
            if (!val) return kExitUsageError;
            auto parsed = filehunter::parse_time_spec(*val);
            if (!parsed) {
                std::cerr << "filehunter: error: invalid --modified-after value: '" << *val << "'\n";
                return kExitUsageError;
            }
            scan_opts.filters.modified_after = *parsed;
        } else if (opt == "--modified-before") {
            auto val = need_value(opt);
            if (!val) return kExitUsageError;
            auto parsed = filehunter::parse_time_spec(*val);
            if (!parsed) {
                std::cerr << "filehunter: error: invalid --modified-before value: '" << *val << "'\n";
                return kExitUsageError;
            }
            scan_opts.filters.modified_before = *parsed;
        } else if (opt == "-t" || opt == "--type") {
            auto val = need_value(opt);
            if (!val) return kExitUsageError;
            if (*val == "file" || *val == "files" || *val == "f") {
                scan_opts.filters.entry_type = filehunter::EntryType::FilesOnly;
            } else if (*val == "dir" || *val == "dirs" || *val == "directory" || *val == "d") {
                scan_opts.filters.entry_type = filehunter::EntryType::DirsOnly;
            } else if (*val == "all" || *val == "a") {
                scan_opts.filters.entry_type = filehunter::EntryType::All;
            } else {
                std::cerr << "filehunter: error: invalid --type value: '" << *val
                          << "' (expected: file, dir, all)\n";
                return kExitUsageError;
            }
        } else if (opt == "--sort") {
            auto val = need_value(opt);
            if (!val) return kExitUsageError;
            if (*val == "name") {
                scan_opts.sort_by = filehunter::SortField::Name;
            } else if (*val == "path") {
                scan_opts.sort_by = filehunter::SortField::Path;
            } else if (*val == "size") {
                scan_opts.sort_by = filehunter::SortField::Size;
            } else if (*val == "mtime" || *val == "date" || *val == "time" || *val == "modified") {
                scan_opts.sort_by = filehunter::SortField::Modified;
            } else {
                std::cerr << "filehunter: error: invalid --sort value: '" << *val
                          << "' (expected: name, path, size, mtime)\n";
                return kExitUsageError;
            }
        } else if (opt == "-l" || opt == "--limit") {
            auto val = need_value(opt);
            if (!val) return kExitUsageError;
            std::size_t lim = 0;
            if (!parse_size_t(*val, lim)) {
                std::cerr << "filehunter: error: invalid --limit value: '" << *val << "'\n";
                return kExitUsageError;
            }
            scan_opts.limit = lim;
        } else if (opt == "--max-depth") {
            auto val = need_value(opt);
            if (!val) return kExitUsageError;
            std::size_t depth = 0;
            if (!parse_size_t(*val, depth)) {
                std::cerr << "filehunter: error: invalid --max-depth value: '" << *val << "'\n";
                return kExitUsageError;
            }
            scan_opts.max_depth = depth;
        } else if (opt == "-j" || opt == "--threads") {
            auto val = need_value(opt);
            if (!val) return kExitUsageError;
            std::size_t threads = 0;
            if (!parse_size_t(*val, threads) || threads == 0) {
                std::cerr << "filehunter: error: invalid --threads value: '" << *val
                          << "' (must be >= 1)\n";
                return kExitUsageError;
            }
            scan_opts.threads = threads;
        } else {
            std::cerr << "filehunter: error: unknown option '" << opt << "'\n"
                      << "Try 'filehunter --help' for more information.\n";
            return kExitUsageError;
        }
    }

    // Validate min/max size consistency
    if (scan_opts.filters.min_size.has_value() && scan_opts.filters.max_size.has_value() &&
        *scan_opts.filters.min_size > *scan_opts.filters.max_size) {
        std::cerr << "filehunter: error: --min-size cannot be greater than --max-size\n";
        return kExitUsageError;
    }

    // Resolve positional arguments into patterns and root directory
    std::string target_dir = ".";
    if (explicit_dir_set) {
        target_dir = explicit_dir;
        for (auto& p : positional) {
            scan_opts.patterns.push_back(std::move(p));
        }
    } else if (positional.size() == 1) {
        const std::string& only = positional[0];
        std::string expanded = expand_tilde(only);
        std::error_code ec;
        if (!filehunter::has_glob_chars(only) && fs::exists(expanded, ec) && fs::is_directory(expanded, ec)) {
            target_dir = only;
        } else {
            scan_opts.patterns.push_back(only);
        }
    } else if (positional.size() >= 2) {
        const std::string& last = positional.back();
        std::string expanded = expand_tilde(last);
        std::error_code ec;
        bool last_is_dir = !filehunter::has_glob_chars(last) &&
                           ((fs::exists(expanded, ec) && fs::is_directory(expanded, ec)) ||
                            last.find('/') != std::string::npos ||
                            last == "." || last == ".." ||
                            (!last.empty() && last[0] == '~'));
        if (last_is_dir) {
            target_dir = last;
            for (std::size_t idx = 0; idx + 1 < positional.size(); ++idx) {
                scan_opts.patterns.push_back(positional[idx]);
            }
        } else {
            for (auto& p : positional) {
                scan_opts.patterns.push_back(std::move(p));
            }
        }
    }

    std::string expanded_dir = expand_tilde(target_dir);
    std::error_code dir_ec;
    if (!fs::exists(expanded_dir, dir_ec)) {
        std::cerr << "filehunter: error: directory does not exist: '" << target_dir << "'\n";
        return kExitRuntimeError;
    }
    if (!fs::is_directory(expanded_dir, dir_ec)) {
        std::cerr << "filehunter: error: path is not a directory: '" << target_dir << "'\n";
        return kExitRuntimeError;
    }

    scan_opts.root_path = fs::path(expanded_dir);
    scan_opts.display_root = shorten_home_display(target_dir);

    // Determine color and progress settings
    const bool stdout_is_tty = (::isatty(STDOUT_FILENO) == 1);
    const bool stderr_is_tty = (::isatty(STDERR_FILENO) == 1);
    const char* no_color_env = std::getenv("NO_COLOR");
    const bool env_disables_color = (no_color_env != nullptr && no_color_env[0] != '\0');

    if (tui_mode) {
        if (json_output) {
            std::cerr << "filehunter: error: --tui cannot be combined with --json\n";
            return kExitUsageError;
        }
        const bool has_search_criteria =
            !scan_opts.patterns.empty() ||
            !scan_opts.filters.extensions.empty() ||
            scan_opts.filters.min_size.has_value() ||
            scan_opts.filters.max_size.has_value() ||
            scan_opts.filters.modified_after.has_value() ||
            scan_opts.filters.modified_before.has_value() ||
            scan_opts.filters.entry_type != filehunter::EntryType::All;

        filehunter::TuiOptions tui_opts;
        tui_opts.initial_scan = std::move(scan_opts);
        tui_opts.start_in_search_mode = has_search_criteria;
        tui_opts.use_color = !no_color && !env_disables_color;

        filehunter::TuiBrowser browser(std::move(tui_opts));
        filehunter::TuiResult tui_res = browser.run();
        if (tui_res.printed_path.has_value()) {
            std::cout << tui_res.printed_path->string() << "\n";
        }
        return tui_res.exit_code;
    }

    fmt_opts.use_color = !no_color && !json_output && !env_disables_color && stdout_is_tty;
    const bool show_progress = !json_output && !quiet && stderr_is_tty;

    filehunter::Scanner scanner(std::move(scan_opts));
    g_active_scanner.store(&scanner, std::memory_order_relaxed);
    std::signal(SIGINT, handle_sigint);

    bool printed_progress = false;
    filehunter::ProgressCallback progress_cb = nullptr;
    if (show_progress) {
        progress_cb = [&](const filehunter::ScanProgress& prog) {
            printed_progress = true;
            std::fprintf(stderr,
                         "\r\033[KScanning... %s files, %s dirs | %s matches (%.1fs)",
                         filehunter::Formatter::format_number(prog.scanned_files).c_str(),
                         filehunter::Formatter::format_number(prog.scanned_dirs).c_str(),
                         filehunter::Formatter::format_number(prog.matches).c_str(),
                         prog.elapsed_seconds);
            std::fflush(stderr);
        };
    }

    filehunter::ScanResult result = scanner.scan(progress_cb);

    g_active_scanner.store(nullptr, std::memory_order_relaxed);
    std::signal(SIGINT, SIG_DFL);

    if (printed_progress) {
        std::fprintf(stderr, "\r\033[K");
        std::fflush(stderr);
    }

    if (json_output) {
        std::cout << filehunter::Formatter::render_json(result);
    } else {
        std::cout << filehunter::Formatter::render_terminal(result, fmt_opts);
    }

    return kExitOk;
}
