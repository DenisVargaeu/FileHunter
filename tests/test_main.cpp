#include "filehunter/filters.hpp"
#include "filehunter/formatter.hpp"
#include "filehunter/scanner.hpp"
#include "filehunter/search.hpp"
#include "filehunter/tui.hpp"

#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace fs = std::filesystem;
using namespace filehunter;

namespace {

int g_failures = 0;
int g_tests_run = 0;

#define CHECK(cond)                                                                         \
    do {                                                                                    \
        if (!(cond)) {                                                                      \
            std::cerr << "[FAIL] " << __FILE__ << ":" << __LINE__ << ": " #cond "\n";      \
            ++g_failures;                                                                   \
        }                                                                                   \
    } while (0)

#define RUN_TEST(fn)                                    \
    do {                                                \
        ++g_tests_run;                                  \
        int before = g_failures;                        \
        fn();                                           \
        if (g_failures == before) {                     \
            std::cout << "[PASS] " << #fn << "\n";      \
        }                                               \
    } while (0)

struct TempDirFixture {
    fs::path root;

    TempDirFixture() {
        auto now = std::chrono::steady_clock::now().time_since_epoch().count();
        root = fs::temp_directory_path() / ("filehunter_test_" + std::to_string(::getpid()) + "_" + std::to_string(now));
        fs::create_directories(root);
    }

    ~TempDirFixture() {
        std::error_code ec;
        // Restore permissions on any locked test directories before removal
        for (auto it = fs::recursive_directory_iterator(root, fs::directory_options::skip_permission_denied, ec);
             it != fs::recursive_directory_iterator(); it.increment(ec)) {
            ::chmod(it->path().c_str(), 0755);
        }
        fs::remove_all(root, ec);
    }

    void write_file(const fs::path& rel, const std::string& content) const {
        fs::path full = root / rel;
        fs::create_directories(full.parent_path());
        std::ofstream ofs(full, std::ios::binary);
        ofs << content;
    }
};

void test_glob_matching() {
    CHECK(glob_match("*.cpp", "main.cpp", true));
    CHECK(!glob_match("*.cpp", "main.CPP", true));
    CHECK(glob_match("*.cpp", "main.CPP", false));
    CHECK(glob_match("test_*", "test_runner.cpp", true));
    CHECK(glob_match("file_?.txt", "file_1.txt", true));
    CHECK(!glob_match("file_?.txt", "file_12.txt", true));
    CHECK(glob_match("file_[a-c].txt", "file_b.txt", true));
    CHECK(!glob_match("file_[a-c].txt", "file_d.txt", true));
    CHECK(glob_match("file_[!0-9].txt", "file_a.txt", true));
    CHECK(!glob_match("file_[!0-9].txt", "file_5.txt", true));
    CHECK(glob_match("*engine*", "src/engine.cpp", true));
    CHECK(glob_match("***.cpp", "a.cpp", true));
    CHECK(!glob_match("foo", "foobar", true));
    CHECK(has_glob_chars("*.cpp"));
    CHECK(has_glob_chars("test_?.h"));
    CHECK(has_glob_chars("[a-z]"));
    CHECK(!has_glob_chars("main.cpp"));
}

void test_size_parsing() {
    CHECK(parse_size("0").value() == 0);
    CHECK(parse_size("512").value() == 512);
    CHECK(parse_size("512B").value() == 512);
    CHECK(parse_size("4KB").value() == 4ULL * 1024ULL);
    CHECK(parse_size("1MB").value() == 1024ULL * 1024ULL);
    CHECK(parse_size("1.5MB").value() == 1536ULL * 1024ULL);
    CHECK(parse_size("2GiB").value() == 2ULL * 1024ULL * 1024ULL * 1024ULL);
    CHECK(!parse_size("").has_value());
    CHECK(!parse_size("MB").has_value());
    CHECK(!parse_size("10XB").has_value());
    CHECK(!parse_size("-5KB").has_value());
}

void test_time_parsing() {
    std::time_t fixed_now = 1700000000;
    CHECK(parse_time_spec("60s", fixed_now).value() == fixed_now - 60);
    CHECK(parse_time_spec("10m", fixed_now).value() == fixed_now - 600);
    CHECK(parse_time_spec("2h", fixed_now).value() == fixed_now - 7200);
    CHECK(parse_time_spec("7d", fixed_now).value() == fixed_now - 7 * 86400);
    CHECK(parse_time_spec("2w", fixed_now).value() == fixed_now - 14 * 86400);

    auto iso_date = parse_time_spec("2026-06-15", fixed_now);
    CHECK(iso_date.has_value());
    auto iso_dt = parse_time_spec("2026-06-15T14:30:00", fixed_now);
    CHECK(iso_dt.has_value());
    CHECK(*iso_dt > *iso_date);

    CHECK(!parse_time_spec("not-a-date", fixed_now).has_value());
    CHECK(!parse_time_spec("2026-13-40", fixed_now).has_value());
}

void test_search_matcher() {
    SearchMatcher empty_matcher({}, true);
    CHECK(empty_matcher.matches("anything.txt"));
    CHECK(empty_matcher.summary() == "*");

    SearchMatcher multi({"*.cpp", "*.hpp"}, true);
    CHECK(multi.matches("main.cpp"));
    CHECK(multi.matches("scanner.hpp"));
    CHECK(!multi.matches("README.md"));
    CHECK(multi.summary() == "*.cpp, *.hpp");

    SearchMatcher substr_ci({"config"}, false);
    CHECK(substr_ci.matches(".gitCONFIG"));
    CHECK(substr_ci.matches("app_config.yaml"));
    CHECK(!substr_ci.matches("main.cpp"));

    SearchMatcher exact({"main.cpp"}, true, true);
    CHECK(exact.matches("main.cpp"));
    CHECK(!exact.matches("test_main.cpp"));
}

void test_filter_engine() {
    FilterConfig cfg;
    cfg.extensions = {".CPP", "hpp"};
    cfg.min_size = 100;
    cfg.max_size = 5000;
    cfg.include_hidden = false;
    cfg.exclude_patterns = {"build", "*.o", "vendor/legacy"};

    FilterEngine engine(cfg);
    CHECK(engine.is_excluded(".git", ".git"));
    CHECK(engine.is_excluded("build", "build"));
    CHECK(engine.is_excluded("main.o", "src/main.o"));
    CHECK(engine.is_excluded("legacy", "vendor/legacy"));
    CHECK(!engine.is_excluded("main.cpp", "src/main.cpp"));

    FileEntry ok_entry;
    ok_entry.name = "main.cpp";
    ok_entry.size = 500;
    ok_entry.is_directory = false;
    CHECK(engine.matches_metadata(ok_entry));

    FileEntry too_small = ok_entry;
    too_small.size = 50;
    CHECK(!engine.matches_metadata(too_small));

    FileEntry wrong_ext = ok_entry;
    wrong_ext.name = "main.rs";
    CHECK(!engine.matches_metadata(wrong_ext));
}

void test_scanner_integration() {
    TempDirFixture fx;
    fx.write_file("src/main.cpp", std::string(400, 'a'));
    fx.write_file("src/engine.cpp", std::string(1200, 'b'));
    fx.write_file("src/utils.hpp", std::string(200, 'c'));
    fx.write_file("build/generated.cpp", std::string(500, 'd'));
    fx.write_file(".hidden_config", "secret=1\n");
    fx.write_file(".git/config", "[core]\n");

    // Create a symlink loop pointing back to root
    std::error_code sym_ec;
    fs::create_directory_symlink(fx.root, fx.root / "loop_link", sym_ec);

    // 1. Glob search with exclude, default hidden=false, multithreaded
    {
        ScanOptions opts;
        opts.root_path = fx.root;
        opts.patterns = {"*.cpp"};
        opts.filters.exclude_patterns = {"build"};
        opts.sort_by = SortField::Size;
        opts.threads = 4;

        Scanner scanner(opts);
        ScanResult res = scanner.scan();

        CHECK(res.entries.size() == 2);
        if (res.entries.size() == 2) {
            CHECK(res.entries[0].name == "main.cpp");
            CHECK(res.entries[1].name == "engine.cpp");
            CHECK(res.entries[0].size == 400);
            CHECK(res.entries[1].size == 1200);
        }
        CHECK(res.stats.scanned_files >= 3);
    }

    // 2. Hidden files included
    {
        ScanOptions opts;
        opts.root_path = fx.root;
        opts.patterns = {"config"};
        opts.filters.include_hidden = true;
        opts.threads = 2;

        Scanner scanner(opts);
        ScanResult res = scanner.scan();
        CHECK(res.entries.size() == 2); // .hidden_config and .git/config
    }

    // 3. Symlink following with cycle detection must terminate safely
    {
        ScanOptions opts;
        opts.root_path = fx.root;
        opts.patterns = {"*.hpp"};
        opts.follow_symlinks = true;
        opts.threads = 2;

        Scanner scanner(opts);
        ScanResult res = scanner.scan();
        CHECK(res.entries.size() == 1);
    }

    // 4. Limit + sort
    {
        ScanOptions opts;
        opts.root_path = fx.root;
        opts.filters.entry_type = EntryType::FilesOnly;
        opts.sort_by = SortField::Size;
        opts.reverse_sort = true;
        opts.limit = 1;

        Scanner scanner(opts);
        ScanResult res = scanner.scan();
        CHECK(res.entries.size() == 1);
        CHECK(res.stats.truncated);
        if (!res.entries.empty()) {
            CHECK(res.entries[0].name == "engine.cpp");
        }
    }

    // 5. Permission denied handling (skip if running as root)
    if (::geteuid() != 0) {
        fs::path locked = fx.root / "locked_dir";
        fs::create_directories(locked);
        fx.write_file("locked_dir/secret.cpp", "int x;");
        ::chmod(locked.c_str(), 0000);

        ScanOptions opts;
        opts.root_path = fx.root;
        opts.patterns = {"*.cpp"};
        opts.threads = 2;

        Scanner scanner(opts);
        ScanResult res = scanner.scan();
        CHECK(res.stats.errors >= 1);

        ::chmod(locked.c_str(), 0755);
    }
}

void test_formatter() {
    CHECK(Formatter::format_size(512) == "512 B");
    CHECK(Formatter::format_size(1024) == "1.0 KB");
    CHECK(Formatter::format_size(1536) == "1.5 KB");
    CHECK(Formatter::format_size(1024ULL * 1024ULL) == "1.0 MB");

    CHECK(Formatter::format_number(42) == "42");
    CHECK(Formatter::format_number(1248) == "1,248");
    CHECK(Formatter::format_number(1000000) == "1,000,000");

    CHECK(Formatter::escape_json("a\"b\\c\nd") == "a\\\"b\\\\c\\nd");

    ScanResult res;
    res.search_description = "*.cpp";
    res.display_root = "~/Projects";
    FileEntry fe;
    fe.name = "main.cpp";
    fe.display_path = "src/main.cpp";
    fe.size = 4301;
    fe.modified_time = 1700000000;
    fe.is_directory = false;
    res.entries.push_back(fe);
    res.stats.scanned_files = 1248;
    res.stats.scanned_dirs = 42;
    res.stats.total_matches = 1;
    res.stats.duration_seconds = 0.024;

    FormatOptions fmt_opts;
    fmt_opts.use_color = false;
    fmt_opts.terminal_width = 80;
    std::string term = Formatter::render_terminal(res, fmt_opts);
    CHECK(term.find("FILEHUNTER") != std::string::npos);
    CHECK(term.find("src/main.cpp") != std::string::npos);
    CHECK(term.find("4.2 KB") != std::string::npos);
    CHECK(term.find("1,248 files") != std::string::npos);

    std::string json = Formatter::render_json(res);
    CHECK(json.find("\"search\": \"*.cpp\"") != std::string::npos);
    CHECK(json.find("\"path\": \"src/main.cpp\"") != std::string::npos);
    CHECK(json.find("\"size\": 4301") != std::string::npos);
    CHECK(json.find("\"scanned_files\": 1248") != std::string::npos);
}

void test_tui_helpers() {
    TempDirFixture fx;
    fx.write_file("alpha.txt", "line 1\nline 2\nline 3\n");
    fx.write_file("sub/nested.cpp", "int main() { return 0; }\n");
    fx.write_file(".secret", "hidden\n");
    std::string bin_data = "ELF";
    bin_data.push_back('\0');
    bin_data.append("\x01\x02\x03\x04");
    fx.write_file("binary.bin", bin_data);

    // Directory listing: directories first, hidden excluded by default
    auto list_no_hidden = list_directory_entries(fx.root, false, SortField::Name, false);
    CHECK(list_no_hidden.size() == 3); // sub/, alpha.txt, binary.bin
    if (!list_no_hidden.empty()) {
        CHECK(list_no_hidden[0].is_directory);
        CHECK(list_no_hidden[0].name == "sub");
    }

    auto list_with_hidden = list_directory_entries(fx.root, true, SortField::Name, false);
    CHECK(list_with_hidden.size() == 4);

    // Text preview
    auto txt_prev = build_file_preview(fx.root / "alpha.txt", false);
    CHECK(!txt_prev.is_binary);
    CHECK(!txt_prev.is_directory);
    CHECK(txt_prev.lines.size() == 3);
    if (txt_prev.lines.size() == 3) {
        CHECK(txt_prev.lines[0] == "line 1");
        CHECK(txt_prev.lines[2] == "line 3");
    }

    // Binary preview
    auto bin_prev = build_file_preview(fx.root / "binary.bin", false);
    CHECK(bin_prev.is_binary);
    CHECK(!bin_prev.is_directory);

    // Directory preview
    auto dir_prev = build_file_preview(fx.root / "sub", false);
    CHECK(dir_prev.is_directory);
    CHECK(!dir_prev.lines.empty());
}

} // namespace

int main() {
    RUN_TEST(test_glob_matching);
    RUN_TEST(test_size_parsing);
    RUN_TEST(test_time_parsing);
    RUN_TEST(test_search_matcher);
    RUN_TEST(test_filter_engine);
    RUN_TEST(test_scanner_integration);
    RUN_TEST(test_formatter);
    RUN_TEST(test_tui_helpers);

    std::cout << "\nRan " << g_tests_run << " test suites: "
              << (g_failures == 0 ? "ALL PASSED" : std::to_string(g_failures) + " FAILED")
              << "\n";
    return g_failures == 0 ? 0 : 1;
}
