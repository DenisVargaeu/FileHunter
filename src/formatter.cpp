#include "filehunter/formatter.hpp"

#include <algorithm>
#include <cstdio>
#include <iomanip>
#include <sstream>
#include <sys/ioctl.h>
#include <unistd.h>

namespace filehunter {

namespace {

constexpr const char* kReset = "\033[0m";
constexpr const char* kBold = "\033[1m";
constexpr const char* kDim = "\033[2m";
constexpr const char* kCyan = "\033[36m";
constexpr const char* kBoldCyan = "\033[1;36m";
constexpr const char* kGreen = "\033[32m";
constexpr const char* kBoldGreen = "\033[1;32m";
constexpr const char* kBlue = "\033[1;34m";
constexpr const char* kYellow = "\033[33m";
constexpr const char* kBoldYellow = "\033[1;33m";
constexpr const char* kMagenta = "\033[35m";

// Counts visible terminal columns (approximate UTF-8 codepoint count, ignoring ANSI escapes).
std::size_t visible_width(std::string_view s) {
    std::size_t width = 0;
    std::size_t i = 0;
    while (i < s.size()) {
        if (s[i] == '\033' && i + 1 < s.size() && s[i + 1] == '[') {
            i += 2;
            while (i < s.size() && !(s[i] >= '@' && s[i] <= '~')) {
                ++i;
            }
            if (i < s.size()) {
                ++i;
            }
            continue;
        }
        unsigned char c = static_cast<unsigned char>(s[i]);
        if ((c & 0xC0) != 0x80) {
            ++width;
        }
        ++i;
    }
    return width;
}

std::string repeat_str(std::string_view unit, std::size_t count) {
    std::string out;
    out.reserve(unit.size() * count);
    for (std::size_t i = 0; i < count; ++i) {
        out.append(unit);
    }
    return out;
}

std::string truncate_left(const std::string& text, std::size_t max_cols) {
    if (visible_width(text) <= max_cols) {
        return text;
    }
    if (max_cols <= 3) {
        return text.substr(0, std::min(text.size(), max_cols));
    }
    // Keep the trailing part of the path so the filename remains visible
    std::size_t target = max_cols - 1; // 1 col for '…'
    std::size_t cols = 0;
    std::size_t pos = text.size();
    while (pos > 0 && cols < target) {
        --pos;
        unsigned char c = static_cast<unsigned char>(text[pos]);
        if ((c & 0xC0) != 0x80) {
            ++cols;
        }
    }
    return "\xE2\x80\xA6" + text.substr(pos); // UTF-8 horizontal ellipsis "…"
}

std::size_t detect_terminal_width() {
    struct winsize ws {};
    if (::ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_col >= 40) {
        return static_cast<std::size_t>(ws.ws_col);
    }
    return 100;
}

} // namespace

std::string Formatter::format_size(std::uintmax_t bytes) {
    constexpr const char* units[] = {"B", "KB", "MB", "GB", "TB"};
    double val = static_cast<double>(bytes);
    std::size_t unit_idx = 0;
    while (val >= 1024.0 && unit_idx < 4) {
        val /= 1024.0;
        ++unit_idx;
    }

    char buf[32];
    if (unit_idx == 0) {
        std::snprintf(buf, sizeof(buf), "%llu B", static_cast<unsigned long long>(bytes));
    } else {
        std::snprintf(buf, sizeof(buf), "%.1f %s", val, units[unit_idx]);
    }
    return std::string(buf);
}

std::string Formatter::format_timestamp(std::time_t ts) {
    if (ts == 0) {
        return "----/--/-- --:--";
    }
    std::tm tm_buf{};
    ::localtime_r(&ts, &tm_buf);
    char buf[32];
    std::strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M", &tm_buf);
    return std::string(buf);
}

std::string Formatter::format_iso_timestamp(std::time_t ts) {
    if (ts == 0) {
        return "";
    }
    std::tm tm_buf{};
    ::localtime_r(&ts, &tm_buf);
    char buf[32];
    std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%S", &tm_buf);
    return std::string(buf);
}

std::string Formatter::format_number(std::uint64_t value) {
    std::string raw = std::to_string(value);
    if (raw.size() <= 3) {
        return raw;
    }
    std::string out;
    out.reserve(raw.size() + raw.size() / 3);
    std::size_t first_group = raw.size() % 3;
    if (first_group == 0) {
        first_group = 3;
    }
    out.append(raw, 0, first_group);
    for (std::size_t i = first_group; i < raw.size(); i += 3) {
        out.push_back(',');
        out.append(raw, i, 3);
    }
    return out;
}

std::string Formatter::escape_json(std::string_view input) {
    std::string out;
    out.reserve(input.size() + 8);
    for (unsigned char c : input) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned int>(c));
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    return out;
}

std::string Formatter::render_terminal(const ScanResult& result, const FormatOptions& opts) {
    const bool color = opts.use_color;
    auto c = [&](const char* code) -> const char* { return color ? code : ""; };

    const std::size_t term_w = opts.terminal_width > 0 ? opts.terminal_width : detect_terminal_width();
    const std::size_t max_inner_w = (term_w > 6) ? (term_w - 4) : 40;
    const std::size_t min_inner_w = 38;

    // Precompute display strings for results
    struct Row {
        std::string path;
        std::string size;
        std::string mtime;
        bool is_dir = false;
    };
    std::vector<Row> rows;
    rows.reserve(result.entries.size());

    std::size_t max_path_w = 12;
    std::size_t max_size_w = 5;
    constexpr std::size_t kMtimeWidth = 16; // "YYYY-MM-DD HH:MM"

    for (const auto& entry : result.entries) {
        Row r;
        r.path = entry.display_path;
        if (entry.is_directory) {
            r.path += "/";
            r.size = "<DIR>";
        } else {
            r.size = format_size(entry.size);
        }
        r.mtime = opts.show_timestamps ? format_timestamp(entry.modified_time) : "";
        r.is_dir = entry.is_directory;

        max_path_w = std::max(max_path_w, visible_width(r.path));
        max_size_w = std::max(max_size_w, visible_width(r.size));
        rows.push_back(std::move(r));
    }

    // Header and footer plain lines to determine ideal box width
    std::string search_line = "Search: " + result.search_description;
    std::string dir_line = "Directory: " + result.display_root;

    std::string found_word = (result.entries.size() == 1) ? "item" : "items";
    std::string found_line = "Found: " + format_number(result.entries.size()) + " " + found_word;
    if (result.stats.truncated) {
        found_line += " (limited)";
    }

    std::string scanned_line = "Scanned: " + format_number(result.stats.scanned_files) + " files, " +
                               format_number(result.stats.scanned_dirs) + " dirs";

    char time_buf[64];
    std::snprintf(time_buf, sizeof(time_buf), "Time: %.3f seconds", result.stats.duration_seconds);
    std::string time_line(time_buf);

    std::string err_line;
    if (result.stats.errors > 0) {
        err_line = "Skipped (permission/IO): " + format_number(result.stats.errors);
    }

    const std::size_t col_gap = 3;
    const std::size_t extra_cols = opts.show_timestamps ? (col_gap + max_size_w + col_gap + kMtimeWidth)
                                                        : (col_gap + max_size_w);

    std::size_t desired_inner_w = min_inner_w;
    desired_inner_w = std::max(desired_inner_w, visible_width(search_line));
    desired_inner_w = std::max(desired_inner_w, visible_width(dir_line));
    desired_inner_w = std::max(desired_inner_w, visible_width(found_line));
    desired_inner_w = std::max(desired_inner_w, visible_width(scanned_line));
    desired_inner_w = std::max(desired_inner_w, visible_width(time_line));
    if (!err_line.empty()) {
        desired_inner_w = std::max(desired_inner_w, visible_width(err_line));
    }
    if (!rows.empty()) {
        desired_inner_w = std::max(desired_inner_w, max_path_w + extra_cols);
    }

    const std::size_t inner_w = std::min(std::max(desired_inner_w, min_inner_w), max_inner_w);
    const std::size_t avail_path_w = (inner_w > extra_cols + 4) ? (inner_w - extra_cols) : 12;

    std::ostringstream out;

    auto emit_box_line = [&](const std::string& content) {
        std::size_t vis = visible_width(content);
        std::size_t pad = (vis < inner_w) ? (inner_w - vis) : 0;
        out << c(kCyan) << "│" << c(kReset)
            << " " << content << std::string(pad, ' ') << " "
            << c(kCyan) << "│" << c(kReset) << "\n";
    };

    // Top border: ╭──────────── FILEHUNTER ────────────╮
    const std::string title = " FILEHUNTER ";
    const std::size_t total_border_w = inner_w + 2; // includes the 1-space padding on each side
    const std::size_t title_w = title.size();
    const std::size_t left_dashes = (total_border_w > title_w) ? (total_border_w - title_w) / 2 : 1;
    const std::size_t right_dashes = (total_border_w > title_w + left_dashes)
                                         ? (total_border_w - title_w - left_dashes)
                                         : 1;

    out << c(kCyan) << "╭" << repeat_str("─", left_dashes) << c(kReset)
        << c(kBoldCyan) << title << c(kReset)
        << c(kCyan) << repeat_str("─", right_dashes) << "╮" << c(kReset) << "\n";

    // Metadata header
    emit_box_line(std::string(c(kBold)) + "Search: " + c(kReset) + c(kYellow) +
                  truncate_left(result.search_description, inner_w > 8 ? inner_w - 8 : inner_w) + c(kReset));
    emit_box_line(std::string(c(kBold)) + "Directory: " + c(kReset) + c(kBlue) +
                  truncate_left(result.display_root, inner_w > 11 ? inner_w - 11 : inner_w) + c(kReset));
    emit_box_line("");

    // Results section
    emit_box_line(std::string(c(kBoldYellow)) + "RESULTS" + c(kReset));

    if (rows.empty()) {
        emit_box_line(std::string(c(kDim)) + "No matching files found." + c(kReset));
    } else {
        for (const auto& r : rows) {
            std::string disp_path = truncate_left(r.path, avail_path_w);
            std::size_t path_vis = visible_width(disp_path);
            std::size_t path_pad = (path_vis < avail_path_w) ? (avail_path_w - path_vis) : 0;

            std::size_t size_vis = visible_width(r.size);
            std::size_t size_pad = (size_vis < max_size_w) ? (max_size_w - size_vis) : 0;

            std::string line;
            line += r.is_dir ? c(kBlue) : c(kGreen);
            line += disp_path;
            line += c(kReset);
            line.append(path_pad + col_gap, ' ');
            line.append(size_pad, ' ');
            line += r.is_dir ? c(kBlue) : c(kMagenta);
            line += r.size;
            line += c(kReset);

            if (opts.show_timestamps) {
                line.append(col_gap, ' ');
                line += c(kDim);
                line += r.mtime;
                line += c(kReset);
            }
            emit_box_line(line);
        }
    }

    emit_box_line("");

    // Summary footer
    emit_box_line(std::string(c(kBold)) + "Found: " + c(kReset) + c(kBoldGreen) +
                  format_number(result.entries.size()) + " " + found_word +
                  (result.stats.truncated ? " (limited)" : "") + c(kReset));
    emit_box_line(std::string(c(kBold)) + "Scanned: " + c(kReset) +
                  format_number(result.stats.scanned_files) + " files, " +
                  format_number(result.stats.scanned_dirs) + " dirs");
    emit_box_line(std::string(c(kBold)) + "Time: " + c(kReset) +
                  time_line.substr(6)); // skip "Time: "
    if (!err_line.empty()) {
        emit_box_line(std::string(c(kYellow)) + err_line + c(kReset));
    }

    // Bottom border
    out << c(kCyan) << "╰" << repeat_str("─", total_border_w) << "╯" << c(kReset) << "\n";

    return out.str();
}

std::string Formatter::render_json(const ScanResult& result) {
    std::ostringstream out;
    out << "{\n";
    out << "  \"query\": {\n";
    out << "    \"search\": \"" << escape_json(result.search_description) << "\",\n";
    out << "    \"directory\": \"" << escape_json(result.display_root) << "\"\n";
    out << "  },\n";
    out << "  \"results\": [\n";
    for (std::size_t i = 0; i < result.entries.size(); ++i) {
        const auto& e = result.entries[i];
        out << "    {\n";
        out << "      \"name\": \"" << escape_json(e.name) << "\",\n";
        out << "      \"path\": \"" << escape_json(e.display_path) << "\",\n";
        out << "      \"size\": " << e.size << ",\n";
        out << "      \"size_human\": \"" << escape_json(e.is_directory ? "<DIR>" : format_size(e.size)) << "\",\n";
        out << "      \"modified\": \"" << escape_json(format_iso_timestamp(e.modified_time)) << "\",\n";
        out << "      \"modified_epoch\": " << static_cast<long long>(e.modified_time) << ",\n";
        out << "      \"is_directory\": " << (e.is_directory ? "true" : "false") << ",\n";
        out << "      \"is_symlink\": " << (e.is_symlink ? "true" : "false") << "\n";
        out << "    }" << (i + 1 < result.entries.size() ? "," : "") << "\n";
    }
    out << "  ],\n";
    out << "  \"summary\": {\n";
    out << "    \"found\": " << result.entries.size() << ",\n";
    out << "    \"total_matches\": " << result.stats.total_matches << ",\n";
    out << "    \"scanned_files\": " << result.stats.scanned_files << ",\n";
    out << "    \"scanned_dirs\": " << result.stats.scanned_dirs << ",\n";
    out << "    \"errors\": " << result.stats.errors << ",\n";
    out << "    \"truncated\": " << (result.stats.truncated ? "true" : "false") << ",\n";
    out << "    \"duration_seconds\": " << std::fixed << std::setprecision(6) << result.stats.duration_seconds << "\n";
    out << "  }\n";
    out << "}\n";
    return out.str();
}

} // namespace filehunter
