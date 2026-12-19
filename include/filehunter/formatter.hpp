#pragma once

#include "filehunter/scanner.hpp"

#include <cstddef>
#include <cstdint>
#include <ctime>
#include <string>
#include <string_view>

namespace filehunter {

struct FormatOptions {
    bool use_color = true;
    bool show_timestamps = true;
    std::size_t terminal_width = 0; // 0 = auto-detect
};

class Formatter {
public:
    static std::string format_size(std::uintmax_t bytes);
    static std::string format_timestamp(std::time_t ts);
    static std::string format_iso_timestamp(std::time_t ts);
    static std::string format_number(std::uint64_t value);
    static std::string escape_json(std::string_view input);

    static std::string render_terminal(const ScanResult& result, const FormatOptions& opts);
    static std::string render_json(const ScanResult& result);
};

} // namespace filehunter
