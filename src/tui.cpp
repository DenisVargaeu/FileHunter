#include "filehunter/tui.hpp"
#include "filehunter/formatter.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <poll.h>
#include <sstream>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

namespace filehunter {

namespace fs = std::filesystem;

namespace {

volatile std::sig_atomic_t g_resized = 0;

void handle_sigwinch(int) {
    g_resized = 1;
}

std::time_t file_time_to_time_t(fs::file_time_type ftime) {
    using namespace std::chrono;
    auto sctp = time_point_cast<system_clock::duration>(
        ftime - fs::file_time_type::clock::now() + system_clock::now());
    return system_clock::to_time_t(sctp);
}

std::string format_permissions(fs::perms p) {
    auto bit = [&](fs::perms mask, char c) -> char {
        return (p & mask) != fs::perms::none ? c : '-';
    };
    std::string out;
    out.reserve(9);
    out.push_back(bit(fs::perms::owner_read, 'r'));
    out.push_back(bit(fs::perms::owner_write, 'w'));
    out.push_back(bit(fs::perms::owner_exec, 'x'));
    out.push_back(bit(fs::perms::group_read, 'r'));
    out.push_back(bit(fs::perms::group_write, 'w'));
    out.push_back(bit(fs::perms::group_exec, 'x'));
    out.push_back(bit(fs::perms::others_read, 'r'));
    out.push_back(bit(fs::perms::others_write, 'w'));
    out.push_back(bit(fs::perms::others_exec, 'x'));
    return out;
}

std::string sanitize_line(std::string_view raw) {
    std::string out;
    out.reserve(raw.size());
    for (unsigned char c : raw) {
        if (c == '\t') {
            out.append("    ");
        } else if (c == '\r') {
            continue;
        } else if (c < 0x20 || c == 0x7F) {
            out.push_back(' ');
        } else {
            out.push_back(static_cast<char>(c));
        }
    }
    return out;
}

std::size_t utf8_cols(std::string_view s) {
    std::size_t cols = 0;
    for (unsigned char c : s) {
        if ((c & 0xC0) != 0x80) {
            ++cols;
        }
    }
    return cols;
}

std::string fit_right(std::string_view text, std::size_t max_cols) {
    if (max_cols == 0) {
        return "";
    }
    std::size_t cols = 0;
    std::size_t pos = 0;
    while (pos < text.size() && cols < max_cols) {
        unsigned char c = static_cast<unsigned char>(text[pos]);
        std::size_t char_len = 1;
        if ((c & 0xE0) == 0xC0) char_len = 2;
        else if ((c & 0xF0) == 0xE0) char_len = 3;
        else if ((c & 0xF8) == 0xF0) char_len = 4;
        if (pos + char_len > text.size()) {
            char_len = text.size() - pos;
        }
        if (cols + 1 == max_cols && pos + char_len < text.size()) {
            return std::string(text.substr(0, pos)) + "\xE2\x80\xA6";
        }
        pos += char_len;
        ++cols;
    }
    return std::string(text.substr(0, pos));
}

std::string fit_left_path(std::string_view text, std::size_t max_cols) {
    if (max_cols == 0) {
        return "";
    }
    if (utf8_cols(text) <= max_cols) {
        return std::string(text);
    }
    if (max_cols <= 2) {
        return fit_right(text, max_cols);
    }
    std::size_t target = max_cols - 1;
    std::size_t cols = 0;
    std::size_t pos = text.size();
    while (pos > 0 && cols < target) {
        --pos;
        unsigned char c = static_cast<unsigned char>(text[pos]);
        if ((c & 0xC0) != 0x80) {
            ++cols;
        }
    }
    return "\xE2\x80\xA6" + std::string(text.substr(pos));
}

std::string pad_to(std::string_view text, std::size_t width) {
    std::string fitted = fit_right(text, width);
    std::size_t cols = utf8_cols(fitted);
    if (cols < width) {
        fitted.append(width - cols, ' ');
    }
    return fitted;
}

void write_all(int fd, std::string_view data) {
    const char* ptr = data.data();
    std::size_t remaining = data.size();
    while (remaining > 0) {
        ssize_t n = ::write(fd, ptr, remaining);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        ptr += n;
        remaining -= static_cast<std::size_t>(n);
    }
}

class TerminalGuard {
public:
    TerminalGuard() {
        const bool stdin_tty = (::isatty(STDIN_FILENO) == 1);
        const bool stdout_tty = (::isatty(STDOUT_FILENO) == 1);

        if (stdin_tty && stdout_tty) {
            in_fd_ = STDIN_FILENO;
            out_fd_ = STDOUT_FILENO;
        } else {
            tty_fd_ = ::open("/dev/tty", O_RDWR);
            if (tty_fd_ >= 0) {
                owns_fd_ = true;
                in_fd_ = stdin_tty ? STDIN_FILENO : tty_fd_;
                out_fd_ = stdout_tty ? STDOUT_FILENO : tty_fd_;
            } else {
                in_fd_ = STDIN_FILENO;
                out_fd_ = STDOUT_FILENO;
            }
        }
        if (::isatty(in_fd_) == 1 && ::tcgetattr(in_fd_, &orig_termios_) == 0) {
            has_termios_ = true;
            enter_raw_mode();
        }
    }

    ~TerminalGuard() {
        leave_raw_mode();
        if (owns_fd_ && tty_fd_ >= 0) {
            ::close(tty_fd_);
        }
    }

    TerminalGuard(const TerminalGuard&) = delete;
    TerminalGuard& operator=(const TerminalGuard&) = delete;

    bool is_valid() const noexcept { return has_termios_; }
    int in_fd() const noexcept { return in_fd_; }
    int out_fd() const noexcept { return out_fd_; }

    void enter_raw_mode() {
        if (!has_termios_ || in_raw_) {
            return;
        }
        struct termios raw = orig_termios_;
        raw.c_iflag &= static_cast<tcflag_t>(~(BRKINT | ICRNL | INPCK | ISTRIP | IXON));
        raw.c_oflag &= static_cast<tcflag_t>(~(OPOST));
        raw.c_cflag |= static_cast<tcflag_t>(CS8);
        raw.c_lflag &= static_cast<tcflag_t>(~(ECHO | ICANON | IEXTEN | ISIG));
        raw.c_cc[VMIN] = 1;
        raw.c_cc[VTIME] = 0;
        ::tcsetattr(in_fd_, TCSAFLUSH, &raw);
        write_all(out_fd_, "\033[?1049h\033[?25l\033[?7l");
        in_raw_ = true;
    }

    void leave_raw_mode() {
        if (!has_termios_ || !in_raw_) {
            return;
        }
        write_all(out_fd_, "\033[0m\033[?7h\033[?25h\033[?1049l");
        ::tcsetattr(in_fd_, TCSAFLUSH, &orig_termios_);
        in_raw_ = false;
    }

    void get_size(std::size_t& rows, std::size_t& cols) const {
        struct winsize ws {};
        if (::ioctl(out_fd_, TIOCGWINSZ, &ws) == 0 && ws.ws_row > 0 && ws.ws_col > 0) {
            rows = static_cast<std::size_t>(ws.ws_row);
            cols = static_cast<std::size_t>(ws.ws_col);
        } else {
            rows = 24;
            cols = 80;
        }
    }

private:
    int tty_fd_ = -1;
    int in_fd_ = STDIN_FILENO;
    int out_fd_ = STDOUT_FILENO;
    bool owns_fd_ = false;
    bool has_termios_ = false;
    bool in_raw_ = false;
    struct termios orig_termios_{};
};

enum class KeyCode {
    None,
    Char,
    Enter,
    Backspace,
    Escape,
    Up,
    Down,
    Left,
    Right,
    PageUp,
    PageDown,
    Home,
    End,
    CtrlC,
    CtrlU,
    CtrlD,
    Resize
};

struct KeyEvent {
    KeyCode code = KeyCode::None;
    char ch = 0;
};

KeyEvent read_key(int fd) {
    struct pollfd pfd {};
    pfd.fd = fd;
    pfd.events = POLLIN;

    while (true) {
        if (g_resized) {
            g_resized = 0;
            return {KeyCode::Resize, 0};
        }
        int r = ::poll(&pfd, 1, 100);
        if (r < 0) {
            if (errno == EINTR) {
                if (g_resized) {
                    g_resized = 0;
                    return {KeyCode::Resize, 0};
                }
                continue;
            }
            return {KeyCode::None, 0};
        }
        if (r == 0) {
            continue;
        }
        break;
    }

    unsigned char c = 0;
    ssize_t n = ::read(fd, &c, 1);
    if (n <= 0) {
        return {KeyCode::None, 0};
    }

    if (c == 3) return {KeyCode::CtrlC, 0};
    if (c == 4) return {KeyCode::CtrlD, 0};
    if (c == 21) return {KeyCode::CtrlU, 0};
    if (c == '\r' || c == '\n') return {KeyCode::Enter, 0};
    if (c == 127 || c == 8) return {KeyCode::Backspace, 0};

    if (c == '\033') {
        struct pollfd esc_pfd {};
        esc_pfd.fd = fd;
        esc_pfd.events = POLLIN;
        if (::poll(&esc_pfd, 1, 35) <= 0) {
            return {KeyCode::Escape, 0};
        }
        unsigned char seq[4] = {0, 0, 0, 0};
        if (::read(fd, &seq[0], 1) <= 0) {
            return {KeyCode::Escape, 0};
        }
        if (seq[0] == '[' || seq[0] == 'O') {
            if (::poll(&esc_pfd, 1, 35) <= 0 || ::read(fd, &seq[1], 1) <= 0) {
                return {KeyCode::Escape, 0};
            }
            if (seq[0] == '[') {
                switch (seq[1]) {
                    case 'A': return {KeyCode::Up, 0};
                    case 'B': return {KeyCode::Down, 0};
                    case 'C': return {KeyCode::Right, 0};
                    case 'D': return {KeyCode::Left, 0};
                    case 'H': return {KeyCode::Home, 0};
                    case 'F': return {KeyCode::End, 0};
                    case '1':
                    case '4':
                    case '5':
                    case '6':
                    case '7':
                    case '8': {
                        if (::poll(&esc_pfd, 1, 35) > 0 && ::read(fd, &seq[2], 1) > 0 && seq[2] == '~') {
                            if (seq[1] == '1' || seq[1] == '7') return {KeyCode::Home, 0};
                            if (seq[1] == '4' || seq[1] == '8') return {KeyCode::End, 0};
                            if (seq[1] == '5') return {KeyCode::PageUp, 0};
                            if (seq[1] == '6') return {KeyCode::PageDown, 0};
                        }
                        break;
                    }
                    default: break;
                }
            } else if (seq[0] == 'O') {
                switch (seq[1]) {
                    case 'A': return {KeyCode::Up, 0};
                    case 'B': return {KeyCode::Down, 0};
                    case 'C': return {KeyCode::Right, 0};
                    case 'D': return {KeyCode::Left, 0};
                    case 'H': return {KeyCode::Home, 0};
                    case 'F': return {KeyCode::End, 0};
                    default: break;
                }
            }
        }
        return {KeyCode::Escape, 0};
    }

    if (c >= 32 && c < 127) {
        return {KeyCode::Char, static_cast<char>(c)};
    }
    return {KeyCode::None, 0};
}

void spawn_editor(const fs::path& file_path, TerminalGuard& term) {
    const char* editor = std::getenv("VISUAL");
    if (!editor || editor[0] == '\0') {
        editor = std::getenv("EDITOR");
    }
    if (!editor || editor[0] == '\0') {
        editor = "vi";
    }

    // Split editor string on spaces (e.g. "code --wait" or "nvim")
    std::vector<std::string> argv_storage;
    std::istringstream iss(editor);
    std::string tok;
    while (iss >> tok) {
        argv_storage.push_back(tok);
    }
    if (argv_storage.empty()) {
        argv_storage.push_back("vi");
    }
    argv_storage.push_back(file_path.string());

    std::vector<char*> argv_ptrs;
    argv_ptrs.reserve(argv_storage.size() + 1);
    for (auto& s : argv_storage) {
        argv_ptrs.push_back(s.data());
    }
    argv_ptrs.push_back(nullptr);

    term.leave_raw_mode();
    pid_t pid = ::fork();
    if (pid == 0) {
        ::execvp(argv_ptrs[0], argv_ptrs.data());
        ::_exit(127);
    } else if (pid > 0) {
        int status = 0;
        while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    }
    term.enter_raw_mode();
}

void open_with_xdg(const fs::path& target_path) {
    pid_t pid = ::fork();
    if (pid == 0) {
        ::setsid();
        int devnull = ::open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            ::dup2(devnull, STDIN_FILENO);
            ::dup2(devnull, STDOUT_FILENO);
            ::dup2(devnull, STDERR_FILENO);
            if (devnull > 2) {
                ::close(devnull);
            }
        }
        std::string p = target_path.string();
        char* const argv[] = {const_cast<char*>("xdg-open"), p.data(), nullptr};
        ::execvp("xdg-open", argv);
        ::_exit(127);
    }
}

const char* sort_field_label(SortField f) {
    switch (f) {
        case SortField::Name:     return "name";
        case SortField::Path:     return "path";
        case SortField::Size:     return "size";
        case SortField::Modified: return "mtime";
        case SortField::None:     return "name";
    }
    return "name";
}

SortField next_sort_field(SortField f) {
    switch (f) {
        case SortField::None:
        case SortField::Name:     return SortField::Size;
        case SortField::Size:     return SortField::Modified;
        case SortField::Modified: return SortField::Name;
        case SortField::Path:     return SortField::Name;
    }
    return SortField::Name;
}

} // namespace

std::vector<FileEntry> list_directory_entries(const fs::path& dir,
                                              bool include_hidden,
                                              SortField sort_by,
                                              bool reverse_sort) {
    std::vector<FileEntry> entries;
    std::error_code ec;
    fs::directory_iterator it(dir, fs::directory_options::none, ec);
    if (ec) {
        return entries;
    }

    const fs::directory_iterator end_it;
    while (it != end_it) {
        const fs::directory_entry& de = *it;
        std::string name = de.path().filename().string();

        if (include_hidden || !is_hidden_name(name)) {
            FileEntry fe;
            fe.full_path = de.path();
            fe.display_path = name;
            fe.name = name;

            std::error_code st_ec;
            fe.is_symlink = de.is_symlink(st_ec);
            st_ec.clear();
            fe.is_directory = fe.is_symlink ? false : de.is_directory(st_ec);
            if (fe.is_symlink) {
                // Allow navigating into symlinked directories explicitly in interactive browse
                st_ec.clear();
                fe.is_directory = fs::is_directory(de.path(), st_ec);
            }

            if (!fe.is_directory) {
                std::error_code sz_ec;
                auto sz = de.file_size(sz_ec);
                if (!sz_ec) {
                    fe.size = sz;
                }
            }
            std::error_code mt_ec;
            auto mt = de.last_write_time(mt_ec);
            if (!mt_ec) {
                fe.modified_time = file_time_to_time_t(mt);
            }
            entries.push_back(std::move(fe));
        }

        std::error_code inc_ec;
        it.increment(inc_ec);
        if (inc_ec) {
            break;
        }
    }

    // Directories first, then sort by requested field
    std::sort(entries.begin(), entries.end(), [&](const FileEntry& a, const FileEntry& b) {
        if (a.is_directory != b.is_directory) {
            return a.is_directory > b.is_directory;
        }
        bool less = false;
        switch (sort_by) {
            case SortField::Size:
                less = (a.size != b.size) ? (a.size < b.size) : (a.name < b.name);
                break;
            case SortField::Modified:
                less = (a.modified_time != b.modified_time)
                           ? (a.modified_time < b.modified_time)
                           : (a.name < b.name);
                break;
            case SortField::None:
            case SortField::Name:
            case SortField::Path:
                less = a.name < b.name;
                break;
        }
        return reverse_sort ? !less : less;
    });

    return entries;
}

FilePreview build_file_preview(const fs::path& path,
                               bool include_hidden,
                               std::size_t max_lines,
                               std::size_t max_bytes) {
    FilePreview preview;
    std::error_code ec;

    auto sym_status = fs::symlink_status(path, ec);
    if (ec) {
        preview.header_info = "Cannot stat file";
        preview.lines.push_back("(Permission denied or file removed)");
        return preview;
    }

    bool is_sym = fs::is_symlink(sym_status);
    auto status = is_sym ? fs::status(path, ec) : sym_status;
    bool is_dir = !ec && fs::is_directory(status);
    preview.is_directory = is_dir;

    std::string perms = format_permissions(sym_status.permissions());
    std::error_code mt_ec;
    auto mt = fs::last_write_time(path, mt_ec);
    std::string mtime_str = mt_ec ? "" : Formatter::format_timestamp(file_time_to_time_t(mt));

    if (is_dir) {
        auto children = list_directory_entries(path, include_hidden, SortField::Name, false);
        preview.header_info = "DIR  " + perms + "  " + std::to_string(children.size()) + " items";
        if (is_sym) {
            std::error_code link_ec;
            auto target = fs::read_symlink(path, link_ec);
            if (!link_ec) {
                preview.lines.push_back("-> " + target.string());
                preview.lines.push_back("");
            }
        }
        if (children.empty()) {
            preview.lines.push_back("(empty directory)");
        } else {
            std::size_t count = std::min(children.size(), max_lines);
            for (std::size_t i = 0; i < count; ++i) {
                const auto& ch = children[i];
                if (ch.is_directory) {
                    preview.lines.push_back("[DIR] " + sanitize_line(ch.name) + "/");
                } else {
                    preview.lines.push_back("      " + sanitize_line(ch.name) + "  (" +
                                            Formatter::format_size(ch.size) + ")");
                }
            }
            if (children.size() > count) {
                preview.lines.push_back("... +" + std::to_string(children.size() - count) + " more items");
            }
        }
        return preview;
    }

    std::error_code sz_ec;
    auto fsize = fs::file_size(path, sz_ec);
    std::string size_str = sz_ec ? "?" : Formatter::format_size(fsize);
    preview.header_info = size_str + "  " + perms + (mtime_str.empty() ? "" : ("  " + mtime_str));

    if (is_sym) {
        std::error_code link_ec;
        auto target = fs::read_symlink(path, link_ec);
        if (!link_ec) {
            preview.lines.push_back("Symlink -> " + target.string());
            preview.lines.push_back("");
        }
    }

    std::ifstream ifs(path, std::ios::binary);
    if (!ifs.is_open()) {
        preview.lines.push_back("(Cannot open file for reading)");
        return preview;
    }

    std::string buf(max_bytes, '\0');
    ifs.read(buf.data(), static_cast<std::streamsize>(max_bytes));
    std::streamsize bytes_read = ifs.gcount();
    buf.resize(static_cast<std::size_t>(std::max<std::streamsize>(0, bytes_read)));

    // Binary detection: check for NUL bytes or high ratio of non-printable control chars
    std::size_t suspicious = 0;
    std::size_t check_len = std::min<std::size_t>(buf.size(), 4096);
    for (std::size_t i = 0; i < check_len; ++i) {
        unsigned char c = static_cast<unsigned char>(buf[i]);
        if (c == 0) {
            preview.is_binary = true;
            break;
        }
        if (c < 0x09 || (c > 0x0D && c < 0x20)) {
            ++suspicious;
        }
    }
    if (!preview.is_binary && check_len > 0 && (suspicious * 10 > check_len)) {
        preview.is_binary = true;
    }

    if (preview.is_binary) {
        preview.lines.push_back("[Binary file — preview disabled]");
        preview.lines.push_back("Size: " + size_str);
        preview.lines.push_back("Perms: " + perms);
        if (!mtime_str.empty()) {
            preview.lines.push_back("Modified: " + mtime_str);
        }
        return preview;
    }

    if (buf.empty()) {
        preview.lines.push_back("(empty file)");
        return preview;
    }

    std::size_t pos = 0;
    while (pos < buf.size() && preview.lines.size() < max_lines) {
        std::size_t nl = buf.find('\n', pos);
        std::string_view line_sv = (nl == std::string::npos)
                                       ? std::string_view(buf).substr(pos)
                                       : std::string_view(buf).substr(pos, nl - pos);
        preview.lines.push_back(sanitize_line(line_sv));
        if (nl == std::string::npos) {
            break;
        }
        pos = nl + 1;
    }

    if (!ifs.eof() || (pos < buf.size() && preview.lines.size() >= max_lines)) {
        preview.lines.push_back("... (preview truncated)");
    }

    return preview;
}

TuiBrowser::TuiBrowser(TuiOptions options) : options_(std::move(options)) {}

TuiResult TuiBrowser::run() {
    TuiResult result;
    TerminalGuard term;
    if (!term.is_valid()) {
        std::fprintf(stderr, "filehunter: error: TUI requires an interactive terminal\n");
        result.exit_code = 1;
        return result;
    }

    struct sigaction sa {};
    sa.sa_handler = handle_sigwinch;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    struct sigaction old_sa {};
    ::sigaction(SIGWINCH, &sa, &old_sa);

    std::error_code abs_ec;
    fs::path current_dir = fs::weakly_canonical(options_.initial_scan.root_path, abs_ec);
    if (abs_ec || current_dir.empty()) {
        current_dir = fs::absolute(options_.initial_scan.root_path, abs_ec);
    }

    bool include_hidden = options_.initial_scan.filters.include_hidden;
    SortField sort_by = (options_.initial_scan.sort_by == SortField::None)
                            ? SortField::Name
                            : options_.initial_scan.sort_by;
    bool reverse_sort = options_.initial_scan.reverse_sort;

    bool search_mode = options_.start_in_search_mode;
    bool typing_search = false;
    std::string search_input;
    std::string active_search_desc;
    double last_scan_time = 0.0;
    std::uint64_t last_scanned_files = 0;
    std::string status_msg;

    std::vector<FileEntry> entries;
    std::size_t cursor = 0;
    std::size_t scroll_offset = 0;

    fs::path cached_preview_path;
    bool cached_preview_hidden = include_hidden;
    FilePreview cached_preview;
    bool preview_valid = false;

    auto invalidate_preview = [&]() {
        preview_valid = false;
    };

    auto refresh_browse = [&](const std::string& select_name = "") {
        search_mode = false;
        active_search_desc.clear();
        entries = list_directory_entries(current_dir, include_hidden, sort_by, reverse_sort);
        cursor = 0;
        scroll_offset = 0;
        if (!select_name.empty()) {
            for (std::size_t i = 0; i < entries.size(); ++i) {
                if (entries[i].name == select_name) {
                    cursor = i;
                    break;
                }
            }
        }
        invalidate_preview();
    };

    auto run_search = [&](const std::vector<std::string>& patterns) {
        ScanOptions opts = options_.initial_scan;
        opts.root_path = current_dir;
        opts.patterns = patterns;
        opts.filters.include_hidden = include_hidden;
        opts.sort_by = sort_by;
        opts.reverse_sort = reverse_sort;

        Scanner scanner(std::move(opts));
        ScanResult sr = scanner.scan();
        entries = std::move(sr.entries);
        active_search_desc = sr.search_description;
        last_scan_time = sr.stats.duration_seconds;
        last_scanned_files = sr.stats.scanned_files;
        search_mode = true;
        cursor = 0;
        scroll_offset = 0;
        invalidate_preview();
    };

    if (search_mode) {
        run_search(options_.initial_scan.patterns);
    } else {
        refresh_browse();
    }

    const bool color = options_.use_color;
    auto c = [&](const char* code) -> const char* { return color ? code : ""; };

    constexpr const char* kReset     = "\033[0m";
    constexpr const char* kBold      = "\033[1m";
    constexpr const char* kDim       = "\033[2m";
    constexpr const char* kCyan      = "\033[36m";
    constexpr const char* kBoldCyan  = "\033[1;36m";
    constexpr const char* kBlue      = "\033[1;34m";
    constexpr const char* kGreen     = "\033[32m";
    constexpr const char* kMagenta   = "\033[35m";
    constexpr const char* kYellow    = "\033[33m";
    constexpr const char* kBarBg     = "\033[44;97;1m";
    constexpr const char* kSelBg     = "\033[7;1m";
    constexpr const char* kFooterBg  = "\033[100;97m";

    auto render = [&]() {
        std::size_t rows = 24, cols = 80;
        term.get_size(rows, cols);
        if (rows < 6 || cols < 30) {
            std::string tiny = "\033[H\033[2JTerminal too small for FileHunter TUI";
            write_all(term.out_fd(), tiny);
            return;
        }

        const std::size_t list_height = rows - 4; // top bar, pane header, divider/footer, status bar
        if (cursor >= entries.size() && !entries.empty()) {
            cursor = entries.size() - 1;
        }
        if (cursor < scroll_offset) {
            scroll_offset = cursor;
        } else if (cursor >= scroll_offset + list_height) {
            scroll_offset = cursor - list_height + 1;
        }

        // Update preview cache if selection changed
        if (!entries.empty()) {
            const fs::path& sel_path = entries[cursor].full_path;
            if (!preview_valid || sel_path != cached_preview_path || cached_preview_hidden != include_hidden) {
                cached_preview = build_file_preview(sel_path, include_hidden, list_height + 10);
                cached_preview_path = sel_path;
                cached_preview_hidden = include_hidden;
                preview_valid = true;
            }
        } else {
            preview_valid = false;
        }

        const std::size_t left_w = std::max<std::size_t>(20, (cols * 55) / 100);
        const std::size_t right_w = (cols > left_w + 1) ? (cols - left_w - 1) : 0;

        std::string frame;
        frame.reserve(rows * cols * 2);
        frame += "\033[H"; // cursor home

        // Row 1: Top header bar
        {
            std::string left_hdr = " FILEHUNTER TUI  |  ";
            if (search_mode) {
                left_hdr += "Search: " + active_search_desc + "  in  " + current_dir.string();
            } else {
                left_hdr += current_dir.string();
            }

            std::string right_hdr = " [" + std::to_string(entries.size()) + " items" +
                                    " | sort:" + sort_field_label(sort_by) + (reverse_sort ? "↓" : "↑") +
                                    (include_hidden ? " | hidden:on" : "") + "] ";

            std::size_t right_cols = utf8_cols(right_hdr);
            std::size_t avail_left = (cols > right_cols) ? (cols - right_cols) : cols;
            std::string hdr_line = pad_to(fit_left_path(left_hdr, avail_left), avail_left);
            if (cols > right_cols) {
                hdr_line += right_hdr;
            }
            frame += c(kBarBg);
            frame += hdr_line;
            frame += c(kReset);
            frame += "\033[K\r\n";
        }

        // Row 2: Pane column titles
        {
            std::string left_title = search_mode ? " MATCHES" : " FILES";
            if (search_mode) {
                char buf[64];
                std::snprintf(buf, sizeof(buf), " (scanned %s in %.3fs)",
                              Formatter::format_number(last_scanned_files).c_str(),
                              last_scan_time);
                left_title += buf;
            }
            frame += c(kBoldCyan);
            frame += pad_to(left_title, left_w);
            frame += c(kReset);
            if (right_w > 0) {
                frame += c(kCyan);
                frame += "│";
                frame += c(kReset);
                std::string right_title = " PREVIEW";
                if (preview_valid && !cached_preview.header_info.empty()) {
                    right_title += "  (" + cached_preview.header_info + ")";
                }
                frame += c(kBoldCyan);
                frame += pad_to(right_title, right_w);
                frame += c(kReset);
            }
            frame += "\033[K\r\n";
        }

        // Rows 3 .. 3+list_height-1: Split pane content
        for (std::size_t row = 0; row < list_height; ++row) {
            std::size_t idx = scroll_offset + row;

            // Left pane: file list
            if (entries.empty()) {
                if (row == 0) {
                    frame += c(kDim);
                    frame += pad_to(search_mode ? "  No matching files found." : "  (empty directory)", left_w);
                    frame += c(kReset);
                } else {
                    frame.append(left_w, ' ');
                }
            } else if (idx < entries.size()) {
                const FileEntry& e = entries[idx];
                const bool selected = (idx == cursor);

                std::string size_str = e.is_directory ? "<DIR>" : Formatter::format_size(e.size);
                const std::size_t size_col_w = 9;
                std::string name_disp = (search_mode ? e.display_path : e.name) + (e.is_directory ? "/" : "");
                if (e.is_symlink) {
                    name_disp += "@";
                }
                name_disp = sanitize_line(name_disp);

                const std::size_t prefix_w = 3; // " ▸ " or "   "
                const std::size_t name_w = (left_w > prefix_w + size_col_w + 1)
                                               ? (left_w - prefix_w - size_col_w - 1)
                                               : 6;
                std::string fitted_name = pad_to(fit_left_path(name_disp, name_w), name_w);
                std::string fitted_size = size_str;
                if (fitted_size.size() < size_col_w) {
                    fitted_size = std::string(size_col_w - fitted_size.size(), ' ') + fitted_size;
                }

                if (selected) {
                    frame += c(kSelBg);
                    frame += " \xE2\x96\xB8 ";
                    frame += fitted_name;
                    frame += " ";
                    frame += fitted_size;
                    std::size_t used = prefix_w + name_w + 1 + fitted_size.size();
                    if (used < left_w) {
                        frame.append(left_w - used, ' ');
                    }
                    frame += c(kReset);
                } else {
                    frame += "   ";
                    frame += e.is_directory ? c(kBlue) : (e.is_symlink ? c(kCyan) : c(kGreen));
                    frame += fitted_name;
                    frame += c(kReset);
                    frame += " ";
                    frame += e.is_directory ? c(kBlue) : c(kMagenta);
                    frame += fitted_size;
                    frame += c(kReset);
                    std::size_t used = prefix_w + name_w + 1 + fitted_size.size();
                    if (used < left_w) {
                        frame.append(left_w - used, ' ');
                    }
                }
            } else {
                frame.append(left_w, ' ');
            }

            // Vertical divider + Right pane: preview
            if (right_w > 0) {
                frame += c(kCyan);
                frame += "│";
                frame += c(kReset);

                if (preview_valid && row < cached_preview.lines.size()) {
                    if (cached_preview.is_binary) {
                        frame += c(kYellow);
                        frame += pad_to(" " + cached_preview.lines[row], right_w);
                        frame += c(kReset);
                    } else if (cached_preview.is_directory) {
                        const std::string& pl = cached_preview.lines[row];
                        if (pl.rfind("[DIR]", 0) == 0) {
                            frame += c(kBlue);
                        } else {
                            frame += c(kDim);
                        }
                        frame += pad_to(" " + pl, right_w);
                        frame += c(kReset);
                    } else {
                        char lnum[16];
                        std::snprintf(lnum, sizeof(lnum), "%3zu ", row + 1);
                        std::string num_str(lnum);
                        std::size_t text_w = (right_w > num_str.size() + 1) ? (right_w - num_str.size() - 1) : 1;
                        frame += c(kDim);
                        frame += " ";
                        frame += num_str;
                        frame += c(kReset);
                        frame += pad_to(cached_preview.lines[row], text_w);
                    }
                } else {
                    frame.append(right_w, ' ');
                }
            }

            frame += "\033[K\r\n";
        }

        // Row rows-1: Selected item full path / message bar
        {
            std::string info;
            if (!status_msg.empty()) {
                info = " " + status_msg;
            } else if (!entries.empty()) {
                const FileEntry& e = entries[cursor];
                info = " " + e.full_path.string() + "  (" +
                       (e.is_directory ? "directory" : Formatter::format_size(e.size)) + ", " +
                       Formatter::format_timestamp(e.modified_time) + ")";
            } else {
                info = " " + current_dir.string();
            }
            frame += c(kDim);
            frame += pad_to(fit_left_path(info, cols), cols);
            frame += c(kReset);
            frame += "\033[K\r\n";
        }

        // Last row: Search prompt OR keybindings bar
        if (typing_search) {
            std::string prompt = " Search (Enter=run, Esc=cancel): " + search_input + "_";
            frame += c(kBold);
            frame += c(kYellow);
            frame += pad_to(prompt, cols);
            frame += c(kReset);
        } else {
            std::string keys =
                " \xE2\x86\x91\xE2\x86\x93/jk:Move  \xE2\x86\x90\xE2\x86\x92/hl:Dir  /:Search  "
                ".:Hidden  s:Sort  r:Rev  e:Edit  o:Open  p:Print  q:Quit";
            frame += c(kFooterBg);
            frame += pad_to(keys, cols);
            frame += c(kReset);
        }
        frame += "\033[K";

        write_all(term.out_fd(), frame);
    };

    bool running = true;
    while (running) {
        render();
        KeyEvent ev = read_key(term.in_fd());
        status_msg.clear();

        if (ev.code == KeyCode::Resize) {
            continue;
        }
        if (ev.code == KeyCode::CtrlC) {
            break;
        }

        if (typing_search) {
            switch (ev.code) {
                case KeyCode::Escape:
                    typing_search = false;
                    search_input.clear();
                    break;
                case KeyCode::Backspace:
                    if (!search_input.empty()) {
                        search_input.pop_back();
                    }
                    break;
                case KeyCode::Enter:
                    typing_search = false;
                    if (search_input.empty()) {
                        refresh_browse();
                    } else {
                        run_search({search_input});
                    }
                    break;
                case KeyCode::Char:
                    search_input.push_back(ev.ch);
                    break;
                default:
                    break;
            }
            continue;
        }

        std::size_t rows = 24, cols = 80;
        term.get_size(rows, cols);
        std::size_t page = (rows > 6) ? (rows - 6) : 10;

        switch (ev.code) {
            case KeyCode::Up:
                if (cursor > 0) --cursor;
                break;
            case KeyCode::Down:
                if (!entries.empty() && cursor + 1 < entries.size()) ++cursor;
                break;
            case KeyCode::PageUp:
            case KeyCode::CtrlU:
                cursor = (cursor > page) ? (cursor - page) : 0;
                break;
            case KeyCode::PageDown:
            case KeyCode::CtrlD:
                if (!entries.empty()) {
                    cursor = std::min(entries.size() - 1, cursor + page);
                }
                break;
            case KeyCode::Home:
                cursor = 0;
                break;
            case KeyCode::End:
                if (!entries.empty()) cursor = entries.size() - 1;
                break;
            case KeyCode::Enter:
            case KeyCode::Right:
                if (!entries.empty()) {
                    const FileEntry& sel = entries[cursor];
                    if (sel.is_directory) {
                        current_dir = sel.full_path;
                        refresh_browse();
                    } else if (search_mode) {
                        // Jump to parent directory of matched file and highlight it
                        std::string fname = sel.full_path.filename().string();
                        current_dir = sel.full_path.parent_path();
                        refresh_browse(fname);
                    } else {
                        spawn_editor(sel.full_path, term);
                        invalidate_preview();
                    }
                }
                break;
            case KeyCode::Backspace:
            case KeyCode::Left:
                if (search_mode) {
                    refresh_browse();
                } else {
                    fs::path parent = current_dir.parent_path();
                    if (!parent.empty() && parent != current_dir) {
                        std::string prev_name = current_dir.filename().string();
                        current_dir = parent;
                        refresh_browse(prev_name);
                    }
                }
                break;
            case KeyCode::Escape:
                if (search_mode) {
                    refresh_browse();
                }
                break;
            case KeyCode::Char:
                switch (ev.ch) {
                    case 'q':
                        running = false;
                        break;
                    case 'j':
                        if (!entries.empty() && cursor + 1 < entries.size()) ++cursor;
                        break;
                    case 'k':
                        if (cursor > 0) --cursor;
                        break;
                    case 'g':
                        cursor = 0;
                        break;
                    case 'G':
                        if (!entries.empty()) cursor = entries.size() - 1;
                        break;
                    case 'l':
                        if (!entries.empty()) {
                            const FileEntry& sel = entries[cursor];
                            if (sel.is_directory) {
                                current_dir = sel.full_path;
                                refresh_browse();
                            } else if (search_mode) {
                                std::string fname = sel.full_path.filename().string();
                                current_dir = sel.full_path.parent_path();
                                refresh_browse(fname);
                            }
                        }
                        break;
                    case 'h':
                        if (search_mode) {
                            refresh_browse();
                        } else {
                            fs::path parent = current_dir.parent_path();
                            if (!parent.empty() && parent != current_dir) {
                                std::string prev_name = current_dir.filename().string();
                                current_dir = parent;
                                refresh_browse(prev_name);
                            }
                        }
                        break;
                    case '/':
                        typing_search = true;
                        search_input.clear();
                        break;
                    case '.':
                    case 'H':
                        include_hidden = !include_hidden;
                        if (search_mode) {
                            run_search(search_input.empty() ? options_.initial_scan.patterns
                                                            : std::vector<std::string>{search_input});
                        } else {
                            std::string cur_name = entries.empty() ? "" : entries[cursor].name;
                            refresh_browse(cur_name);
                        }
                        status_msg = include_hidden ? "Hidden files: ON" : "Hidden files: OFF";
                        break;
                    case 's':
                        sort_by = next_sort_field(sort_by);
                        if (search_mode) {
                            run_search(search_input.empty() ? options_.initial_scan.patterns
                                                            : std::vector<std::string>{search_input});
                        } else {
                            std::string cur_name = entries.empty() ? "" : entries[cursor].name;
                            refresh_browse(cur_name);
                        }
                        status_msg = std::string("Sorted by: ") + sort_field_label(sort_by);
                        break;
                    case 'r':
                        reverse_sort = !reverse_sort;
                        if (search_mode) {
                            run_search(search_input.empty() ? options_.initial_scan.patterns
                                                            : std::vector<std::string>{search_input});
                        } else {
                            std::string cur_name = entries.empty() ? "" : entries[cursor].name;
                            refresh_browse(cur_name);
                        }
                        status_msg = reverse_sort ? "Sort order: descending" : "Sort order: ascending";
                        break;
                    case 'e':
                        if (!entries.empty() && !entries[cursor].is_directory) {
                            spawn_editor(entries[cursor].full_path, term);
                            invalidate_preview();
                        } else {
                            status_msg = "Select a file to edit";
                        }
                        break;
                    case 'o':
                        if (!entries.empty()) {
                            open_with_xdg(entries[cursor].full_path);
                            status_msg = "Opened: " + entries[cursor].name;
                        }
                        break;
                    case 'p':
                        if (!entries.empty()) {
                            result.printed_path = entries[cursor].full_path;
                        } else {
                            result.printed_path = current_dir;
                        }
                        running = false;
                        break;
                    default:
                        break;
                }
                break;
            default:
                break;
        }
    }

    ::sigaction(SIGWINCH, &old_sa, nullptr);
    return result;
}

} // namespace filehunter
