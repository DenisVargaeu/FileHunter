# FileHunter

[![C++17](https://img.shields.io/badge/C%2B%2B-17-blue.svg)](https://en.cppreference.com/w/cpp/17)
[![CMake](https://img.shields.io/badge/CMake-3.16%2B-064F8C.svg)](https://cmake.org/)
[![Platform](https://img.shields.io/badge/Platform-Linux%20%2F%20Arch-1793D1.svg)](https://archlinux.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**FileHunter** is a high-performance, multithreaded command-line file search engine and interactive TUI file browser written in modern C++17 with **zero external dependencies**.

```text
╭─────────────────── FILEHUNTER ───────────────────╮
│ Search: *.cpp                                    │
│ Directory: ~/Projects                            │
│                                                  │
│ RESULTS                                          │
│ src/main.cpp          18.1 KB   2026-12-16 20:34 │
│ src/scanner.cpp       15.3 KB   2026-12-16 20:35 │
│ src/formatter.cpp     13.8 KB   2026-12-16 20:33 │
│                                                  │
│ Found: 3 items                                   │
│ Scanned: 1,248 files, 42 dirs                    │
│ Time: 0.024 seconds                              │
╰──────────────────────────────────────────────────╯
```

---

## Features

- **Fast Multithreaded Traversal**: Thread-pool directory scanning with thread-local result aggregation, batched atomic stats, and early pruning of excluded directories.
- **Flexible Pattern Matching**: Glob patterns (`*.cpp`, `test_*`, `file_[0-9].txt`), substring matching, `--exact` matching, case-sensitive/insensitive modes, and multiple patterns.
- **Advanced Filtering**: Filter by extension (`--ext`), min/max size (`B`, `KB`, `MB`, `GB`, `TB`), modification date or relative duration (`YYYY-MM-DD`, `30m`, `24h`, `7d`, `2w`, `1y`), entry type (`file`, `dir`, `all`), hidden files (`--hidden`), and exclude patterns (`--exclude`).
- **Interactive TUI File Browser (`--tui`)**: Full-screen split-pane terminal file manager with live text/directory previews, binary detection, instant recursive FileHunter search (`/`), sorting, `$EDITOR` / `xdg-open` integration, and shell path-printing (`p`).
- **Safe by Default**: Never follows symbolic links unless `--follow` is passed (with inode cycle detection) and handles permission errors gracefully.
- **Machine-Readable JSON (`--json`)**: Valid, escaped JSON written cleanly to `stdout` without progress-bar or ANSI pollution.

---

## Installation

### Requirements
- Linux / POSIX system (Arch Linux primary target)
- C++17 compiler (`gcc` or `clang`)
- CMake 3.16+

### Arch Linux (`make` + `pacman`)

```bash
git clone https://github.com/DenisVargaeu/FileHunter.git
cd FileHunter

# Build in Release mode and install system-wide via pacman
make install
```

Other `make` targets:

```bash
make            # Configure and build in Release mode
make test       # Build and run the CTest unit/integration test suite
make pkg        # Build an Arch Linux package (.pkg.tar.zst) via makepkg
make uninstall  # Uninstall filehunter via pacman
make clean      # Remove build/ and packaging artifacts
```

### Generic Linux (CMake)

```bash
git clone https://github.com/DenisVargaeu/FileHunter.git
cd FileHunter
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j$(nproc)
sudo cmake --install build
```

Run tests:

```bash
ctest --test-dir build --output-on-failure
```

---

## Usage

```bash
filehunter [OPTIONS] [PATTERN...] [DIRECTORY]
```

### CLI Examples

```bash
# Search by filename
filehunter "main.cpp" ~/Projects

# Glob pattern search
filehunter "*.cpp" ~/Projects

# Filter by file extension (single or comma-separated)
filehunter --ext cpp ~/Projects
filehunter --ext cpp,hpp ~/Projects

# Find large files
filehunter --min-size 1MB ~/

# Sort by size descending (largest first) and show top 10
filehunter --sort size -r --limit 10 ~/Projects

# Find files modified in the last 7 days
filehunter --modified-after 7d ~/Projects

# Include hidden files and directories
filehunter --hidden "config" ~/

# Exclude directories
filehunter "*.cpp" ~/Projects --exclude build --exclude node_modules

# JSON export for scripting and pipelines
filehunter "*.cpp" ~/Projects --json | jq '.results[].path'
```

---

## Interactive TUI File Browser

Launch the split-pane file browser and live previewer:

```bash
# Browse a directory
filehunter --tui ~/Projects

# Open search results directly in the TUI
filehunter -T "*.cpp" ~/Projects

# Shell integration (press 'p' to print selected path)
vim "$(filehunter -T)"
```

### TUI Keybindings

| Key | Action |
| --- | --- |
| `↑`/`↓` or `k`/`j` | Move selection up / down |
| `PgUp`/`PgDn` or `Ctrl+u`/`Ctrl+d` | Scroll a page up / down |
| `g`/`Home`, `G`/`End` | Jump to first / last item |
| `Enter` / `→` / `l` | Enter directory (or edit file / jump to match's parent folder) |
| `Backspace` / `←` / `h` | Go to parent directory (or exit search results) |
| `/` | Live FileHunter search in current directory |
| `.` or `H` | Toggle hidden files |
| `s` / `r` | Cycle sort (`name` / `size` / `mtime`) / reverse sort order |
| `e` / `o` | Edit in `$VISUAL`/`$EDITOR` / open with `xdg-open` |
| `p` | Quit and print selected path to `stdout` |
| `q` / `Ctrl+c` | Quit TUI |

---

## CLI Options

| Option | Description |
| --- | --- |
| `-p, --pattern <PAT>` | Add a search pattern (glob or substring; repeatable) |
| `-i, --ignore-case` | Case-insensitive matching |
| `-s, --case-sensitive` | Case-sensitive matching (default) |
| `--exact` | Require exact filename match for non-glob patterns |
| `-H, --hidden` | Include hidden files and directories (starting with `.`) |
| `-d, --dir <PATH>` | Explicit root directory to search (default: `.`) |
| `--max-depth <N>` | Maximum directory traversal depth |
| `-L, --follow` | Follow symbolic links (disabled by default; cycle-safe) |
| `-e, --ext <EXT>` | Filter by extension (repeatable or comma-separated) |
| `--min-size <SIZE>` | Minimum file size (e.g. `512B`, `10KB`, `1.5MB`, `2GB`) |
| `--max-size <SIZE>` | Maximum file size |
| `--modified-after <SPEC>` | Modified after ISO date (`YYYY-MM-DD`) or duration (`30m`, `24h`, `7d`, `2w`, `1y`) |
| `--modified-before <SPEC>` | Modified before ISO date or relative duration |
| `-t, --type <TYPE>` | Filter by type: `file`, `dir`, `all` (default: `all`) |
| `-f, --files-only` | Return only files |
| `-D, --dirs-only` | Return only directories |
| `-x, --exclude <PAT>` | Exclude directory or file pattern (repeatable) |
| `--sort <FIELD>` | Sort by `name`, `path`, `size`, or `mtime` |
| `-r, --reverse` | Reverse sort order |
| `-l, --limit <N>` | Limit maximum number of displayed results |
| `-j, --threads <N>` | Number of worker threads (default: auto) |
| `--absolute` | Display absolute paths |
| `--json` | Output valid JSON to `stdout` |
| `-T, --tui, --browse` | Launch interactive TUI file browser & previewer |
| `--no-color` | Disable ANSI colors (also respects `NO_COLOR`) |
| `-q, --quiet` | Suppress scanning progress indicator |
| `-h, --help` | Show help message and exit |
| `-v, --version` | Show version information and exit |

---

## Project Architecture

```text
FileHunter/
├── CMakeLists.txt
├── Makefile
├── README.md
├── LICENSE
├── .gitignore
├── packaging/
│   └── PKGBUILD
├── include/
│   └── filehunter/
│       ├── filters.hpp
│       ├── formatter.hpp
│       ├── scanner.hpp
│       ├── search.hpp
│       └── tui.hpp
├── src/
│   ├── main.cpp
│   ├── filters.cpp
│   ├── formatter.cpp
│   ├── scanner.cpp
│   ├── search.cpp
│   └── tui.cpp
└── tests/
    └── test_main.cpp
```

## Exit Codes

- `0` — Search completed successfully
- `1` — Runtime or filesystem error (e.g., target directory does not exist)
- `2` — Invalid CLI arguments

## License

MIT License — see [LICENSE](LICENSE).
