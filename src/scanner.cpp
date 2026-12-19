#include "filehunter/scanner.hpp"

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <mutex>
#include <sys/stat.h>
#include <thread>
#include <unordered_set>

namespace filehunter {

namespace fs = std::filesystem;

namespace {

struct DirTask {
    fs::path path;
    std::string rel_prefix;
    std::size_t depth = 0;
};

struct InodeKey {
    dev_t dev;
    ino_t ino;

    bool operator==(const InodeKey& other) const noexcept {
        return dev == other.dev && ino == other.ino;
    }
};

struct InodeKeyHash {
    std::size_t operator()(const InodeKey& k) const noexcept {
        std::size_t h1 = std::hash<unsigned long long>{}(static_cast<unsigned long long>(k.dev));
        std::size_t h2 = std::hash<unsigned long long>{}(static_cast<unsigned long long>(k.ino));
        return h1 ^ (h2 + 0x9e3779b97f4a7c15ULL + (h1 << 6) + (h1 >> 2));
    }
};

std::time_t file_time_to_time_t(fs::file_time_type ftime) {
    using namespace std::chrono;
    auto sctp = time_point_cast<system_clock::duration>(
        ftime - fs::file_time_type::clock::now() + system_clock::now());
    return system_clock::to_time_t(sctp);
}

bool try_mark_inode_visited(const fs::path& p,
                            std::mutex& mtx,
                            std::unordered_set<InodeKey, InodeKeyHash>& visited) {
    struct stat st {};
    if (::stat(p.c_str(), &st) != 0) {
        return false;
    }
    InodeKey key{st.st_dev, st.st_ino};
    std::lock_guard<std::mutex> lock(mtx);
    return visited.insert(key).second;
}

std::string build_search_description(const SearchMatcher& matcher, const FilterConfig& filters) {
    std::string desc = matcher.summary();
    if (!filters.extensions.empty()) {
        std::string ext_part;
        for (std::size_t i = 0; i < filters.extensions.size(); ++i) {
            if (i > 0) {
                ext_part += ", ";
            }
            ext_part += "*.";
            ext_part += filters.extensions[i];
        }
        if (matcher.empty()) {
            desc = ext_part;
        } else {
            desc += " [" + ext_part + "]";
        }
    }
    return desc;
}

} // namespace

Scanner::Scanner(ScanOptions options) : options_(std::move(options)) {}

ScanResult Scanner::scan(const ProgressCallback& progress_cb) {
    using Clock = std::chrono::steady_clock;
    const auto start_time = Clock::now();

    ScanResult result;
    FilterEngine filter_engine(options_.filters);
    SearchMatcher search_matcher(options_.patterns, options_.filters.case_sensitive, options_.exact_match);

    result.search_description = build_search_description(search_matcher, options_.filters);
    result.display_root = options_.display_root.empty()
                              ? options_.root_path.string()
                              : options_.display_root;

    std::error_code root_ec;
    fs::path scan_root = options_.root_path;
    if (options_.absolute_paths) {
        fs::path abs_root = fs::absolute(scan_root, root_ec);
        if (!root_ec) {
            scan_root = std::move(abs_root);
        }
    }

    std::size_t num_threads = options_.threads;
    if (num_threads == 0) {
        unsigned int hw = std::thread::hardware_concurrency();
        num_threads = hw > 0 ? static_cast<std::size_t>(hw) : 4;
        if (num_threads > 16) {
            num_threads = 16;
        }
    }

    const bool can_early_stop = options_.limit.has_value() && options_.sort_by == SortField::None;
    const std::size_t early_limit = options_.limit.value_or(0);

    std::deque<DirTask> queue;
    std::mutex queue_mtx;
    std::condition_variable queue_cv;
    std::condition_variable done_cv;
    std::size_t active_workers = 0;
    bool finished = false;

    std::atomic<std::uint64_t> scanned_files{0};
    std::atomic<std::uint64_t> scanned_dirs{0};
    std::atomic<std::uint64_t> total_matches{0};
    std::atomic<std::uint64_t> errors{0};
    std::atomic<bool> stop_early{false};

    std::mutex inode_mtx;
    std::unordered_set<InodeKey, InodeKeyHash> visited_inodes;
    if (options_.follow_symlinks) {
        try_mark_inode_visited(scan_root, inode_mtx, visited_inodes);
    }

    queue.push_back(DirTask{scan_root, "", 0});

    std::vector<std::vector<FileEntry>> thread_results(num_threads);

    auto worker_fn = [&](std::size_t worker_idx) {
        auto& local_results = thread_results[worker_idx];
        local_results.reserve(64);

        while (true) {
            DirTask task;
            {
                std::unique_lock<std::mutex> lock(queue_mtx);
                queue_cv.wait(lock, [&]() {
                    return !queue.empty() || finished ||
                           cancelled_.load(std::memory_order_relaxed) ||
                           stop_early.load(std::memory_order_relaxed);
                });

                if (cancelled_.load(std::memory_order_relaxed) ||
                    stop_early.load(std::memory_order_relaxed) ||
                    (finished && queue.empty())) {
                    break;
                }

                if (queue.empty()) {
                    continue;
                }

                task = std::move(queue.front());
                queue.pop_front();
                ++active_workers;
            }

            std::uint64_t local_files = 0;
            std::uint64_t local_dirs = 0;
            std::uint64_t local_errors = 0;
            std::vector<DirTask> subdirs;

            std::error_code ec;
            fs::directory_iterator it(
                task.path,
                fs::directory_options::none,
                ec);

            if (ec) {
                ++local_errors;
            } else {
                const fs::directory_iterator end_it;
                while (it != end_it) {
                    if (cancelled_.load(std::memory_order_relaxed) ||
                        stop_early.load(std::memory_order_relaxed)) {
                        break;
                    }

                    const fs::directory_entry& entry = *it;
                    const fs::path& entry_path = entry.path();
                    std::string name = entry_path.filename().string();

                    std::string rel_path;
                    if (task.rel_prefix.empty()) {
                        rel_path = name;
                    } else {
                        rel_path.reserve(task.rel_prefix.size() + 1 + name.size());
                        rel_path.append(task.rel_prefix);
                        rel_path.push_back('/');
                        rel_path.append(name);
                    }

                    if (!filter_engine.is_excluded(name, rel_path)) {
                        std::error_code status_ec;
                        bool is_symlink = entry.is_symlink(status_ec);
                        if (status_ec) {
                            ++local_errors;
                            status_ec.clear();
                        }

                        bool is_dir = false;
                        if (is_symlink) {
                            if (options_.follow_symlinks) {
                                is_dir = entry.is_directory(status_ec);
                                if (status_ec) {
                                    is_dir = false;
                                    status_ec.clear();
                                }
                            } else {
                                is_dir = false;
                            }
                        } else {
                            is_dir = entry.is_directory(status_ec);
                            if (status_ec) {
                                is_dir = false;
                                ++local_errors;
                                status_ec.clear();
                            }
                        }

                        if (is_dir) {
                            ++local_dirs;
                            bool should_descend = !options_.max_depth.has_value() ||
                                                  (task.depth + 1 < *options_.max_depth);
                            if (should_descend) {
                                if (!is_symlink ||
                                    (options_.follow_symlinks &&
                                     try_mark_inode_visited(entry_path, inode_mtx, visited_inodes))) {
                                    subdirs.push_back(DirTask{entry_path, rel_path, task.depth + 1});
                                }
                            }
                        } else {
                            ++local_files;
                        }

                        // Fast pre-filter before querying size/mtime
                        if (filter_engine.matches_type(is_dir) &&
                            filter_engine.matches_extension(name, is_dir) &&
                            search_matcher.matches(name)) {

                            FileEntry fe;
                            fe.full_path = entry_path;
                            fe.display_path = options_.absolute_paths ? entry_path.string() : rel_path;
                            fe.name = std::move(name);
                            fe.is_directory = is_dir;
                            fe.is_symlink = is_symlink;

                            if (!is_dir && (!is_symlink || options_.follow_symlinks)) {
                                std::error_code sz_ec;
                                auto sz = entry.file_size(sz_ec);
                                if (!sz_ec) {
                                    fe.size = sz;
                                }
                            }

                            std::error_code mt_ec;
                            auto mtime = entry.last_write_time(mt_ec);
                            if (!mt_ec) {
                                fe.modified_time = file_time_to_time_t(mtime);
                            }

                            if (filter_engine.matches_metadata(fe)) {
                                auto prev = total_matches.fetch_add(1, std::memory_order_relaxed);
                                if (can_early_stop && prev >= early_limit) {
                                    stop_early.store(true, std::memory_order_relaxed);
                                    break;
                                }
                                local_results.push_back(std::move(fe));
                                if (can_early_stop && prev + 1 >= early_limit) {
                                    stop_early.store(true, std::memory_order_relaxed);
                                    break;
                                }
                            }
                        }
                    }

                    std::error_code inc_ec;
                    it.increment(inc_ec);
                    if (inc_ec) {
                        ++local_errors;
                        break;
                    }
                }
            }

            if (local_files > 0) {
                scanned_files.fetch_add(local_files, std::memory_order_relaxed);
            }
            if (local_dirs > 0) {
                scanned_dirs.fetch_add(local_dirs, std::memory_order_relaxed);
            }
            if (local_errors > 0) {
                errors.fetch_add(local_errors, std::memory_order_relaxed);
            }

            {
                std::lock_guard<std::mutex> lock(queue_mtx);
                if (!stop_early.load(std::memory_order_relaxed) &&
                    !cancelled_.load(std::memory_order_relaxed)) {
                    for (auto& sd : subdirs) {
                        queue.push_back(std::move(sd));
                    }
                }
                --active_workers;
                if ((queue.empty() && active_workers == 0) ||
                    stop_early.load(std::memory_order_relaxed) ||
                    cancelled_.load(std::memory_order_relaxed)) {
                    finished = true;
                    queue_cv.notify_all();
                    done_cv.notify_all();
                } else if (!subdirs.empty()) {
                    if (subdirs.size() == 1) {
                        queue_cv.notify_one();
                    } else {
                        queue_cv.notify_all();
                    }
                }
            }
        }
    };

    std::vector<std::thread> workers;
    workers.reserve(num_threads);
    for (std::size_t i = 0; i < num_threads; ++i) {
        workers.emplace_back(worker_fn, i);
    }

    // Monitor progress while workers execute
    if (progress_cb) {
        std::unique_lock<std::mutex> lock(queue_mtx);
        while (!finished) {
            done_cv.wait_for(lock, std::chrono::milliseconds(100), [&]() { return finished; });
            if (!finished) {
                ScanProgress prog;
                prog.scanned_files = scanned_files.load(std::memory_order_relaxed);
                prog.scanned_dirs = scanned_dirs.load(std::memory_order_relaxed);
                prog.matches = total_matches.load(std::memory_order_relaxed);
                prog.elapsed_seconds = std::chrono::duration<double>(Clock::now() - start_time).count();
                lock.unlock();
                progress_cb(prog);
                lock.lock();
            }
        }
    }

    for (auto& w : workers) {
        if (w.joinable()) {
            w.join();
        }
    }

    // Merge thread-local results
    std::size_t total_collected = 0;
    for (const auto& vec : thread_results) {
        total_collected += vec.size();
    }
    result.entries.reserve(total_collected);
    for (auto& vec : thread_results) {
        for (auto& item : vec) {
            result.entries.push_back(std::move(item));
        }
    }

    // Sort results
    auto compare_entries = [&](const FileEntry& a, const FileEntry& b) {
        bool less = false;
        switch (options_.sort_by) {
            case SortField::Name:
                less = (a.name != b.name) ? (a.name < b.name) : (a.display_path < b.display_path);
                break;
            case SortField::Path:
            case SortField::None:
                less = a.display_path < b.display_path;
                break;
            case SortField::Size:
                less = (a.size != b.size) ? (a.size < b.size) : (a.display_path < b.display_path);
                break;
            case SortField::Modified:
                less = (a.modified_time != b.modified_time)
                           ? (a.modified_time < b.modified_time)
                           : (a.display_path < b.display_path);
                break;
        }
        return options_.reverse_sort ? !less : less;
    };

    if (options_.sort_by != SortField::None) {
        std::sort(result.entries.begin(), result.entries.end(), compare_entries);
    } else if (options_.reverse_sort) {
        std::reverse(result.entries.begin(), result.entries.end());
    }

    result.stats.scanned_files = scanned_files.load(std::memory_order_relaxed);
    result.stats.scanned_dirs = scanned_dirs.load(std::memory_order_relaxed);
    result.stats.errors = errors.load(std::memory_order_relaxed);
    result.stats.total_matches = result.entries.size();

    if (options_.limit.has_value() && result.entries.size() > *options_.limit) {
        result.entries.resize(*options_.limit);
        result.stats.truncated = true;
    } else if (stop_early.load(std::memory_order_relaxed)) {
        result.stats.truncated = true;
    }

    result.stats.duration_seconds = std::chrono::duration<double>(Clock::now() - start_time).count();
    return result;
}

} // namespace filehunter
