// nn::fs at the API level, on host files. The game imports these by name (main), so no fsp-srv IPC is involved:
//   rom:   -> the game's RomFS read in place from the player's NSP (game_image.h), else private/extract/romfs
//   save:  -> private/user/save/<mount>
//   cache: -> private/user/cache<index>
#include <cctype>
#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <zlib.h>

#if defined(_WIN32)
#include <io.h>
#else
#include <unistd.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#endif
#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif

#include <nx/runtime.h>

#include "game_image.h"
#include "platform.h"
#include "trio_keystream.h"
#include "users.h"

namespace fs = std::filesystem;

namespace nx {

// v1.57: declared here (nx scope, OUTSIDE the anonymous namespace
// below) so game.cpp can link to it; defined after the anonymous
// namespace closes, near the NX_HLE registrations.
extern uint64_t g_v157_openfile_count;

// v3.67-diag HEARTBEAT: defined in loader.cpp; last HLE call / last fs read.
extern char g_hb_last_hle[128];
extern char g_hb_last_fs[160];

// v3.05: save-folder census (defined below, nx scope, next to
// v295_boot_selftest); called from EnsureSaveData above its definition.
void log_save_census(const char* tag);

// v3.07 SAVE-FIX (Opus #14): per-game data/ strip flag for save mounts
// (defined below, nx scope; the flag itself lives in the anonymous
// namespace). Default false — runtime/src is shared with games/p5r,
// which never enables it. FSN enables it in game::after_init().
void set_fs_save_data_strip(bool on);
// v3.07 SAVE-FIX (Opus #11): resolve a guest path ("sdata:/data/x")
// to its host path with exactly the same mapping resolve() uses
// (save-mount data/ strip included). False when the mount is unknown.
bool fs_resolve_guest_path(const std::string& guest, std::string& out);
// v3.10 Bug B: true if h is a currently-open HLE file handle (defined below, nx scope,
// like fs_resolve_guest_path). cleanup_hook (game.cpp) uses it to tell a SetFileSize(handle,
// 0) call apart from a broken string cleanup: a live handle is a real HLE file; a string
// SSO value (e.g. 16) is not in the open-file table.
bool fs_is_open_handle(uint64_t h);

// v1.99: pack fallback accessor, defined in game.cpp (nx scope,
// outside its anonymous namespace). Reads one pack entry's bytes
// via the host fileinfo index (same validation as the readAll
// stub); false on any miss.
bool pack_bytes_for_open(const std::string& rel, std::vector<char>& out);

// v3.23: trio fallback accessor, defined below in this TU (nx scope,
// outside the anonymous namespace) so hle_movie.cpp can link it.
// Wraps the static v204_trio_bytes_for_open (candidate mapping happens
// inside it — caller passes rel only); false on any miss.
bool trio_bytes_for_open(const std::string& rel, std::vector<uint8_t>& out,
                         std::string& hit_key, std::string& hit_trio);

namespace {

// NX_TRACE_FS=1: every file the game opens (and the ones it looks for and does not find).
bool trace_fs() {
    static const bool on = g_trace || std::getenv("NX_TRACE_FS") != nullptr;
    return on;
}

bool fs_profile_on() {
    static const bool on = [] {
        const char* e = std::getenv("NX_FS_PROFILE");
        return e && std::strcmp(e, "1") == 0;  // exact 1; default OFF
    }();
    return on;
}

// v3.57 Bug 7: negative cache for RomFS misses. RomFS/pack/trio are
// read-only and static, so a miss is permanent — remembering it skips
// the whole lookup chain (GameImage, update, 7x pack index, trio)
// on repeat probes (~1.9k redundant misses per boot in v3.56).
// Guarded by the g_fs lock OpenFileImpl already holds.
static std::unordered_set<std::string> g_romfs_miss_cache;

// v3.05 SAVE-DIAG: the file NAME only (after the last '/') of a path —
// the diagnostic lines must never print a full host path
// (/storage/emulated/0/...), only the name the game sees.
std::string base_name(const std::string& p) {
    size_t slash = p.find_last_of('/');
    return slash == std::string::npos ? p : p.substr(slash + 1);
}

// The last opens, newest last: a crash report that says what was being loaded (log_recent_files, read by the crash
// handlers; try_lock there, a handler must not wait for a thread that holds the lock).
constexpr size_t kRecentOps = 24;
std::mutex g_recent_lock;
struct RecentOp {
    int64_t thread = 0;
    uint64_t seq = 0;
    char text[200] = {0};
} g_recent[kRecentOps];
uint64_t g_recent_seq = 0;

void note_open(const char* what, const std::string& guest_path, const char* result) {
    std::lock_guard lk(g_recent_lock);
    RecentOp& r = g_recent[g_recent_seq % kRecentOps];
    r.thread = plat::current_thread_id();
    r.seq = ++g_recent_seq;
    std::snprintf(r.text, sizeof r.text, "%s %s: %s", what, guest_path.c_str(), result);
}

constexpr uint32_t kOk = 0;
constexpr uint32_t kPathNotFound = 0x202;       // fs 1
constexpr uint32_t kPathAlreadyExists = 0x402;  // fs 2
constexpr uint32_t kTargetNotFound = 0x2EE202;  // fs 6001-ish: generic "not mounted"

std::mutex g_fs;
std::map<std::string, fs::path> g_mounts;
// v3.07 SAVE-FIX (Opus #1/#14): mount names created by MountSaveData.
// IsMounted answers true only for these for now; the data/ strip in
// resolve() applies only to these. Widening IsMounted to every mount
// is one word: g_save_mounts.count -> g_mounts.count in IsMounted.
std::set<std::string> g_save_mounts;
// v3.07 SAVE-FIX (Opus #14): per-game flag for the save-mount data/
// strip. Default false (P5R shares runtime/src and never sets it);
// FSN sets it via set_fs_save_data_strip() in game::after_init().
bool g_strip_data_prefix = false;
// Open files: shared so a read in progress survives a close from another thread. Reads run outside g_fs (which
// only guards the tables): one global lock made every streaming thread (Bink animations, FMOD banks) wait behind
// any big read, felt as hitches.
struct File {
    FILE* f;
    std::string path;
    int mode = 0;  // v3.07 SAVE-FIX (Opus #9): nn::fs open mode (1 read, 2 write, 4 append) this handle was opened with; 0 = read-only serve (game image / virtual / pack / trio)
    const nxi::GameImage::Entry* entry = nullptr;  // a RomFS file of the game image (f is null)
    const nxi::GameImage* img = nullptr;  // v2.49: the image owning entry (base or update); null for FILE* files
    bool v295_trio = false;      // v2.95: backing is a trio-memfd/internal temp
    uint64_t v295_trio_size = 0; // v2.95: trio entry size, for the live counter
    File(FILE* file, std::string p, int m = 0) : f(file), path(std::move(p)), mode(m) {}
    File(const nxi::GameImage::Entry* e, std::string p, const nxi::GameImage* im)
        : f(nullptr), path(std::move(p)), entry(e), img(im) {}
    File(const File&) = delete;  // owns the FILE: one instance only
    File& operator=(const File&) = delete;
    ~File() {
        if (f) std::fclose(f);
    }
};
std::map<uint64_t, std::shared_ptr<File>> g_files;

// Files the runtime adds or replaces (mods): key = path under the mount point, '/' separated, lower case.
std::map<std::string, std::string> g_virtual;

std::string virtual_key(const fs::path& p) {
    auto g = p.lexically_normal().generic_u8string();
    std::string s(g.begin(), g.end());
    for (char& ch : s) ch = char(std::tolower(static_cast<unsigned char>(ch)));
    return s;
}

// The virtual file whose key the resolved path ends with, or nullptr.
const std::string* find_virtual(const fs::path& resolved) {
    if (g_virtual.empty() || resolved.empty()) return nullptr;
    std::string k = virtual_key(resolved);
    for (auto& [key, data] : g_virtual)
        if (k.size() >= key.size() + 1 && k.compare(k.size() - key.size(), key.size(), key) == 0 &&
            k[k.size() - key.size() - 1] == '/')
            return &data;
    return nullptr;
}
struct Dir {
    std::vector<fs::directory_entry> entries;
    std::vector<std::pair<std::string, nxi::GameImage::Entry>> image;  // a folder of the game image's RomFS
    bool from_image = false;
    size_t pos = 0;
    size_t count() const { return from_image ? image.size() : entries.size(); }
};
std::map<uint64_t, Dir> g_dirs;
uint64_t g_next = 1;

fs::path data_root() { return fs::u8path(plat::data_root()); }

std::string utf8(const fs::path& p) {
    auto s = p.u8string();
    return std::string(s.begin(), s.end());
}

std::string cstr(uint64_t p) { return p ? std::string(reinterpret_cast<const char*>(p)) : std::string(); }

// v3.07 SAVE-FIX (Opus #13): a resolved host path relative to the data
// root ("user/save/udat_rel.bin"), for FS-* log lines — never a full
// host path. Falls back to the bare file name when the path is not
// under the data root.
std::string rel_to_root(const fs::path& p) {
    std::error_code ec;
    fs::path rel = fs::relative(p, data_root(), ec);
    if (ec || rel.empty()) return base_name(utf8(p));
    return utf8(rel);
}

// "mount:/a/b" -> host path; empty when the mount is unknown.
fs::path resolve(const std::string& guest) {
    auto colon = guest.find(':');
    if (colon == std::string::npos) return {};
    std::string mount_name = guest.substr(0, colon);
    auto it = g_mounts.find(mount_name);
    if (it == g_mounts.end()) return {};
    std::string rest = guest.substr(colon + 1);
    while (!rest.empty() && (rest[0] == '/' || rest[0] == '\\')) rest.erase(0, 1);
    // v3.07 SAVE-FIX (Opus #3/#4/#14): for save mounts only, and only
    // when the per-game flag is on (FSN), strip a leading "data" path
    // segment UNCONDITIONALLY — sdata:/data/X means save/X, not
    // save/data/X. No fallback to the unstripped path: the fallback
    // breaks new-file creation (a missing file falls back to a
    // save/data/... path whose parent does not exist, so CreateFile
    // fails). Whole-segment match only: "database/..." is untouched,
    // "data" in the middle of a path is untouched, and a bare "data"
    // strips to the save root (CreateDirectory("sdata:/data") then
    // resolves to the save root and returns kPathAlreadyExists).
    if (g_strip_data_prefix && g_save_mounts.count(mount_name)) {
        if (rest == "data") {
            rest.clear();
        } else if (rest.compare(0, 5, "data/") == 0 || rest.compare(0, 5, "data\\") == 0) {
            rest.erase(0, 5);
            while (!rest.empty() && (rest[0] == '/' || rest[0] == '\\')) rest.erase(0, 1);
        }
    }
    // Lexical containment only: reject absolute or parent-escaping guest paths. This is not a
    // filesystem-level TOCTOU defense; symlink changes between validation and use remain possible.
    std::replace(rest.begin(), rest.end(), '\\', '/');
    fs::path rel = fs::u8path(rest).lexically_normal();
    if (rel.is_absolute()) return {};
    for (const auto& part : rel) if (part == "..") return {};
    fs::path root = it->second.lexically_normal();
    fs::path resolved = (root / rel).lexically_normal();
    fs::path within = resolved.lexically_relative(root);
    if (within.empty() && resolved != root) return {};
    if (within.is_absolute()) return {};
    for (const auto& part : within) if (part == "..") return {};
    return resolved;
}

void mount(const std::string& name, const fs::path& p) {
    std::error_code ec;
    fs::create_directories(p, ec);
    g_mounts[name] = p;
    log("fs: mounted %s: -> %s", name.c_str(), p.string().c_str());
}

// Mounts served from the game image (the RomFS read in place). They keep a host folder in g_mounts too, only so the
// runtime's virtual files (add_virtual_file) still match their paths.
std::map<std::string, bool> g_image_mounts;

// The RomFS path of `guest` when its mount is served from the game image.
bool image_rel(const std::string& guest, std::string& rel) {
    auto colon = guest.find(':');
    // v2.12: schemeless obb/ paths (trio + patch attempts) resolve to
    // the RomFS entry of the same name. Prefix-limited to obb/.
    if (colon == std::string::npos) {
        if (guest.compare(0, 4, "obb/") == 0) { rel = guest; return true; }
        return false;
    }
    if (!g_image_mounts.count(guest.substr(0, colon))) return false;
    rel = game_image_path(guest.substr(colon + 1));
    return true;
}

// ---- mods (LayeredFS style) -----------------------------------------------------------------------------------
// <data folder>/mods/<ModName>/romfs/<same path as in the game's RomFS>. A file there replaces the game's file of the
// same path (or adds one). Folders whose name starts with '.' or '_' are ignored (rename to _Name to disable a mod).
// Mods apply in alphabetical order; the last one wins. Paths are case sensitive on Android: copy the game's case.
// Callers hold g_fs.
std::vector<fs::path> g_mod_roots;  // low priority first
const nxi::GameImage::Entry kModDir{0, 0, true};

void scan_mods() {
    g_mod_roots.clear();
    std::error_code ec;
    fs::path root = data_root() / "mods";
    if (!fs::is_directory(root, ec)) return;
    std::vector<fs::path> found;
    for (auto& e : fs::directory_iterator(root, ec)) {
        if (!e.is_directory(ec)) continue;
        auto u8 = e.path().filename().u8string();
        std::string name(u8.begin(), u8.end());
        if (name.empty() || name[0] == '.' || name[0] == '_') continue;
        if (fs::is_directory(e.path() / "romfs", ec)) found.push_back(e.path() / "romfs");
    }
    std::sort(found.begin(), found.end());
    g_mod_roots = std::move(found);
    for (auto& r : g_mod_roots) log("fs: mod active: %s", r.parent_path().filename().string().c_str());
}

bool safe_rel(const std::string& rel) {  // no ".." part: a mod path never leaves its folder
    size_t i = 0;
    while (i <= rel.size()) {
        size_t j = rel.find('/', i);
        if (j == std::string::npos) j = rel.size();
        if (rel.compare(i, j - i, "..") == 0) return false;
        i = j + 1;
    }
    return true;
}

// The host file of the highest priority mod that has `rel`, or empty.
fs::path mod_file(const std::string& rel) {
    if (g_mod_roots.empty() || rel.empty() || !safe_rel(rel)) return {};
    std::error_code ec;
    for (auto it = g_mod_roots.rbegin(); it != g_mod_roots.rend(); ++it) {
        fs::path p = *it / fs::u8path(rel);
        if (fs::is_regular_file(p, ec)) return p;
    }
    return {};
}

bool mod_has_dir(const std::string& rel) {
    if (g_mod_roots.empty() || !safe_rel(rel)) return false;
    std::error_code ec;
    for (auto& r : g_mod_roots)
        if (fs::is_directory(rel.empty() ? r : r / fs::u8path(rel), ec)) return true;
    return false;
}

// ---- mounts ---------------------------------------------------------------------------------------------------

void QueryMountRomCacheSize(CPU& c) {
    st<uint64_t>(c.x[0], 0x1000);
    c.x[0] = kOk;
}

void MountRom(CPU& c) {
    std::lock_guard lk(g_fs);
    std::string name = cstr(c.x[0]);
    scan_mods();
    if (game_image()) {
        g_mounts[name] = data_root() / "extract" / "romfs";
        g_image_mounts[name] = true;
        log("fs: mounted %s: -> the game file's RomFS", name.c_str());
    } else {
        mount(name, data_root() / "extract" / "romfs");
    }
    c.x[0] = kOk;
}

// The save folder of the account::Uid at a guest address: user/save for the first user, user/save_<uid> for the others.
fs::path save_dir_of(uint64_t uid_addr) {
    uint64_t lo = ld<uint64_t>(uid_addr), hi = ld<uint64_t>(uid_addr + 8);
    user_opened(lo, hi);
    return data_root() / "user" / user_save_dir(lo, hi);
}

void EnsureSaveData(CPU& c) {
    std::error_code ec;
    fs::path p = save_dir_of(c.x[0]);
    fs::create_directories(p, ec);
    log("fs: EnsureSaveData -> %s", p.string().c_str());
    // v3.05 SAVE-DIAG: the save folder once it is known to exist (the
    // boot census may have run before the game created it).
    log_save_census("ensure");
    c.x[0] = kOk;
}

void MountSaveData(CPU& c) {
    std::lock_guard lk(g_fs);
    std::string name = cstr(c.x[0]);
    mount(name, save_dir_of(c.x[1]));
    g_save_mounts.insert(name);  // v3.07 SAVE-FIX (Opus #1/#14): marks a save mount for IsMounted + the data/ strip
    c.x[0] = kOk;
}

void Unmount(CPU& c) {
    std::lock_guard lk(g_fs);
    g_mounts.erase(cstr(c.x[0]));
    g_save_mounts.erase(cstr(c.x[0]));  // v3.07: an unmounted save mount stops answering IsMounted
    g_image_mounts.erase(cstr(c.x[0]));
    c.x[0] = kOk;
}

// v3.07 SAVE-FIX (Opus #1): nn::fs::IsMounted had no HLE, so it fell
// through to the real nnSdk, whose mount table is empty (the HLE owns
// MountRom/MountSaveData) — false for every mount, which is why rom:
// needed the v0.29 bypass and sdata: failed in open_l, rename_l,
// unlink_l, mkdir_l, getSize, commitFileSystem, ... (21 call sites).
// Limited at first to mounts created by MountSaveData; widen to rom:
// once proven by changing g_save_mounts.count below to
// g_mounts.count(name).
void IsMounted(CPU& c) {
    std::lock_guard lk(g_fs);
    std::string name = cstr(c.x[0]);
    bool mounted = g_save_mounts.count(name) != 0;
    log("fsn: v3.07 FS-ISMOUNTED name=[%s] -> %d", name.c_str(), mounted ? 1 : 0);
    c.x[0] = mounted ? 1 : 0;
}

void Commit(CPU& c) {
    // v3.07 SAVE-FIX (Opus #8): the game never imports CommitSaveData;
    // it uses nn::fs::Commit, which was a silent kOk. Writes go
    // straight to host files, so the no-op is fine — but the probe
    // needs to see commitFileSystem being reached.
    log("fsn: v3.07 FS-COMMIT path=[%s] -> x0=0", cstr(c.x[0]).c_str());
    c.x[0] = kOk;
}
void EnableGlobalFileDataCache(CPU& c) { c.x[0] = kOk; }
void DisableGlobalFileDataCache(CPU& c) { c.x[0] = kOk; }

// ---- files ----------------------------------------------------------------------------------------------------

void CreateFile(CPU& c) {
    std::lock_guard lk(g_fs);
    std::string guest = cstr(c.x[0]);
    fs::path p = resolve(guest);
    int64_t size = int64_t(c.x[1]);
    uint32_t res;
    std::error_code ec;
    if (p.empty() || !fs::exists(p.parent_path(), ec)) {
        res = kPathNotFound;
    } else if (fs::exists(p, ec)) {
        res = kPathAlreadyExists;
    } else {
        FILE* f = plat::fopen_utf8(utf8(p), "wb");
        if (f) {
            if (size > 0) {
                plat::fseek64(f, size - 1, SEEK_SET);
                fputc(0, f);
            }
            fclose(f);
        }
        res = f ? kOk : kPathNotFound;
    }
    // v3.07 SAVE-FIX (Opus #13): FS-CREATE line; rel= is the resolved
    // path relative to the data root, never the full host path.
    log("fsn: v3.07 FS-CREATE path=[%s] rel=[%s] size=%lld -> x0=%llx", guest.c_str(),
        p.empty() ? "?" : rel_to_root(p).c_str(), (long long)size, (unsigned long long)res);
    c.x[0] = res;
}

void DeleteFile(CPU& c) {
    std::lock_guard lk(g_fs);
    std::string guest = cstr(c.x[0]);
    fs::path p = resolve(guest);
    std::error_code ec;
    // v3.07 SAVE-FIX (Opus #12): fs::remove also deletes empty
    // folders; nn::fs DeleteFile on a folder must fail.
    uint32_t res = (!p.empty() && fs::is_regular_file(p, ec) && fs::remove(p, ec)) ? kOk : kPathNotFound;
    // v3.07 SAVE-FIX (Opus #13): FS-DELETE line.
    log("fsn: v3.07 FS-DELETE path=[%s] rel=[%s] -> x0=%llx", guest.c_str(),
        p.empty() ? "?" : rel_to_root(p).c_str(), (unsigned long long)res);
    c.x[0] = res;
}

void CreateDirectory(CPU& c) {
    std::lock_guard lk(g_fs);
    std::string guest = cstr(c.x[0]);
    fs::path p = resolve(guest);
    uint32_t res;
    std::error_code ec;
    if (p.empty()) {
        res = kPathNotFound;
    } else if (fs::exists(p, ec)) {
        res = kPathAlreadyExists;
    } else {
        std::error_code ec;
        res = fs::create_directory(p, ec) ? kOk : kPathNotFound;
    }
    // v3.07 SAVE-FIX (Opus #13): FS-MKDIR line. (Opus #5, covered by
    // the resolve() strip: CreateDirectory("sdata:/data") resolves to
    // the save root and returns kPathAlreadyExists.)
    log("fsn: v3.07 FS-MKDIR path=[%s] rel=[%s] -> x0=%llx", guest.c_str(),
        p.empty() ? "?" : rel_to_root(p).c_str(), (unsigned long long)res);
    c.x[0] = res;
}

void GetEntryType(CPU& c) {  // (DirectoryEntryType* out, path)
    std::lock_guard lk(g_fs);
    fs::path p = resolve(cstr(c.x[1]));
    if (find_virtual(p)) {
        st<uint32_t>(c.x[0], 1);
        c.x[0] = kOk;
        return;
    }
    if (std::string rel; image_rel(cstr(c.x[1]), rel)) {
        if (!mod_file(rel).empty()) {
            st<uint32_t>(c.x[0], 1);
            c.x[0] = kOk;
            return;
        }
        const nxi::GameImage* img = game_image();
        const nxi::GameImage::Entry* e = img ? img->find(rel) : nullptr;
        if (!e && update_image()) e = update_image()->find(rel);  // v2.49: base-first, update-second
        if (e) st<uint32_t>(c.x[0], e->dir ? 0 : 1);
        else if (mod_has_dir(rel)) st<uint32_t>(c.x[0], 0), e = &kModDir;
        c.x[0] = e ? kOk : kPathNotFound;
        return;
    }
    std::error_code ec;
    if (p.empty() || !fs::exists(p, ec)) {
        c.x[0] = kPathNotFound;
        return;
    }
    st<uint32_t>(c.x[0], fs::is_directory(p) ? 0 : 1);
    c.x[0] = kOk;
}

// v2.04 TRIO-FALLBACK: host-side PackFile lookup over the trio tables
// (obb/pack00d/m/01d.bin), index built ONCE on first fallback use
// (pattern of the v2.02 probe, whose table-parse code this reuses).
// Serves ONLY org == 0 entries (Claude-1 Q1a: org != 0 stays 404);
// data descrambled with the runtime keystream, entry-relative basis
// (read_l loop 0x12fcb0, confirmed). Exact strcmp match only.
// HLE reads go through host fread (ReadFile above), never through
// guest read_l, so served bytes are NOT re-descrambled (Claude-1
// check 2: read_l's 5 guest BL callers are FileUtil/PackFile paths;
// no HLE path calls it). One tmpfile per OpenFile call, tracked in
// g_files like the virtual/pack paths (no shared cache: shared
// FILE* offsets would corrupt concurrent readers).
struct V204TrioEntry {
    const nxi::GameImage::Entry* file;
    const char* trio;
    uint64_t table_end;
    uint64_t data_off;
    uint64_t size;
};
static std::unordered_map<std::string, V204TrioEntry> g_v204_trio;
static bool g_v204_trio_tried = false;
static size_t g_v211_se01_hits = 0;

// v2.14 DAT-PACK-SCAN (one-time, host-side, passive): dump names from
// the game-added .smash dat packs (smashboot/boot/pldep, plus dep.dat
// — the 4th sibling dat file in the base RomFS) with the same FPD
// parse as the trio scan, and search for shader names. A non-FPD
// header logs NOT-FPD with the first 16 bytes (a format difference
// fails clearly, not silently); a too-big table is skipped. Serve
// logic untouched.
static void v214_scan_dat_packs() {
    if (!trace_fs()) return;  // diagnostics only; the functional trio index below remains active
    static bool s_v214_dat_tried = false;
    if (s_v214_dat_tried) return;
    s_v214_dat_tried = true;
    const nxi::GameImage* img = game_image();
    if (!img) {
        log("fsn: v2.14 DAT-PACK-SCAN: no game image");
        return;
    }
    const char* dats[4] = {"smashboot.dat", "boot.dat", "pldep.dat", "dep.dat"};
    for (const char* t : dats) {
        const nxi::GameImage::Entry* e = img->find(t);
        if (!e || e->dir) {
            log("fsn: v2.14 DAT-PACK-SCAN %s: missing", t);
            continue;
        }
        unsigned char hdr[64] = {0};
        if (img->read(*e, 0, hdr, sizeof hdr) < 56) {
            log("fsn: v2.14 DAT-PACK-SCAN %s: short header", t);
            continue;
        }
        auto be32 = [](const unsigned char* p) -> uint32_t {
            return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) |
                   (uint32_t(p[2]) << 8) | uint32_t(p[3]);
        };
        auto be64 = [&](const unsigned char* p) -> uint64_t {
            return (uint64_t(be32(p)) << 32) | be32(p + 4);
        };
        const bool magic_ok = (hdr[0] == 'F' && hdr[1] == 'P' && hdr[2] == 'D' && hdr[3] == 0);
        const uint32_t ver = be32(hdr + 4);
        const uint64_t count = be64(hdr + 8);
        const uint64_t table_end = be64(hdr + 16);
        if (!magic_ok) {
            char hex[49];
            const char* digits = "0123456789abcdef";
            for (int i = 0; i < 16; i++) {
                hex[i * 3] = digits[hdr[i] >> 4];
                hex[i * 3 + 1] = digits[hdr[i] & 0xF];
                hex[i * 3 + 2] = ' ';
            }
            hex[48] = 0;
            log("fsn: v2.14 DAT-PACK-SCAN %s: NOT-FPD head16=[%s]", t, hex);
            continue;
        }
        if (ver != 2 || count > 1000000 || table_end < 56 + count * 32 ||
            table_end > e->size || table_end > 256ULL * 1024 * 1024) {
            log("fsn: v2.14 DAT-PACK-SCAN %s: header insane, skip", t);
            continue;
        }
        const uint64_t tlen = table_end - 56;
        std::vector<unsigned char> tab((size_t)tlen);
        if (img->read(*e, 56, tab.data(), tlen) != tlen) {
            log("fsn: v2.14 DAT-PACK-SCAN %s: short table read", t);
            continue;
        }
        for (uint64_t p = 0; p < tlen; p++)
            tab[p] ^= kV202TrioKeystream[p & 0xFFFF];
        auto rbe64 = [&](uint64_t o) -> uint64_t {
            uint64_t v = 0;
            for (int i = 0; i < 8; i++) v = (v << 8) | tab[(size_t)o + i];
            return v;
        };
        const uint64_t blob_off = count * 32;
        std::vector<unsigned char> names;
        bool inflated = false;
        if (blob_off < tlen) {
            uLongf cap = (uLongf)(tlen * 8 + 65536);
            names.resize((size_t)cap);
            const int zr = uncompress(names.data(), &cap, tab.data() + blob_off,
                                      (uLong)(tlen - blob_off));
            if (zr == Z_OK) {
                names.resize((size_t)cap);
                inflated = true;
            } else {
                log("fsn: v2.14 DAT-PACK-SCAN %s: DECODE-FAIL zr=%d", t, zr);
            }
        }
        if (!inflated) continue;
        size_t total = 0, vsh = 0, fsh = 0, font = 0, univ = 0, simp = 0;
        std::string samples;
        int shown = 0;
        for (uint64_t i = 0; i < count; i++) {
            const uint64_t w0 = rbe64(i * 32);
            const int32_t noff = (int32_t)(w0 & 0xFFFFFFFFu);
            if (noff < 0 || (uint64_t)noff >= names.size()) continue;
            const unsigned char* s0 = names.data() + noff;
            const size_t maxlen = names.size() - (size_t)noff;
            size_t slen = 0;
            bool nul = false;
            for (size_t k = 0; k < maxlen; k++) {
                if (s0[k] == 0) { nul = true; break; }
                slen++;
            }
            if (!nul) continue;
            std::string s((const char*)s0, slen);
            ++total;
            const bool mv = s.find(".vsh") != std::string::npos;
            const bool mf = s.find(".fsh") != std::string::npos;
            const bool mfo = s.find("font") != std::string::npos;
            const bool mu = s.find("universal") != std::string::npos;
            const bool ms = s.find("simplencm") != std::string::npos;
            if (mv) ++vsh;
            if (mf) ++fsh;
            if (mfo) ++font;
            if (mu) ++univ;
            if (ms) ++simp;
            if (mv || mf || mfo || mu || ms) {
                log("fsn: v2.14 DAT-PACK-HIT %s key=[%s]", t, s.c_str());
                if (shown < 8) {
                    if (shown) samples += " | ";
                    samples += s;
                    ++shown;
                }
            }
        }
        log("fsn: v2.14 DAT-PACK-SCAN %s: entries=%llu total=%zu vsh=%zu fsh=%zu font=%zu univ=%zu simp=%zu samples=[%s]",
            t, (unsigned long long)count, total, vsh, fsh, font, univ, simp, samples.c_str());
    }
}

static void v204_build_trio_index() {
    if (g_v204_trio_tried) return;
    g_v204_trio_tried = true;
    const nxi::GameImage* img = game_image();
    if (!img) {
        if (trace_fs()) log("fsn: v2.04 TRIO-IDX: no game image");
        return;
    }
    const char* trio[3] = {"obb/pack00d.bin", "obb/pack00m.bin", "obb/pack01d.bin"};
    for (const char* t : trio) {
        const nxi::GameImage::Entry* e = img->find(t);
        if (!e || e->dir) {
            if (trace_fs()) log("fsn: v2.04 TRIO-IDX %s: missing", t);
            continue;
        }
        unsigned char hdr[64] = {0};
        if (img->read(*e, 0, hdr, sizeof hdr) < 56) {
            if (trace_fs()) log("fsn: v2.04 TRIO-IDX %s: short header", t);
            continue;
        }
        auto be32 = [](const unsigned char* p) -> uint32_t {
            return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) |
                   (uint32_t(p[2]) << 8) | uint32_t(p[3]);
        };
        auto be64 = [&](const unsigned char* p) -> uint64_t {
            return (uint64_t(be32(p)) << 32) | be32(p + 4);
        };
        bool magic_ok = (hdr[0] == 'F' && hdr[1] == 'P' && hdr[2] == 'D' && hdr[3] == 0);
        uint32_t ver = be32(hdr + 4);
        uint64_t count = be64(hdr + 8);
        uint64_t table_end = be64(hdr + 16);
        if (!magic_ok || ver != 2 || count > 1000000 || table_end < 56 + count * 32 ||
            table_end > e->size) {
            if (trace_fs()) log("fsn: v2.04 TRIO-IDX %s: header insane, skip", t);
            continue;
        }
        uint64_t tlen = table_end - 56;
        std::vector<unsigned char> tab((size_t)tlen);
        if (img->read(*e, 56, tab.data(), tlen) != tlen) {
            if (trace_fs()) log("fsn: v2.04 TRIO-IDX %s: short table read", t);
            continue;
        }
        for (uint64_t p = 0; p < tlen; p++)
            tab[p] ^= kV202TrioKeystream[p & 0xFFFF];
        auto rbe64 = [&](uint64_t o) -> uint64_t {
            uint64_t v = 0;
            for (int i = 0; i < 8; i++) v = (v << 8) | tab[(size_t)o + i];
            return v;
        };
        uint64_t blob_off = count * 32;
        std::vector<unsigned char> names;
        bool inflated = false;
        if (blob_off < tlen) {
            uLongf cap = (uLongf)(tlen * 8 + 65536);
            names.resize((size_t)cap);
            int zr = uncompress(names.data(), &cap, tab.data() + blob_off,
                                (uLong)(tlen - blob_off));
            if (zr == Z_OK) {
                names.resize((size_t)cap);
                inflated = true;
            } else {
                if (trace_fs()) log("fsn: v2.04 TRIO-IDX-DECODE-FAIL %s: uncompress zr=%d", t, zr);
            }
        }
        if (!inflated) continue;  // Q1b gate: inflate success = table basis proven
        uint64_t served = 0;
        for (uint64_t i = 0; i < count; i++) {
            uint64_t w0 = rbe64(i * 32);
            int32_t noff = (int32_t)(w0 & 0xFFFFFFFFu);
            if (noff < 0 || (uint64_t)noff >= names.size()) continue;
            const unsigned char* s0 = names.data() + noff;
            size_t maxlen = names.size() - (size_t)noff;
            size_t slen = 0;
            bool nul = false;
            for (size_t k = 0; k < maxlen; k++) {
                if (s0[k] == 0) { nul = true; break; }
                slen++;
            }
            if (!nul) continue;
            uint64_t doff = rbe64(i * 32 + 8);
            uint64_t sz = rbe64(i * 32 + 16);
            uint64_t org = rbe64(i * 32 + 24);
            std::string s((const char*)s0, slen);
            // v2.11 TRIO-NAME-DUMP (before the org/bounds filters, so a
            // compressed entry cannot hide): every trio table name
            // matching the faulting-sound hunt (se01 / sound / .fcd).
            // Passive logging only; serve logic untouched.
            if (trace_fs() && (s.find("se01") != std::string::npos ||
                s.find("sound") != std::string::npos ||
                (s.size() >= 4 && s.compare(s.size() - 4, 4, ".fcd") == 0))) {
                if (trace_fs()) log("fsn: v2.11 TRIO-NAME trio=[%s] key=[%s] org=%llu size=%llu",
                    t, s.c_str(), (unsigned long long)org,
                    (unsigned long long)sz);
                if (s.find("se01_decide") != std::string::npos)
                    g_v211_se01_hits++;
            }
            // v2.13 TRIO-ALL-DUMP (one-time at index build): every trio
            // table name, unfiltered — closes the ".vsh/.fsh in trio"
            // evidence gap. Passive logging only; serve logic untouched.
            // v3.57 Bug 8: gated behind trace_fs() (was 7,547 lines/boot).
            if (trace_fs()) {
                log("fsn: v2.13 TRIO-ALL trio=[%s] key=[%s] org=%llu size=%llu",
                    t, s.c_str(), (unsigned long long)org,
                    (unsigned long long)sz);
            }
            if (org != 0) continue;  // Q1a: org != 0 stays 404
            if (table_end + doff + sz > e->size) continue;
            if (g_v204_trio.find(s) == g_v204_trio.end())
                g_v204_trio.emplace(s, V204TrioEntry{e, t, table_end, doff, sz});
            served++;
        }
        if (trace_fs()) log("fsn: v2.04 TRIO-IDX %s: entries=%llu served=%llu",
            t, (unsigned long long)count, (unsigned long long)served);
    }
    // v2.05 TRIO-KEYCHECK (one-time, runs once with the index build):
    // is each of the 15 game-probed EPK keys present in the map?
    // This separates "key mismatch" from "read/tmpfile failure" in
    // one run, without touching serve logic.
    {
        static const char* kTargets[15] = {
            "bgm_data", "bgm_flag", "library_data", "master_data",
            "picture_data", "picture_flag", "se_data", "se_flag",
            "servant_data", "statictext", "timeline_data", "timeline_text",
            "uiconst", "uistring", "weapon_data"};
        if (trace_fs()) log("fsn: v2.05 TRIO-KEYCHECK map=%zu", g_v204_trio.size());
        for (const char* n : kTargets) {
            std::string k = std::string("root/data/epk/") + n + ".epk";
            if (trace_fs()) log("fsn: v2.05 TRIO-KEYCHECK key=[%s] present=%d",
                k.c_str(), g_v204_trio.count(k) ? 1 : 0);
        }
    }
    // v2.11 summary: definitive se01_decide count across all trio tables
    // (counts table entries, not just org==0 serve-map entries).
    if (trace_fs()) log("fsn: v2.11 TRIO-SE01-SEARCH se01_decide_hits=%zu",
        g_v211_se01_hits);
    // v2.14: run the dat-pack name scan once with the index build.
    v214_scan_dat_packs();
}

static bool v204_trio_bytes_for_open(const std::string& rel, std::vector<char>& out,
                                     std::string& hit_key, std::string& hit_trio) {
    v204_build_trio_index();
    if (g_v204_trio.empty()) {
        log("fsn: v2.05 TRIO-TRY rel=[%s] NOINDEX", rel.c_str());
        return false;
    }
    std::vector<std::string> cands;
    cands.push_back(rel);
    std::string core = rel;
    bool stripped = true;
    while (stripped) {  // strip leading data/ root/ .smash/ segments
        stripped = false;
        for (const char* seg : {"data/", "root/", ".smash/"}) {
            size_t sl = std::strlen(seg);
            if (core.compare(0, sl, seg) == 0) { core = core.substr(sl); stripped = true; break; }
        }
    }
    std::string mapped = "root/data/" + core;
    if (mapped != rel) cands.push_back(mapped);
    const nxi::GameImage* img = game_image();
    if (!img) {
        log("fsn: v2.05 TRIO-TRY rel=[%s] NOIMAGE", rel.c_str());
        return false;
    }
    for (const std::string& k : cands) {
        auto it = g_v204_trio.find(k);
        if (it == g_v204_trio.end()) continue;
        const V204TrioEntry& te = it->second;
        std::vector<char> buf((size_t)te.size);
        uint64_t nr = img->read(*te.file, te.table_end + te.data_off, buf.data(), te.size);
        if (nr != te.size) {
            log("fsn: v2.05 TRIO-TRY rel=[%s] hit=[%s] trio=[%s] SHORT nr=%llu size=%llu",
                rel.c_str(), k.c_str(), te.trio,
                (unsigned long long)nr, (unsigned long long)te.size);
            continue;
        }
        for (uint64_t i = 0; i < te.size; i++)
            buf[(size_t)i] ^= kV202TrioKeystream[i & 0xFFFF];
        out = std::move(buf);
        hit_key = k;
        hit_trio = te.trio;
        log("fsn: v2.05 TRIO-TRY rel=[%s] hit=[%s] trio=[%s] size=%llu OK",
            rel.c_str(), k.c_str(), te.trio, (unsigned long long)te.size);
        return true;
    }
    // v3.57 Bug 8: cap at first 50 (was 3,024 lines/boot); string
    // building moved inside so it is not evaluated when not logged.
    static int s_trio_try_miss = 0;
    if (++s_trio_try_miss <= 50 || trace_fs()) {
        std::string cs;
        for (size_t i = 0; i < cands.size(); i++) {
            if (i) cs += "|";
            cs += cands[i];
        }
        log("fsn: v2.05 TRIO-TRY rel=[%s] cands=[%s] MISS", rel.c_str(), cs.c_str());
    }
    return false;
}

// ---- v2.49 DUAL-MOUNT + PATCH TRANSFORM --------------------------------------------------------------------------
// Dual-mount: the update image's RomFS is served base-first (a base
// hit always wins, so BKTR-garbled update copies of old files never
// shadow base; patch packs are update-exclusive names, so they are
// reached exactly when base misses). Transform: an update 'm' pack
// would be read by the game through the memory path (memcpy, NO XOR
// — the suffix rule proven by the mmap-decider dig), so its entries
// must arrive already un-XORed. The transform below rebuilds an
// update 'm' pack with entry payloads un-XORed (entry-relative
// keystream, the v13 ks-stream), leaving the 56-byte header and the
// table bytes untouched (the game's map() un-XORs the table itself).
// Update 'd' packs are served as-is (the game's fd path un-XORs
// natively). Base entries are NEVER transformed (base entries are
// plain; transforming them would corrupt them). On any guard failure
// the file is served as-is with a SKIP log (fail clearly, never
// silently half-transformed). Transformed bytes are cached per path;
// each open still gets its own private FILE* (trio pattern), since
// FILE* offsets are per-reader.
static bool v249_is_m_bin(const std::string& rel) {
    size_t s = rel.find_last_of('/');
    std::string b = s == std::string::npos ? rel : rel.substr(s + 1);
    return b.size() > 5 && b.compare(b.size() - 5, 5, "m.bin") == 0;
}

static uint32_t v249_be32(const unsigned char* p) {
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}

static uint64_t v249_be64(const unsigned char* p) {
    return (uint64_t(v249_be32(p)) << 32) | v249_be32(p + 4);
}

static std::map<std::string, std::shared_ptr<const std::vector<char>>> g_v249_xform;

// Returns transformed bytes, or nullptr (serve as-is). Callers hold g_fs.
static std::shared_ptr<const std::vector<char>> v249_transform_update_pack(
    const nxi::GameImage* img, const nxi::GameImage::Entry& e, const std::string& rel) {
    if (auto f = g_v249_xform.find(rel); f != g_v249_xform.end()) return f->second;
    auto fail = [&](const char* why) -> std::shared_ptr<const std::vector<char>> {
        log("fsn: v2.49 TRANSFORM-SKIP rel=[%s] why=[%s]", rel.c_str(), why);
        return nullptr;
    };
    if (e.size < 56) return fail("too small");
    auto buf = std::make_shared<std::vector<char>>((size_t)e.size);
    {
        // v2.52: bisecting read. v2.51 proved the update-section
        // read fails on requests SPANNING a discontinuity (chunk 33
        // [33 MiB, 34 MiB) failed while its first byte read fine).
        // Keep the proven 1 MiB outer loop; a failing chunk is
        // split in halves recursively until every piece reads.
        // A byte that fails even alone is a HOLE (bytes the update
        // section cannot supply at all): hole runs are logged
        // (v2.52 HOLE lines, first 20 runs) and the transform is
        // skipped with a hole summary — never serve a buffer with
        // zero-filled holes as if it were complete. Safety valve:
        // abort if hole bytes exceed 1 MiB (then a mapping problem,
        // not a glitch, is certain and the full map is not worth
        // the time).
        const uint64_t kChunk = 1ull << 20;
        uint64_t hole_bytes = 0, hole_runs = 0, first_hole = 0;
        bool have_run = false;
        uint64_t run_start = 0, run_len = 0;
        auto flush_run = [&]() {
            if (!have_run) return;
            if (hole_runs < 20)
                log("fsn: v2.52 HOLE rel=[%s] off=%llu len=%llu", rel.c_str(),
                    (unsigned long long)run_start, (unsigned long long)run_len);
            ++hole_runs;
            have_run = false;
        };
        auto note_hole = [&](uint64_t o) {
            if (hole_bytes == 0) first_hole = o;
            ++hole_bytes;
            if (have_run && o == run_start + run_len) {
                ++run_len;
            } else {
                flush_run();
                have_run = true;
                run_start = o;
                run_len = 1;
            }
        };
        uint64_t off = 0;
        bool too_many_holes = false;
        while (off < e.size) {
            uint64_t n = kChunk < e.size - off ? kChunk : e.size - off;
            if (img->read(e, off, buf->data() + off, n) == n) {
                off += n;
                continue;
            }
            // Bisect this chunk: split failing spans until each
            // piece reads or is a single hole byte. Spans are
            // pushed right-then-left so they pop left-first, keeping
            // hole bytes in ascending order for run merging.
            std::vector<std::pair<uint64_t, uint64_t>> st;
            st.emplace_back(off, n);
            while (!st.empty()) {
                uint64_t so = st.back().first, sn = st.back().second;
                st.pop_back();
                if (img->read(e, so, buf->data() + so, sn) == sn) continue;
                if (sn == 1) {
                    note_hole(so);
                    if (hole_bytes > (1ull << 20)) { too_many_holes = true; break; }
                    continue;
                }
                uint64_t half = sn / 2;
                st.emplace_back(so + half, sn - half);
                st.emplace_back(so, half);
            }
            if (too_many_holes) break;
            off += n;
        }
        flush_run();
        if (too_many_holes) {
            char why[160];
            std::snprintf(why, sizeof why, "hole bytes exceed 1 MiB (first hole at %llu)",
                          (unsigned long long)first_hole);
            return fail(why);
        }
        if (hole_bytes > 0) {
            char why[192];
            std::snprintf(why, sizeof why, "holes: runs=%llu bytes=%llu first=%llu",
                          (unsigned long long)hole_runs, (unsigned long long)hole_bytes,
                          (unsigned long long)first_hole);
            return fail(why);
        }
    }
    const unsigned char* h = reinterpret_cast<const unsigned char*>(buf->data());
    if (!(h[0] == 'F' && h[1] == 'P' && h[2] == 'D' && h[3] == 0)) return fail("not FPD");
    uint32_t ver = v249_be32(h + 4);
    uint64_t count = v249_be64(h + 8), table_end = v249_be64(h + 16);
    if (ver != 2 || count == 0 || count > 1000000 || table_end < 56 + count * 32 || table_end > e.size)
        return fail("insane header");
    uint64_t tlen = table_end - 56;
    std::vector<unsigned char> tab((size_t)tlen);
    for (uint64_t p = 0; p < tlen; p++) tab[(size_t)p] = h[56 + p] ^ kV202TrioKeystream[p & 0xFFFF];
    auto rbe64 = [&](uint64_t o) -> uint64_t {
        uint64_t v = 0;
        for (int i = 0; i < 8; i++) v = (v << 8) | tab[(size_t)o + i];
        return v;
    };
    struct Ent {
        uint64_t data_off, stored, org;
    };
    std::vector<Ent> ents;
    ents.reserve((size_t)count);
    for (uint64_t i = 0; i < count; i++) {
        uint64_t data_off = rbe64(i * 32 + 8), stored = rbe64(i * 32 + 16), org = rbe64(i * 32 + 24);
        if (table_end + data_off + stored > e.size) return fail("entry out of bounds");
        ents.push_back({data_off, stored, org});
    }
    uint64_t decoded = 0;
    for (size_t i = 0; i < ents.size(); i++) {
        char* payload = buf->data() + table_end + ents[i].data_off;
        for (uint64_t k = 0; k < ents[i].stored; k++)
            payload[k] ^= static_cast<char>(kV202TrioKeystream[k & 0xFFFF]);
        if (ents[i].org != 0) {
            // Guard: a correctly un-XORed compressed entry must be a
            // zlib stream (the game's only decompressor). A failure
            // here means the keystream or the file is not what the
            // transform assumes: serve as-is, never garbage.
            if (ents[i].stored < 2) return fail("short compressed entry");
            unsigned char b0 = static_cast<unsigned char>(payload[0]);
            unsigned char b1 = static_cast<unsigned char>(payload[1]);
            if (b0 != 0x78 || (((unsigned(b0) << 8) | b1) % 31) != 0) {
                log("fsn: v2.49 TRANSFORM-SKIP rel=[%s] why=[bad zlib magic at entry %zu: %02x %02x]",
                    rel.c_str(), i, b0, b1);
                return nullptr;
            }
            decoded++;
        }
    }
    log("fsn: v2.49 TRANSFORM rel=[%s] size=%llu entries=%llu decoded_zlib=%llu",
        rel.c_str(), (unsigned long long)e.size, (unsigned long long)count, (unsigned long long)decoded);
    g_v249_xform[rel] = buf;
    return buf;
}

// v2.79 DRYRUN (Claude round 19, combined passive probe, part 1):
// for every layers_cm .gut entry in the two update packs, resolve
// by name from the pack table, read the stored payload, and try
// host-zlib inflate (raw stored bytes first, then entry-relative
// keystream un-XOR). Logs ONLY name + table fields + inflate
// result + output size + 4 head bytes hex + is-xml flag. Serves
// NOTHING, writes NOTHING, never zero-fills a hole: any single
// unreadable byte marks the entry HOLE and skips it. One-time,
// triggered from OpenFileImpl on the first open of either update
// pack (both packs are readable from update_image() regardless
// of which one the game opened).
static bool g_v279_dryrun_done = false;
static bool v279_read_full(const nxi::GameImage* img, const nxi::GameImage::Entry& e,
                           uint64_t off, unsigned char* dst, uint64_t n) {
    // Bisecting read (v2.52 pattern): a request spanning an update-
    // section discontinuity fails whole, so split until each piece
    // reads or is a single hole byte (which fails the whole read).
    std::vector<std::pair<uint64_t, uint64_t>> st;
    st.emplace_back(off, n);
    while (!st.empty()) {
        uint64_t so = st.back().first, sn = st.back().second;
        st.pop_back();
        if (sn == 0) continue;
        if (img->read(e, so, dst + (so - off), sn) == sn) continue;
        if (sn == 1) return false;
        uint64_t half = sn / 2;
        st.emplace_back(so + half, sn - half);
        st.emplace_back(so, half);
    }
    return true;
}
static void v279_dryrun() {
    if (g_v279_dryrun_done) return;
    const nxi::GameImage* up = update_image();
    if (!up) return;
    g_v279_dryrun_done = true;
    const char* packs[2] = {"obb/patch00m.bin", "obb/patch00d.bin"};
    for (const char* prel : packs) {
        const nxi::GameImage::Entry* e = up->find(prel);
        if (!e || e->dir) {
            log("fsn: v2.79 DRYRUN pack=[%s] NOT-FOUND", prel);
            continue;
        }
        unsigned char hdr[64] = {0};
        if (!v279_read_full(up, *e, 0, hdr, 56)) {
            log("fsn: v2.79 DRYRUN pack=[%s] HDR-HOLE", prel);
            continue;
        }
        bool magic_ok = (hdr[0] == 'F' && hdr[1] == 'P' && hdr[2] == 'D' && hdr[3] == 0);
        uint32_t ver = v249_be32(hdr + 4);
        uint64_t count = v249_be64(hdr + 8), table_end = v249_be64(hdr + 16);
        if (!magic_ok || ver != 2 || count == 0 || count > 1000000 ||
            table_end < 56 + count * 32 || table_end > e->size) {
            log("fsn: v2.79 DRYRUN pack=[%s] HDR-INSANE", prel);
            continue;
        }
        uint64_t tlen = table_end - 56;
        std::vector<unsigned char> tab((size_t)tlen);
        if (!v279_read_full(up, *e, 56, tab.data(), tlen)) {
            log("fsn: v2.79 DRYRUN pack=[%s] TABLE-HOLE", prel);
            continue;
        }
        for (uint64_t p = 0; p < tlen; p++) tab[p] ^= kV202TrioKeystream[p & 0xFFFF];
        auto rbe64 = [&](uint64_t o) -> uint64_t {
            uint64_t v = 0;
            for (int i = 0; i < 8; i++) v = (v << 8) | tab[(size_t)o + i];
            return v;
        };
        uint64_t blob_off = count * 32;
        std::vector<unsigned char> names;
        bool inflated = false;
        if (blob_off < tlen) {
            uLongf cap = (uLongf)(tlen * 8 + 65536);
            names.resize((size_t)cap);
            int zr = uncompress(names.data(), &cap, tab.data() + blob_off, (uLong)(tlen - blob_off));
            if (zr == Z_OK) {
                names.resize((size_t)cap);
                inflated = true;
            } else {
                log("fsn: v2.79 DRYRUN pack=[%s] NAMES-ZFAIL zr=%d", prel, zr);
            }
        }
        if (!inflated) continue;
        int matched = 0;
        for (uint64_t i = 0; i < count; i++) {
            uint64_t w0 = rbe64(i * 32);
            int32_t noff = (int32_t)(w0 & 0xFFFFFFFFu);
            if (noff < 0 || (uint64_t)noff >= names.size()) continue;
            const unsigned char* s0 = names.data() + noff;
            size_t maxlen = names.size() - (size_t)noff, slen = 0;
            bool nul = false;
            for (size_t k = 0; k < maxlen; k++) {
                if (s0[k] == 0) { nul = true; break; }
                slen++;
            }
            if (!nul) continue;
            std::string s((const char*)s0, slen);
            if (s.find("layers_cm/") == std::string::npos ||
                s.size() < 4 || s.compare(s.size() - 4, 4, ".gut") != 0)
                continue;
            matched++;
            uint64_t doff = rbe64(i * 32 + 8), sz = rbe64(i * 32 + 16), org = rbe64(i * 32 + 24);
            if (table_end + doff + sz > e->size) {
                log("fsn: v2.79 DRYRUN pack=[%s] name=[%s] doff=%llu stored=%llu org=%llu form=OOB", prel, s.c_str(),
                    (unsigned long long)doff, (unsigned long long)sz, (unsigned long long)org);
                continue;
            }
            if (org == 0) {
                log("fsn: v2.79 DRYRUN pack=[%s] name=[%s] doff=%llu stored=%llu org=0 form=raw", prel, s.c_str(),
                    (unsigned long long)doff, (unsigned long long)sz);
                continue;
            }
            if (org > (64ull << 20)) {
                log("fsn: v2.79 DRYRUN pack=[%s] name=[%s] doff=%llu stored=%llu org=%llu form=SKIP-BIG", prel, s.c_str(),
                    (unsigned long long)doff, (unsigned long long)sz, (unsigned long long)org);
                continue;
            }
            std::vector<unsigned char> payload((size_t)sz);
            if (!v279_read_full(up, *e, table_end + doff, payload.data(), sz)) {
                log("fsn: v2.79 DRYRUN pack=[%s] name=[%s] doff=%llu stored=%llu org=%llu form=HOLE", prel, s.c_str(),
                    (unsigned long long)doff, (unsigned long long)sz, (unsigned long long)org);
                continue;
            }
            std::vector<unsigned char> out((size_t)org);
            uLongf olen = (uLongf)org;
            int zr = uncompress(out.data(), &olen, payload.data(), (uLong)sz);
            const char* form = nullptr;
            if (zr != Z_OK) {
                for (uint64_t k = 0; k < sz; k++) payload[k] ^= kV202TrioKeystream[k & 0xFFFF];
                olen = (uLongf)org;
                zr = uncompress(out.data(), &olen, payload.data(), (uLong)sz);
                form = (zr == Z_OK) ? "xor" : "FAIL";
            } else {
                form = "direct";
            }
            char head[16] = {};
            bool isxml = false;
            if (zr == Z_OK && olen >= 4) {
                std::snprintf(head, sizeof head, "%02x%02x%02x%02x", out[0], out[1], out[2], out[3]);
                isxml = (out[0] == 0x3c && out[1] == 0x3f && out[2] == 0x78 && out[3] == 0x6d);
            }
            log("fsn: v2.79 DRYRUN pack=[%s] name=[%s] doff=%llu stored=%llu org=%llu form=%s zr=%d out=%llu outok=%d head=[%s] isxml=%d",
                prel, s.c_str(), (unsigned long long)doff, (unsigned long long)sz, (unsigned long long)org,
                form, zr, (unsigned long long)olen, (zr == Z_OK && olen == org) ? 1 : 0, head, isxml ? 1 : 0);
        }
        log("fsn: v2.79 DRYRUN pack=[%s] entries=%llu matched=%d", prel, (unsigned long long)count, matched);
    }
}

// v2.81 AUDIT (Claude round 21, Q3; PASSIVE ONLY, serves nothing):
// for every update entry in both packs, classified by extension,
// booleans only — never entry bytes, never heads in logs:
// (i) raw source image bytes pass the format check;
// (ii) entry-relative un-XORed bytes pass;
// (iii) served bytes at the same offset equal the passing
// candidate (served = transformed cache for 'm' packs, source
// bytes for 'd' packs and when the transform is unavailable).
// Format checks: png = 8-byte signature + IEND trailer; webp =
// RIFF/WEBP + RIFF size + 8 == stored; avif = ftyp at bytes 4-8;
// gut/ks/epk = host-zlib inflate to org (gut additionally needs
// head <?xml); other = no check (-1). Runs once, triggered from
// OpenFileImpl on the first open of either update pack, under
// g_fs (same trigger as the dry-run). Heads (first 16 bytes of
// raw / un-XOR / served) are kept in memory ONLY, for the
// READL-hook booleans; they are never logged.
static bool g_v281_audit_done = false;
struct V281AuditEnt {
    std::string name, cls;
    uint64_t stored, org, doff;
    unsigned char hr[16], hu[16], hs[16];
    uint64_t hlen;
    int i_pass, ii_pass, s_eq_raw, s_eq_unxor;
};
static std::map<std::pair<int, uint64_t>, V281AuditEnt> g_v281_auditmap;
static bool g_v281_audit_built = false;
static uint64_t g_v281_table_end_m = 0, g_v281_table_end_d = 0;
static std::string v281_class_of(const std::string& s) {
    size_t d = s.find_last_of('.');
    if (d == std::string::npos) return "other";
    std::string e = s.substr(d + 1);
    if (e == "png" || e == "webp" || e == "avif" || e == "gut" || e == "ks" || e == "epk") return e;
    return "other";
}
static int v281_check_image(const std::string& cls, const unsigned char* p, uint64_t n) {
    if (cls == "png") {
        static const unsigned char sig[8] = {0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A};
        static const unsigned char iend[12] = {0, 0, 0, 0, 'I', 'E', 'N', 'D', 0xAE, 0x42, 0x60, 0x82};
        if (n < 20) return 0;
        if (std::memcmp(p, sig, 8) != 0) return 0;
        if (std::memcmp(p + n - 12, iend, 12) != 0) return 0;
        return 1;
    }
    if (cls == "webp") {
        if (n < 12) return 0;
        if (std::memcmp(p, "RIFF", 4) != 0 || std::memcmp(p + 8, "WEBP", 4) != 0) return 0;
        uint32_t sz = (uint32_t)p[4] | ((uint32_t)p[5] << 8) | ((uint32_t)p[6] << 16) | ((uint32_t)p[7] << 24);
        return (uint64_t)sz + 8 == n ? 1 : 0;
    }
    if (cls == "avif") {
        if (n < 8) return 0;
        return std::memcmp(p + 4, "ftyp", 4) == 0 ? 1 : 0;
    }
    return -1;
}
static int v281_check_inflate(const unsigned char* p, uint64_t stored, uint64_t org, bool gut) {
    if (org == 0 || org > (64ull << 20) || stored == 0) return 0;
    std::vector<unsigned char> out((size_t)org);
    uLongf olen = (uLongf)org;
    int zr = uncompress(out.data(), &olen, p, (uLong)stored);
    if (zr != Z_OK || olen != org) return 0;
    if (gut) {
        if (org < 4) return 0;
        if (!(out[0] == 0x3c && out[1] == 0x3f && out[2] == 0x78 && out[3] == 0x6d)) return 0;
    }
    return 1;
}
static void v281_audit() {
    if (g_v281_audit_done) return;
    const nxi::GameImage* up = update_image();
    if (!up) return;
    g_v281_audit_done = true;
    const char* packs[2] = {"obb/patch00m.bin", "obb/patch00d.bin"};
    for (const char* prel : packs) {
        const nxi::GameImage::Entry* e = up->find(prel);
        if (!e || e->dir) continue;
        bool is_m = v249_is_m_bin(prel);
        // Served bytes: transformed cache for 'm' packs (warms the
        // cache the game will use anyway); source bytes otherwise.
        // A null transform means as-is serve, so served = raw.
        std::shared_ptr<const std::vector<char>> xformed;
        bool served_is_xform = false;
        if (is_m) {
            xformed = v249_transform_update_pack(up, *e, prel);
            served_is_xform = (xformed != nullptr);
            if (!served_is_xform)
                log("fsn: v2.81 AUDIT-XFORM-FAIL pack=[%s] served=as-is", prel);
        }
        unsigned char hdr[64] = {0};
        if (!v279_read_full(up, *e, 0, hdr, 56)) continue;
        bool magic_ok = (hdr[0] == 'F' && hdr[1] == 'P' && hdr[2] == 'D' && hdr[3] == 0);
        uint32_t ver = v249_be32(hdr + 4);
        uint64_t count = v249_be64(hdr + 8), table_end = v249_be64(hdr + 16);
        if (!magic_ok || ver != 2 || count == 0 || count > 1000000 ||
            table_end < 56 + count * 32 || table_end > e->size)
            continue;
        if (is_m) g_v281_table_end_m = table_end; else g_v281_table_end_d = table_end;
        uint64_t tlen = table_end - 56;
        std::vector<unsigned char> tab((size_t)tlen);
        if (!v279_read_full(up, *e, 56, tab.data(), tlen)) continue;
        for (uint64_t p = 0; p < tlen; p++) tab[p] ^= kV202TrioKeystream[p & 0xFFFF];
        auto rbe64 = [&](uint64_t o) -> uint64_t {
            uint64_t v = 0;
            for (int i = 0; i < 8; i++) v = (v << 8) | tab[(size_t)o + i];
            return v;
        };
        uint64_t blob_off = count * 32;
        std::vector<unsigned char> names;
        bool inflated = false;
        if (blob_off < tlen) {
            uLongf cap = (uLongf)(tlen * 8 + 65536);
            names.resize((size_t)cap);
            int zr = uncompress(names.data(), &cap, tab.data() + blob_off, (uLong)(tlen - blob_off));
            if (zr == Z_OK) {
                names.resize((size_t)cap);
                inflated = true;
            }
        }
        if (!inflated) continue;
        // Per-class tallies: n, i_pass, ii_pass, served_eq_passing,
        // first mismatch data offset (-1 = none).
        struct Cls {
            uint64_t n = 0, ip = 0, iip = 0, sp = 0;
            int64_t first_mismatch = -1;
        };
        std::map<std::string, Cls> tallies;
        for (uint64_t i = 0; i < count; i++) {
            uint64_t w0 = rbe64(i * 32);
            int32_t noff = (int32_t)(w0 & 0xFFFFFFFFu);
            if (noff < 0 || (uint64_t)noff >= names.size()) continue;
            const unsigned char* s0 = names.data() + noff;
            size_t maxlen = names.size() - (size_t)noff, slen = 0;
            bool nul = false;
            for (size_t k = 0; k < maxlen; k++) {
                if (s0[k] == 0) { nul = true; break; }
                slen++;
            }
            if (!nul) continue;
            std::string s((const char*)s0, slen);
            uint64_t doff = rbe64(i * 32 + 8), sz = rbe64(i * 32 + 16), org = rbe64(i * 32 + 24);
            if (table_end + doff + sz > e->size) continue;
            std::string cls = v281_class_of(s);
            Cls& t = tallies[cls];
            t.n++;
            V281AuditEnt ent;
            ent.name = s;
            ent.cls = cls;
            ent.stored = sz;
            ent.org = org;
            ent.doff = doff;
            ent.hlen = sz < 16 ? sz : 16;
            ent.i_pass = -1;
            ent.ii_pass = -1;
            ent.s_eq_raw = -1;
            ent.s_eq_unxor = -1;
            std::memset(ent.hr, 0, 16);
            std::memset(ent.hu, 0, 16);
            std::memset(ent.hs, 0, 16);
            if (sz == 0) {
                g_v281_auditmap.emplace(std::make_pair(is_m ? 1 : 0, i), ent);
                continue;
            }
            std::vector<unsigned char> raw((size_t)sz), unx((size_t)sz);
            if (!v279_read_full(up, *e, table_end + doff, raw.data(), sz)) {
                log("fsn: v2.81 AUDIT-HOLE pack=[%s] name=[%s]", prel, s.c_str());
                continue;
            }
            for (uint64_t k = 0; k < sz; k++) unx[k] = raw[k] ^ kV202TrioKeystream[k & 0xFFFF];
            if (cls == "png" || cls == "webp" || cls == "avif") {
                ent.i_pass = v281_check_image(cls, raw.data(), sz);
                ent.ii_pass = v281_check_image(cls, unx.data(), sz);
            } else if (cls == "gut" || cls == "ks" || cls == "epk") {
                ent.i_pass = v281_check_inflate(raw.data(), sz, org, cls == "gut");
                ent.ii_pass = v281_check_inflate(unx.data(), sz, org, cls == "gut");
            }
            const unsigned char* served = raw.data();
            if (served_is_xform && xformed)
                served = reinterpret_cast<const unsigned char*>(xformed->data()) + table_end + doff;
            ent.s_eq_raw = (std::memcmp(served, raw.data(), (size_t)sz) == 0) ? 1 : 0;
            ent.s_eq_unxor = (std::memcmp(served, unx.data(), (size_t)sz) == 0) ? 1 : 0;
            std::memcpy(ent.hr, raw.data(), (size_t)ent.hlen);
            std::memcpy(ent.hu, unx.data(), (size_t)ent.hlen);
            std::memcpy(ent.hs, served, (size_t)ent.hlen);
            g_v281_auditmap.emplace(std::make_pair(is_m ? 1 : 0, i), ent);
            if (ent.i_pass == 1) t.ip++;
            if (ent.ii_pass == 1) t.iip++;
            int passing_eq = -1;
            if (ent.ii_pass == 1) passing_eq = ent.s_eq_unxor;
            else if (ent.i_pass == 1) passing_eq = ent.s_eq_raw;
            if (passing_eq == 1) t.sp++;
            else if (passing_eq == 0 && t.first_mismatch < 0)
                t.first_mismatch = (int64_t)doff;
            if (cls == "png" || cls == "webp" || cls == "avif") {
                log("fsn: v2.81 AUDIT-ENTRY pack=[%s] name=[%s] doff=%llu stored=%llu org=%llu i=%d ii=%d s_raw=%d s_unxor=%d",
                    prel, s.c_str(), (unsigned long long)doff, (unsigned long long)sz,
                    (unsigned long long)org, ent.i_pass, ent.ii_pass, ent.s_eq_raw, ent.s_eq_unxor);
            }
        }
        for (auto& kv : tallies) {
            log("fsn: v2.81 AUDIT-CLASS pack=[%s] class=[%s] n=%llu i_pass=%llu ii_pass=%llu served_eq_passing=%llu first_mismatch_doff=%lld",
                prel, kv.first.c_str(), (unsigned long long)kv.second.n, (unsigned long long)kv.second.ip,
                (unsigned long long)kv.second.iip, (unsigned long long)kv.second.sp, (long long)kv.second.first_mismatch);
        }
        log("fsn: v2.81 AUDIT-SUMMARY pack=[%s] entries=%llu served=[%s]", prel, (unsigned long long)count,
            is_m ? (served_is_xform ? "xform" : "as-is") : "as-is");
    }
    g_v281_audit_built = true;
    log("fsn: v2.81 AUDIT-DONE map=%zu", g_v281_auditmap.size());
}

// v2.95 live trio-backing counters (guarded by g_fs: updated in
// OpenFileImpl, which holds it, and in CloseFile, which holds it).
// Answers the fobj8 question (226->360->493 per cycle): if the live
// count climbs by ~133 per cycle, handles leak; if it returns to
// baseline, fobj8 is a monotonic id, not a live count.
static uint64_t g_v295_trio_live_count = 0;
static uint64_t g_v295_trio_live_bytes = 0;
static uint64_t g_v295_trio_max_size = 0;

// v2.95 rollback switch (build-time): flip to true and rebuild to
// restore the v2.06 external-temp trio path for A/B comparison.
// Default false (the fix). v2.94 remains the old-path control build.
static constexpr bool kV295TrioUseLegacy = false;

static std::string v295_hex16(const uint8_t* p, uint64_t n) {
    static const char* d = "0123456789abcdef";
    std::string s;
    for (uint64_t i = 0; i < n; ++i) { s += d[p[i] >> 4]; s += d[p[i] & 15]; }
    return s;
}

// v2.95 TRIO-MEMFD shared helper, extracted from the v2.57
// update-xform pattern. BOTH the xform path and the trio path call
// it, so there is exactly one memfd+internal implementation (Claude
// catch-up point 1: two similar paths are where the next bug hides).
// Writes `size` bytes to a memfd-first backing (fallback: temp file
// in internal_files_root(), unlinked after verification), verifies
// the backing, and leaves the FILE* rewound at 0 with error flags
// cleared. Returns ok=false on any integrity failure; on failure
// the helper closes (and unlinks, for internal) the backing itself
// and the caller owns nothing. Callers decide the failure mode:
// trio -> not-found, xform -> as-is fallthrough (pre-existing).
// Failure policy (Claude point 3): not-found ONLY on integrity
// failure (no backing, short write, fstat mismatch, tail-byte
// mismatch, rewind failure). A seek/ftell-only anomaly with a
// correct fstat still serves (seek_anomaly=true); GetFileSize's
// v2.95 fstat fallback then reports the size.
struct V295Backing {
    FILE* f = nullptr;
    bool from_memfd = false;
    size_t bw = 0;
    int flush = -1;
    int ferror_flag = -1;
    int64_t ks_pre = -1, end_pre = -1;
    int seek_pre = -1, errno_pre = 0;
    int64_t ks_post = -1, end_post = -1;
    int seek_post = -1, errno_post = 0;
    int64_t ftype = -1;
    uint64_t rh = 0, rt = 0;
    uint8_t head[16] = {};
    uint8_t tail[16] = {};
    int read1 = -1;  // 1 = tail byte matches, 0 = mismatch, -1 = skipped (size 0)
    int back_ret = -1, back_errno = 0;
    int64_t final_pos = -1;
    bool seek_anomaly = false;
    bool ok = false;
    const char* fail = nullptr;
};

static V295Backing v295_make_backing(const char* memfd_name, const char* tmp_prefix,
                                     uint64_t handle, const void* data, size_t size) {
    V295Backing r;
    FILE* f = nullptr;
    bool from_memfd = false;
    fs::path tpath;
    std::error_code ec;
#if defined(__linux__) || defined(__ANDROID__)
#ifdef SYS_memfd_create
    {
        int mfd = (int)syscall(SYS_memfd_create, memfd_name, MFD_CLOEXEC);
        if (mfd >= 0) {
            f = ::fdopen(mfd, "w+b");
            if (f) from_memfd = true;
            else ::close(mfd);
        }
    }
#endif
#endif
    if (!f) {
        std::string iroot = plat::internal_files_root();
        if (!iroot.empty()) {
            fs::path tdir = fs::u8path(iroot) / "v295-tmp";
            fs::create_directories(tdir, ec);
            tpath = tdir / (std::string(tmp_prefix) + std::to_string(handle) + ".bin");
            f = plat::fopen_utf8(utf8(tpath), "w+b");
        }
    }
    if (!f) { r.fail = "no-backing"; return r; }
    r.from_memfd = from_memfd;
    r.bw = size == 0 ? 0 : std::fwrite(data, 1, size, f);
    r.flush = std::fflush(f);
    r.ferror_flag = std::ferror(f);
    // Pre-unlink verification (position is at `size` after the write).
    struct stat st_pre{};
    if (::fstat(::fileno(f), &st_pre) == 0) r.ks_pre = (int64_t)st_pre.st_size;
    errno = 0;
    r.seek_pre = plat::fseek64(f, 0, SEEK_END);
    r.errno_pre = errno;  // saved BEFORE any log call (logging may clobber errno)
    r.end_pre = plat::ftell64(f);
    plat::fseek64(f, 0, SEEK_SET);
    // Unlink applies ONLY to the internal-file fallback; a memfd
    // has no name to remove (post == pre by construction).
    if (!from_memfd) fs::remove(tpath, ec);
    struct stat st_post{};
    if (::fstat(::fileno(f), &st_post) == 0) r.ks_post = (int64_t)st_post.st_size;
    errno = 0;
    r.seek_post = plat::fseek64(f, 0, SEEK_END);
    r.errno_post = errno;
    r.end_post = plat::ftell64(f);
    plat::fseek64(f, 0, SEEK_SET);
    // ftype via the FD (not a path), so it works for memfd too:
    // memfd -> tmpfs/shmem, internal file -> ext4.
    struct statfs sfs{};
    if (::fstatfs(::fileno(f), &sfs) == 0) r.ftype = (int64_t)sfs.f_type;
    r.rh = plat::read_at(f, 0, r.head, 16);
    if (size >= 16) r.rt = plat::read_at(f, (int64_t)size - 16, r.tail, 16);
    if (size > 0) {
        // 1-byte content check at size-1 through the stdio path,
        // then rewind + clearerr. The FINAL operation is
        // fseek(SET,0): it discards the FILE buffer so the fd
        // offset equals the FILE logical position (matters if
        // the guest type-1 path uses raw read(fd) on the
        // shared fd).
        if (plat::fseek64(f, (int64_t)size - 1, SEEK_SET) == 0) {
            int ch = std::fgetc(f);
            r.read1 = (ch != EOF && (unsigned char)ch == ((const unsigned char*)data)[size - 1]) ? 1 : 0;
        } else {
            r.read1 = 0;
        }
        std::clearerr(f);
    }
    errno = 0;
    r.back_ret = plat::fseek64(f, 0, SEEK_SET);
    r.back_errno = errno;
    r.final_pos = plat::ftell64(f);
    if (r.bw != size) r.fail = "short-write";
    else if (r.flush != 0 || r.ferror_flag != 0) r.fail = "write-error";
    else if (r.ks_post != (int64_t)size) r.fail = "fstat-mismatch";
    else if (size > 0 && r.read1 != 1) r.fail = "tail-byte-mismatch";
    else if (r.back_ret != 0 || r.final_pos != 0) r.fail = "rewind-fail";
    if (r.fail) {
        std::fclose(f);
        if (!from_memfd) fs::remove(tpath, ec);
        return r;
    }
    r.seek_anomaly = (r.seek_post != 0 || r.end_post != (int64_t)size);
    r.f = f;
    r.ok = true;
    return r;
}

void OpenFileImpl(CPU& c) {  // (FileHandle* out, path, int mode: 1 read, 2 write, 4 append)
    std::lock_guard lk(g_fs);
    std::string guest = cstr(c.x[1]);
    fs::path p = resolve(guest);
    int mode = int(c.x[2]);
    if (const std::string* v = find_virtual(p)) {  // served from memory, through a backing file
        uint64_t h = g_next++;
        V295Backing bk = v295_make_backing("virtual", "virtual-", h, v->data(), v->size());
        if (!bk.ok) {
            c.x[0] = kPathNotFound;
            return;
        }
        g_files[h] = std::make_shared<File>(bk.f, guest, mode);
        st<uint64_t>(c.x[0], h);
        note_open("OpenFile", guest, "virtual");
        if (trace_fs()) log("fs: OpenFile(%s) -> virtual, %zu bytes", guest.c_str(), v->size());
        c.x[0] = kOk;
        return;
    }
    if (std::string rel; image_rel(guest, rel)) {  // the game image's RomFS: read only
        // v3.57 Bug 7: known miss — skip the whole lookup chain.
        if (g_romfs_miss_cache.count(rel)) {
            c.x[0] = kPathNotFound;
            return;
        }
        // v2.79 DRYRUN trigger: first open of either update pack.
        if (rel == "obb/patch00m.bin" || rel == "obb/patch00d.bin") { v279_dryrun(); v281_audit(); }
        if (fs::path mp = mod_file(rel); !mp.empty()) {  // a mod's file replaces (or adds to) the game's
            if (FILE* f = plat::fopen_utf8(utf8(mp), "rb")) {
                uint64_t h = g_next++;
                g_files[h] = std::make_shared<File>(f, guest, mode);
                st<uint64_t>(c.x[0], h);
                note_open("OpenFile", guest, "ok (mod)");
                log("fs: mod file %s", rel.c_str());
                c.x[0] = kOk;
                return;
            }
        }
        const nxi::GameImage* img = game_image();
        const nxi::GameImage::Entry* e = img ? img->find(rel) : nullptr;
        // v2.49 DUAL-MOUNT, base-first: an update hit serves the
        // update file (update 'm' packs transformed, anything else
        // as-is); only a full miss reaches the pack/trio fallbacks.
        if (!e || e->dir) {
            if (const nxi::GameImage* up = update_image()) {
                if (const nxi::GameImage::Entry* ue = up->find(rel); ue && !ue->dir) {
                    if (v249_is_m_bin(rel)) {
                        if (auto xformed = v249_transform_update_pack(up, *ue, rel)) {
                            // v2.57: serve through an anonymous memfd
                            // (no directory entry at all). The v2.56
                            // run PROVED FUSE metadata (fstat,
                            // SEEK_END) fails with ENOENT on an
                            // unlinked temp file, while data reads
                            // work — so any named temp file on
                            // external storage is broken for this
                            // use. A memfd has no name to unlink
                            // and no FUSE daemon in the path, so
                            // fstat/SEEK_END behave per POSIX.
                            // Fallback (memfd unavailable): a temp
                            // file in the app's INTERNAL files dir
                            // (ext4, unlink-while-open is POSIX
                            // there) — never external again.
                            // The v2.56 probe below is KEPT (now
                            // tagged v2.57, plus via=) so the run
                            // proves the new path: ks/end must be
                            // 40,403,556, seek 0, errno 0.
                            uint64_t h = g_next++;
                            // v2.95: creation + verification are the
                            // shared helper (same implementation as
                            // the trio path); only the log line and
                            // the failure mode (as-is fallthrough)
                            // stay xform-specific.
                            V295Backing bk = v295_make_backing("xform", "xform-", h,
                                                               xformed->data(), xformed->size());
                            if (bk.ok) {
                                // XFORM-PROBE line format UNCHANGED from
                                // v2.57 (same fields, same order); the
                                // helper additionally ran a 1-byte tail
                                // check + final rewind internally.
                                log("fsn: v2.57 XFORM-PROBE rel=[%s] via=[%s] bw=%zu/%zu flush=%d ferror=%d ks_pre=%lld end_pre=%lld seek_pre=%d errno_pre=%d ks_post=%lld end_post=%lld seek_post=%d errno_post=%d ftype=0x%llx rh=%llu head=[%s] rt=%llu tail=[%s]",
                                    rel.c_str(), bk.from_memfd ? "memfd" : "internal",
                                    bk.bw, xformed->size(), bk.flush, bk.ferror_flag,
                                    (long long)bk.ks_pre, (long long)bk.end_pre, bk.seek_pre, bk.errno_pre,
                                    (long long)bk.ks_post, (long long)bk.end_post, bk.seek_post, bk.errno_post,
                                    (long long)bk.ftype, (unsigned long long)bk.rh, v295_hex16(bk.head, bk.rh).c_str(),
                                    (unsigned long long)bk.rt, v295_hex16(bk.tail, bk.rt).c_str());
                                g_files[h] = std::make_shared<File>(bk.f, guest, mode);
                                st<uint64_t>(c.x[0], h);
                                note_open("OpenFile", guest, "ok (update-xform)");
                                c.x[0] = kOk;
                                return;
                            }
                            log("fsn: v2.57 XFORM-FAIL rel=[%s]; serving as-is", rel.c_str());
                        }
                    }
                    e = ue;
                    img = up;
                }
            }
        }
        if (!e || e->dir) {
            // v1.99: pack fallback — the file may live inside a .dat
            // pack (fileinfo index), not as a top-level RomFS entry
            // (e.g. data/epk/*.epk). Served through the proven
            // virtual-file path (tmpfile), mirroring find_virtual
            // above. On any miss, original behaviour (not found)
            // is unchanged; existing successes never reach here.
            std::vector<char> pack_bytes;
            if (pack_bytes_for_open(rel, pack_bytes)) {
                uint64_t h = g_next++;
                V295Backing bk = v295_make_backing("pack", "pack-", h, pack_bytes.data(), pack_bytes.size());
                if (bk.ok) {
                    g_files[h] = std::make_shared<File>(bk.f, guest, mode);
                    st<uint64_t>(c.x[0], h);
                    note_open("OpenFile", guest, "ok (pack)");
                    c.x[0] = kOk;
                    return;
                }
            }
            // v2.04: trio fallback — the file may live in a trio
            // .bin pack (FPD container), not in RomFS nor the
            // fileinfo index. Same tmpfile serve path as the pack
            // fallback above. On any miss, original behaviour
            // (not found) is unchanged.
            std::vector<char> trio_bytes;
            std::string trio_key, trio_file;
            if (v204_trio_bytes_for_open(rel, trio_bytes, trio_key, trio_file)) {
                // v2.95 TRIO-MEMFD (Claude catch-up design; core
                // endorsed by DeepSeek round 23): the trio fallback
                // serves through the shared v2.57-pattern helper —
                // memfd first, internal-storage temp fallback,
                // NEVER external storage again. The old v2.06
                // external-temp path survives ONLY behind
                // kV295TrioUseLegacy (build-time rollback).
                // Failure policy (Claude): not-found ONLY on
                // integrity failure (no backing, short write,
                // fstat mismatch, tail-byte mismatch, rewind
                // failure); a seek/ftell-only anomaly with a
                // correct fstat still serves, with GetFileSize's
                // v2.95 fstat fallback reporting the size.
                // Table size: te.size is enforced at extraction
                // (nr == te.size in v204_trio_bytes_for_open) and
                // equals trio_bytes.size() here, so the helper's
                // `size` param IS the entry table size; served
                // entries are org==0 by the index filter.
                uint64_t h = g_next++;
                if (kV295TrioUseLegacy) {
                    // v2.06: std::tmpfile() fails on this Android runtime
                    // (v2.05 measured 30/30 TMPFILE-FAIL), so serve through
                    // a real file under the app's private dir instead.
                    // Unlinked right after opening: still readable via the
                    // open FILE*, gone from the directory, freed on fclose
                    // — the tmpfile lifecycle, without tmpfile. Rewind after
                    // writing in case the guest reads sequentially rather
                    // than seeking. Trio block only; the pack/virtual
                    // tmpfile paths are untouched (dormant).
                    fs::path tdir = data_root() / "trio-tmp";
                    std::error_code ec;
                    fs::create_directories(tdir, ec);
                    fs::path tpath = tdir / ("trio-" + std::to_string(h) + ".bin");
                    FILE* f = plat::fopen_utf8(utf8(tpath), "w+b");
                    if (f) {
                        std::fwrite(trio_bytes.data(), 1, trio_bytes.size(), f);
                        std::fflush(f);
                        std::rewind(f);
                        fs::remove(tpath, ec);  // best effort; open FILE* stays valid
                        g_files[h] = std::make_shared<File>(f, guest, mode);
                        st<uint64_t>(c.x[0], h);
                        note_open("OpenFile", guest, "ok (trio)");
                        std::string head;
                        for (size_t i = 0; i < 16 && i < trio_bytes.size(); i++) {
                            char b[4];
                            std::snprintf(b, sizeof b, "%02x", (unsigned char)trio_bytes[i]);
                            head += b;
                        }
                        log("fsn: v2.04 TRIO-FALLBACK-SERVE key=[%s] trio=[%s] size=%llu head16=%s",
                            trio_key.c_str(), trio_file.c_str(),
                            (unsigned long long)trio_bytes.size(), head.c_str());
                        if (trace_fs()) log("fs: OpenFile(%s) -> trio, %zu bytes", guest.c_str(), trio_bytes.size());
                        c.x[0] = kOk;
                        return;
                    }
                    log("fsn: v2.06 TRIO-FOPEN-FAIL key=[%s] trio=[%s] size=%zu",
                        trio_key.c_str(), trio_file.c_str(), trio_bytes.size());
                } else {
                    V295Backing bk = v295_make_backing("trio", "trio-", h,
                                                       trio_bytes.data(), trio_bytes.size());
                    if (!bk.ok) {
                        log("fsn: v2.95 TRIO-FAIL key=[%s] trio=[%s] size=%zu reason=[%s] via=[%s] bw=%zu fstat=%lld",
                            trio_key.c_str(), trio_file.c_str(), trio_bytes.size(),
                            bk.fail ? bk.fail : "?",
                            (bk.fail && std::strcmp(bk.fail, "no-backing") == 0) ? "none" : (bk.from_memfd ? "memfd" : "internal"),
                            bk.bw, (long long)bk.ks_post);
                        // fall through to the existing not-found tail below
                    } else {
                        auto fp = std::make_shared<File>(bk.f, guest, mode);
                        fp->v295_trio = true;
                        fp->v295_trio_size = trio_bytes.size();
                        g_files[h] = fp;
                        st<uint64_t>(c.x[0], h);
                        note_open("OpenFile", guest, "ok (trio)");
                        g_v295_trio_live_count++;
                        g_v295_trio_live_bytes += trio_bytes.size();
                        if (trio_bytes.size() > g_v295_trio_max_size)
                            g_v295_trio_max_size = trio_bytes.size();
                        std::string head;
                        for (size_t i = 0; i < 16 && i < trio_bytes.size(); i++) {
                            char b[4];
                            std::snprintf(b, sizeof b, "%02x", (unsigned char)trio_bytes[i]);
                            head += b;
                        }
                        // v2.04 line kept verbatim: run graders grep it.
                        log("fsn: v2.04 TRIO-FALLBACK-SERVE key=[%s] trio=[%s] size=%llu head16=%s",
                            trio_key.c_str(), trio_file.c_str(),
                            (unsigned long long)trio_bytes.size(), head.c_str());
                        log("fsn: v2.95 TRIO-SERVE key=[%s] trio=[%s] size=%llu via=[%s] bw=%zu flush=%d ferror=%d ks_pre=%lld end_pre=%lld seek_pre=%d errno_pre=%d ks_post=%lld end_post=%lld seek_post=%d errno_post=%d ftype=0x%llx rh=%llu head=[%s] rt=%llu tail=[%s] read1=%d seek_anomaly=%d live=%llu live_bytes=%llu max=%llu",
                            trio_key.c_str(), trio_file.c_str(),
                            (unsigned long long)trio_bytes.size(),
                            bk.from_memfd ? "memfd" : "internal",
                            bk.bw, bk.flush, bk.ferror_flag,
                            (long long)bk.ks_pre, (long long)bk.end_pre, bk.seek_pre, bk.errno_pre,
                            (long long)bk.ks_post, (long long)bk.end_post, bk.seek_post, bk.errno_post,
                            (long long)bk.ftype, (unsigned long long)bk.rh, v295_hex16(bk.head, bk.rh).c_str(),
                            (unsigned long long)bk.rt, v295_hex16(bk.tail, bk.rt).c_str(),
                            bk.read1, bk.seek_anomaly ? 1 : 0,
                            (unsigned long long)g_v295_trio_live_count,
                            (unsigned long long)g_v295_trio_live_bytes,
                            (unsigned long long)g_v295_trio_max_size);
                        if (trace_fs()) log("fs: OpenFile(%s) -> trio, %zu bytes", guest.c_str(), trio_bytes.size());
                        c.x[0] = kOk;
                        return;
                    }
                }
            }
            // v3.57 Bug 7: remember this miss — RomFS is static, it will
            // still not exist on the next probe.
            g_romfs_miss_cache.insert(rel);
            note_open("OpenFile", guest, "not in the game file");
            if (trace_fs()) log("fs: OpenFile(%s) not found in the game file", guest.c_str());
            c.x[0] = kPathNotFound;
            return;
        }
        uint64_t h = g_next++;
        g_files[h] = std::make_shared<File>(e, guest, img);
        st<uint64_t>(c.x[0], h);
        note_open("OpenFile", guest, img != game_image() ? "ok (update file)" : "ok (game file)");
        if (trace_fs()) log("fs: OpenFile(%s, %d) -> %llu (game file)", guest.c_str(), mode, (unsigned long long)h);
        c.x[0] = kOk;
        return;
    }
    std::error_code ec;
    if (p.empty() || !fs::is_regular_file(p, ec)) {
        note_open("OpenFile", guest, p.empty() ? "unknown mount" : "not found");
        if (trace_fs()) log("fs: OpenFile(%s) not found", guest.c_str());
        c.x[0] = kPathNotFound;
        return;
    }
    // v3.07 SAVE-FIX (Opus #10): (mode & 6) so append mode (4) on its
    // own also opens "r+b"; mode 2 alone previously missed it.
    FILE* f = plat::fopen_utf8(utf8(p), (mode & 6) ? "r+b" : "rb");
    if (!f) {
        int e = errno;  // saved immediately: note_open/log may clobber it
        note_open("OpenFile", guest, "the host could not open it");
        // v3.07 SAVE-FIX (Opus #10): errno is logged WITHOUT the trace
        // gate (a save open failing here must be visible), and a
        // non-ENOENT failure (EACCES, EROFS, ...) no longer masquerades
        // as kPathNotFound (0x202), which open_l turns into a
        // misleading -0x2b11.
        log("fs: OpenFile(%s) failed to open on the host (errno %d)", guest.c_str(), e);
        c.x[0] = e == ENOENT ? kPathNotFound : kTargetNotFound;
        return;
    }
    uint64_t h = g_next++;
    g_files[h] = std::make_shared<File>(f, guest, mode);
    st<uint64_t>(c.x[0], h);
    note_open("OpenFile", guest, "ok");
    if (trace_fs()) log("fs: OpenFile(%s, %d) -> %llu", guest.c_str(), mode, (unsigned long long)h);
    c.x[0] = kOk;
}

// v0.25 diagnostic wrapper (FSN): the game's open body at main+0x12bf50
// fails for every path including RomFS files, and this wrapper proves
// whether nn::fs::OpenFile is even reached, with what path/mode, and
// what it returns. First 200 calls only; behaviour unchanged.
// v1.93 MEMSAMPLE (local copy of the game.cpp helper: avoids a
// cross-file extern — v1.84 link lesson). Resident MB from statm.
static unsigned long long v193_fs_resident_mb() {
    std::FILE* f = std::fopen("/proc/self/statm", "r");
    if (!f) return 0;
    unsigned long long size = 0, resident = 0;
    if (std::fscanf(f, "%llu %llu", &size, &resident) < 2) resident = 0;
    std::fclose(f);
    long ps = sysconf(_SC_PAGESIZE);
    if (ps <= 0) ps = 4096;
    return resident * (unsigned long long)ps / (1024ull * 1024ull);
}
void OpenFile(CPU& c) {
    const bool fs_profile = fs_profile_on();
    const uint64_t fs_profile_t0 = fs_profile ? plat::monotonic_ns() : 0;
    static int n = 0;
    ++g_v157_openfile_count;  // v1.57 L4 progress gate: every call.
    std::string guest = cstr(c.x[1]);
    int mode = int(c.x[2]);
    OpenFileImpl(c);
    if (fs_profile)
        log("fs profile: OpenFile %.3f ms -> x0=%llx", double(plat::monotonic_ns() - fs_profile_t0) / 1e6,
            (unsigned long long)c.x[0]);
    // v3.05 SAVE-DIAG: every open, unthrottled (the v0.25 line below is
    // capped at 200) — guest path, mode (1 read, 2 write, 4 append),
    // result handle. The guest path is a NAME, never a host path.
    // v3.07 SAVE-FIX (Opus #13): rel= is where the path resolved to,
    // relative to the data root (never the full host path), so the
    // probe shows data/ stripped vs not at a glance.
    // v3.57 Bug 8: cap at first 50 (was 3,239 lines/boot); resolve() +
    // rel_to_root() moved inside so they are not evaluated when not logged.
    static int s_fs_open_logged = 0;
    if (++s_fs_open_logged <= 50 || trace_fs()) {
        fs::path open_resolved = resolve(guest);
        log("fsn: v3.05 FS-OPEN path=[%s] rel=[%s] mode=%d -> x0=%llx", guest.c_str(),
            open_resolved.empty() ? "?" : rel_to_root(open_resolved).c_str(), mode,
            (unsigned long long)c.x[0]);
    }
    if (trace_fs()) {
    // v2.01 TRIO: one-time header dump of the three base .bin packs
    // (obb/pack00d.bin, obb/pack00m.bin, obb/pack01d.bin) from the
    // mounted image. Read-only, 64 bytes each; answers whether the
    // trio are pack containers (Claude msg-66 trio-first order).
    // Placed in the wrapper (not Impl) so it runs on the first HLE
    // open of any kind, outside the g_fs lock Impl holds.
    {
        static bool s_v201_trio_done = false;
        if (!s_v201_trio_done) {
            s_v201_trio_done = true;
            const nxi::GameImage* img = game_image();
            if (!img) {
                log("fsn: v2.01 TRIO: no game image");
            } else {
                const char* trio[3] = {"obb/pack00d.bin", "obb/pack00m.bin", "obb/pack01d.bin"};
                for (const char* t : trio) {
                    const nxi::GameImage::Entry* e = img->find(t);
                    if (!e) {
                        log("fsn: v2.01 TRIO %s: not found in image", t);
                        continue;
                    }
                    if (e->dir) {
                        log("fsn: v2.01 TRIO %s: is a directory", t);
                        continue;
                    }
                    char buf[64] = {0};
                    uint64_t n = img->read(*e, 0, buf, sizeof buf);
                    std::string hex;
                    for (uint64_t i = 0; i < n; i++) {
                        char b[4];
                        std::snprintf(b, sizeof b, "%02x", (unsigned char)buf[i]);
                        hex += b;
                    }
                    log("fsn: v2.01 TRIO %s: size=%llu read=%llu head64hex=%s", t,
                        (unsigned long long)e->size, (unsigned long long)n, hex.c_str());
                }
            }
        }
    }
    // v2.02 TRIO-SCAN: one-time full table scan of the three base .bin
    // packs. Format solved by the static decode (07:07 WIB): 56-byte
    // header, table [56, table_end) XOR runtime keystream (basis 0),
    // 32-byte records, zlib name blob, strcmp keys. Read-only, same
    // one-time wrapper site as v2.01 TRIO (outside the g_fs lock).
    // Answers ONE question: are EPKs in the trio?
    {
        static bool s_v202_scan_done = false;
        if (!s_v202_scan_done) {
            s_v202_scan_done = true;
            const nxi::GameImage* img = game_image();
            if (!img) {
                log("fsn: v2.02 TRIO-SCAN: no game image");
            } else {
                const char* trio[3] = {"obb/pack00d.bin", "obb/pack00m.bin", "obb/pack01d.bin"};
                for (const char* t : trio) {
                    const nxi::GameImage::Entry* e = img->find(t);
                    if (!e) {
                        log("fsn: v2.02 TRIO-SCAN %s: not found in image", t);
                        continue;
                    }
                    if (e->dir) {
                        log("fsn: v2.02 TRIO-SCAN %s: is a directory", t);
                        continue;
                    }
                    unsigned char hdr[64] = {0};
                    uint64_t nh = img->read(*e, 0, hdr, sizeof hdr);
                    if (nh < 56) {
                        log("fsn: v2.02 TRIO-SCAN %s: short header read=%llu", t,
                            (unsigned long long)nh);
                        continue;
                    }
                    auto be32 = [](const unsigned char* p) -> uint32_t {
                        return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) |
                               (uint32_t(p[2]) << 8) | uint32_t(p[3]);
                    };
                    auto be64 = [&](const unsigned char* p) -> uint64_t {
                        return (uint64_t(be32(p)) << 32) | be32(p + 4);
                    };
                    bool magic_ok = (hdr[0] == 'F' && hdr[1] == 'P' && hdr[2] == 'D' && hdr[3] == 0);
                    uint32_t ver = be32(hdr + 4);
                    uint64_t count = be64(hdr + 8);
                    uint64_t table_end = be64(hdr + 16);
                    bool tail_match = (std::memcmp(hdr + 48, kV202TrioKeystream, 8) == 0);
                    log("fsn: v2.02 TRIO-SCAN %s: size=%llu magic=%d ver=%u count=%llu table_end=%llu tail_match=%d",
                        t, (unsigned long long)e->size, magic_ok ? 1 : 0, ver,
                        (unsigned long long)count, (unsigned long long)table_end, tail_match ? 1 : 0);
                    if (!magic_ok || ver != 2 || count > 1000000 || table_end < 56 + count * 32 ||
                        table_end > e->size) {
                        log("fsn: v2.02 TRIO-SCAN %s: header insane, skip", t);
                        continue;
                    }
                    uint64_t tlen = table_end - 56;
                    std::vector<unsigned char> tab((size_t)tlen);
                    uint64_t nr = img->read(*e, 56, tab.data(), tlen);
                    if (nr != tlen) {
                        log("fsn: v2.02 TRIO-SCAN %s: short table read=%llu want=%llu", t,
                            (unsigned long long)nr, (unsigned long long)tlen);
                        continue;
                    }
                    for (uint64_t p = 0; p < tlen; p++)
                        tab[p] ^= kV202TrioKeystream[p & 0xFFFF];
                    auto rbe64 = [&](uint64_t o) -> uint64_t {
                        uint64_t v = 0;
                        for (int i = 0; i < 8; i++) v = (v << 8) | tab[(size_t)o + i];
                        return v;
                    };
                    uint64_t blob_off = count * 32;
                    std::vector<unsigned char> names;
                    bool inflated = false;
                    if (blob_off < tlen) {
                        uLongf cap = (uLongf)(tlen * 8 + 65536);
                        names.resize((size_t)cap);
                        int zr = uncompress(names.data(), &cap, tab.data() + blob_off,
                                            (uLong)(tlen - blob_off));
                        if (zr == Z_OK) {
                            names.resize((size_t)cap);
                            inflated = true;
                        } else {
                            std::string head;
                            for (uint64_t i = 0; i < 64 && blob_off + i < tlen; i++) {
                                char b[4];
                                std::snprintf(b, sizeof b, "%02x", tab[(size_t)blob_off + i]);
                                head += b;
                            }
                            log("fsn: v2.02 TRIO-DECODE-FAIL %s: uncompress zr=%d blob=%llu head64hex=%s",
                                t, zr, (unsigned long long)(tlen - blob_off), head.c_str());
                        }
                    } else {
                        log("fsn: v2.02 TRIO-DECODE-FAIL %s: empty blob", t);
                    }
                    if (!inflated) continue;
                    uint64_t epk_hits = 0, nonzero_hi = 0;
                    bool sorted = true, printable = true;
                    std::string prev, first, last;
                    for (uint64_t i = 0; i < count; i++) {
                        uint64_t w0 = rbe64(i * 32);
                        int32_t noff = (int32_t)(w0 & 0xFFFFFFFFu);
                        uint32_t hi = (uint32_t)(w0 >> 32);
                        if (hi) nonzero_hi++;
                        if (noff < 0 || (uint64_t)noff >= names.size()) {
                            printable = false;
                            continue;
                        }
                        const unsigned char* s0 = names.data() + noff;
                        size_t maxlen = names.size() - (size_t)noff;
                        size_t slen = 0;
                        bool nul = false;
                        for (size_t k = 0; k < maxlen; k++) {
                            if (s0[k] == 0) { nul = true; break; }
                            slen++;
                        }
                        if (!nul) { printable = false; continue; }
                        std::string s((const char*)s0, slen);
                        for (char ch : s) {
                            if ((unsigned char)ch < 0x20 || (unsigned char)ch > 0x7E) printable = false;
                        }
                        if (i == 0) first = s;
                        last = s;
                        if (i > 0 && prev > s) sorted = false;
                        prev = s;
                        if (s.find(".epk") != std::string::npos) {
                            epk_hits++;
                            uint64_t doff = rbe64(i * 32 + 8);
                            uint64_t sz = rbe64(i * 32 + 16);
                            uint64_t org = rbe64(i * 32 + 24);
                            log("fsn: v2.02 EPK-HIT %s: idx=%llu name=[%s] data_off=%llu size=%llu org=%llu word0_hi=%u abs=[%llu, +%llu)",
                                t, (unsigned long long)i, s.c_str(),
                                (unsigned long long)doff, (unsigned long long)sz,
                                (unsigned long long)org, hi,
                                (unsigned long long)(table_end + doff),
                                (unsigned long long)sz);
                        }
                    }
                    log("fsn: v2.02 TRIO-NAMES %s: total=%llu sorted=%d printable=%d epk_hits=%llu first=[%s] last=[%s]",
                        t, (unsigned long long)count, sorted ? 1 : 0, printable ? 1 : 0,
                        (unsigned long long)epk_hits, first.c_str(), last.c_str());
                    log("fsn: v2.02 TRIO-WORD0 %s: nonzero_hi=%llu", t,
                        (unsigned long long)nonzero_hi);
                }
            }
        }
    }
    }  // trace_fs: v2.01/v2.02 are diagnostic-only header/table scans
    // v1.93: UNCAPPED memory sample per OpenFile attempt (the v0.25
    // log above is capped at 200; the loader phase may exceed it).
    // Pairs with MEMSAMPLE-FRAME: steps aligned with opens = loader
    // leak; steps per frame without opens = frame leak.
    // v1.94: + tid (v1.93 log could not attribute opens to a thread).
    static int s_memsample_count = 0;
    if (++s_memsample_count <= 50 || trace_fs()) {
        log("fsn: v1.94 MEMSAMPLE-OPEN tid=%d path=[%s] resident=%llu MB",
            (int)gettid(), guest.c_str(), v193_fs_resident_mb());
    }
    if (n < 200)
        log("fs: v0.25 OpenFile #%d path=[%s] mode=%d -> x0=%llx", ++n, guest.c_str(), mode,
            (unsigned long long)c.x[0]);
}

std::shared_ptr<File> open_file(uint64_t h) {
    std::lock_guard lk(g_fs);
    auto it = g_files.find(h);
    return it == g_files.end() ? nullptr : it->second;
}

void CloseFile(CPU& c) {
    std::lock_guard lk(g_fs);
    // v2.95: trio live-backing accounting (pairs with the serve-side
    // increment). File's destructor fcloses the FILE*, so the
    // backing dies here; the counter answers whether handles leak
    // across cycles (fobj8 226->360->493) or are closed.
    auto it = g_files.find(c.x[0]);
    // v3.05 SAVE-DIAG: every close, unthrottled (name only).
    log("fsn: v3.05 FS-CLOSE handle=%llu name=[%s] %s", (unsigned long long)c.x[0],
        it != g_files.end() ? base_name(it->second->path).c_str() : "?",
        it != g_files.end() ? "ok" : "bad-handle");
    if (it != g_files.end() && it->second->v295_trio) {
        g_v295_trio_live_count--;
        g_v295_trio_live_bytes -= it->second->v295_trio_size;
        log("fsn: v2.95 TRIO-CLOSE handle=%llu size=%llu live=%llu live_bytes=%llu",
            (unsigned long long)c.x[0], (unsigned long long)it->second->v295_trio_size,
            (unsigned long long)g_v295_trio_live_count, (unsigned long long)g_v295_trio_live_bytes);
    }
    g_files.erase(c.x[0]);
}

void GetFileSize(CPU& c) {  // (s64* out, FileHandle)
    auto file = open_file(c.x[1]);
    if (!file) {
        c.x[0] = kTargetNotFound;
        return;
    }
    if (file->entry) {
        st<int64_t>(c.x[0], int64_t(file->entry->size));
        // v2.55: log size queries for patch00m (both paths) — the
        // v2.54 run showed the ctor never allocates a buffer, so
        // the size it sees is the prime suspect. First 20 per path.
        if (file->path.find("patch00m") != std::string::npos) {
            static uint64_t s_v255_getsize_e_n = 0;
            if (++s_v255_getsize_e_n <= 20)
                log("fsn: v2.55 GETSIZE #%llu path=[%s] size=%lld (entry)",
                    (unsigned long long)s_v255_getsize_e_n, file->path.c_str(),
                    (long long)ld<int64_t>(c.x[0]));
        }
        c.x[0] = kOk;
        return;
    }
    std::lock_guard lk(g_fs);  // the FILE position is shared with writers
    FILE* f = file->f;
    int64_t cur = plat::ftell64(f);
    // v2.56 probe (M1/M2/M3), patch00m only, first 20: the
    // v2.55 run showed GetFileSize returning 0 for the temp
    // file. Capture the full picture at entry: kernel size
    // before/after, position before, SEEK_END return + errno,
    // position after, seek-back return + errno. The existing
    // behaviour (return ftell-after-END, restore position)
    // is unchanged.
    bool probe56 = file->path.find("patch00m") != std::string::npos;
    struct stat st_b{}, st_a{};
    int64_t ks_b = -1, ks_a = -1;
    if (probe56 && ::fstat(::fileno(f), &st_b) == 0) ks_b = (int64_t)st_b.st_size;
    errno = 0;
    int sr = plat::fseek64(f, 0, SEEK_END);
    int es = errno;
    int64_t pos_end = plat::ftell64(f);
    int et = errno;
    // v2.95 fstat fallback (Claude catch-up; inert on the main
    // path): when SEEK_END fails, the ftell above is just the
    // current position (0 after a rewind), not a size. Use the
    // kernel size instead when available; when fstat also fails,
    // keep the old behaviour (pos_end, success) and warn. This
    // is NOT an error return: guest behaviour for GetFileSize
    // errors is unmapped, so the return stays kOk (hardening
    // deferred). A successful seek keeps ftell even if errno
    // is set (logged as an anomaly).
    int64_t fstat_size = -1;
    if (sr != 0) {
        struct stat stf{};
        if (::fstat(::fileno(f), &stf) == 0) fstat_size = (int64_t)stf.st_size;
        st<int64_t>(c.x[0], fstat_size >= 0 ? fstat_size : pos_end);
        log("fsn: v2.95 GETSIZE-FSTAT-FALLBACK path=[%s] seek_ret=%d seek_errno=%d ftell=%lld fstat=%lld",
            file->path.c_str(), sr, es, (long long)pos_end, (long long)fstat_size);
    } else {
        st<int64_t>(c.x[0], pos_end);
        if (es != 0)
            log("fsn: v2.95 GETSIZE-SEEK-ERRNO path=[%s] seek_ret=0 seek_errno=%d ftell=%lld",
                file->path.c_str(), es, (long long)pos_end);
    }
    if (probe56 && ::fstat(::fileno(f), &st_a) == 0) ks_a = (int64_t)st_a.st_size;
    if (g_trace) log("fs: size %s = %lld", file->path.c_str(), (long long)ld<int64_t>(c.x[0]));
    int br = plat::fseek64(f, cur, SEEK_SET);
    int eb = errno;
    if (probe56) {
        static uint64_t s_v256_getsize_n = 0;
        if (++s_v256_getsize_n <= 20)
            log("fsn: v2.56 GETSIZE-PROBE #%llu path=[%s] ks_before=%lld pos_before=%lld seek_ret=%d seek_errno=%d pos_end=%lld tell_errno=%d back_ret=%d back_errno=%d ks_after=%lld",
                (unsigned long long)s_v256_getsize_n, file->path.c_str(),
                (long long)ks_b, (long long)cur, sr, es, (long long)pos_end, et, br, eb, (long long)ks_a);
    }
    if (file->path.find("patch00m") != std::string::npos) {
        static uint64_t s_v255_getsize_f_n = 0;
        if (++s_v255_getsize_f_n <= 20)
            log("fsn: v2.55 GETSIZE #%llu path=[%s] size=%lld (file)",
                (unsigned long long)s_v255_getsize_f_n, file->path.c_str(),
                (long long)ld<int64_t>(c.x[0]));
    }
    // (position already restored by the v2.56 seek-back above)
    c.x[0] = kOk;
}

uint64_t read_at(const File& file, int64_t off, uint64_t buf, uint64_t size) {
    uint64_t t0 = plat::monotonic_ns();
    uint64_t n = file.entry ? (file.img ? file.img : game_image())->read(*file.entry, uint64_t(off), reinterpret_cast<void*>(buf), size)
                            : plat::read_at(file.f, off, reinterpret_cast<void*>(buf), size);
    // v3.67-diag HEARTBEAT: remember the last fs read (path tail only,
    // last 120 chars; bounded, no alloc, no lock, no logging).
    {
        const std::string& p = file.path;
        const size_t keep = p.size() < 120 ? p.size() : 120;
        std::memcpy(g_hb_last_fs, p.data() + (p.size() - keep), keep);
        g_hb_last_fs[keep] = '\0';
    }
    // v2.51 probe: in the v2.50 run, after PackFile C1 #4 for
    // patch00m.bin never returned, the game re-read the whole
    // patch00m.bin (40,403,556 B at 0) hundreds of times to end of
    // log. Log what each such read actually returns: got==size
    // means the bytes arrive and the loop is the guest's own;
    // got==0 means the update-section read fails and the guest
    // retries forever. First 40 + every 500th, to bound the log.
    // (The slow-read line below logs the REQUESTED size, not got,
    // so it cannot answer this on its own.)
    // v2.55: the v2.54 run showed the ctor's reads go through the
    // transform's TEMP file (entry == null), which this probe
    // missed entirely — drop the entry condition so temp-file
    // reads of patch00m are logged too.
    if (file.path.find("patch00m") != std::string::npos) {
        static uint64_t s_v251_patch_reads = 0;
        uint64_t k = ++s_v251_patch_reads;
        if (k <= 40 || k % 500 == 0)
            log("fsn: v2.51 PATCHREAD #%llu off=%lld size=%llu got=%llu",
                (unsigned long long)k, (long long)off, (unsigned long long)size, (unsigned long long)n);
    }
    uint64_t ms = (plat::monotonic_ns() - t0) / 1'000'000;
    if (g_trace) log("fs: read %s at %lld size %llu -> %llu", file.path.c_str(), (long long)off, (unsigned long long)size,
                     (unsigned long long)n);
    if (trace_fs() && file.path.find(".bwav") != std::string::npos) {  // streamed audio: is it being consumed?
        static std::mutex m;
        static std::map<std::string, uint64_t> reads;
        std::lock_guard lk(m);
        uint64_t k = ++reads[file.path];
        if (k <= 3 || k % 50 == 0) log("fs: stream read #%llu %s at %lld", (unsigned long long)k, file.path.c_str(), (long long)off);
    }
    if (ms >= 30)
        log("fs: slow read %s: %llu bytes at %lld took %llu ms", file.path.c_str(), (unsigned long long)size,
            (long long)off, (unsigned long long)ms);
    // v3.43 FS-SEC (passive): per-second I/O totals (calls/bytes/wall ms spent inside read_at).
    // Decision rule: io_ms < 30 ms/s in a steady scene proves I/O is not the bottleneck.
    if (fs_profile_on()) {
        static std::atomic<uint64_t> g_fs_calls{0}, g_fs_bytes{0}, g_fs_ns{0}, g_fs_window_t0{0};
        const uint64_t now = plat::monotonic_ns();
        const uint64_t dt_ns = now - t0;
        g_fs_calls.fetch_add(1, std::memory_order_relaxed);
        g_fs_bytes.fetch_add(n, std::memory_order_relaxed);
        g_fs_ns.fetch_add(dt_ns, std::memory_order_relaxed);
        uint64_t win0 = g_fs_window_t0.load(std::memory_order_relaxed);
        if (win0 == 0 || now - win0 >= 1'000'000'000ull) {
            if (g_fs_window_t0.compare_exchange_strong(win0, now)) {
                log("FS-SEC calls=%llu bytes=%llu io_ms=%.2f",
                    (unsigned long long)g_fs_calls.exchange(0),
                    (unsigned long long)g_fs_bytes.exchange(0),
                    double(g_fs_ns.exchange(0)) / 1e6);
            }
        }
    }
    return n;
}

void ReadFileOut(CPU& c) {  // (size_t* out, FileHandle, s64 off, void* buf, size_t size)
    auto file = open_file(c.x[1]);
    if (!file) {
        c.x[0] = kTargetNotFound;
        return;
    }
    st<uint64_t>(c.x[0], read_at(*file, int64_t(c.x[2]), c.x[3], c.x[4]));
    c.x[0] = kOk;
}

void ReadFile(CPU& c) {  // (FileHandle, s64 off, void* buf, size_t size)
    auto file = open_file(c.x[0]);
    if (!file) {
        c.x[0] = kTargetNotFound;
        return;
    }
    read_at(*file, int64_t(c.x[1]), c.x[2], c.x[3]);
    c.x[0] = kOk;
}

void WriteFile(CPU& c) {  // (FileHandle, s64 off, const void* buf, size_t size, const WriteOption&)
    auto file = open_file(c.x[0]);
    if (!file || !file->f) {  // the game image is read only
        // v3.05 SAVE-DIAG: the no-file path is logged too — a write that
        // never reaches fwrite is invisible otherwise.
        // v3.11 probe P4: caller LR (c.x[30] at HLE entry = the guest
        // return address into the caller, e.g. inside writeAll
        // 0x4000124df0) added to all three FS-WRITE lines below. No hook
        // is installed at writeAll; behaviour is unchanged.
        log("fsn: v3.05 FS-WRITE handle=%llu name=[%s] off=%lld size=%llu lr=%llx -> no-file (%s)",
            (unsigned long long)c.x[0], file ? base_name(file->path).c_str() : "?",
            (long long)c.x[1], (unsigned long long)c.x[3], (unsigned long long)c.x[30],
            file ? "read-only" : "bad-handle");
        c.x[0] = kTargetNotFound;
        return;
    }
    std::lock_guard lk(g_fs);
    // v3.07 SAVE-FIX (Opus #9): a handle opened without write/append
    // mode was opened "rb", where fwrite silently writes nothing while
    // the old code still returned kOk — the game believed a failed
    // save worked. Fail loudly instead (kTargetNotFound, the same code
    // the no-file/read-only path above already returns).
    uint32_t res = kOk;
    size_t nw = 0;
    int sr = 0, se = 0, we = 0, fe = 0, fl = 0, fle = 0;
    if (!(file->mode & 6)) {
        res = kTargetNotFound;
        log("fsn: v3.05 FS-WRITE handle=%llu name=[%s] off=%lld size=%llu wrote=%zu seek_ret=%d seek_errno=%d write_errno=%d ferror=%d flush=%d flush_errno=%d lr=%llx -> x0=%llx (read-only handle, mode=%d)",
            (unsigned long long)c.x[0], base_name(file->path).c_str(), (long long)c.x[1],
            (unsigned long long)c.x[3], nw, sr, se, we, fe, fl, fle,
            (unsigned long long)c.x[30], (unsigned long long)res, file->mode);
        c.x[0] = res;
        return;
    }
    errno = 0;
    sr = plat::fseek64(file->f, int64_t(c.x[1]), SEEK_SET);
    se = errno;  // saved immediately, before any other call
    std::clearerr(file->f);
    errno = 0;
    nw = fwrite(reinterpret_cast<const void*>(c.x[2]), 1, c.x[3], file->f);
    we = errno;
    fe = std::ferror(file->f);
    fl = fflush(file->f);  // positional reads bypass the FILE buffer (saves only: rare and small)
    fle = errno;
    // A failed seek, a short write or a failed flush is a failed
    // write: return an fs error, not kOk. kPathNotFound follows the
    // SetFileSize precedent for a failed mutating op in this file.
    if (sr != 0) res = kPathNotFound;
    else if (nw != c.x[3]) res = kPathNotFound;
    else if (fl != 0) res = kPathNotFound;
    // v3.05 SAVE-DIAG: every write, unthrottled — name only, never the
    // full host path. fwrite's return vs the requested size, ferror and
    // errno decide whether the bytes actually reached the file.
    // v3.07 SAVE-FIX (Opus #9): the line now prints the REAL result,
    // not a hard-coded x0=0.
    log("fsn: v3.05 FS-WRITE handle=%llu name=[%s] off=%lld size=%llu wrote=%zu seek_ret=%d seek_errno=%d write_errno=%d ferror=%d flush=%d flush_errno=%d lr=%llx -> x0=%llx",
        (unsigned long long)c.x[0], base_name(file->path).c_str(), (long long)c.x[1],
        (unsigned long long)c.x[3], nw, sr, se, we, fe, fl, fle,
        (unsigned long long)c.x[30], (unsigned long long)res);
    c.x[0] = res;
}

void FlushFile(CPU& c) {
    auto file = open_file(c.x[0]);
    // v3.05 SAVE-DIAG: every flush, unthrottled (name only).
    log("fsn: v3.05 FS-FLUSH handle=%llu name=[%s] %s", (unsigned long long)c.x[0],
        file ? base_name(file->path).c_str() : "?",
        file && file->f ? "ok" : (file ? "read-only" : "bad-handle"));
    if (file && file->f) {
        std::lock_guard lk(g_fs);
        fflush(file->f);
    }
    c.x[0] = kOk;
}

// ---- directories ----------------------------------------------------------------------------------------------

void OpenDirectory(CPU& c) {  // (DirectoryHandle* out, path, int mode: 1 dirs, 2 files)
    std::lock_guard lk(g_fs);
    fs::path p = resolve(cstr(c.x[1]));
    int mode = int(c.x[2]);
    if (std::string rel; image_rel(cstr(c.x[1]), rel)) {
        const nxi::GameImage::Entry* e = game_image()->find(rel);
        bool in_game = e && e->dir, in_mod = mod_has_dir(rel);
        const nxi::GameImage* up = update_image();
        const nxi::GameImage::Entry* ue = up ? up->find(rel) : nullptr;
        bool in_upd = ue && ue->dir;
        note_open("OpenDirectory", cstr(c.x[1]), in_game || in_mod || in_upd ? "ok (game file)" : "not in the game file");
        if (!in_game && !in_mod && !in_upd) {
            c.x[0] = kPathNotFound;
            return;
        }
        Dir d;
        d.from_image = true;
        // The game's folder merged with the same folder of each mod (a mod's file wins; new names are added).
        std::vector<std::pair<std::string, nxi::GameImage::Entry>> all;
        std::unordered_map<std::string, size_t> at;
        if (in_game) all = game_image()->list(rel);
        for (size_t i = 0; i < all.size(); i++) at[all[i].first] = i;
        // v2.49: update entries join, base-first (never override base names).
        if (in_upd) {
            for (auto& kid : up->list(rel)) {
                if (!at.count(kid.first)) {
                    at[kid.first] = all.size();
                    all.emplace_back(kid.first, kid.second);
                }
            }
        }
        std::error_code ec;
        for (auto& root : g_mod_roots) {
            fs::path dir = rel.empty() ? root : root / fs::u8path(rel);
            if (!safe_rel(rel) || !fs::is_directory(dir, ec)) continue;
            for (auto& me : fs::directory_iterator(dir, ec)) {
                auto u8 = me.path().filename().u8string();
                std::string name(u8.begin(), u8.end());
                nxi::GameImage::Entry en;
                en.dir = me.is_directory(ec);
                en.size = en.dir ? 0 : uint64_t(me.file_size(ec));
                if (auto f = at.find(name); f != at.end()) {
                    if (!(all[f->second].second.dir && en.dir)) all[f->second].second = en;  // dir + dir: keep
                } else {
                    at[name] = all.size();
                    all.emplace_back(name, en);
                }
            }
        }
        for (auto& kid : all)
            if ((kid.second.dir && (mode & 1)) || (!kid.second.dir && (mode & 2))) d.image.push_back(kid);
        uint64_t h = g_next++;
        g_dirs[h] = std::move(d);
        st<uint64_t>(c.x[0], h);
        c.x[0] = kOk;
        return;
    }
    std::error_code ec;
    bool found = !p.empty() && fs::is_directory(p, ec);
    note_open("OpenDirectory", cstr(c.x[1]), found ? "ok" : "not found");
    if (trace_fs()) log("fs: OpenDirectory(%s, %d)%s", cstr(c.x[1]).c_str(), mode, found ? "" : " not found");
    if (!found) {
        c.x[0] = kPathNotFound;
        return;
    }
    Dir d;
    for (auto& e : fs::directory_iterator(p, ec)) {
        bool dir = e.is_directory(ec);
        if ((dir && (mode & 1)) || (!dir && (mode & 2))) d.entries.push_back(e);
    }
    uint64_t h = g_next++;
    g_dirs[h] = std::move(d);
    st<uint64_t>(c.x[0], h);
    c.x[0] = kOk;
}

void ReadDirectory(CPU& c) {  // (s64* out_count, DirectoryEntry* entries, DirectoryHandle, s64 max)
    std::lock_guard lk(g_fs);
    auto it = g_dirs.find(c.x[2]);
    if (it == g_dirs.end()) {
        c.x[0] = kTargetNotFound;
        return;
    }
    Dir& d = it->second;
    int64_t n = 0, max = int64_t(c.x[3]);
    for (; d.from_image && n < max && d.pos < d.image.size(); n++, d.pos++) {
        const auto& [name, e] = d.image[d.pos];
        uint64_t out = c.x[1] + uint64_t(n) * 0x310;
        std::memset(reinterpret_cast<void*>(out), 0, 0x310);
        std::memcpy(reinterpret_cast<void*>(out), name.c_str(), std::min<size_t>(name.size(), 0x300));
        st<int8_t>(out + 0x304, e.dir ? 0 : 1);
        st<int64_t>(out + 0x308, e.dir ? 0 : int64_t(e.size));
    }
    for (; !d.from_image && n < max && d.pos < d.entries.size(); n++, d.pos++) {
        const auto& e = d.entries[d.pos];
        uint64_t out = c.x[1] + uint64_t(n) * 0x310;
        std::memset(reinterpret_cast<void*>(out), 0, 0x310);
        auto u8 = e.path().filename().u8string();
        std::string name(u8.begin(), u8.end());
        std::memcpy(reinterpret_cast<void*>(out), name.c_str(), std::min<size_t>(name.size(), 0x300));
        std::error_code ec_dir;
        bool dir = e.is_directory(ec_dir);
        if (ec_dir) dir = false;
        st<int8_t>(out + 0x304, dir ? 0 : 1);
        std::error_code ec_sz;
        auto sz = e.file_size(ec_sz);
        st<int64_t>(out + 0x308, (dir || ec_sz) ? 0 : int64_t(sz));
    }
    st<int64_t>(c.x[0], n);
    c.x[0] = kOk;
}

void GetDirectoryEntryCount(CPU& c) {  // (s64* out, DirectoryHandle)
    std::lock_guard lk(g_fs);
    auto it = g_dirs.find(c.x[1]);
    st<int64_t>(c.x[0], it == g_dirs.end() ? 0 : int64_t(it->second.count()));
    c.x[0] = kOk;
}

void CloseDirectory(CPU& c) {
    std::lock_guard lk(g_fs);
    g_dirs.erase(c.x[0]);
}

// ---- cache storage --------------------------------------------------------------------------------------------

void OpenCacheStorageList(CPU& c) {
    st<uint64_t>(c.x[0], 1);
    c.x[0] = kOk;
}
void ReadCacheStorageList(CPU& c) {  // (int* out, CacheStorageInfo*, handle, int)
    st<int32_t>(c.x[0], 0);
    c.x[0] = kOk;
}
void CloseCacheStorageList(CPU& c) {}
void CreateCacheStorage(CPU& c) { c.x[0] = kOk; }
void DeleteCacheStorage(CPU& c) { c.x[0] = kOk; }
void MountCacheStorage(CPU& c) {  // (name, int index)
    std::lock_guard lk(g_fs);
    mount(cstr(c.x[0]), data_root() / "user" / ("cache" + std::to_string(int(c.x[1]))));
    c.x[0] = kOk;
}

// ---- SDK 16 additions (Super Mario Bros. Wonder) ---------------------------------------------------------------
// MountRom(name) without a cache buffer, and ReadFile(size_t* out, FileHandle, s64, void*, size_t, const ReadOption&)
// are the older calls with one argument less / more: the same functions serve them.

void IsSaveDataExisting(CPU& c) { c.x[0] = 1; }  // (const account::Uid&) -> bool: EnsureSaveData made it

void SetFileSize(CPU& c) {  // (FileHandle, s64 size)
    auto file = open_file(c.x[0]);
    if (!file) {
        // v3.05 SAVE-DIAG: every set-size, unthrottled.
        log("fsn: v3.05 FS-SETSIZE handle=%llu size=%lld -> bad-handle",
            (unsigned long long)c.x[0], (long long)c.x[1]);
        c.x[0] = kTargetNotFound;
        return;
    }
    std::lock_guard lk(g_fs);
    if (!file->f) {  // the game image is read only
        log("fsn: v3.05 FS-SETSIZE handle=%llu name=[%s] size=%lld -> read-only",
            (unsigned long long)c.x[0], base_name(file->path).c_str(), (long long)c.x[1]);
        c.x[0] = kTargetNotFound;
        return;
    }
    std::fflush(file->f);
#if defined(_WIN32)
    bool ok = _chsize_s(_fileno(file->f), int64_t(c.x[1])) == 0;
#else
    bool ok = ftruncate(fileno(file->f), off_t(c.x[1])) == 0;
#endif
    log("fsn: v3.05 FS-SETSIZE handle=%llu name=[%s] size=%lld -> %s",
        (unsigned long long)c.x[0], base_name(file->path).c_str(), (long long)c.x[1],
        ok ? "ok" : "truncate-failed");
    c.x[0] = ok ? kOk : kPathNotFound;
}

// v3.07 SAVE-FIX (Opus #6/#7): the v3.05 RenameFile stub below used to
// return kOk while doing NOTHING (the atomic-save failure mode in
// miniature: the game writes save.tmp, RenameFile "succeeds", but the
// target never appears). It is now a real rename, and the sibling
// imports that also fell through to the real nnSdk — RenameDirectory,
// DeleteDirectory, GetFreeSpaceSize (confirmed in the main binary's
// import list, fsn-main-flat.bin) — have real HLEs too. CommitSaveData
// stays a stub on purpose (Opus #8): the game never imports it; it
// uses nn::fs::Commit, which now logs FS-COMMIT.
void RenameFile(CPU& c) {  // (const char* old_path, const char* new_path)
    std::lock_guard lk(g_fs);
    std::string old_guest = cstr(c.x[0]), new_guest = cstr(c.x[1]);
    fs::path old_p = resolve(old_guest), new_p = resolve(new_guest);
    std::error_code ec;
    uint32_t res;
    if (old_p.empty() || new_p.empty() || !fs::exists(old_p, ec)) {
        res = kPathNotFound;
    } else if (fs::exists(new_p, ec)) {
        res = kPathAlreadyExists;  // real nn::fs behaviour; rename_l's bool argument handles overwrite on the game side
    } else {
        fs::rename(old_p, new_p, ec);
        res = ec ? kPathNotFound : kOk;
    }
    // v3.07 SAVE-FIX (Opus #13): FS-RENAME now logs the resolved paths
    // relative to the data root, so data/ vs no-data/ is visible.
    log("fsn: v3.05 FS-RENAME old=[%s] old_rel=[%s] new=[%s] new_rel=[%s] -> x0=%llx",
        old_guest.c_str(), old_p.empty() ? "?" : rel_to_root(old_p).c_str(),
        new_guest.c_str(), new_p.empty() ? "?" : rel_to_root(new_p).c_str(),
        (unsigned long long)res);
    c.x[0] = res;
}
void RenameDirectory(CPU& c) {  // (const char* old_path, const char* new_path) — called by rename_l
    std::lock_guard lk(g_fs);
    std::string old_guest = cstr(c.x[0]), new_guest = cstr(c.x[1]);
    fs::path old_p = resolve(old_guest), new_p = resolve(new_guest);
    std::error_code ec;
    uint32_t res;
    if (old_p.empty() || new_p.empty() || !fs::is_directory(old_p, ec)) {
        res = kPathNotFound;
    } else if (fs::exists(new_p, ec)) {
        res = kPathAlreadyExists;
    } else {
        fs::rename(old_p, new_p, ec);
        res = ec ? kPathNotFound : kOk;
    }
    log("fsn: v3.07 FS-RENAMEDIR old=[%s] old_rel=[%s] new=[%s] new_rel=[%s] -> x0=%llx",
        old_guest.c_str(), old_p.empty() ? "?" : rel_to_root(old_p).c_str(),
        new_guest.c_str(), new_p.empty() ? "?" : rel_to_root(new_p).c_str(),
        (unsigned long long)res);
    c.x[0] = res;
}
void DeleteDirectory(CPU& c) {  // (const char* path) — called by rmdir_l
    std::lock_guard lk(g_fs);
    std::string guest = cstr(c.x[0]);
    fs::path p = resolve(guest);
    std::error_code ec;
    // fs::remove on a directory removes it only when it is empty.
    uint32_t res = (!p.empty() && fs::is_directory(p, ec) && fs::remove(p, ec)) ? kOk : kPathNotFound;
    log("fsn: v3.07 FS-DELETEDIR path=[%s] rel=[%s] -> x0=%llx", guest.c_str(),
        p.empty() ? "?" : rel_to_root(p).c_str(), (unsigned long long)res);
    c.x[0] = res;
}
void GetFreeSpaceSize(CPU& c) {  // (s64* out, const char* path) — called by smashAppGetStorageFreeSize
    std::string guest = cstr(c.x[1]);
    // The game only needs "enough room to save": report 1 GiB free
    // regardless of the real disk, and return kOk.
    st<int64_t>(c.x[0], 1ll << 30);
    log("fsn: v3.07 FS-FREESPACE path=[%s] -> 1073741824", guest.c_str());
    c.x[0] = kOk;
}
void CommitSaveData(CPU& c) {  // () or (const account::Uid&) — both registered, same stub
    log("fsn: v3.05 FS-COMMITSAVE -> x0=0 (stub: nothing committed)");
    c.x[0] = kOk;
}

void DeleteDirectoryRecursively(CPU& c) {
    std::lock_guard lk(g_fs);
    fs::path p = resolve(cstr(c.x[0]));
    std::error_code ec;
    if (p.empty() || !fs::is_directory(p, ec)) {
        c.x[0] = kPathNotFound;
        return;
    }
    fs::remove_all(p, ec);
    c.x[0] = ec ? kPathNotFound : kOk;
}

}  // namespace

// v3.07 SAVE-FIX (Opus #14): per-game data/ strip flag (nx scope so
// game.cpp can link to it; the flag itself lives in the anonymous
// namespace above). Default false — P5R never calls this.
void set_fs_save_data_strip(bool on) { g_strip_data_prefix = on; }

// v3.23: trio fallback accessor for hle_movie.cpp ext_read_romfs (nx scope
// so hle_movie.cpp can link to it; v204_trio_bytes_for_open lives in the
// anonymous namespace above but is visible here in this TU, same pattern
// as pack_bytes_for_open in game.cpp). Converts the char buffer to bytes;
// candidate mapping happens inside v204_trio_bytes_for_open — caller
// passes rel only. v204_trio_bytes_for_open itself is UNTOUCHED.
bool trio_bytes_for_open(const std::string& rel, std::vector<uint8_t>& out,
                         std::string& hit_key, std::string& hit_trio) {
    std::vector<char> tmp;
    if (!v204_trio_bytes_for_open(rel, tmp, hit_key, hit_trio)) return false;
    out.assign(tmp.begin(), tmp.end());
    return true;
}

// v3.10 Bug B: does handle h refer to a currently-open file? (nx scope so
// game.cpp can link to it; open_file lives in the anonymous namespace above
// but is visible here in this TU, same as resolve() in fs_resolve_guest_path.)
bool fs_is_open_handle(uint64_t h) { return open_file(h) != nullptr; }

// v3.07 SAVE-FIX (Opus #11): the readAll stub's mapping — resolve a
// guest path with exactly the same logic resolve() uses.
bool fs_resolve_guest_path(const std::string& guest, std::string& out) {
    std::lock_guard lk(g_fs);
    fs::path p = resolve(guest);
    if (p.empty()) return false;
    out = utf8(p);
    return true;
}

// v3.05 SAVE-DIAG census: the save folder's contents (names, sizes,
// mtimes), logged at boot and after each save-menu action. Names only —
// the host path is never printed. Answers the write-vs-read question
// without a build: if a save action adds or changes a file here, writes
// reach the disk and the problem is the load side; if nothing changes,
// the write path itself is broken. Declared in game.cpp like
// v295_boot_selftest below; called from after_init, EnsureSaveData and
// the MENUSAVE-ONLOADED / BASEONSETUP hooks.
void log_save_census(const char* tag) {
    // v3.07 SAVE-FIX (Opus #13): walk the MOUNTED save folder
    // (g_mounts["sdata"] when mounted — user/save_<uid> for other
    // accounts), not the hard-coded user/save.
    fs::path dir;
    {
        std::lock_guard lk(g_fs);
        auto it = g_mounts.find("sdata");
        dir = it != g_mounts.end() ? it->second : data_root() / "user" / "save";
    }
    std::error_code ec;
    if (!fs::is_directory(dir, ec)) {
        log("fsn: v3.05 SAVE-CENSUS [%s] no save dir", tag);
        return;
    }
    size_t n = 0;
    std::function<void(const fs::path&, const std::string&, int)> walk =
        [&](const fs::path& d, const std::string& prefix, int depth) {
            if (depth > 2) return;
            std::error_code ec2;
            for (auto& e : fs::directory_iterator(d, ec2)) {
                std::error_code ec3;
                bool is_dir = e.is_directory(ec3);
                uint64_t sz = 0;
                if (!is_dir) {
                    std::error_code ec4;
                    sz = (uint64_t)e.file_size(ec4);
                }
                char tbuf[32] = {0};
                std::error_code ec5;
                auto ft = e.last_write_time(ec5);
                if (!ec5) {
                    auto sctp = std::chrono::time_point_cast<std::chrono::system_clock::duration>(
                        ft - fs::file_time_type::clock::now() + std::chrono::system_clock::now());
                    std::time_t tt = std::chrono::system_clock::to_time_t(sctp);
                    std::tm tmv{};
                    if (localtime_r(&tt, &tmv))
                        std::strftime(tbuf, sizeof tbuf, "%Y-%m-%d %H:%M:%S", &tmv);
                }
                auto u8 = e.path().filename().u8string();
                std::string name(u8.begin(), u8.end());
                log("fsn: v3.05 SAVE-CENSUS [%s] %s%s%s size=%llu mtime=%s", tag, prefix.c_str(),
                    name.c_str(), is_dir ? "/" : "", (unsigned long long)sz, tbuf);
                n++;
                if (is_dir) walk(e.path(), prefix + name + "/", depth + 1);
            }
        };
    walk(dir, "", 0);
    log("fsn: v3.05 SAVE-CENSUS [%s] total=%zu", tag, n);
}

// v2.95 BOOTSELF lives HERE (namespace nx scope, OUTSIDE the anonymous
// namespace above) so that game.cpp's nx-scope declaration links —
// the same pattern as the v285 cross-file helpers below. Defining
// it before OpenFileImpl (inside the anonymous namespace) gives
// nx::(anonymous)::v295_boot_selftest, which does NOT link.
// v2.95 BOOTSELF (Claude catch-up, passive, port-side): measures
// seek/fstat behaviour on this device for four backings BEFORE any
// game serve (called from game::after_init, which runs before
// gameplay). 4 KB each. Per arm: fflush, fseek(END) rc + errno
// saved immediately, ftell, fstat size, raw lseek(END), read-back.
// (c) vs (d) isolates unlink vs FUSE-in-general. Test files are
// removed afterwards (esp. (d), the kept one). No guest hook.
void v295_boot_selftest() {
    static unsigned char pat[4096];
    static bool pat_init = false;
    if (!pat_init) {
        for (int i = 0; i < 4096; i++) pat[i] = (unsigned char)(i & 0xFF);
        pat_init = true;
    }
    auto arm = [&](const char* name, FILE* f, const fs::path& path_to_remove,
                   bool unlink_before_measure) {
        if (!f) {
            log("fsn: v2.95 BOOTSELF arm=[%s] status=unavailable", name);
            return;
        }
        size_t bw = std::fwrite(pat, 1, sizeof pat, f);
        int fl = std::fflush(f);
        std::error_code ec;
        if (unlink_before_measure && !path_to_remove.empty()) fs::remove(path_to_remove, ec);
        errno = 0;
        int sr = plat::fseek64(f, 0, SEEK_END);
        int es = errno;  // saved immediately, before any log call
        int64_t pos = plat::ftell64(f);
        struct stat st{};
        int64_t ks = ::fstat(::fileno(f), &st) == 0 ? (int64_t)st.st_size : -1;
        int64_t ls = (int64_t)::lseek(::fileno(f), 0, SEEK_END);
        plat::fseek64(f, 0, SEEK_SET);
        unsigned char back[4096] = {};
        size_t nr = std::fread(back, 1, sizeof back, f);
        int rb = (nr == sizeof back && std::memcmp(back, pat, sizeof pat) == 0) ? 1 : 0;
        std::clearerr(f);
        std::fclose(f);
        if (!path_to_remove.empty()) fs::remove(path_to_remove, ec);  // (d) cleanup; (b)/(c) already gone
        log("fsn: v2.95 BOOTSELF arm=[%s] bw=%zu flush=%d seek_ret=%d seek_errno=%d ftell=%lld fstat=%lld lseek=%lld readback=%d",
            name, bw, fl, sr, es, (long long)pos, (long long)ks, (long long)ls, rb);
    };
    {  // (a) memfd
        FILE* f = nullptr;
#if defined(__linux__) || defined(__ANDROID__)
#ifdef SYS_memfd_create
        int mfd = (int)syscall(SYS_memfd_create, "bootsel", MFD_CLOEXEC);
        if (mfd >= 0) {
            f = ::fdopen(mfd, "w+b");
            if (!f) ::close(mfd);
        }
#endif
#endif
        arm("memfd", f, fs::path(), false);
    }
    {  // (b) internal file, unlinked
        FILE* f = nullptr;
        fs::path p;
        std::string iroot = plat::internal_files_root();
        if (!iroot.empty()) {
            std::error_code ec;
            fs::path tdir = fs::u8path(iroot) / "v295-tmp";
            fs::create_directories(tdir, ec);
            p = tdir / "bootsel-b.bin";
            f = plat::fopen_utf8(utf8(p), "w+b");
        }
        arm("internal-unlinked", f, p, true);
    }
    fs::path dr = data_root();
    {  // (c) external data_root file, unlinked (the OLD trio path's shape, 4 KB test only)
        FILE* f = nullptr;
        fs::path p;
        if (!dr.empty()) {
            std::error_code ec;
            fs::path tdir = dr / "v295-bootsel";
            fs::create_directories(tdir, ec);
            p = tdir / "bootsel-c.bin";
            f = plat::fopen_utf8(utf8(p), "w+b");
        }
        arm("external-unlinked", f, p, true);
    }
    {  // (d) external data_root file, NOT unlinked
        FILE* f = nullptr;
        fs::path p;
        if (!dr.empty()) {
            std::error_code ec;
            fs::path tdir = dr / "v295-bootsel";
            fs::create_directories(tdir, ec);
            p = tdir / "bootsel-d.bin";
            f = plat::fopen_utf8(utf8(p), "w+b");
        }
        arm("external-kept", f, p, false);
    }
}

// v2.80 FIX (Claude round 20): port-side inflate helper for the
// fail-open workaround. THIS IS A WORKAROUND, NOT A ROOT FIX:
// it serves correctly decoded bytes for update layers_cm entries
// whose fill step the game skips; it does not explain WHY the
// game skips the fill. Boundary rules (Claude): pure port code
// (no guest calls, no guest allocator — host vectors only, small
// stack); takes g_fs itself (hook context holds no lock); reads
// the SOURCE update image (never a guest FILE* or the transform
// temp file, which is unlinked-while-open); never persists or
// embeds decoded data (memory only, per window, on demand).
// The map covers layers_cm .gut entries only (the fix's scope).
// Key = the layers_cm-relative name (e.g. layers_cm/dialog_h.gut),
// matched against table names by suffix.
struct V280FixEntry {
    std::string pack;
    std::string name;
    uint64_t doff, stored, org;
};
static std::map<std::string, V280FixEntry> g_v280_fixmap;
static bool g_v280_fixmap_built = false;
static bool v280_build_fixmap_locked() {
    const nxi::GameImage* up = update_image();
    if (!up) return false;
    const char* packs[2] = {"obb/patch00m.bin", "obb/patch00d.bin"};
    for (const char* prel : packs) {
        const nxi::GameImage::Entry* e = up->find(prel);
        if (!e || e->dir) continue;
        unsigned char hdr[64] = {0};
        if (!v279_read_full(up, *e, 0, hdr, 56)) continue;
        bool magic_ok = (hdr[0] == 'F' && hdr[1] == 'P' && hdr[2] == 'D' && hdr[3] == 0);
        uint32_t ver = v249_be32(hdr + 4);
        uint64_t count = v249_be64(hdr + 8), table_end = v249_be64(hdr + 16);
        if (!magic_ok || ver != 2 || count == 0 || count > 1000000 ||
            table_end < 56 + count * 32 || table_end > e->size)
            continue;
        uint64_t tlen = table_end - 56;
        std::vector<unsigned char> tab((size_t)tlen);
        if (!v279_read_full(up, *e, 56, tab.data(), tlen)) continue;
        for (uint64_t p = 0; p < tlen; p++) tab[p] ^= kV202TrioKeystream[p & 0xFFFF];
        auto rbe64 = [&](uint64_t o) -> uint64_t {
            uint64_t v = 0;
            for (int i = 0; i < 8; i++) v = (v << 8) | tab[(size_t)o + i];
            return v;
        };
        uint64_t blob_off = count * 32;
        std::vector<unsigned char> names;
        bool inflated = false;
        if (blob_off < tlen) {
            uLongf cap = (uLongf)(tlen * 8 + 65536);
            names.resize((size_t)cap);
            int zr = uncompress(names.data(), &cap, tab.data() + blob_off, (uLong)(tlen - blob_off));
            if (zr == Z_OK) {
                names.resize((size_t)cap);
                inflated = true;
            }
        }
        if (!inflated) continue;
        for (uint64_t i = 0; i < count; i++) {
            uint64_t w0 = rbe64(i * 32);
            int32_t noff = (int32_t)(w0 & 0xFFFFFFFFu);
            if (noff < 0 || (uint64_t)noff >= names.size()) continue;
            const unsigned char* s0 = names.data() + noff;
            size_t maxlen = names.size() - (size_t)noff, slen = 0;
            bool nul = false;
            for (size_t k = 0; k < maxlen; k++) {
                if (s0[k] == 0) { nul = true; break; }
                slen++;
            }
            if (!nul) continue;
            std::string s((const char*)s0, slen);
            size_t lp = s.find("layers_cm/");
            if (lp == std::string::npos || s.size() < 4 || s.compare(s.size() - 4, 4, ".gut") != 0)
                continue;
            std::string key = s.substr(lp);
            uint64_t doff = rbe64(i * 32 + 8), sz = rbe64(i * 32 + 16), org = rbe64(i * 32 + 24);
            if (table_end + doff + sz > e->size) continue;
            auto it = g_v280_fixmap.find(key);
            if (it != g_v280_fixmap.end()) {
                log("fsn: v2.80 FIXMAP-DUP key=[%s] kept=[%s] skipped=[%s]", key.c_str(),
                    it->second.pack.c_str(), prel);
                continue;
            }
            g_v280_fixmap.emplace(key, V280FixEntry{prel, s, doff, sz, org});
        }
    }
    return true;
}
bool v280_fix_lookup(const std::string& key, uint64_t& org_out, std::string& full_name) {
    std::lock_guard lk(g_fs);
    if (!g_v280_fixmap_built) {
        if (!v280_build_fixmap_locked()) return false;
        g_v280_fixmap_built = true;
    }
    auto it = g_v280_fixmap.find(key);
    if (it == g_v280_fixmap.end()) return false;
    org_out = it->second.org;
    full_name = it->second.name;
    return true;
}
bool v280_fix_inflate(const std::string& key, uint64_t want_org, std::vector<unsigned char>& out,
                      std::string& full_name) {
    std::lock_guard lk(g_fs);
    if (!g_v280_fixmap_built) {
        if (!v280_build_fixmap_locked()) return false;
        g_v280_fixmap_built = true;
    }
    auto it = g_v280_fixmap.find(key);
    if (it == g_v280_fixmap.end()) return false;
    if (it->second.org != want_org || it->second.org == 0 || it->second.org > (64ull << 20))
        return false;
    const nxi::GameImage* up = update_image();
    if (!up) return false;
    const nxi::GameImage::Entry* e = up->find(it->second.pack);
    if (!e || e->dir) return false;
    uint64_t table_end = 0;
    {
        unsigned char hdr[64] = {0};
        if (!v279_read_full(up, *e, 0, hdr, 56)) return false;
        table_end = v249_be64(hdr + 16);
    }
    std::vector<unsigned char> payload((size_t)it->second.stored);
    if (!v279_read_full(up, *e, table_end + it->second.doff, payload.data(), it->second.stored))
        return false;
    out.assign((size_t)it->second.org, 0);
    uLongf olen = (uLongf)it->second.org;
    int zr = uncompress(out.data(), &olen, payload.data(), (uLong)it->second.stored);
    if (zr != Z_OK) {
        for (uint64_t k = 0; k < it->second.stored; k++)
            payload[k] ^= kV202TrioKeystream[k & 0xFFFF];
        olen = (uLongf)it->second.org;
        zr = uncompress(out.data(), &olen, payload.data(), (uLong)it->second.stored);
    }
    if (zr != Z_OK || olen != it->second.org || olen < 4 ||
        !(out[0] == 0x3c && out[1] == 0x3f && out[2] == 0x78 && out[3] == 0x6d))
        return false;
    full_name = it->second.name;
    return true;
}


// v2.81 AUDIT accessors (nx scope, for the READL hook in game.cpp).
// Lock g_fs: the map is built once under OpenFileImpl's lock, then
// read-only. Heads are compared by the caller; never logged here.
bool v281_audit_ready() {
    std::lock_guard lk(g_fs);
    return g_v281_audit_built;
}
bool v281_audit_lookup(bool is_m, uint64_t idx, std::string& name, std::string& cls,
                       uint64_t& stored, uint64_t& org,
                       unsigned char head_raw[16], unsigned char head_unxor[16],
                       unsigned char head_served[16], uint64_t& head_len,
                       int& i_pass, int& ii_pass) {
    std::lock_guard lk(g_fs);
    if (!g_v281_audit_built) return false;
    auto it = g_v281_auditmap.find(std::make_pair(is_m ? 1 : 0, idx));
    if (it == g_v281_auditmap.end()) return false;
    name = it->second.name;
    cls = it->second.cls;
    stored = it->second.stored;
    org = it->second.org;
    head_len = it->second.hlen;
    std::memcpy(head_raw, it->second.hr, 16);
    std::memcpy(head_unxor, it->second.hu, 16);
    std::memcpy(head_served, it->second.hs, 16);
    i_pass = it->second.i_pass;
    ii_pass = it->second.ii_pass;
    return true;
}

// v2.82 FIXIMG decoder (nx scope, for the READL hook in game.cpp).
// Fail-open texture fix, Claude round 21 Q4: given an update-pack
// entry (pack by is_m, index by key), return the first candidate
// payload that passes that format's self-check — raw source bytes
// first, then entry-relative un-XOR — or false. The caller
// overwrites only after its own gates (image class, org==0,
// req==stored==got, delivered fails the check). Locks g_fs: the
// audit map is built once under OpenFileImpl's lock, then
// read-only; payload reads use the bisecting reader (holes fail,
// never zero-filled).
bool v281_fiximg_decode(bool is_m, uint64_t idx, std::vector<unsigned char>& out,
                        std::string& full_name, int& which) {
    std::lock_guard lk(g_fs);
    if (!g_v281_audit_built) return false;
    auto it = g_v281_auditmap.find(std::make_pair(is_m ? 1 : 0, idx));
    if (it == g_v281_auditmap.end()) return false;
    const V281AuditEnt& ent = it->second;
    if (ent.cls != "png" && ent.cls != "webp" && ent.cls != "avif") return false;
    if (ent.org != 0 || ent.stored < 8) return false;
    const nxi::GameImage* up = update_image();
    if (!up) return false;
    const char* prel = is_m ? "obb/patch00m.bin" : "obb/patch00d.bin";
    const nxi::GameImage::Entry* e = up->find(prel);
    if (!e || e->dir) return false;
    unsigned char hdr[64] = {0};
    if (!v279_read_full(up, *e, 0, hdr, 56)) return false;
    if (!(hdr[0] == 'F' && hdr[1] == 'P' && hdr[2] == 'D' && hdr[3] == 0)) return false;
    if (v249_be32(hdr + 4) != 2) return false;
    uint64_t table_end = v249_be64(hdr + 16);
    if (table_end + ent.doff + ent.stored > e->size) return false;
    std::vector<unsigned char> raw((size_t)ent.stored);
    if (!v279_read_full(up, *e, table_end + ent.doff, raw.data(), ent.stored)) return false;
    if (v281_check_image(ent.cls, raw.data(), ent.stored) == 1) {
        out = std::move(raw);
        full_name = ent.name;
        which = 0;
        return true;
    }
    std::vector<unsigned char> unx((size_t)ent.stored);
    for (uint64_t k = 0; k < ent.stored; k++) unx[k] = raw[k] ^ kV202TrioKeystream[k & 0xFFFF];
    if (v281_check_image(ent.cls, unx.data(), ent.stored) == 1) {
        out = std::move(unx);
        full_name = ent.name;
        which = 1;
        return true;
    }
    return false;
}

// v2.85 handle->path map (nx scope; recorded by the open hook in
// game.cpp, consulted by the wrapper hook). Slot-indexed, latest
// path per slot; handles recycle (idx 0-6 observed), and a slot
// stays owned from its open until its close, so the latest path
// for a slot is the path of any live read through that slot.
// Mutex-protected: open and read hooks run on different threads.
static std::map<uint32_t, std::string> g_v285_handle_path;
static std::mutex g_v285_handle_path_mu;
std::string v285_normalize_path(const std::string& p) {
    std::string s = p;
    const std::string pre = "rom:/data/";
    if (s.compare(0, pre.size(), pre) == 0) s = s.substr(pre.size());
    while (!s.empty() && s[0] == '/') s.erase(s.begin());
    std::string o;
    bool last_slash = false;
    for (char ch : s) {
        if (ch == '/') { if (last_slash) continue; last_slash = true; }
        else last_slash = false;
        o += ch;
    }
    return o;
}
void v285_map_record(uint32_t idx, const std::string& normalized) {
    if (idx >= 64 || normalized.empty() || normalized.size() >= 512) return;
    std::lock_guard<std::mutex> lk(g_v285_handle_path_mu);
    g_v285_handle_path[idx] = normalized;
}
bool v285_map_lookup(uint32_t idx, std::string& normalized_out) {
    std::lock_guard<std::mutex> lk(g_v285_handle_path_mu);
    auto it = g_v285_handle_path.find(idx);
    if (it == g_v285_handle_path.end()) return false;
    normalized_out = it->second;
    return true;
}
// v2.85 path -> audit entry (nx scope, for the wrapper hook).
// Exact normalized-name match first; else a unique suffix match
// (one side ends with "/" + the other), preferring 'm'. False
// on no match or ambiguity — the caller then skips (fail-open).
// Lock g_fs: the map is built once, then read-only.
bool v285_path_lookup(const std::string& normalized, bool& is_m_out,
                      uint64_t& idx_out, std::string& name_out,
                      std::string& cls_out, uint64_t& stored_out,
                      uint64_t& org_out) {
    std::lock_guard lk(g_fs);
    if (normalized.empty() || !g_v281_audit_built) return false;
    for (auto& kv : g_v281_auditmap) {
        if (kv.second.name == normalized) {
            is_m_out = (kv.first.first == 1);
            idx_out = kv.first.second;
            name_out = kv.second.name; cls_out = kv.second.cls;
            stored_out = kv.second.stored; org_out = kv.second.org;
            return true;
        }
    }
    int m_count = 0, d_count = 0;
    std::pair<int, uint64_t> m_key{0, 0}, d_key{0, 0};
    for (auto& kv : g_v281_auditmap) {
        const std::string& nm = kv.second.name;
        bool suf = false;
        if (nm.size() > normalized.size() &&
            nm.compare(nm.size() - normalized.size() - 1, normalized.size() + 1, "/" + normalized) == 0)
            suf = true;
        else if (normalized.size() > nm.size() &&
                 normalized.compare(normalized.size() - nm.size() - 1, nm.size() + 1, "/" + nm) == 0)
            suf = true;
        if (!suf) continue;
        if (kv.first.first == 1) { m_count++; m_key = kv.first; }
        else { d_count++; d_key = kv.first; }
    }
    std::pair<int, uint64_t> use{0, 0};
    if (m_count == 1) use = m_key;
    else if (m_count == 0 && d_count == 1) use = d_key;
    else return false;
    auto it = g_v281_auditmap.find(use);
    if (it == g_v281_auditmap.end()) return false;
    is_m_out = (use.first == 1);
    idx_out = use.second;
    name_out = it->second.name; cls_out = it->second.cls;
    stored_out = it->second.stored; org_out = it->second.org;
    return true;
}
// v2.85 entry bytes (nx scope, for the wrapper hook). Builds the
// CORRECT delivery for one update-pack audit entry, from the
// source image (never from the game's stream machinery):
//  org>0: read payload at table_end+doff, inflate raw first then
//    entry-relative un-XOR + inflate; verified = Z_OK and output
//    exactly org (plus <?xml head when class is gut, matching
//    the .gut helper's strictness).
//  org==0 image: raw first then un-XOR, whichever passes the
//    format check (same logic as v281_fiximg_decode).
//  org==0 other: un-XORed payload (audit: every entry is XORed
//    in the source image, i_pass=0 everywhere, so un-XOR is the
//    candidate; no independent format check exists for this
//    class — the uniformity of the transform, proven on 800+
//    checkable entries, is the basis).
// kind_out: 0 inflate-raw, 1 inflate-unxor, 2 image-raw,
//   3 image-unxor, 4 raw-unxor. False on any read/bounds/
//   size failure, or a failed self-check. Locks g_fs.
bool v285_entry_bytes(bool is_m, uint64_t idx, std::vector<unsigned char>& out,
                      int& kind_out) {
    std::lock_guard lk(g_fs);
    if (!g_v281_audit_built) return false;
    auto it = g_v281_auditmap.find(std::make_pair(is_m ? 1 : 0, idx));
    if (it == g_v281_auditmap.end()) return false;
    const V281AuditEnt& ent = it->second;
    if (ent.org > (64ull << 20)) return false;
    const nxi::GameImage* up = update_image();
    if (!up) return false;
    const char* prel = is_m ? "obb/patch00m.bin" : "obb/patch00d.bin";
    const nxi::GameImage::Entry* e = up->find(prel);
    if (!e || e->dir) return false;
    unsigned char hdr[64] = {0};
    if (!v279_read_full(up, *e, 0, hdr, 56)) return false;
    if (!(hdr[0] == 'F' && hdr[1] == 'P' && hdr[2] == 'D' && hdr[3] == 0)) return false;
    if (v249_be32(hdr + 4) != 2) return false;
    uint64_t table_end = v249_be64(hdr + 16);
    if (table_end + ent.doff + ent.stored > e->size) return false;
    std::vector<unsigned char> raw((size_t)ent.stored);
    if (!v279_read_full(up, *e, table_end + ent.doff, raw.data(), ent.stored)) return false;
    if (ent.org > 0) {
        std::vector<unsigned char> dec((size_t)ent.org, 0);
        uLongf olen = (uLongf)ent.org;
        int zr = uncompress(dec.data(), &olen, raw.data(), (uLong)ent.stored);
        if (zr == Z_OK && olen == ent.org) {
            if (ent.cls == "gut" && !(olen >= 4 && dec[0] == 0x3c && dec[1] == 0x3f && dec[2] == 0x78 && dec[3] == 0x6d)) return false;
            out = std::move(dec); kind_out = 0; return true;
        }
        std::vector<unsigned char> unx((size_t)ent.stored);
        for (uint64_t k = 0; k < ent.stored; k++) unx[k] = raw[k] ^ kV202TrioKeystream[k & 0xFFFF];
        dec.assign((size_t)ent.org, 0);
        olen = (uLongf)ent.org;
        zr = uncompress(dec.data(), &olen, unx.data(), (uLong)ent.stored);
        if (zr == Z_OK && olen == ent.org) {
            if (ent.cls == "gut" && !(olen >= 4 && dec[0] == 0x3c && dec[1] == 0x3f && dec[2] == 0x78 && dec[3] == 0x6d)) return false;
            out = std::move(dec); kind_out = 1; return true;
        }
        return false;
    }
    if (ent.cls == "png" || ent.cls == "webp" || ent.cls == "avif") {
        if (ent.stored < 8) return false;
        if (v281_check_image(ent.cls, raw.data(), ent.stored) == 1) {
            out = std::move(raw); kind_out = 2; return true;
        }
        std::vector<unsigned char> unx((size_t)ent.stored);
        for (uint64_t k = 0; k < ent.stored; k++) unx[k] = raw[k] ^ kV202TrioKeystream[k & 0xFFFF];
        if (v281_check_image(ent.cls, unx.data(), ent.stored) == 1) {
            out = std::move(unx); kind_out = 3; return true;
        }
        return false;
    }
    std::vector<unsigned char> unx((size_t)ent.stored);
    for (uint64_t k = 0; k < ent.stored; k++) unx[k] = raw[k] ^ kV202TrioKeystream[k & 0xFFFF];
    out = std::move(unx); kind_out = 4; return true;
}

// v2.83 MEM-AUDIT (DeepSeek round 14, step 1; PASSIVE, one-shot):
// classifies the game's in-memory m-pack image against the audit
// map. Called once from the READL hook on the first mapped
// cnt==826 read, with the PackFile mmap base the hook already
// reads (obj+0x10). Per entry, first hlen bytes at
// mmap_base + table_end + doff (hlen = min(16, stored)):
// served (== transformed-cache head), stored (== raw image
// head), zero (all zero), other (none of the above), oob
// (offset beyond the pack image size — the offset formula
// would then be suspect). Tallies carry no names; the 3
// decisive targets are logged WITH names (names already appear
// in AUDIT-ENTRY lines). No bytes are ever logged. The mapping
// is expected to cover the whole pack image (file mapping);
// reads are bounded by the HLE pack size.
static bool g_v283_memaudit_done = false;
void v283_memaudit(uint64_t mmap_base) {
    std::lock_guard lk(g_fs);
    if (g_v283_memaudit_done) return;
    g_v283_memaudit_done = true;
    if (!g_v281_audit_built || mmap_base == 0 || g_v281_table_end_m == 0) {
        log("fsn: v2.83 MEM-AUDIT-SKIP reason=not-ready");
        return;
    }
    const nxi::GameImage* up = update_image();
    if (!up) {
        log("fsn: v2.83 MEM-AUDIT-SKIP reason=no-image");
        return;
    }
    const nxi::GameImage::Entry* e = up->find("obb/patch00m.bin");
    if (!e || e->dir) {
        log("fsn: v2.83 MEM-AUDIT-SKIP reason=no-pack");
        return;
    }
    uint64_t image_size = e->size;
    uint64_t n_served = 0, n_stored = 0, n_zero = 0, n_other = 0, n_oob = 0;
    int64_t first_zero = -1, last_zero = -1;
    const std::string t_day = "textures/08_date/day_monthb.png";
    const std::string t_dlg = "layers_cm/dialog_h.gut";
    const std::string t_fzv = "resident/fzview.xml";
    for (auto& kv : g_v281_auditmap) {
        if (kv.first.first != 1) continue;
        const V281AuditEnt& ent = kv.second;
        uint64_t off = g_v281_table_end_m + ent.doff;
        if (ent.stored == 0 || off + ent.hlen > image_size) {
            n_oob++;
            continue;
        }
        const unsigned char* p = reinterpret_cast<const unsigned char*>(mmap_base + off);
        bool hz = true, eqs = true, eqr = true;
        for (uint64_t i = 0; i < ent.hlen; i++) {
            uint8_t b = p[i];
            if (b != 0) hz = false;
            if (b != ent.hs[i]) eqs = false;
            if (b != ent.hr[i]) eqr = false;
        }
        const char* cls = nullptr;
        if (hz) {
            cls = "zero";
            n_zero++;
            if (first_zero < 0) first_zero = (int64_t)off;
            last_zero = (int64_t)off;
        } else if (eqs) {
            cls = "served";
            n_served++;
        } else if (eqr) {
            cls = "stored";
            n_stored++;
        } else {
            cls = "other";
            n_other++;
        }
        const std::string& nm = ent.name;
        auto ends_with = [&](const std::string& suf) -> bool {
            return nm.size() >= suf.size() &&
                   nm.compare(nm.size() - suf.size(), suf.size(), suf) == 0;
        };
        if (ends_with(t_day) || ends_with(t_dlg) || ends_with(t_fzv))
            log("fsn: v2.83 MEM-AUDIT-ENTRY name=[%s] class=[%s]", nm.c_str(), cls);
    }
    log("fsn: v2.83 MEM-AUDIT-CLASS served=%llu stored=%llu zero=%llu other=%llu oob=%llu first_zero_doff=%lld last_zero_doff=%lld",
        (unsigned long long)n_served, (unsigned long long)n_stored, (unsigned long long)n_zero,
        (unsigned long long)n_other, (unsigned long long)n_oob, (long long)first_zero, (long long)last_zero);
    log("fsn: v2.83 MEM-AUDIT-DONE base=%llx image_size=%llu", (unsigned long long)mmap_base,
        (unsigned long long)image_size);
}

// v1.57: definition of the nx-scope OpenFile counter (declared above
// namespace { }). Counts EVERY nn::fs OpenFile call; incremented in
// OpenFile() below at the same site as the v0.25 log line (unlike
// that line's static n, this counter is uncapped).
uint64_t g_v157_openfile_count = 0;

NX_HLE("_ZN2nn2fs22QueryMountRomCacheSizeEPm", QueryMountRomCacheSize);
NX_HLE("_ZN2nn2fs8MountRomEPKcPvm", MountRom);
NX_HLE("_ZN2nn2fs14EnsureSaveDataERKNS_7account3UidE", EnsureSaveData);
NX_HLE("_ZN2nn2fs13MountSaveDataEPKcRKNS_7account3UidE", MountSaveData);
NX_HLE("_ZN2nn2fs7UnmountEPKc", Unmount);
NX_HLE("_ZN2nn2fs10DeleteFileEPKc", DeleteFile);
NX_HLE("_ZN2nn2fs10CreateFileEPKcl", CreateFile);
NX_HLE("_ZN2nn2fs8OpenFileEPNS0_10FileHandleEPKci", OpenFile);
NX_HLE("_ZN2nn2fs11GetFileSizeEPlNS0_10FileHandleE", GetFileSize);
NX_HLE("_ZN2nn2fs15CreateDirectoryEPKc", CreateDirectory);
NX_HLE("_ZN2nn2fs12GetEntryTypeEPNS0_18DirectoryEntryTypeEPKc", GetEntryType);
NX_HLE("_ZN2nn2fs9CloseFileENS0_10FileHandleE", CloseFile);
NX_HLE("_ZN2nn2fs8ReadFileEPmNS0_10FileHandleElPvm", ReadFileOut);
NX_HLE("_ZN2nn2fs8ReadFileENS0_10FileHandleElPvm", ReadFile);
NX_HLE("_ZN2nn2fs9WriteFileENS0_10FileHandleElPKvmRKNS0_11WriteOptionE", WriteFile);
NX_HLE("_ZN2nn2fs9FlushFileENS0_10FileHandleE", FlushFile);
NX_HLE("_ZN2nn2fs25EnableGlobalFileDataCacheEPvm", EnableGlobalFileDataCache);
NX_HLE("_ZN2nn2fs26DisableGlobalFileDataCacheEv", DisableGlobalFileDataCache);
NX_HLE("_ZN2nn2fs6CommitEPKc", Commit);
NX_HLE("_ZN2nn2fs13OpenDirectoryEPNS0_15DirectoryHandleEPKci", OpenDirectory);
NX_HLE("_ZN2nn2fs13ReadDirectoryEPlPNS0_14DirectoryEntryENS0_15DirectoryHandleEl", ReadDirectory);
NX_HLE("_ZN2nn2fs14CloseDirectoryENS0_15DirectoryHandleE", CloseDirectory);
NX_HLE("_ZN2nn2fs22GetDirectoryEntryCountEPlNS0_15DirectoryHandleE", GetDirectoryEntryCount);
NX_HLE("_ZN2nn2fs20OpenCacheStorageListEPNS0_22CacheStorageListHandleE", OpenCacheStorageList);
NX_HLE("_ZN2nn2fs20ReadCacheStorageListEPiPNS0_16CacheStorageInfoENS0_22CacheStorageListHandleEi", ReadCacheStorageList);
NX_HLE("_ZN2nn2fs21CloseCacheStorageListENS0_22CacheStorageListHandleE", CloseCacheStorageList);
NX_HLE("_ZN2nn2fs18CreateCacheStorageEill", CreateCacheStorage);
NX_HLE("_ZN2nn2fs18DeleteCacheStorageEi", DeleteCacheStorage);
NX_HLE("_ZN2nn2fs17MountCacheStorageEPKci", MountCacheStorage);
NX_HLE("_ZN2nn2fs8MountRomEPKc", MountRom);
NX_HLE("_ZN2nn2fs8ReadFileEPmNS0_10FileHandleElPvmRKNS0_10ReadOptionE", ReadFileOut);
NX_HLE("_ZN2nn2fs18IsSaveDataExistingERKNS_7account3UidE", IsSaveDataExisting);
NX_HLE("_ZN2nn2fs11SetFileSizeENS0_10FileHandleEl", SetFileSize);
NX_HLE("_ZN2nn2fs26DeleteDirectoryRecursivelyEPKc", DeleteDirectoryRecursively);
NX_HLE("_ZN2nn2fs10RenameFileEPKcS2_", RenameFile);
NX_HLE("_ZN2nn2fs15RenameDirectoryEPKcS2_", RenameDirectory);
NX_HLE("_ZN2nn2fs15DeleteDirectoryEPKc", DeleteDirectory);
NX_HLE("_ZN2nn2fs16GetFreeSpaceSizeEPlPKc", GetFreeSpaceSize);
NX_HLE("_ZN2nn2fs9IsMountedEPKc", IsMounted);
NX_HLE("_ZN2nn2fs14CommitSaveDataEv", CommitSaveData);
NX_HLE("_ZN2nn2fs14CommitSaveDataERKNS_7account3UidE", CommitSaveData);

void log_recent_files() {
    std::unique_lock lk(g_recent_lock, std::try_to_lock);
    if (!lk.owns_lock()) return;
    log("  last file opens (newest last; thread = host thread id):");
    for (uint64_t k = 0; k < kRecentOps; k++) {
        const RecentOp& r = g_recent[(g_recent_seq + k) % kRecentOps];
        if (r.seq) log("    #%llu thread %lld  %s", (unsigned long long)r.seq, (long long)r.thread, r.text);
    }
}

void add_virtual_file(const std::string& path, std::string data) {
    std::lock_guard lk(g_fs);
    g_virtual[virtual_key(fs::u8path(path))] = std::move(data);
}

std::string read_game_file(const std::string& relative_to_romfs) {
    {
        std::lock_guard lk(g_fs);
        if (fs::path mp = mod_file(game_image_path(relative_to_romfs)); !mp.empty()) {
            if (FILE* f = plat::fopen_utf8(utf8(mp), "rb")) {
                std::string s;
                char buf[65536];
                size_t n;
                while ((n = std::fread(buf, 1, sizeof buf, f)) > 0) s.append(buf, n);
                std::fclose(f);
                return s;
            }
        }
    }
    // v2.49: base-first, update-second (same order as OpenFile).
    for (const nxi::GameImage* img : {game_image(), update_image()}) {
        if (!img) continue;
        const nxi::GameImage::Entry* e = img->find(game_image_path(relative_to_romfs));
        if (!e || e->dir) continue;
        std::string s(size_t(e->size), '\0');
        s.resize(size_t(img->read(*e, 0, s.data(), e->size)));
        return s;
    }
    FILE* f = plat::fopen_utf8(utf8(data_root() / "extract" / "romfs" / fs::u8path(relative_to_romfs)), "rb");
    if (!f) return {};
    std::string s;
    char buf[65536];
    size_t n;
    while ((n = std::fread(buf, 1, sizeof buf, f)) > 0) s.append(buf, n);
    std::fclose(f);
    return s;
}

}  // namespace nx
