// Module loader and dynamic linker (what rtld does on Horizon), indirect-call dispatch and HLE thunks.
#include <algorithm>
#include <array>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <map>
#include <mutex>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include <nx/runtime.h>

#include "kernel.h"

#include "platform.h"
#if NX_NCE
#include "nce/nce.h"
#endif

namespace nx {

bool g_trace = false;

// v3.67-diag HEARTBEAT: last HLE call + last fs read, read by the
// once-per-second heartbeat line in hle_vi.cpp. Written without a lock
// and without allocation (a torn read in one heartbeat line is
// acceptable for a diagnostic); defined here, extern elsewhere.
char g_hb_last_hle[128] = "";
char g_hb_last_fs[160] = "";
std::atomic<uint64_t> g_frame{0};

namespace {

std::mutex g_log_lock;
FILE* g_log_file = nullptr;
std::string g_log_path;   // v3.05: the log file's path, kept for rotation
uint64_t g_log_bytes = 0; // v3.05: bytes written to the current log file

std::vector<LoadedModule> g_modules;
std::unordered_map<std::string, uint64_t> g_exports;

// v2.26: subsdk0's address range, for classifying bindings that land in it (see load_modules).
// v2.29: kept for subsdk0; the tripwire now scans all subsdk ranges (see subsdk_owner).
uint64_t g_subsdk0_base = 0, g_subsdk0_size = 0;

struct Thunk {
    std::string name;
    HleFn fn;
};
std::vector<Thunk> g_thunks;
std::unordered_map<std::string, uint64_t> g_thunk_by_name;

std::unordered_map<std::string, HleFn>& registry() {
    static std::unordered_map<std::string, HleFn> r;
    return r;
}

thread_local const char* t_missing_name = nullptr;

// ---- v3.46: CPU-SEC low-overhead non-GL per-second profiler -----------------------------------
enum CpuProfState : uint32_t {
    kCpuStateOutside  = 0,
    kCpuStateNceGuest = 1,
    kCpuStateSvc      = 2,
    kCpuStateHleGl    = 3,
    kCpuStateHleOther = 4,  // low 16 bits = state, high 16 bits = g_thunks index
    kCpuStateHook     = 5,  // low 16 bits = state, high 16 bits = g_prof_hooks index
};

constexpr size_t kMaxProfHooks = 512;
constexpr size_t kMaxProfHle   = 4096;  // covers all ~2,957 GL thunks + SDK HLE imports

struct HookProfMeta {
    HleFn fn = nullptr;
    uint64_t guest_addr = 0;
};

HookProfMeta g_prof_hooks[kMaxProfHooks];
size_t g_prof_hooks_n = 0;
uint8_t g_hle_is_gl[kMaxProfHle] = {0};

struct CpuSecAccum {
    bool is_render_thread = false;
    uint32_t cur_state = kCpuStateOutside;
    uint64_t last_ts = 0;

    uint64_t sec_start_ns = 0;
    uint32_t frames = 0;

    // Exclusive (self) time buckets on the render thread:
    uint64_t nce_guest_ns = 0;
    uint64_t hooks_self_ns = 0;
    uint64_t hle_other_self_ns = 0;
    uint64_t hle_gl_self_ns = 0;
    uint64_t svc_self_ns = 0;
    uint64_t swap_ns = 0;

    // Present / overlay breakdown (fed from egl_swap_buffers_v223 in hle_vi.cpp):
    uint64_t present_tot_ns = 0;
    uint64_t present_drv_ns = 0;
    uint64_t overlay_tot_ns = 0;
    uint64_t overlay_drv_ns = 0;

    // Cross-cutting sub-buckets (measured wherever called on render thread):
    uint64_t desc_ns = 0;
    uint64_t desc_calls = 0;
    uint64_t log_ns = 0;
    uint64_t log_calls = 0;
    uint64_t hooks_calls = 0;
    uint64_t hle_other_calls = 0;
    uint64_t svc_calls = 0;

    uint64_t hook_self_ns[kMaxProfHooks] = {0};
    uint32_t hook_calls[kMaxProfHooks] = {0};
    uint64_t hle_self_ns[kMaxProfHle] = {0};
    uint32_t hle_calls[kMaxProfHle] = {0};
};

thread_local CpuSecAccum t_cpu_sec;

inline uint32_t cpu_prof_switch(uint32_t new_state) {
    if (!t_cpu_sec.is_render_thread) return kCpuStateOutside;
    uint64_t now = plat::monotonic_ns();
    uint32_t prev = t_cpu_sec.cur_state;
    if (t_cpu_sec.last_ts != 0) {
        uint64_t dt = now - t_cpu_sec.last_ts;
        switch (prev & 0xFFFFu) {
            case kCpuStateNceGuest:
                t_cpu_sec.nce_guest_ns += dt;
                break;
            case kCpuStateHook: {
                t_cpu_sec.hooks_self_ns += dt;
                uint32_t idx = prev >> 16;
                if (idx < kMaxProfHooks) t_cpu_sec.hook_self_ns[idx] += dt;
                break;
            }
            case kCpuStateHleOther: {
                t_cpu_sec.hle_other_self_ns += dt;
                uint32_t idx = prev >> 16;
                if (idx < kMaxProfHle) t_cpu_sec.hle_self_ns[idx] += dt;
                break;
            }
            case kCpuStateHleGl:
                t_cpu_sec.hle_gl_self_ns += dt;
                break;
            case kCpuStateSvc:
                t_cpu_sec.svc_self_ns += dt;
                break;
            default:
                break;
        }
    }
    t_cpu_sec.cur_state = new_state;
    t_cpu_sec.last_ts = now;
    return prev;
}

template <size_t I>
void hook_prof_thunk(CPU& c) {
    if (t_cpu_sec.is_render_thread) {
        t_cpu_sec.hooks_calls++;
        t_cpu_sec.hook_calls[I]++;
        uint32_t prev = cpu_prof_switch(kCpuStateHook | (uint32_t(I) << 16));
        g_prof_hooks[I].fn(c);
        cpu_prof_switch(prev);
    } else {
        g_prof_hooks[I].fn(c);
    }
}

template <size_t... Is>
constexpr std::array<HleFn, sizeof...(Is)> make_hook_prof_table(std::index_sequence<Is...>) {
    return {&hook_prof_thunk<Is>...};
}

constexpr auto kHookProfThunks = make_hook_prof_table(std::make_index_sequence<kMaxProfHooks>{});

}  // namespace

// ---- logging --------------------------------------------------------------------------------------------------

void log(const char* fmt, ...) {
    // v3.46 Part 1: measure log() time on the render thread (CPU-SEC SUB bucket).
    const uint64_t t0 = t_cpu_sec.is_render_thread ? plat::monotonic_ns() : 0;
    char buf[2048];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    std::lock_guard lk(g_log_lock);
    // v3.42: NX_LOG_ENABLE=0 disables the nx.log file entirely (A/B test for the
    // logging-overhead hypothesis). Read once; the system log (plat::log_line,
    // below) still runs. Default is ON (unset or "1").
    static const bool log_file_enabled = [] {
        const char* v = std::getenv("NX_LOG_ENABLE");
        return !v || std::strcmp(v, "0") != 0;
    }();
    if (!g_log_file && plat::kDiagnostics && log_file_enabled) {  // NX_RELEASE: the system log only
        const char* path = std::getenv("NX_LOG");
#if defined(__ANDROID__)
        std::string def = plat::data_root() + "/nx.log";  // next to the data, readable from the phone
#else
        std::string def = plat::data_root() + "/../nx.log";
#endif
        g_log_path = path ? path : def;
        // Keep the previous session's log (a problem report should survive reopening the game).
        std::remove((g_log_path + ".prev").c_str());
        std::rename(g_log_path.c_str(), (g_log_path + ".prev").c_str());
        g_log_file = std::fopen(g_log_path.c_str(), "w");
        // v3.46 Rank 2: 64 KB fully-buffered writes (was per-line fflush).
        if (g_log_file) std::setvbuf(g_log_file, nullptr, _IOFBF, 65536);
        g_log_bytes = 0;
    }
    // v3.46 Rank 2: skip the logcat write unless NX_LOG_LOGCAT=1 (or no log file).
    // __android_log_write per line is a syscall + binder round-trip on the hot path.
    static const bool s_also_logcat = [] {
        const char* e = std::getenv("NX_LOG_LOGCAT");
        return e && e[0] == '1';
    }();
    if (!g_log_file || s_also_logcat) {
        plat::log_line(buf);
    }
    if (g_log_file) {
        std::fprintf(g_log_file, "%s\n", buf);
        // v3.46 Rank 2: flush at most every 250 ms (was every line).
        static uint64_t s_last_flush_ns = 0;
        uint64_t now = plat::monotonic_ns();
        if (now - s_last_flush_ns >= 250'000'000ull) {
            std::fflush(g_log_file);
            s_last_flush_ns = now;
        }
        g_log_bytes += std::strlen(buf) + 1;
        // v3.05: size-based rotation (~20 MB per file). The full log is
        // rotated to nx.log.prev (the previous session's log is lost —
        // the current session's earlier part matters more for a report,
        // and LogProvider only serves nx.log + nx.log.prev, so a third
        // name would not be exported anyway).
        if (g_log_bytes >= 20ull * 1024 * 1024) {
            std::fclose(g_log_file);
            std::remove((g_log_path + ".prev").c_str());
            std::rename(g_log_path.c_str(), (g_log_path + ".prev").c_str());
            g_log_file = std::fopen(g_log_path.c_str(), "w");
            g_log_bytes = 0;
            if (g_log_file) {
                const char* marker = "fsn: v3.05 LOG-ROTATE (previous ~20 MB in nx.log.prev)";
                std::fprintf(g_log_file, "%s\n", marker);
                std::fflush(g_log_file);
                g_log_bytes += std::strlen(marker) + 1;
            }
        }
    }
    if (t0 != 0) {
        t_cpu_sec.log_ns += plat::monotonic_ns() - t0;
        t_cpu_sec.log_calls++;
    }
}

// v3.67-diag: force the buffered log to disk now. The heartbeat line calls
// this every second so a silent death cannot lose the final breadcrumb
// to the 64 KB / 250 ms buffering.
void log_flush() {
    std::lock_guard lk(g_log_lock);
    if (g_log_file) std::fflush(g_log_file);
}

void fatal(const char* fmt, ...) {
    char buf[2048];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    log("FATAL: %s", buf);
    // v3.46 Rank 2: flush the (now buffered) log before exiting, or the
    // FATAL line itself may never reach the file.
    {
        std::lock_guard lk(g_log_lock);
        if (g_log_file) std::fflush(g_log_file);
    }
    plat::exit_process(1);
}

// v3.05: the per-call traces (DISPATCHTRACE HLEENTRY in hle_audio.cpp,
// ONDRAWCALL in game.cpp) dominated the log (~150 KB/s, 73 MB for an
// 8-minute run). NX_LOG_LEVEL gates them: info (default) drops them
// entirely, debug logs 1 in 100 calls, trace logs every call.
bool trace_dispatch_sample() {
    static const int level = [] {
        const char* e = std::getenv("NX_LOG_LEVEL");
        if (e && std::strcmp(e, "trace") == 0) return 2;
        if (e && std::strcmp(e, "debug") == 0) return 1;
        return 0;  // info (default) and anything else
    }();
    if (level >= 2) return true;
    if (level < 1) return false;
    static std::atomic<uint64_t> n{0};
    return (++n % 100) == 0;
}

// ---- HLE registry ---------------------------------------------------------------------------------------------

HleRegistrar::HleRegistrar(const char* name, HleFn fn) { registry()[name] = fn; }

HleFn hle_lookup(const char* name) {
    auto it = registry().find(name);
    return it == registry().end() ? nullptr : it->second;
}

static void missing_stub(CPU& c) {
    // Name comes from the thunk that dispatched here.
    log("missing import called: %s (lr %s) -> 0", t_missing_name, describe(c.x[30]).c_str());
    c.x[0] = 0;
}

uint64_t hle_address_or(const char* name, HleFn fallback) {
    static std::mutex lock;  // NVN hands out procs by name at run time, from any thread
    std::lock_guard lk(lock);
    // Other threads index g_thunks while we add to it: never reallocate (one entry per 16 bytes of the region).
    if (g_thunks.capacity() < kThunkSize / 16) g_thunks.reserve(kThunkSize / 16);
    auto it = g_thunk_by_name.find(name);
    if (it != g_thunk_by_name.end()) return it->second;
    if (g_thunks.size() == kThunkSize / 16) fatal("out of HLE thunks");
    HleFn fn = hle_lookup(name);
    size_t idx = g_thunks.size();
    // v3.46 Part 1: mark GL/EGL thunks so hle_invoke can attribute them
    // to the HleGl bucket without a per-call string compare.
    if (idx < kMaxProfHle && name && name[0] != '\0') {
        if ((name[0] == 'g' && name[1] == 'l') || (name[0] == 'e' && name[1] == 'g' && name[2] == 'l'))
            g_hle_is_gl[idx] = 1;
    }
    uint64_t addr = kThunkBase + idx * 16;
    g_thunks.push_back({name, fn ? fn : fallback});
    g_thunk_by_name[name] = addr;
    return addr;
}

uint64_t hle_address(const char* name) { return hle_address_or(name, missing_stub); }

const char* hle_current_name() { return t_missing_name; }

uint64_t hook_function(uint64_t addr, HleFn fn) {
    // v3.46 Part 1: route the hook through a per-hook profiling thunk so
    // CPU-SEC can attribute hook time (top 5 by self-time). Falls back to
    // the plain fn when the 512-slot table is full.
    HleFn target_fn = fn;
    if (g_prof_hooks_n < kMaxProfHooks) {
        size_t idx = g_prof_hooks_n++;
        g_prof_hooks[idx] = {fn, addr};
        target_fn = kHookProfThunks[idx];
    }
#if NX_NCE
    return nce::hook(addr, target_fn);
#else
    const LoadedModule* m = module_at(addr);
    const uint64_t off = m ? addr - m->base : 0;
    if (!m || !m->table || off >= m->info->text_size || !m->table[off / 4]) return 0;
    const Fn original = m->table[off / 4];
    m->table[off / 4] = target_fn;
    char name[64];
    std::snprintf(name, sizeof name, "__original_%llx", (unsigned long long)addr);
    return hle_address_or(name, original);  // the original, as a thunk of its own
#endif
}

// ---- dispatch -------------------------------------------------------------------------------------------------

const LoadedModule* module_at(uint64_t addr) {
    for (auto& m : g_modules)
        if (addr - m.base < m.size) return &m;
    return nullptr;
}

// v3.46 Rank 5: the uncached describe() body (binary search over the
// sorted symbol index). Wrapped by describe() below with a 256-entry
// thread-local direct-mapped cache.
static std::string describe_uncached(uint64_t addr) {
    char buf[512];
    if (addr - kThunkBase < kThunkSize) {
        size_t i = (addr - kThunkBase) / 16;
        snprintf(buf, sizeof buf, "hle:%s", i < g_thunks.size() ? g_thunks[i].name.c_str() : "?");
        return buf;
    }
    const LoadedModule* m = module_at(addr);
    if (!m) {
        snprintf(buf, sizeof buf, "%llx", (unsigned long long)addr);
        return buf;
    }
    uint64_t off = addr - m->base;
    // v3.44: nearest preceding function symbol via a one-time sorted index +
    // binary search (O(log N)) instead of a 56,604-entry linear scan (1.81 MB)
    // on every describe() call. Same result as the old scan.
    static std::mutex sym_lock;
    static std::map<const ModuleInfo*, std::vector<const Symbol*>> sorted_syms;
    const std::vector<const Symbol*>* vec = nullptr;
    {
        std::lock_guard lk(sym_lock);
        auto it = sorted_syms.find(m->info);
        if (it == sorted_syms.end()) {
            std::vector<const Symbol*> v;
            v.reserve(m->info->symbol_count);
            for (size_t k = 0; k < m->info->symbol_count; k++) {
                const Symbol& s = m->info->symbols[k];
                if (!s.imported && s.type == 2) v.push_back(&s);
            }
            std::sort(v.begin(), v.end(), [](const Symbol* a, const Symbol* b) { return a->value < b->value; });
            it = sorted_syms.emplace(m->info, std::move(v)).first;
        }
        vec = &it->second;
    }
    const Symbol* best = nullptr;
    if (!vec->empty()) {
        auto it = std::upper_bound(vec->begin(), vec->end(), off,
                                   [](uint64_t val, const Symbol* s) { return val < s->value; });
        if (it != vec->begin()) best = *std::prev(it);
    }
    if (best && off - best->value < 0x10000)
        snprintf(buf, sizeof buf, "%s+%llx (%s+%llx)", m->info->name, (unsigned long long)off, best->name,
                 (unsigned long long)(off - best->value));
    else
        snprintf(buf, sizeof buf, "%s+%llx", m->info->name, (unsigned long long)off);
    return buf;
}

std::string describe(uint64_t addr) {
    // v3.46 Part 1: measure describe() time on the render thread (CPU-SEC SUB bucket).
    struct DescProfScope {
        uint64_t t0;
        DescProfScope() : t0(t_cpu_sec.is_render_thread ? plat::monotonic_ns() : 0) {}
        ~DescProfScope() {
            if (t0 != 0) {
                t_cpu_sec.desc_ns += plat::monotonic_ns() - t0;
                t_cpu_sec.desc_calls++;
            }
        }
    } desc_prof_scope;
    // v3.46 Rank 5: 256-entry thread-local direct-mapped cache, indexed by
    // (addr >> 2) & 255. describe() is called ~45-50x/frame in story mode
    // (mostly return addresses, highly repetitive), so a hit skips the
    // module lookup + binary search + snprintf entirely. Results are stable
    // once modules are loaded (thunk names and symbols never change).
    struct DescCacheEntry {
        uint64_t addr = 0;
        bool valid = false;
        char text[512];
    };
    thread_local DescCacheEntry t_desc_cache[256];
    DescCacheEntry& e = t_desc_cache[(addr >> 2) & 255];
    if (e.valid && e.addr == addr) return std::string(e.text);
    std::string r = describe_uncached(addr);
    e.addr = addr;
    e.valid = true;
    std::snprintf(e.text, sizeof e.text, "%s", r.c_str());
    return r;
}

void backtrace(CPU& c);

// Indirect calls (every blr of the game) look the target up here: the modules' text ranges in a small flat array.
struct FastModule {
    uint64_t base, text_size;
    const Fn* table;
};
FastModule g_fast[4];
size_t g_fast_count = 0;

// The HLE function of thunk `index`, on c (call() for thunk addresses; nce_dispatch for the guest's calls to them).
void hle_invoke(CPU& c, size_t index) {
    if (index >= g_thunks.size()) fatal("call to an HLE thunk never handed out (%zu), lr %s", index, describe(c.x[30]).c_str());
    const Thunk& th = g_thunks[index];
    if (g_trace) log("hle %s", th.name.c_str());
    // v3.67-diag HEARTBEAT: remember the last HLE call (bounded, no alloc,
    // no lock, no logging in this hot path).
    std::strncpy(g_hb_last_hle, th.name.c_str(), sizeof g_hb_last_hle - 1);
    g_hb_last_hle[sizeof g_hb_last_hle - 1] = '\0';
    const char* prev = t_missing_name;
    t_missing_name = th.name.c_str();
    KThread* kt = self_thread();
    if (kt) kt->hle.store(t_missing_name, std::memory_order_relaxed);
    // v3.46 Part 1: attribute HLE time on the render thread (GL vs other).
    if (t_cpu_sec.is_render_thread) {
        bool is_gl = (index < kMaxProfHle && g_hle_is_gl[index] != 0);
        uint32_t idx16 = (index < kMaxProfHle) ? uint32_t(index) : 0u;
        uint32_t st = is_gl ? kCpuStateHleGl : (kCpuStateHleOther | (idx16 << 16));
        if (!is_gl) {
            t_cpu_sec.hle_other_calls++;
            if (index < kMaxProfHle) t_cpu_sec.hle_calls[index]++;
        }
        uint32_t prev_st = cpu_prof_switch(st);
        th.fn(c);
        cpu_prof_switch(prev_st);
    } else {
        th.fn(c);
    }
    t_missing_name = prev;
    if (kt) kt->hle.store(prev, std::memory_order_relaxed);
}

#if NX_NCE
// Native execution: guest code runs on the host CPU (nce.cpp); only the thunks are host functions.
void call(CPU& c, uint64_t t) {
    if (t - kThunkBase < kThunkSize) return hle_invoke(c, (t - kThunkBase) / 16);
    // v3.46 Part 1: attribute native guest execution time (NceGuest bucket).
    uint32_t prev = cpu_prof_switch(kCpuStateNceGuest);
    nce::enter(c, t);
    cpu_prof_switch(prev);
}
#else
void call(CPU& c, uint64_t t) {
    for (size_t k = 0; k < g_fast_count; k++) {
        const FastModule& m = g_fast[k];
        uint64_t off = t - m.base;
        if (off < m.text_size) [[likely]] {
            Fn fn = m.table[off >> 2];
            if (!fn) [[unlikely]] {
                for (int k = 0; k < 31; k += 4)
                    log("  x%-2d %016llx %016llx %016llx %016llx", k, (unsigned long long)c.x[k],
                        (unsigned long long)c.x[k + 1], (unsigned long long)c.x[k + 2],
                        (unsigned long long)(k + 3 < 31 ? c.x[k + 3] : c.x[31]));
                backtrace(c);
                fatal("call into the middle of a function: %s (lr %s)", describe(t).c_str(), describe(c.x[30]).c_str());
            }
            fn(c);
            return;
        }
    }
    uint64_t off = t - kThunkBase;
    if (off < kThunkSize && off / 16 < g_thunks.size()) return hle_invoke(c, off / 16);
    fatal("call to %llx (%s), lr %s", (unsigned long long)t, describe(t).c_str(), describe(c.x[30]).c_str());
}
#endif

// ---- v3.46: CPU-SEC profiler (non-GL CPU time attribution) --------------------------------------

// v3.63 item 8 (FPS 1): CPU-SEC clock reads are a no-op unless profiling
// is on (NX_CPU_PROFILE=1, default OFF). The gate lives here: with it off,
// is_render_thread never becomes true, so cpu_prof_switch and every other
// cpu_prof_* helper return immediately without a monotonic_ns() call.
static bool cpu_profile_on() {
    static const bool on = [] {
        const char* e = std::getenv("NX_CPU_PROFILE");
        return e && std::strcmp(e, "1") == 0;
    }();
    return on;
}

void cpu_prof_mark_render_thread() {
    if (!cpu_profile_on()) return;
    if (!t_cpu_sec.is_render_thread) {
        t_cpu_sec.is_render_thread = true;
        uint64_t now = plat::monotonic_ns();
        t_cpu_sec.last_ts = now;
        t_cpu_sec.sec_start_ns = now;
    }
}

uint32_t cpu_prof_enter_svc() {
    if (!t_cpu_sec.is_render_thread) return kCpuStateOutside;
    t_cpu_sec.svc_calls++;
    return cpu_prof_switch(kCpuStateSvc);
}

void cpu_prof_exit_svc(uint32_t prev_state, uint32_t /*svc_id*/) {
    if (!t_cpu_sec.is_render_thread) return;
    cpu_prof_switch(prev_state);
}

void cpu_prof_add_present(uint64_t total_ns, uint64_t gl_drv_ns) {
    if (!t_cpu_sec.is_render_thread) return;
    t_cpu_sec.present_tot_ns += total_ns;
    t_cpu_sec.present_drv_ns += gl_drv_ns;
}

void cpu_prof_add_overlay(uint64_t total_ns, uint64_t gl_drv_ns) {
    if (!t_cpu_sec.is_render_thread) return;
    t_cpu_sec.overlay_tot_ns += total_ns;
    t_cpu_sec.overlay_drv_ns += gl_drv_ns;
}

void cpu_prof_on_frame_swap(uint64_t swap_ns, uint64_t /*frame_gl_tot_ns*/, uint64_t frame_gl_drv_ns) {
    cpu_prof_mark_render_thread();
    // Flush time up to swap completion and subtract blocking eglSwapBuffers time from hle_gl_self_ns:
    uint32_t cur = t_cpu_sec.cur_state;
    cpu_prof_switch(cur);
    if (t_cpu_sec.hle_gl_self_ns >= swap_ns) t_cpu_sec.hle_gl_self_ns -= swap_ns;
    else t_cpu_sec.hle_gl_self_ns = 0;
    t_cpu_sec.swap_ns += swap_ns;
    t_cpu_sec.frames++;

    uint64_t now = t_cpu_sec.last_ts;
    uint64_t win_ns = now - t_cpu_sec.sec_start_ns;
    if (win_ns < 1'000'000'000ull) return;

    static uint32_t s_cpu_sec_idx = 0;
    ++s_cpu_sec_idx;
    double inv_f = t_cpu_sec.frames ? (1.0 / double(t_cpu_sec.frames)) : 1.0;
    auto to_ms = [](uint64_t ns) { return double(ns) / 1e6; };

    uint64_t pres_cpu_ns = t_cpu_sec.present_tot_ns > t_cpu_sec.present_drv_ns
                         ? (t_cpu_sec.present_tot_ns - t_cpu_sec.present_drv_ns) : 0;
    uint64_t ovl_cpu_ns  = t_cpu_sec.overlay_tot_ns > t_cpu_sec.overlay_drv_ns
                         ? (t_cpu_sec.overlay_tot_ns - t_cpu_sec.overlay_drv_ns) : 0;
    uint64_t deduct_ns   = frame_gl_drv_ns + t_cpu_sec.present_tot_ns + t_cpu_sec.overlay_tot_ns;
    uint64_t gl_wrap_cpu_ns = t_cpu_sec.hle_gl_self_ns > deduct_ns
                            ? (t_cpu_sec.hle_gl_self_ns - deduct_ns) : 0;

    uint64_t work_ns = t_cpu_sec.nce_guest_ns + t_cpu_sec.hooks_self_ns +
                       t_cpu_sec.hle_other_self_ns + t_cpu_sec.hle_gl_self_ns + t_cpu_sec.svc_self_ns;

    // Top 5 game.cpp hooks by exclusive self-time:
    int top_h[5] = {-1, -1, -1, -1, -1};
    for (size_t i = 0; i < g_prof_hooks_n; i++) {
        if (t_cpu_sec.hook_calls[i] == 0) continue;
        for (int k = 0; k < 5; k++) {
            if (top_h[k] < 0 || t_cpu_sec.hook_self_ns[i] > t_cpu_sec.hook_self_ns[top_h[k]]) {
                for (int m = 4; m > k; m--) top_h[m] = top_h[m - 1];
                top_h[k] = (int)i;
                break;
            }
        }
    }
    uint64_t main_base = g_modules.empty() ? 0x4000000000ull : g_modules[0].base;
    char top_hooks_buf[320];
    size_t hp = 0;
    top_hooks_buf[0] = '\0';
    for (int k = 0; k < 5 && top_h[k] >= 0; k++) {
        int idx = top_h[k];
        uint64_t off = g_prof_hooks[idx].guest_addr - main_base;
        int w = std::snprintf(top_hooks_buf + hp, sizeof(top_hooks_buf) - hp,
                              "%s+0x%llx:%.2fms/%u", k ? " " : "",
                              (unsigned long long)off,
                              to_ms(t_cpu_sec.hook_self_ns[idx]),
                              t_cpu_sec.hook_calls[idx]);
        if (w > 0 && hp + (size_t)w < sizeof(top_hooks_buf)) hp += (size_t)w;
    }

    // Top 3 non-GL HLE thunks by exclusive self-time (using g_thunks[idx].name):
    int top_hle[3] = {-1, -1, -1};
    size_t max_hle = std::min(g_thunks.size(), kMaxProfHle);
    for (size_t i = 0; i < max_hle; i++) {
        if (g_hle_is_gl[i] || t_cpu_sec.hle_calls[i] == 0) continue;
        for (int k = 0; k < 3; k++) {
            if (top_hle[k] < 0 || t_cpu_sec.hle_self_ns[i] > t_cpu_sec.hle_self_ns[top_hle[k]]) {
                for (int m = 2; m > k; m--) top_hle[m] = top_hle[m - 1];
                top_hle[k] = (int)i;
                break;
            }
        }
    }
    char top_hle_buf[256];
    size_t lp = 0;
    top_hle_buf[0] = '\0';
    for (int k = 0; k < 3 && top_hle[k] >= 0; k++) {
        int idx = top_hle[k];
        int w = std::snprintf(top_hle_buf + lp, sizeof(top_hle_buf) - lp,
                              "%s%s:%.2fms/%u", k ? " " : "",
                              g_thunks[idx].name.c_str(),
                              to_ms(t_cpu_sec.hle_self_ns[idx]),
                              t_cpu_sec.hle_calls[idx]);
        if (w > 0 && lp + (size_t)w < sizeof(top_hle_buf)) lp += (size_t)w;
    }

    log("fsn: CPU-SEC sec=%u frames=%u work=%.2fms(%.2fms/f) | "
        "nce=%.2fms(%.2fms/f) hooks=%.2fms(%.2fms/f,n=%llu) "
        "hle_other=%.2fms(%.2fms/f,n=%llu) gl_wrap=%.2fms(%.2fms/f) "
        "present_cpu=%.2fms(%.2fms/f,tot=%.2fms) ovl_cpu=%.2fms(tot=%.2fms) "
        "svc=%.2fms(%.2fms/f,n=%llu) | SUB: log=%.2fms(%.2fms/f,n=%llu) desc=%.2fms(%.2fms/f,n=%llu) | "
        "top_hooks=[%s] top_hle=[%s]",
        s_cpu_sec_idx, t_cpu_sec.frames,
        to_ms(work_ns), to_ms(work_ns) * inv_f,
        to_ms(t_cpu_sec.nce_guest_ns), to_ms(t_cpu_sec.nce_guest_ns) * inv_f,
        to_ms(t_cpu_sec.hooks_self_ns), to_ms(t_cpu_sec.hooks_self_ns) * inv_f, (unsigned long long)t_cpu_sec.hooks_calls,
        to_ms(t_cpu_sec.hle_other_self_ns), to_ms(t_cpu_sec.hle_other_self_ns) * inv_f, (unsigned long long)t_cpu_sec.hle_other_calls,
        to_ms(gl_wrap_cpu_ns), to_ms(gl_wrap_cpu_ns) * inv_f,
        to_ms(pres_cpu_ns), to_ms(pres_cpu_ns) * inv_f, to_ms(t_cpu_sec.present_tot_ns),
        to_ms(ovl_cpu_ns), to_ms(t_cpu_sec.overlay_tot_ns),
        to_ms(t_cpu_sec.svc_self_ns), to_ms(t_cpu_sec.svc_self_ns) * inv_f, (unsigned long long)t_cpu_sec.svc_calls,
        to_ms(t_cpu_sec.log_ns), to_ms(t_cpu_sec.log_ns) * inv_f, (unsigned long long)t_cpu_sec.log_calls,
        to_ms(t_cpu_sec.desc_ns), to_ms(t_cpu_sec.desc_ns) * inv_f, (unsigned long long)t_cpu_sec.desc_calls,
        top_hooks_buf, top_hle_buf);

    // Reset per-second counters:
    t_cpu_sec.sec_start_ns = plat::monotonic_ns();
    t_cpu_sec.last_ts = t_cpu_sec.sec_start_ns;
    t_cpu_sec.frames = 0;
    t_cpu_sec.nce_guest_ns = 0;
    t_cpu_sec.hooks_self_ns = 0;
    t_cpu_sec.hle_other_self_ns = 0;
    t_cpu_sec.hle_gl_self_ns = 0;
    t_cpu_sec.svc_self_ns = 0;
    t_cpu_sec.swap_ns = 0;
    t_cpu_sec.present_tot_ns = 0;
    t_cpu_sec.present_drv_ns = 0;
    t_cpu_sec.overlay_tot_ns = 0;
    t_cpu_sec.overlay_drv_ns = 0;
    t_cpu_sec.desc_ns = 0;
    t_cpu_sec.desc_calls = 0;
    t_cpu_sec.log_ns = 0;
    t_cpu_sec.log_calls = 0;
    t_cpu_sec.hooks_calls = 0;
    t_cpu_sec.hle_other_calls = 0;
    t_cpu_sec.svc_calls = 0;
    std::memset(t_cpu_sec.hook_self_ns, 0, sizeof(t_cpu_sec.hook_self_ns));
    std::memset(t_cpu_sec.hook_calls, 0, sizeof(t_cpu_sec.hook_calls));
    std::memset(t_cpu_sec.hle_self_ns, 0, sizeof(t_cpu_sec.hle_self_ns));
    std::memset(t_cpu_sec.hle_calls, 0, sizeof(t_cpu_sec.hle_calls));
}

void trace_sp(CPU& c, uint64_t pc) {
    log("sp %llx x19 %llx at %s", (unsigned long long)c.x[31], (unsigned long long)c.x[19], describe(pc).c_str());
}

[[noreturn]] void unimpl(CPU& c, uint64_t pc, const char* what) {
    for (int k = 0; k < 31; k += 4)
        log("  x%-2d %016llx %016llx %016llx %016llx", k, (unsigned long long)c.x[k], (unsigned long long)c.x[k + 1],
            (unsigned long long)c.x[k + 2], (unsigned long long)(k + 3 < 32 ? c.x[k + 3] : 0));
    backtrace(c);
    fatal("unimplemented instruction at %s: %s (lr %s)", describe(pc).c_str(), what, describe(c.x[30]).c_str());
}

// ---- loading and linking --------------------------------------------------------------------------------------

uint64_t find_symbol(const char* name) {
    auto it = g_exports.find(name);
    return it == g_exports.end() ? 0 : it->second;
}

// v2.26 Extractor allow-list, generalized v2.29 to every subsdk: the only subsdk symbols other modules
// may bind to. Everything else in the subsdks stays invisible to the export map, so its previous binding
// (HLE or stub) is preserved.
static bool is_subsdk(const char* name) { return std::strncmp(name, "subsdk", 6) == 0; }
static bool subsdk_allow_listed(const char* name) {
    // v3.21 Path B Argon: movie::Extractor is now HLE (AMediaExtractor) — do NOT
    // allow-list ANY subsdk3 symbol, so MAIN's imports of movie::Extractor
    // resolve via hle_lookup() to the HLE implementations in hle_movie.cpp.
    // (Previously this allow-listed _ZN5movie9Extractor* + _ZTV/_ZTI/_ZTS, which
    // left Extractor NATIVE in subsdk3 — the split-brain that deadlocked
    // SetDataSource because subsdk3 init_array never runs.)
    (void)name;
    return false;
}

// v2.29: index into g_modules of the subsdk owning target, or -1. g_modules is fully built before the
// reloc loop runs, so this scan is valid there.
static long subsdk_owner(uint64_t target) {
    for (size_t j = 0; j < g_modules.size(); j++) {
        const auto& lm = g_modules[j];
        if (is_subsdk(lm.info->name) && target >= lm.base && target < lm.base + lm.size) return (long)j;
    }
    return -1;
}

// HLE functions that only make sense for recompiled code: natively the game's own run (longjmp unwinds the guest
// stack itself; the SDK switches fibers by switching guest stacks, which native code follows).
static bool recompiled_only(const char* name) {
#if NX_NCE
    static const char* const kNames[] = {"longjmp", "_longjmp", "_ZN2nn2os15InitializeFiberEPNS0_9FiberTypeEPFS2_PvES3_S3_mi",
                                         "_ZN2nn2os13FinalizeFiberEPNS0_9FiberTypeE", "_ZN2nn2os13SwitchToFiberEPNS0_9FiberTypeE"};
    for (const char* n : kNames)
        if (std::strcmp(n, name) == 0) return true;
#else
    (void)name;
#endif
    return false;
}

void load_modules(const ModuleInfo* const* mods, size_t count, const std::string& data_dir,
                  const uint8_t* const* images) {
    // v2.26 audit counters for subsdk0, generalized v2.29 to one set per module (indexed by module order,
    // which matches g_modules order): allow_exports/allow_binds per module, sub_kind flat [module*4 + kind].
    std::vector<size_t> allow_exports(count, 0), allow_binds(count, 0);
    std::vector<size_t> sub_kind(count * 4, 0);
    // Map every module first so symbols of all of them are known before relocating.
    for (size_t i = 0; i < count; i++) {
        const ModuleInfo* mi = mods[i];
        uint64_t image = mi->data + mi->data_size;
        uint64_t size = ((mi->bss + mi->bss_size) + 0xFFF) & ~0xFFFull;
        if (std::strcmp(mi->name, "subsdk0") == 0) {
            g_subsdk0_base = mi->base;
            g_subsdk0_size = size;
        }
        if (!commit(mi->base, size)) fatal("cannot commit module %s", mi->name);
        if (images) {  // native execution: the image the NSO reader made (nce/nso.cpp)
            std::memcpy(reinterpret_cast<void*>(mi->base), images[i], image);
        } else {
            std::string path = data_dir + "/" + mi->name + ".bin";
            std::ifstream f(path, std::ios::binary);
            if (!f) fatal("missing %s (run tools/nso2bin.py)", path.c_str());
            f.read(reinterpret_cast<char*>(mi->base), std::streamsize(image));
            if (uint64_t(f.gcount()) != image) fatal("%s: expected %llx bytes", path.c_str(), (unsigned long long)image);
        }
        vm_set(mi->base + mi->text, mi->text_size, kMemCode, 5);
        vm_set(mi->base + mi->ro, mi->ro_size, kMemCode, 1);
        vm_set(mi->base + mi->data, size - mi->data, kMemCodeData, 3);

        LoadedModule lm{mi, mi->base, size, mi->func_count ? new Fn[mi->text_size / 4]() : nullptr};
        for (size_t k = 0; k < mi->func_count; k++) lm.table[mi->funcs[k].offset / 4] = mi->funcs[k].fn;
        g_modules.push_back(lm);
        if (g_fast_count < 4 && lm.table) g_fast[g_fast_count++] = {lm.base, mi->text_size, lm.table};

        for (size_t k = 0; k < mi->symbol_count; k++) {
            const Symbol& s = mi->symbols[k];
            if (s.imported || !s.name[0] || s.bind == 0) continue;  // skip locals
            // v2.26: a subsdk joins the export map ONLY for the Extractor allow-list (a class must not be
            // split across implementations). Everything else keeps its previous binding (HLE or stub).
            if (is_subsdk(mi->name) && !subsdk_allow_listed(s.name)) continue;
            auto it = g_exports.find(s.name);
            if (it == g_exports.end() || s.bind == 1) {  // global beats weak; first global wins
                if (it == g_exports.end()) {
                    g_exports[s.name] = mi->base + s.value;
                    if (is_subsdk(mi->name)) {
                        allow_exports[i]++;
                        log("subsdk allow-list export: %s (from %s) -> %llx", s.name, mi->name,
                            (unsigned long long)(mi->base + s.value));
                    }
                }
            }
        }
        log("loaded %s at %llx (%llu functions, %llu relocs)", mi->name, (unsigned long long)mi->base,
            (unsigned long long)mi->func_count, (unsigned long long)mi->reloc_count);
        // v2.87 MODULE-PHDR (diagnostic only, same load path, no
        // behavior change): the NSO-declared segment layout per
        // module, as parsed by the NSO reader (nce/nso.cpp: text/ro/
        // data from the segment table, bss from the MOD0 rels) plus
        // the committed size. This answers the round-17 p_memsz
        // question for NSO modules (no ELF PT_LOAD here): the
        // declared extent is data + bss, and the commit size is
        // derived from it. If subsdk2's data + bss is ~331 KB,
        // no 18 MiB extent is declared anywhere the reader looks,
        // and H3a-incomplete-mapping (NCE dropped a declared
        // extent) is dead; if data + bss reaches ~0x1200000,
        // it is confirmed. Logged for every module (the code path
        // is generic); subsdk2 is the one the crash turns on.
        log("  v2.87 MODULE-PHDR name=[%s] base=%llx text=[off=%llx size=%llx] ro=[off=%llx size=%llx] data=[off=%llx size=%llx] bss=[off=%llx size=%llx] commit=%llx",
            mi->name, (unsigned long long)mi->base,
            (unsigned long long)mi->text, (unsigned long long)mi->text_size,
            (unsigned long long)mi->ro, (unsigned long long)mi->ro_size,
            (unsigned long long)mi->data, (unsigned long long)mi->data_size,
            (unsigned long long)mi->bss, (unsigned long long)mi->bss_size,
            (unsigned long long)size);
    }

    size_t hle = 0, missing = 0, linked = 0;
    for (size_t j = 0; j < g_modules.size(); j++) {
        auto& lm = g_modules[j];
        const ModuleInfo* mi = lm.info;
        const bool is_sub = is_subsdk(mi->name);
        for (size_t k = 0; k < mi->reloc_count; k++) {
            const Reloc& r = mi->relocs[k];
            uint64_t* slot = reinterpret_cast<uint64_t*>(lm.base + r.offset);
            if (r.type == R_AARCH64_RELATIVE) {
                *slot = lm.base + uint64_t(r.addend);
                continue;
            }
            if (r.type != R_AARCH64_GLOB_DAT && r.type != R_AARCH64_JUMP_SLOT && r.type != R_AARCH64_ABS64) {
                log("%s: relocation type %u at %llx not handled", mi->name, r.type, (unsigned long long)r.offset);
                continue;
            }
            const Symbol& s = mi->symbols[r.sym];
            uint64_t target = 0;
            int kind = 3;  // stub
            if (s.type == 2 || s.imported) {
                if (hle_lookup(s.name) && !recompiled_only(s.name)) {
                    target = hle_address(s.name);
                    hle++;
                    kind = 0;  // HLE
                }
            }
            if (!target) {
                target = find_symbol(s.name);
                if (target) {
                    linked++;
                    kind = 1;  // cross-module
                }
            }
            if (!target && !s.imported) {
                target = lm.base + s.value;
                kind = 2;  // own
            }
            if (!target) {
                // Unresolved: functions get a logging stub; data stays null.
                if (s.type == 2 || s.type == 0) target = hle_address(s.name);
                missing++;
                kind = 3;  // stub
            }
            *slot = target + uint64_t(r.addend);
            // v2.26 audit, generalized v2.29: every subsdk import binding, and every bind from another
            // module into a subsdk (which the allow-list restricts to Extractor symbols — anything else
            // here is a bug).
            static const char* kKindName[] = {"HLE", "cross", "own", "stub"};
            if (is_sub && s.imported) {
                sub_kind[j * 4 + kind]++;
                log("subsdk bind: %s (from %s) -> %s (%llx)", s.name, mi->name, kKindName[kind],
                    (unsigned long long)target);
            } else if (!is_sub) {
                long owner = subsdk_owner(target);
                if (owner >= 0) {
                    allow_binds[owner]++;
                    log("subsdk allow-list bind: %s (from %s) -> %llx", s.name, mi->name,
                        (unsigned long long)target);
                }
            }
        }
    }
    log("linked: %zu to HLE, %zu across modules, %zu unresolved", hle, linked, missing);
    for (size_t j = 0; j < g_modules.size(); j++) {
        const auto& lm = g_modules[j];
        if (!is_subsdk(lm.info->name)) continue;
        log("%s: %zu allow-list exports, %zu binds from other modules; own imports: %zu HLE, %zu cross, "
            "%zu own, %zu stub",
            lm.info->name, allow_exports[j], allow_binds[j], sub_kind[j * 4 + 0], sub_kind[j * 4 + 1],
            sub_kind[j * 4 + 2], sub_kind[j * 4 + 3]);
    }
#if NX_NCE
    for (auto& lm : g_modules) nce::prepare_module(lm);
#endif
}

}  // namespace nx
