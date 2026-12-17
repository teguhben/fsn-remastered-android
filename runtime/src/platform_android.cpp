#include <cstdlib>
#include <EGL/egl.h>
// Android host (NativeActivity): memory (mmap at fixed addresses), pthreads, the app's window (ANativeWindow),
// game controllers + touch, AAudio, the Vulkan loader and android surface, a signal crash handler and
// android_main. Game data lives in the app's external files dir (see docs/ANDROID.md):
//   <files>/analysis/{main,sdk}.bin   module images (tools/nso2bin.py)
//   <files>/extract/romfs/...         the RomFS
//   <files>/user/...                  saves
//   <files>/config.txt                optional: resolution=WxH
#include <aaudio/AAudio.h>
#include <android/log.h>
#include <android/native_window.h>
#include <android/window.h>
#include <android_native_app_glue.h>
#include <android/input.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <jni.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <sys/mman.h>
#include <time.h>
#include <malloc.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <string>
#include <vector>

#define VK_NO_PROTOTYPES
#define VK_USE_PLATFORM_ANDROID_KHR
#include <vulkan/vulkan.h>

#include <nx/game.h>
#include <nx/runtime.h>

#include "kernel.h"
#include "platform.h"
#include "platform_android.h"
#if NX_NCE
#include "nce/nce.h"
#endif

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

namespace nx {
void boot();
// v1.84: MainFrame* (onDraw-entry this) dari game.cpp, dibaca crash
// reporter untuk rantai ONDRAWDIAG. Definisi di scope nx di game.cpp.
extern uint64_t g_ondraw_entry_this;
// v2.13: MAIN base from game.cpp (nx scope, outside its anonymous
// namespace), for the crash-time shader-table walk below.
uint64_t nx_guest_main_base();
}

namespace nx::plat {

namespace {
android_app* g_app = nullptr;
std::string g_root;
std::atomic<ANativeWindow*> g_window{nullptr};
std::mutex g_window_lock;  // pairs window publication/clear with load+acquire in create_window
std::condition_variable g_window_cv;  // v3.67: wakes the parked game thread on INIT_WINDOW / GAINED_FOCUS
std::mutex g_window_cv_mu;  // v3.67: the CV's own mutex (never held across a swap)
std::atomic<uint64_t> g_window_gen{0};  // bumped for every new window
std::atomic<bool> g_visible{false};
// v3.63 item 3 (Bug 3): cached screen size (landscape w/h). screen_size()
// must NEVER block on create_window() — with no window (backgrounded) it
// waits forever, and touch_map() calls it while holding mutex s1_m, so a
// background switch froze the game. Updated on INIT_WINDOW / WINDOW_RESIZED.
std::atomic<uint32_t> g_last_sw{0}, g_last_sh{0};
}  // namespace

// ---- memory ---------------------------------------------------------------------------------------------------

bool reserve(uint64_t addr, uint64_t size) {
    void* p = mmap(reinterpret_cast<void*>(addr), size, PROT_NONE,
                   MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED_NOREPLACE, -1, 0);
    if (p == MAP_FAILED) return false;
    if (uint64_t(p) != addr) {  // old kernels ignore the flag and treat addr as a hint
        munmap(p, size);
        return false;
    }
    return true;
}

bool commit(uint64_t addr, uint64_t size) {
    uint64_t a = addr & ~0xFFFull, e = (addr + size + 0xFFF) & ~0xFFFull;
    return mprotect(reinterpret_cast<void*>(a), e - a, PROT_READ | PROT_WRITE) == 0;
}

void decommit(uint64_t addr, uint64_t size) {
    madvise(reinterpret_cast<void*>(addr), size, MADV_DONTNEED);
    mprotect(reinterpret_cast<void*>(addr), size, PROT_NONE);
}

// ---- threads and time -----------------------------------------------------------------------------------------

struct ThreadStart {
    ThreadFn fn;
    void* arg;
};

static void* thread_entry(void* p) {
    ThreadStart s = *static_cast<ThreadStart*>(p);
    delete static_cast<ThreadStart*>(p);
    s.fn(s.arg);
    return nullptr;
}

void start_thread(ThreadFn fn, void* arg, size_t stack_size) {
    pthread_attr_t a;
    pthread_attr_init(&a);
    pthread_attr_setstacksize(&a, stack_size);
    pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
    pthread_t t;
    auto* start = new ThreadStart{fn, arg};
    const int rc = pthread_create(&t, &a, thread_entry, start);
    if (rc != 0) {
        delete start;  // thread_entry owns it only after successful creation
        nx::log("fsn: FATAL pthread_create failed rc=%d", rc);
        abort();  // fail loudly: without the game thread the main loop would sleep forever
    }
    pthread_attr_destroy(&a);
}

void exit_thread() { pthread_exit(nullptr); }
void exit_process(int code) { _exit(code); }

void sleep_ns(int64_t ns) {
    timespec ts{time_t(ns / 1000000000), long(ns % 1000000000)};
    nanosleep(&ts, nullptr);
}

// Wonder's job system yields after every job item and in its barriers (svc YieldThread; DEBUG.md #44). NX_YIELD=spin:
// a short pause on the core instead of the scheduler (the main thread made ~52 voluntary context switches per frame
// in course, PHASE3.md B5); unset or sched: sched_yield, as before.
void yield() {
    static const bool spin = [] {
        const char* e = std::getenv("NX_YIELD");
        return e && std::strcmp(e, "spin") == 0;
    }();
    if (!spin) {
        sched_yield();
        return;
    }
    for (int k = 0; k < 64; k++) asm volatile("yield" ::: "memory");
}
void set_thread_name(const char* name) { pthread_setname_np(pthread_self(), name); }
int64_t current_thread_id() { return gettid(); }

// ---- sampling profiler (simpleperf is not always allowed on retail phones) ------------------------------------

namespace {
constexpr uint32_t kMaxSamples = 1u << 18;
constexpr int kFrames = 12;
struct Sample {
    int32_t tid;
    uint64_t guest_lr;
    uint64_t pc[kFrames];  // host pc, lr, then return addresses from the frame-pointer chain
};
std::atomic<uint32_t> g_nsamples{0};
Sample* g_samples = nullptr;
const int64_t* g_prof_tids = nullptr;
const uint64_t* const* g_prof_lr = nullptr;
size_t g_prof_count = 0;

void on_sample(int, siginfo_t*, void* uc) {
    uint32_t i = g_nsamples.fetch_add(1, std::memory_order_relaxed);
    if (i >= kMaxSamples) return;
    Sample& s = g_samples[i];
    const mcontext_t& m = static_cast<ucontext_t*>(uc)->uc_mcontext;
    s.tid = gettid();
    s.guest_lr = 0;
    for (size_t k = 0; k < g_prof_count; k++)
        if (g_prof_tids[k] == s.tid) s.guest_lr = *g_prof_lr[k];
    std::memset(s.pc, 0, sizeof s.pc);
    s.pc[0] = m.pc;
    s.pc[1] = m.regs[30];
    // Frame records (fp -> [prev fp, lr]) on this thread's stack only: between sp and sp + 256 MiB, going up.
    uint64_t fp = m.regs[29], lo = m.sp, hi = m.sp + (256ull << 20);
    for (int k = 2; k < kFrames && fp >= lo && fp < hi && (fp & 7) == 0; k++) {
        const uint64_t* rec = reinterpret_cast<const uint64_t*>(fp);
        s.pc[k] = rec[1];
        if (rec[0] <= fp) break;
        fp = rec[0];
    }
}
}  // namespace

bool profile(const int64_t* tids, const uint64_t* const* guest_lr, size_t count, int seconds, const std::string& path) {
    if (!g_samples) g_samples = new Sample[kMaxSamples];
    g_prof_tids = tids;
    g_prof_lr = guest_lr;
    g_prof_count = count;
    g_nsamples = 0;
    struct sigaction sa{};
    sa.sa_sigaction = on_sample;
    sa.sa_flags = SA_SIGINFO | SA_RESTART | SA_ONSTACK;  // never on a guest stack (native execution)
    sigaction(SIGPROF, &sa, nullptr);
    std::vector<timer_t> timers;
    for (size_t k = 0; k < count; k++) {
        // The thread's CPU-time clock (Linux: MAKE_THREAD_CPUCLOCK(tid, CPUCLOCK_SCHED)).
        clockid_t clock = clockid_t((~uint32_t(tids[k]) << 3) | 6);
        sigevent sev{};
        sev.sigev_notify = SIGEV_THREAD_ID;
        sev.sigev_signo = SIGPROF;
        sev.sigev_notify_thread_id = int(tids[k]);
        timer_t t;
        if (timer_create(clock, &sev, &t) != 0) continue;
        itimerspec its{{0, 1'000'000}, {0, 1'000'000}};
        timer_settime(t, 0, &its, nullptr);
        timers.push_back(t);
    }
    sleep_ns(int64_t(seconds) * 1'000'000'000);
    for (timer_t t : timers) timer_delete(t);
    sleep_ns(10'000'000);
    g_prof_count = 0;
    uint32_t n = std::min(g_nsamples.load(), kMaxSamples);
    FILE* f = std::fopen(path.c_str(), "w");
    if (!f) return false;
    Dl_info self{};
    dladdr(reinterpret_cast<void*>(&on_sample), &self);
    for (uint32_t i = 0; i < n; i++) {
        const Sample& s = g_samples[i];
        std::fprintf(f, "%d %llx", s.tid, (unsigned long long)s.guest_lr);
        for (int k = 0; k < kFrames && s.pc[k]; k++) {
            Dl_info d{};
            if (dladdr(reinterpret_cast<void*>(s.pc[k]), &d) && d.dli_fbase) {
                const char* name = d.dli_fbase == self.dli_fbase ? "self" : d.dli_fname;
                const char* slash = std::strrchr(name, '/');
                std::fprintf(f, " %s:%llx", slash ? slash + 1 : name,
                             (unsigned long long)(s.pc[k] - uint64_t(d.dli_fbase)));
            } else {
                std::fprintf(f, " ?:%llx", (unsigned long long)s.pc[k]);
            }
        }
        std::fputc('\n', f);
    }
    std::fclose(f);
    return true;
}

uint64_t monotonic_ns() {
    timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return uint64_t(ts.tv_sec) * 1000000000ull + uint64_t(ts.tv_nsec);
}

// ---- files and output -----------------------------------------------------------------------------------------

FILE* fopen_utf8(const std::string& path, const char* mode) { return std::fopen(path.c_str(), mode); }
int64_t ftell64(FILE* f) { return ftello(f); }
int fseek64(FILE* f, int64_t off, int origin) { return fseeko(f, off, origin); }
uint64_t read_at(FILE* f, int64_t off, void* buf, uint64_t size) {
    // A size that does not fit ssize_t (the game passes -1) reads nothing, as fread did (and the game expects).
    if (size > uint64_t(SSIZE_MAX)) return 0;
    int fd = fileno(f);
    uint64_t done = 0;
    while (done < size) {
        ssize_t n = pread(fd, static_cast<uint8_t*>(buf) + done, size_t(size - done), off + int64_t(done));
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        done += uint64_t(n);
    }
    return done;
}
bool make_dirs(const std::string& path) {
    std::error_code ec;
    std::filesystem::create_directories(path, ec);
    return !ec;
}

void log_line(const char* line) { __android_log_write(ANDROID_LOG_INFO, nx::game::kInfo.id, line); }

std::string data_root() { return g_root; }

// v2.57: the app's PRIVATE files dir (internal storage, ext4)
// — fallback home for transform temp files when memfd is
// unavailable. Never the external data_root (FUSE broke
// unlinked temp files there, proven by the v2.56 run).
std::string internal_files_root() {
    if (g_app && g_app->activity && g_app->activity->internalDataPath)
        return std::string(g_app->activity->internalDataPath);
    return std::string();
}

// The device's locale (Settings > System > Languages) as "es-MX".
std::string system_language() {
    if (!g_app || !g_app->config) return "";
    char lang[2] = {}, country[2] = {};
    AConfiguration_getLanguage(g_app->config, lang);
    AConfiguration_getCountry(g_app->config, country);
    if (!lang[0]) return "";
    std::string s(lang, lang[1] ? 2 : 1);
    if (country[0]) s += "-" + std::string(country, country[1] ? 2 : 1);
    return s;
}

std::string setting(const std::string& key) {
    std::ifstream f(g_root + "/config.txt");
    std::string line;
    while (std::getline(f, line)) {
        while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) line.pop_back();
        auto eq = line.find('=');
        if (eq != std::string::npos && line.substr(0, eq) == key) return line.substr(eq + 1);
    }
    return {};
}

// ---- window ---------------------------------------------------------------------------------------------------

// The window handed out stays valid for good (we hold a reference): Android destroys the activity's window when
// the app goes to the background or the screen locks (APP_CMD_TERM_WINDOW), and until then we wait for one.
void* create_window() {
    for (;;) {
        {
            std::lock_guard lk(g_window_lock);
            ANativeWindow* w = g_window.load(std::memory_order_acquire);
            if (w) {
                ANativeWindow_acquire(w);
                return w;
            }
        }
        sleep_ns(10'000'000);
    }
}

void release_window(void* w) { ANativeWindow_release(static_cast<ANativeWindow*>(w)); }

uint64_t window_generation() { return g_window_gen; }

// Borrowed snapshot only: raw android_window() consumers are not protected against concurrent
// TERM_WINDOW after return; this patch does not convert those consumers to acquired references.
ANativeWindow* android_window() { return g_window.load(std::memory_order_acquire); }  // platform_android.h

// v3.67: acquired reference, safe to use across a TERM_WINDOW — the window
// stays alive until release_window() drops the ref. Non-blocking: null when
// there is no window. Same lock discipline as create_window() above.
ANativeWindow* acquire_window() {
    std::lock_guard lk(g_window_lock);
    ANativeWindow* w = g_window.load(std::memory_order_acquire);
    if (w) ANativeWindow_acquire(w);
    return w;
}

bool window_minimized() { return !g_visible || !g_window; }

// v3.67: sleep (0% CPU) until the window is active again, or the timeout
// elapses. The waiter re-checks window_minimized() on every wake, so a
// TERM_WINDOW between notify and acquire is observed, not assumed away.
bool wait_for_active_window(uint64_t timeout_ms) {
    std::unique_lock lk(g_window_cv_mu);
    g_window_cv.wait_for(lk, std::chrono::milliseconds(timeout_ms),
                         [] { return !window_minimized(); });
    return !window_minimized();
}

void screen_size(uint32_t& w, uint32_t& h) {
    // v3.63 item 3: atomic cache only — NEVER create_window() (blocks
    // forever with no window; touch_map calls this under mutex s1_m).
    // Before the first window, the cache is 0 and w/h are left as the
    // caller's defaults (2400x1080 in touch_map).
    uint32_t sw = g_last_sw.load(std::memory_order_relaxed);
    uint32_t sh = g_last_sh.load(std::memory_order_relaxed);
    if (sw != 0 && sh != 0) { w = sw; h = sh; }
}

// v3.63 item 3: refresh the cached screen size from a live window
// (landscape orientation, like screen_size). Never blocks.
void cache_screen_size(ANativeWindow* win) {
    if (!win) return;
    int32_t a = ANativeWindow_getWidth(win), b = ANativeWindow_getHeight(win);
    if (a > 0 && b > 0) {
        g_last_sw.store(uint32_t(std::max(a, b)), std::memory_order_relaxed);
        g_last_sh.store(uint32_t(std::min(a, b)), std::memory_order_relaxed);
    }
}

// The render size: resolution=WxH if set, else the screen's size times the render scale (render_scale=0.5..1, or
// the GPU's default), never taller than 1080 (the game's art is made for 720p/1080p; more only costs GPU time).
void window_size(uint32_t& w, uint32_t& h) {
    uint32_t sw = 0, sh = 0;
    screen_size(sw, sh);
    std::string r = setting("resolution");
    if (r.empty()) r = setting("NX_RES");
    if (r.empty()) r = setting("RESOLUTION");
    unsigned cw = 0, ch = 0;
    if (!r.empty() && std::sscanf(r.c_str(), "%ux%u", &cw, &ch) == 2 && cw && ch) {
        w = cw;
        h = ch;
        return;
    }
    uint32_t target_h = 0;
    if (r == "360p" || r == "360") target_h = 360;
    else if (r == "480p" || r == "480") target_h = 480;
    else if (r == "720p" || r == "720") target_h = 720;
    else if (r == "1080p" || r == "1080") target_h = 1080;

    if (target_h && sh) {
        float scale = float(target_h) / float(sh);
        w = uint32_t(float(sw) * scale + 0.5f) & ~1u;
        h = target_h & ~1u;
        return;
    }
    std::string rs = setting("render_scale");
    float scale = rs.empty() ? default_render_scale() : std::strtof(rs.c_str(), nullptr);
    scale = std::clamp(scale, 0.25f, 1.0f);
    scale = std::min(scale, 1080.0f / float(sh));
    w = uint32_t(float(sw) * scale + 0.5f) & ~1u;
    h = uint32_t(float(sh) * scale + 0.5f) & ~1u;
}

// A GPU tier from the EGL renderer string (queried once, before the game starts its renderer): current Adreno 7xx
// and 8xx, Mali-G7xx and newer, Immortalis, Xclipse render at 1; Adreno 6xx at 0.85; anything older at 2/3
// (about 720p, the Switch's handheld resolution).
// v3.64 item 8 (Boot 5): the renderer string used to come from a full Vulkan init (load libvulkan.so,
// vkCreateInstance, vkEnumeratePhysicalDevices, vkDestroyInstance) just to read the GPU name —
// wasted boot work for a game that runs on EGL/GLES. It now comes from EGL: the current context
// when one exists, else a 1x1 pbuffer context created and destroyed on the spot (ES2, so it works
// on every device). Any failure falls back to 2/3, the same safe default as before — never a crash,
// and the tier decision for a detected GPU is unchanged.
float default_render_scale() {
    static float scale = [] {
        std::string name;
        // 0x1F01 == GL_RENDERER (no GLES headers in this TU; the value is
        // spelled numerically, like the GL constants in hle_vi.cpp).
        using GlGetStringFn = const unsigned char* (*)(unsigned);
        auto get_string = reinterpret_cast<GlGetStringFn>(::eglGetProcAddress("glGetString"));
        if (get_string && ::eglGetCurrentContext() != EGL_NO_CONTEXT) {
            const unsigned char* r = get_string(0x1F01);
            if (r) name = reinterpret_cast<const char*>(r);
        }
        if (name.empty() && get_string) {
            EGLDisplay d = ::eglGetDisplay(EGL_DEFAULT_DISPLAY);
            if (d != EGL_NO_DISPLAY && ::eglInitialize(d, nullptr, nullptr)) {
                EGLint cfg_attrs[] = {EGL_SURFACE_TYPE, EGL_PBUFFER_BIT, EGL_RENDERABLE_TYPE, EGL_OPENGL_ES2_BIT, EGL_NONE};
                EGLConfig cfg = nullptr;
                EGLint n = 0;
                if (::eglChooseConfig(d, cfg_attrs, &cfg, 1, &n) && n > 0 && cfg) {
                    EGLint pb_attrs[] = {EGL_WIDTH, 1, EGL_HEIGHT, 1, EGL_NONE};
                    EGLSurface s = ::eglCreatePbufferSurface(d, cfg, pb_attrs);
                    if (s != EGL_NO_SURFACE) {
                        EGLint ctx_attrs[] = {EGL_CONTEXT_CLIENT_VERSION, 2, EGL_NONE};
                        EGLContext ctx = ::eglCreateContext(d, cfg, EGL_NO_CONTEXT, ctx_attrs);
                        if (ctx != EGL_NO_CONTEXT) {
                            if (::eglMakeCurrent(d, s, s, ctx)) {
                                const unsigned char* r = get_string(0x1F01);
                                if (r) name = reinterpret_cast<const char*>(r);
                                ::eglMakeCurrent(d, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT);
                            }
                            ::eglDestroyContext(d, ctx);
                        }
                        ::eglDestroySurface(d, s);
                    }
                }
                // No eglTerminate: the display stays initialized for the real renderer.
            }
        }
        float s = 2.0f / 3;
        if (!name.empty()) {
            int adreno = 0, mali = 0;
            std::sscanf(name.c_str() + (name.find("Adreno") != std::string::npos ? name.find("Adreno") : name.size()),
                        "Adreno (TM) %d", &adreno);
            if (auto m = name.find("Mali-G"); m != std::string::npos) std::sscanf(name.c_str() + m, "Mali-G%d", &mali);
            if (adreno >= 700 || mali >= 710 || name.find("Immortalis") != std::string::npos ||
                name.find("Xclipse") != std::string::npos)
                s = 1.0f;
            else if (adreno >= 610 || mali >= 76)
                s = 0.85f;
            nx::log("gpu: %s -> default render scale %.2f", name.c_str(), s);
        }
        return s;
    }();
    return scale;
}

// ---- Vulkan ---------------------------------------------------------------------------------------------------

void* vulkan_get_instance_proc_addr() {
    void* lib = dlopen("libvulkan.so", RTLD_NOW | RTLD_LOCAL);
    return lib ? dlsym(lib, "vkGetInstanceProcAddr") : nullptr;
}

const char* vulkan_surface_extension() { return VK_KHR_ANDROID_SURFACE_EXTENSION_NAME; }

int vulkan_create_surface(void* instance, void* native_window, uint64_t* surface, void* gipa) {
    ANativeWindow* win = static_cast<ANativeWindow*>(native_window);
    uint32_t rw = 0, rh = 0;
    window_size(rw, rh);
    if (win && rw && rh) {
        int32_t cur_w = ANativeWindow_getWidth(win), cur_h = ANativeWindow_getHeight(win);
        bool portrait = cur_w < cur_h;
        int32_t bw = int32_t(portrait ? std::min(rw, rh) : std::max(rw, rh));
        int32_t bh = int32_t(portrait ? std::max(rw, rh) : std::min(rw, rh));
        int r_geom = ANativeWindow_setBuffersGeometry(win, bw, bh, 0);
        nx::log("android: setBuffersGeometry %dx%d (screen %dx%d) -> %d", bw, bh, cur_w, cur_h, r_geom);
    }
    auto create = reinterpret_cast<PFN_vkCreateAndroidSurfaceKHR>(reinterpret_cast<PFN_vkGetInstanceProcAddr>(gipa)(
        static_cast<VkInstance>(instance), "vkCreateAndroidSurfaceKHR"));
    VkAndroidSurfaceCreateInfoKHR ci{VK_STRUCTURE_TYPE_ANDROID_SURFACE_CREATE_INFO_KHR};
    ci.window = win;
    VkSurfaceKHR s = VK_NULL_HANDLE;
    VkResult r = create(static_cast<VkInstance>(instance), &ci, nullptr, &s);
    *surface = reinterpret_cast<uint64_t>(s);
    return r;
}

}  // namespace nx::plat

// ---- crash handler and entry ----------------------------------------------------------------------------------

// v2.20-diag-focus: forward declaration (defined below, before ANativeActivity_onCreate); on_cmd uses it.
static unsigned long long v220_now_ms();

namespace {

struct sigaction g_previous[32];  // the handlers before ours (debuggerd's)

void crash(int sig, siginfo_t* info, void* uc) {
    // v3.63 item 2 (Bug 2): the old handler called nx::log() throughout
    // (crash report, maps lookup, fault-page dump, backtrace) — but
    // nx::log() takes g_log_lock, which is NOT async-signal-safe: a fault
    // while any thread holds the log lock deadlocked the handler instead
    // of crashing cleanly. The handler now does NO logging at all: one
    // atomic entry counter, the write-watch check (atomics + mprotect
    // only), a single raw write(2) line for a fatal fault, then the
    // chain to the previous handler (Android debuggerd writes the
    // tombstone — registers + backtrace — which is the authoritative
    // crash report) and _exit.
    static std::atomic<int> s_v201_crash_entry{0};
    const int entry = s_v201_crash_entry.fetch_add(1, std::memory_order_relaxed) + 1;
    if ((sig == SIGSEGV || sig == SIGBUS) && nx::plat::write_watch_fault(info->si_addr)) {
        return;  // write_watch.cpp
    }
    // Fatal fault: one minimal line, raw write(2) only — no mutex, no
    // stdio, no allocation. Best effort into the nx.log file as well
    // (g_root is set once at startup; read-only here).
    {
        char buf[256];
        int n = std::snprintf(buf, sizeof buf,
            "CRASH: signal %d, fault address %p, tid=%lld (entry #%d)\n",
            sig, info->si_addr, (long long)gettid(), entry);
        if (n > 0) {
            (void)::write(STDERR_FILENO, buf, (size_t)n);
            // g_root lives in nx::plat's anonymous namespace (set once at
            // startup; read-only here) — qualified access, no allocation.
            if (!nx::plat::g_root.empty()) {
                char path[1024];
                int pn = std::snprintf(path, sizeof path, "%s/nx.log", nx::plat::g_root.c_str());
                if (pn > 0 && pn < (int)sizeof path) {
                    int fd = ::open(path, O_WRONLY | O_APPEND | O_CREAT, 0644);
                    if (fd >= 0) { (void)::write(fd, buf, (size_t)n); (void)::close(fd); }
                }
            }
        }
    }
    // Hand the signal to the previous handler, Android's debuggerd: it logs the host backtrace (a tombstone).
    const struct sigaction& prev = g_previous[sig];
    if (prev.sa_flags & SA_SIGINFO) {
        if (prev.sa_sigaction) prev.sa_sigaction(sig, info, uc);
    } else if (prev.sa_handler != SIG_DFL && prev.sa_handler != SIG_IGN && prev.sa_handler) {
        prev.sa_handler(sig);
    }
    _exit(128 + sig);
}

void game_thread(void*) {
    try {
        nx::boot();
    } catch (const nx::LongJmp& j) {
        nx::fatal("longjmp to buffer %llx with no setjmp frame", (unsigned long long)j.buf);
    } catch (const std::exception& e) {
        nx::fatal("host exception: %s", e.what());
    }
}

void request_immersive();  // below: runs on the UI thread

// The panel's refresh while the game shows (Android 11+): 60 Hz, the rate of our vsync event (hle_vi.cpp) and the
// most the game presents. A 90 Hz panel (Lenovo Tab M11) showed a 30 fps frame for 3 refreshes or, when a present
// landed next to a refresh, 2 or 4: uneven motion in films and cutscenes. NX_WINDOW_HZ=<hz>: another rate, 0: leave
// the panel's own.
void request_frame_rate(ANativeWindow* w) {
    // Android 12+: the switch even when it is not seamless (60 <-> 90 Hz on the Tab M11 is not: the plain request
    // was accepted and ignored); Android 11: the plain request.
    using SetFrameRate = int32_t (*)(ANativeWindow*, float, int8_t);
    using SetFrameRateStrategy = int32_t (*)(ANativeWindow*, float, int8_t, int8_t);
    static void* lib = dlopen("libandroid.so", RTLD_NOW | RTLD_LOCAL);
    static const auto set = reinterpret_cast<SetFrameRate>(lib ? dlsym(lib, "ANativeWindow_setFrameRate") : nullptr);
    static const auto set_always = reinterpret_cast<SetFrameRateStrategy>(
        lib ? dlsym(lib, "ANativeWindow_setFrameRateWithChangeStrategy") : nullptr);
    const char* e = getenv("NX_WINDOW_HZ");
    const float hz = e ? float(std::atof(e)) : 60.0f;
    if (!w || hz <= 0) return;
    if (!set && !set_always) return nx::log("android: no ANativeWindow_setFrameRate (Android 10 or older): the panel's own rate");
    int32_t r = set_always ? set_always(w, hz, 1 /* COMPATIBILITY_FIXED_SOURCE */, 1 /* CHANGE_FRAME_RATE_ALWAYS */)
                           : set(w, hz, 1);
    nx::log("android: window frame rate %.0f Hz requested (%d%s)", double(hz), int(r), set_always ? ", even if not seamless" : "");
}

void on_cmd(android_app* app, int32_t cmd) {
    using namespace nx::plat;
    // v2.20-diag-focus (PASSIVE): every lifecycle command, with input-queue state at INPUT_CHANGED
    // (pre_exec already ran, so inputQueue reflects the attach).
    nx::log("fsn: v2.20 CMD cmd=%d ms=%llu window=%p inputQueue=%p", (int)cmd,
            (unsigned long long)v220_now_ms(), (void*)app->window, (void*)app->inputQueue);
    if (cmd == APP_CMD_INPUT_CHANGED)
        nx::log("fsn: v2.20 INPUTCHANGED inputQueue=%p pendingInputQueue=%p window=%p onInputEvent_ok=%d",
                (void*)app->inputQueue, (void*)app->pendingInputQueue, (void*)app->window,
                app->onInputEvent == on_input ? 1 : 0);
    switch (cmd) {
        case APP_CMD_INIT_WINDOW: {
            {
                std::lock_guard lk(g_window_lock);
                ANativeWindow* old = g_window.exchange(nullptr, std::memory_order_acq_rel);
                if (old) ANativeWindow_release(old);
                if (app->window) ANativeWindow_acquire(app->window);
                // v3.67 (Bug 6): publish the generation, the visibility flag
                // and the screen-size cache BEFORE the window pointer itself,
                // all under g_window_lock, so no other thread can observe a
                // new window with a stale generation / visibility.
                g_window_gen++;
                g_visible.store(app->window != nullptr, std::memory_order_release);
                cache_screen_size(app->window);  // v3.63 item 3: screen-size cache
                g_window.store(app->window, std::memory_order_release);
            }
            g_window_cv.notify_all();  // v3.67: wake the parked game thread
            request_frame_rate(app->window);
            request_immersive();
            break;
        }
        case APP_CMD_WINDOW_RESIZED:  // v3.63 item 3: rotation/resize refreshes the screen-size cache
            cache_screen_size(app->window);
            break;
        case APP_CMD_TERM_WINDOW: {  // the window goes away once this returns
            // v3.67 (Bug 6): visibility goes false FIRST, then the window
            // is swapped out under the lock.
            g_visible.store(false, std::memory_order_release);
            {
                std::lock_guard lk(g_window_lock);
                ANativeWindow* old = g_window.exchange(nullptr, std::memory_order_acq_rel);
                if (old) ANativeWindow_release(old);
            }
            break;
        }
        case APP_CMD_GAINED_FOCUS:
            g_visible = g_window != nullptr;
            g_window_cv.notify_all();  // v3.67: wake the parked game thread
            request_immersive();  // bars shown by a swipe hide again
            break;
        case APP_CMD_LOST_FOCUS:
            break;
        case APP_CMD_PAUSE:  // home, app switcher, screen off: the game holds (no window), so does its sound
            audio_pause(true);
            break;
        case APP_CMD_RESUME:
            audio_pause(false);
            break;
    }
}

}  // namespace

// ---- immersive mode: the status and navigation bars hidden (a swipe from an edge shows them for a moment) --------
// Only the UI thread may touch the window's views; android_main runs on another. Our ANativeActivity_onCreate (on
// the UI thread) registers a pipe with the UI thread's looper: writing a byte to it runs the request there.

extern "C" void glue_ANativeActivity_onCreate(ANativeActivity* activity, void* saved, size_t size);

namespace {

ANativeActivity* g_activity = nullptr;
int g_ui_pipe[2] = {-1, -1};

void hide_system_bars(JNIEnv* env, jobject activity) {
    jclass act = env->GetObjectClass(activity);
    jobject window = env->CallObjectMethod(activity, env->GetMethodID(act, "getWindow", "()Landroid/view/Window;"));
    if (env->ExceptionCheck() || !window) {
        env->ExceptionClear();
        return;
    }
    jclass winc = env->GetObjectClass(window);
    jmethodID get_ctl = env->GetMethodID(winc, "getInsetsController", "()Landroid/view/WindowInsetsController;");
    if (env->ExceptionCheck()) env->ExceptionClear();
    jobject ctl = get_ctl ? env->CallObjectMethod(window, get_ctl) : nullptr;
    if (env->ExceptionCheck()) env->ExceptionClear(), ctl = nullptr;
    if (ctl) {  // Android 11+
        jclass cc = env->GetObjectClass(ctl);
        jclass types = env->FindClass("android/view/WindowInsets$Type");
        jint bars = env->CallStaticIntMethod(types, env->GetStaticMethodID(types, "systemBars", "()I"));
        env->CallVoidMethod(ctl, env->GetMethodID(cc, "setSystemBarsBehavior", "(I)V"), 2);  // show transient by swipe
        env->CallVoidMethod(ctl, env->GetMethodID(cc, "hide", "(I)V"), bars);
    } else {  // Android 10: immersive sticky | hide navigation | fullscreen | layout stable/hide navigation/fullscreen
        jobject decor = env->CallObjectMethod(window, env->GetMethodID(winc, "getDecorView", "()Landroid/view/View;"));
        if (decor)
            env->CallVoidMethod(decor, env->GetMethodID(env->GetObjectClass(decor), "setSystemUiVisibility", "(I)V"), 0x1706);
    }
    if (env->ExceptionCheck()) env->ExceptionClear();
}

int on_ui_request(int fd, int, void*) {
    char buf[16];
    while (read(fd, buf, sizeof buf) > 0) {
    }
    if (g_activity) hide_system_bars(g_activity->env, g_activity->clazz);
    return 1;
}

void request_immersive() {
    char c = 1;
    if (g_ui_pipe[1] >= 0) (void)write(g_ui_pipe[1], &c, 1);
}

}  // namespace

// Frames presented so far, for the launcher's FPS counter (GameActivity.nativeFrames, in the game's own process).
// v3.64 item 3 (Bug 6): the symbol used the old wonderrecomp package name, so it could never link
// against GameActivity in io.github.fsnrecomp (UnsatisfiedLinkError if ever called). Renamed to the
// real package. No Java declaration calls it today, so this only cleans up a dead registration —
// but nx::g_frame is now actually incremented on the GLES path (hle_vi.cpp egl_swap_buffers_v223),
// so the counter is meaningful if Java ever reads it.
extern "C" JNIEXPORT jlong JNICALL Java_io_github_fsnrecomp_GameActivity_nativeFrames(JNIEnv*, jclass) {
    return jlong(nx::g_frame.load());
}

// ---- v2.20-diag-focus (PASSIVE: log only, no behavior change) -------------------------------------------
// Claude's sharper instrument for the dead-input investigation: UI-thread callback logs (which fire even
// if android_main's loop is stuck), command + input-queue state, and a watchdog heartbeat.
static unsigned long long v220_now_ms() {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (unsigned long long)ts.tv_sec * 1000ull + (unsigned long long)ts.tv_nsec / 1000000ull;
}

static std::atomic<unsigned long long> g_v220_passes{0};
static std::atomic<unsigned long long> g_v220_main{0};
static std::atomic<unsigned long long> g_v220_input{0};
static std::atomic<unsigned long long> g_v220_other{0};
static std::atomic<unsigned long long> g_v220_timeout{0};
static std::atomic<unsigned long long> g_v220_wake{0};
static std::atomic<unsigned long long> g_v220_cb{0};
static std::atomic<unsigned long long> g_v220_err{0};
static std::atomic<int> g_v220_looper_ok{-1};

static void v220_count_ret(int r) {
    if (r == LOOPER_ID_MAIN) ++g_v220_main;
    else if (r == LOOPER_ID_INPUT) ++g_v220_input;
    else if (r >= 0) ++g_v220_other;
    else if (r == -1) ++g_v220_wake;
    else if (r == -2) ++g_v220_cb;
    else if (r == -3) ++g_v220_timeout;
    else ++g_v220_err;
}

static void (*v220_orig_window_created)(ANativeActivity*, ANativeWindow*) = nullptr;
static void (*v220_orig_window_destroyed)(ANativeActivity*, ANativeWindow*) = nullptr;
static void (*v220_orig_focus_changed)(ANativeActivity*, int) = nullptr;
static void (*v220_orig_input_created)(ANativeActivity*, AInputQueue*) = nullptr;
static void (*v220_orig_input_destroyed)(ANativeActivity*, AInputQueue*) = nullptr;

static void v220_onNativeWindowCreated(ANativeActivity* activity, ANativeWindow* window) {
    nx::log("fsn: v2.20 UI-WINDOW-CREATED window=%p ms=%llu", (void*)window, (unsigned long long)v220_now_ms());
    if (v220_orig_window_created) v220_orig_window_created(activity, window);
}

static void v220_onNativeWindowDestroyed(ANativeActivity* activity, ANativeWindow* window) {
    nx::log("fsn: v2.20 UI-WINDOW-DESTROYED window=%p ms=%llu", (void*)window, (unsigned long long)v220_now_ms());
    if (v220_orig_window_destroyed) v220_orig_window_destroyed(activity, window);
}

static void v220_onWindowFocusChanged(ANativeActivity* activity, int hasFocus) {
    nx::log("fsn: v2.20 UI-FOCUS hasFocus=%d ms=%llu", hasFocus, (unsigned long long)v220_now_ms());
    if (v220_orig_focus_changed) v220_orig_focus_changed(activity, hasFocus);
}

static void v220_onInputQueueCreated(ANativeActivity* activity, AInputQueue* queue) {
    nx::log("fsn: v2.20 UI-INPUTQUEUE-CREATED queue=%p ms=%llu", (void*)queue, (unsigned long long)v220_now_ms());
    if (v220_orig_input_created) v220_orig_input_created(activity, queue);
}

static void v220_onInputQueueDestroyed(ANativeActivity* activity, AInputQueue* queue) {
    nx::log("fsn: v2.20 UI-INPUTQUEUE-DESTROYED queue=%p ms=%llu", (void*)queue, (unsigned long long)v220_now_ms());
    if (v220_orig_input_destroyed) v220_orig_input_destroyed(activity, queue);
}

extern "C" JNIEXPORT void ANativeActivity_onCreate(ANativeActivity* activity, void* saved, size_t size) {
    g_activity = activity;
    if (g_ui_pipe[0] < 0 && pipe2(g_ui_pipe, O_NONBLOCK | O_CLOEXEC) == 0)
        ALooper_addFd(ALooper_forThread(), g_ui_pipe[0], ALOOPER_POLL_CALLBACK, ALOOPER_EVENT_INPUT, on_ui_request, nullptr);
    glue_ANativeActivity_onCreate(activity, saved, size);
    // v2.20-diag-focus (PASSIVE): intercept the framework callbacks to log them on the UI thread
    // (these fire even if android_main's loop is stuck), then forward to the glue's originals.
    v220_orig_window_created = activity->callbacks->onNativeWindowCreated;
    v220_orig_window_destroyed = activity->callbacks->onNativeWindowDestroyed;
    v220_orig_focus_changed = activity->callbacks->onWindowFocusChanged;
    v220_orig_input_created = activity->callbacks->onInputQueueCreated;
    v220_orig_input_destroyed = activity->callbacks->onInputQueueDestroyed;
    activity->callbacks->onNativeWindowCreated = v220_onNativeWindowCreated;
    activity->callbacks->onNativeWindowDestroyed = v220_onNativeWindowDestroyed;
    activity->callbacks->onWindowFocusChanged = v220_onWindowFocusChanged;
    activity->callbacks->onInputQueueCreated = v220_onInputQueueCreated;
    activity->callbacks->onInputQueueDestroyed = v220_onInputQueueDestroyed;
}

// All-files access (Android 11+): needed to read Internal storage/<game title>. Asks for it by opening the system page.
static bool has_all_files_access(android_app* app) {
    JNIEnv* env = nullptr;
    app->activity->vm->AttachCurrentThread(&env, nullptr);
    jclass envc = env->FindClass("android/os/Environment");
    jmethodID m = env->GetStaticMethodID(envc, "isExternalStorageManager", "()Z");
    bool ok = m && env->CallStaticBooleanMethod(envc, m);
    if (env->ExceptionCheck()) env->ExceptionClear();
    return ok;
}

static void request_all_files_access(android_app* app) {
    JNIEnv* env = nullptr;
    app->activity->vm->AttachCurrentThread(&env, nullptr);
    // The installed package (a test build may be renamed: android/build_apk.ps1 -TestPackage).
    jclass actc = env->GetObjectClass(app->activity->clazz);
    auto pkg = static_cast<jstring>(env->CallObjectMethod(app->activity->clazz, env->GetMethodID(actc, "getPackageName", "()Ljava/lang/String;")));
    const char* pkg_chars = pkg ? env->GetStringUTFChars(pkg, nullptr) : nullptr;
    const std::string name = pkg_chars ? pkg_chars : nx::game::kInfo.android_package;
    if (pkg_chars) env->ReleaseStringUTFChars(pkg, pkg_chars);
    jclass uric = env->FindClass("android/net/Uri");
    jobject uri = env->CallStaticObjectMethod(uric, env->GetStaticMethodID(uric, "parse", "(Ljava/lang/String;)Landroid/net/Uri;"),
                                              env->NewStringUTF(("package:" + name).c_str()));
    jclass intentc = env->FindClass("android/content/Intent");
    jobject intent = env->NewObject(intentc, env->GetMethodID(intentc, "<init>", "(Ljava/lang/String;Landroid/net/Uri;)V"),
                                    env->NewStringUTF("android.settings.MANAGE_APP_ALL_FILES_ACCESS_PERMISSION"), uri);
    env->CallVoidMethod(app->activity->clazz, env->GetMethodID(actc, "startActivity", "(Landroid/content/Intent;)V"), intent);
    if (env->ExceptionCheck()) env->ExceptionClear();
}

#if NX_NCE
static const char* const kDataProbe = "/exefs/main";  // native execution: the player's own exefs
#else
static const char* const kDataProbe = "/analysis/main.bin";
#endif
static bool has_data(const std::string& root) { return access((root + kDataProbe).c_str(), R_OK) == 0; }

extern "C" void android_main(android_app* app) {
    using namespace nx::plat;
    g_app = app;
    // Game data: Internal storage/<game title> (put there by the player, needs all-files access) or the app's own
    // external files folder (adb push).
    // The folder picked on the home screen (games/<game>/java Home.java writes <files>/data_root.txt) comes first.
    std::string chosen;
    if (app->activity->internalDataPath) {
        std::ifstream f(std::string(app->activity->internalDataPath) + "/data_root.txt");
        std::getline(f, chosen);
        while (!chosen.empty() && (chosen.back() == '\r' || chosen.back() == '\n' || chosen.back() == ' ')) chosen.pop_back();
    }
    const std::string shared = !chosen.empty() ? chosen : std::string("/storage/emulated/0/") + nx::game::kInfo.title;
    const std::string own = app->activity->externalDataPath ? app->activity->externalDataPath : shared;
    if (!has_data(own) && !has_all_files_access(app)) {
        request_all_files_access(app);
        while (!has_all_files_access(app)) {  // keep the app responsive until the switch is turned on
            int events;
            android_poll_source* src;
            while (ALooper_pollOnce(100, nullptr, &events, reinterpret_cast<void**>(&src)) >= 0) {
                if (src) src->process(app, src);
                if (app->destroyRequested) _exit(0);
            }
        }
    }
    // The picked folder wins over the app's own one; else the own one (adb push), else Internal storage/<title>.
    g_root = !chosen.empty() && has_data(chosen) ? chosen : has_data(own) ? own : shared;
    // config.txt's NX_* lines become environment variables (the NVN layer reads its switches with getenv), without
    // overriding a variable already set. Android defaults: handheld (720p, the lighter GPU load).
    {
        std::ifstream f(g_root + "/config.txt");
        std::string line;
        while (std::getline(f, line)) {
            while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) line.pop_back();
            auto eq = line.find('=');
            if (line.rfind("NX_", 0) == 0 && eq != std::string::npos)
                setenv(line.substr(0, eq).c_str(), line.substr(eq + 1).c_str(), 0);
        }
        // NX_HANDHELD=0 in config.txt (the launcher's TV mode): docked, 1080p. svc_am.cpp tests only whether the variable
        // exists, so "0" must remove it.
        if (const char* h = getenv("NX_HANDHELD"); h && h[0] == '0')
            unsetenv("NX_HANDHELD");
        else
            setenv("NX_HANDHELD", "1", 0);
    }
    // The heap (scudo) zero-fills every allocation and gives freed pages back at once by default: in the replay, a
    // memset under each allocation and madvise churn (docs/nvn/android-perf/PLAN.md, phase 2). NX_MALLOC_TUNE=0: as
    // the system set it.
    if (const char* e = getenv("NX_MALLOC_TUNE"); !(e && e[0] == '0')) {
        int zero = mallopt(M_BIONIC_ZERO_INIT, 0), decay = mallopt(M_DECAY_TIME, 1);
        nx::log("heap: zero-fill off (%d), page release delayed (%d)", zero, decay);
    }
    start_memory_guard();
    gpu_turbo();
    app->onAppCmd = on_cmd;
    app->onInputEvent = on_input;
    // NX_SHOW_WHEN_LOCKED=1 (unattended test runs, tools/wonder_phone_course.sh): shown over the lock screen and turning
    // the screen on, as an alarm app; the phone itself stays locked.
    uint32_t flags = AWINDOW_FLAG_KEEP_SCREEN_ON | AWINDOW_FLAG_FULLSCREEN;
    if (const char* e = getenv("NX_SHOW_WHEN_LOCKED"); e && e[0] == '1')
        flags |= AWINDOW_FLAG_SHOW_WHEN_LOCKED | AWINDOW_FLAG_TURN_SCREEN_ON;
    nx::log("fsn: v2.20 WINFLAGS add=0x%x", (unsigned)flags);
    ANativeActivity_setWindowFlags(app->activity, flags, 0);

    struct sigaction sa{};
    sa.sa_sigaction = crash;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    for (int s : {SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGABRT}) sigaction(s, &sa, &g_previous[s]);
    // v2.01: confirm what handler is actually installed + what prev was
    // (debuggerd-chain hang is the leading recovery hypothesis).
    {
        struct sigaction q{};
        if (sigaction(SIGSEGV, nullptr, &q) == 0)
            nx::log("fsn: v2.01 CRASH-HANDLER-INSTALLED SIGSEGV handler=%p flags=%lx prev-saved=%p",
                    (void*)q.sa_sigaction, (unsigned long)q.sa_flags,
                    (void*)g_previous[SIGSEGV].sa_sigaction);
        else
            nx::log("fsn: v2.01 CRASH-HANDLER-INSTALLED SIGSEGV query failed");
    }

    nx::log("%s (Switch recomp) on Android, data at %s (own folder %s: %s)", nx::game::kInfo.title, g_root.c_str(),
            own.c_str(), has_data(own) ? "has the data" : kDataProbe);
    static bool started = false;
    for (;;) {
        int events;
        android_poll_source* src;
        int ret;
        while ((ret = ALooper_pollOnce(started ? -1 : 50, nullptr, &events, reinterpret_cast<void**>(&src))) >= 0) {
            v220_count_ret(ret);
            if (src) src->process(app, src);
            if (app->destroyRequested) _exit(0);
        }
        v220_count_ret(ret);
        ++g_v220_passes;
        g_v220_looper_ok = (ALooper_forThread() == app->looper) ? 1 : 0;
        // v2.20-diag-focus (PASSIVE): events stuck in the queue after a full drain = dispatcher/loop fault.
        if (app->inputQueue && AInputQueue_hasEvents(app->inputQueue)) {
            static int v220_he = 0;
            if (v220_he < 50) {
                ++v220_he;
                nx::log("fsn: v2.20 HASEVENTS n=%d inputQueue=%p", v220_he, (void*)app->inputQueue);
            }
        }
        if (!started && g_window) {
            started = true;
            start_thread(game_thread, nullptr, 256ull << 20);  // the guest main thread; deep host recursion
        }
    }
}
