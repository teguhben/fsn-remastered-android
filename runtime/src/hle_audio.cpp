// nn::audio AudioOut at the API level. FMOD (inside main) mixes s16 stereo 48 kHz into AudioOutBuffers and appends
// them; a player thread hands each one to the platform's audio device (XAudio2 / AAudio / SDL3) and gives it back to
// the game (released + system event signalled) when it has been played, so the device clock paces FMOD's mixer.
// Without a device the same pacing runs on a timer. Audio input reports no devices. SDK 16 games (Wonder) use the
// AudioRenderer instead, rendered in process; its final mix goes to the same device (see below).
#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <mutex>
#include <thread>
#include <vector>

#include <sys/uio.h>
#include <unistd.h>

#include "kernel.h"
#include "platform.h"

namespace nx {

extern "C" uint64_t nce_host_sp_get();  // v1.05: TP_HOST_SP, read-only (nce.cpp, frozen)

namespace {

constexpr uint64_t kBytesPerSecond = 48000 * 2 * 2;
constexpr uint32_t kMaxInFlight = 12;  // buffers queued in the device (12 x 10 ms = 120 ms; was 4 x ~21 ms)

// Our AudioOutBuffer layout (only our HLE reads it): {void* data; u64 capacity; u64 size}.
struct Out {
    std::mutex lock;
    std::condition_variable cv;
    std::deque<uint64_t> queued, released;
    std::shared_ptr<EventState> event = std::make_shared<EventState>();
    bool started = false;
    // v3.39: AudioOut's OWN in-flight count (buffers submitted to the device, not
    // yet completed). The old player() gate used plat::audio_queued(), the GLOBAL
    // queue shared with AudioRenderer — the renderer fills it to 12, so
    // audio_queued() < kMaxInFlight(4) was NEVER true and player() never popped
    // a buffer (v3.38 log: AUDIOSEC queued=11/12). in_flight counts only AudioOut.
    std::atomic<uint32_t> in_flight{0};
    // statistics since the last log (every 1000 buffers)
    uint64_t buffers = 0, silent = 0;
    int peak = 0;
    // v3.33: samples already played (stereo s16 frames), for GetAudioOutPlayedSampleCount.
    // v3.63 item 4 (Bug 5): atomic — player() increments it OUTSIDE g_out.lock
    // (after the pop), while GetAudioOutPlayedSampleCount reads it UNDER the lock.
    std::atomic<uint64_t> played{0};
};
Out g_out;

// v3.32: shared player-thread start flag for BOTH OpenDefaultAudioOut overloads (3-arg + 2-arg),
// so the player() thread starts exactly once whichever overload the game calls.
static std::once_flag g_audout_player_once;

// Peak and silence of one appended s16 buffer, logged every 1000 buffers (P5R's CRI mixer had no sound at first).
void out_stats(uint64_t buf) {
    // v3.35: real Switch ABI layout (+0 pNext, +8 data, +16 capacity, +24 size, +32 offset).
    const int16_t* pcm = reinterpret_cast<const int16_t*>(ld<uint64_t>(buf + 8));
    uint64_t n = ld<uint64_t>(buf + 24) / 2;
    int peak = 0;
    for (uint64_t k = 0; pcm && k < n; k++) peak = std::max(peak, std::abs(int(pcm[k])));
    if (g_out.buffers == 0) log("audio: first AudioOut buffer, %llu bytes", (unsigned long long)(n * 2));
    g_out.peak = std::max(g_out.peak, peak);
    g_out.silent += peak == 0;
    if (++g_out.buffers % 1000 == 0) {
        log("audio: AudioOut: peak %d, %llu of 1000 buffers silent", g_out.peak, (unsigned long long)g_out.silent);
        g_out.peak = 0, g_out.silent = 0;
    }
}

// v3.55 item 5 (early release): the two halves of release(), split so the
// buffer's OWNERSHIP can be returned at submit time while the PACING counter
// keeps being decremented only when the device has played past the buffer.
// release_locked() assumes g_out.lock is held (it signals the game's system
// event exactly like the old release() did).
void release_locked(uint64_t ctx) {
    g_out.released.push_back(ctx);
    g_out.event->signaled = true;
    notify_all();
    g_out.cv.notify_all();
}

// Hand a buffer back to the game WITHOUT touching in_flight. Call only after
// its data has been copied into the host ring (audio_submit), where the guest
// memory is never read again.
void release_ownership(void* ctx) {
    std::lock_guard lk(g_out.lock);
    release_locked(reinterpret_cast<uint64_t>(ctx));
}

void release(void* ctx) {
    std::lock_guard lk(g_out.lock);
    if (g_out.in_flight.load(std::memory_order_relaxed) > 0)
        g_out.in_flight.fetch_sub(1, std::memory_order_relaxed);
    release_locked(reinterpret_cast<uint64_t>(ctx));
}

// The platform device has one completion callback: AudioOut buffers are guest addresses, the renderer's blocks
// live in g_render (below) and go back to its free list.
void render_block_done(void* ctx);
bool render_owns(void* ctx);

void device_done(void* ctx) {
    if (render_owns(ctx))
        render_block_done(ctx);
    else {
        // v3.55 item 5 (early release): the buffer already went back to the
        // game at submit time, so here ONLY the pacing counter is decremented.
        // Do NOT call release() — that would push the buffer into
        // g_out.released a second time (double-release).
        std::lock_guard lk(g_out.lock);
        if (g_out.in_flight.load(std::memory_order_relaxed) > 0)
            g_out.in_flight.fetch_sub(1, std::memory_order_relaxed);
        g_out.cv.notify_all();
    }
}

bool device_open() {
    static const bool ok = plat::audio_open(device_done);
    return ok;
}

void player() {
    bool device = device_open();
    log("audio: %s", device ? "device output (48 kHz stereo s16)" : "no audio device, timer pacing");
    using clock = std::chrono::steady_clock;
    auto next = clock::now();
    for (;;) {
        uint64_t buf = 0, size = 0;
        {
            std::unique_lock lk(g_out.lock);
            auto ready = [&] {
                return g_out.started && !g_out.queued.empty() &&
                       (!device || g_out.in_flight.load(std::memory_order_relaxed) < kMaxInFlight);
            };
            g_out.cv.wait_for(lk, std::chrono::milliseconds(5), ready);
            if (!ready()) continue;
            buf = g_out.queued.front();
            g_out.queued.pop_front();
            size = ld<uint64_t>(buf + 24);
            if (device)
                g_out.in_flight.fetch_add(1, std::memory_order_relaxed);
        }
        if (device && plat::audio_submit(reinterpret_cast<const void*>(ld<uint64_t>(buf + 8)), size,
                                         reinterpret_cast<void*>(buf))) {
            // v3.33: count the samples this buffer carried (4 bytes per stereo s16 frame).
            g_out.played.fetch_add(size / 4, std::memory_order_relaxed);
            // v3.55 item 5 (early release): the PCM is already copied into the
            // host ring, so the guest buffer goes back to the game NOW instead
            // of waiting for playback (~30-40 ms). The in_flight pacing counter
            // is untouched here; device_done() decrements it when the device
            // has played past the buffer, so the lead stays capped at
            // kMaxInFlight (12 buffers, ~120 ms).
            release_ownership(reinterpret_cast<void*>(buf));
            continue;
        }
        // v3.33: same count on the timer-pacing path (no device): the buffer is consumed either way.
        // v3.39: on submit failure (or no device), the timer path below calls release(buf),
        // which decrements in_flight — do NOT decrement here (that would double-count).
        g_out.played.fetch_add(size / 4, std::memory_order_relaxed);
        next = std::max(next, clock::now() - std::chrono::milliseconds(50));
        next += std::chrono::microseconds(size * 1000000 / kBytesPerSecond);
        std::this_thread::sleep_until(next);
        release(reinterpret_cast<void*>(buf));
    }
}

void InitializeAudioOutParameter(CPU& c) {  // {u32 sample_rate; u16 channels; u16 reserved}
    if (trace_dispatch_sample()) log("fsn: v1.82 DISPATCHTRACE HLEENTRY fn=InitializeAudioOutParameter sp=%llx x30=%llx host_sp=%llx", (unsigned long long)c.x[31], (unsigned long long)c.x[30], (unsigned long long)nce_host_sp_get());
    st<uint32_t>(c.x[0], 0);
    st<uint16_t>(c.x[0] + 4, 0);
    st<uint16_t>(c.x[0] + 6, 0);
}

void OpenDefaultAudioOut(CPU& c) {  // (AudioOut*, os::SystemEvent*, const AudioOutParameter&)
    if (trace_dispatch_sample()) log("fsn: v1.82 DISPATCHTRACE HLEENTRY fn=OpenDefaultAudioOut sp=%llx x30=%llx host_sp=%llx", (unsigned long long)c.x[31], (unsigned long long)c.x[30], (unsigned long long)nce_host_sp_get());
    // v3.00 audout census: name + count (first call, then every 1000th).
    static uint64_t v300_n = 0;
    if (++v300_n == 1 || v300_n % 1000 == 0)
        log("fsn: v3.00 V300-AUDOUT %s count=%llu", "OpenDefaultAudioOut", (unsigned long long)v300_n);
    uint64_t out = c.x[0], sysev = c.x[1];
    // Give the guest a system event backed by our kernel event: nn::os::AttachSystemEvent(type, read, managed,
    // write, managed, clear mode = manual).
    auto w = std::make_shared<KEvent>();
    auto r = std::make_shared<KEvent>();
    w->state = r->state = g_out.event;
    uint32_t hr = handle_add(r), hw = handle_add(w);
    uint64_t attach = find_symbol("_ZN2nn2os17AttachSystemEventEPNS0_15SystemEventTypeEjbjbNS0_14EventClearModeE");
    uint64_t saved[8];
    for (int k = 0; k < 8; k++) saved[k] = c.x[k];
    c.x[0] = sysev;
    c.x[1] = hr;
    c.x[2] = 1;
    c.x[3] = hw;
    c.x[4] = 1;
    c.x[5] = 1;  // manual clear
    call(c, attach);
    for (int k = 0; k < 8; k++) c.x[k] = saved[k];
    st<uint64_t>(out, 0xA0D10);  // opaque
    std::call_once(g_audout_player_once, [] { std::thread(player).detach(); });
    c.x[0] = 0;
}

void OpenDefaultAudioOut2Arg(CPU& c) {  // (AudioOut*, const AudioOutParameter&) — v3.32 2-arg overload
    if (trace_dispatch_sample()) log("fsn: v1.82 DISPATCHTRACE HLEENTRY fn=OpenDefaultAudioOut2Arg sp=%llx x30=%llx host_sp=%llx", (unsigned long long)c.x[31], (unsigned long long)c.x[30], (unsigned long long)nce_host_sp_get());
    // v3.32: the 2-arg overload has NO SystemEvent — c.x[1] is the AudioOutParameter, NOT a SystemEvent.
    // Do NOT read c.x[1] as a SystemEvent and do NOT call AttachSystemEvent here.
    static uint64_t v300_n = 0;
    if (++v300_n == 1 || v300_n % 1000 == 0)
        log("fsn: v3.00 V300-AUDOUT OpenDefaultAudioOut2Arg count=%llu", (unsigned long long)v300_n);
    uint64_t out = c.x[0];
    st<uint64_t>(out, 0xA0D10);  // opaque
    std::call_once(g_audout_player_once, [] { std::thread(player).detach(); });
    c.x[0] = 0;
}

void StartAudioOut(CPU& c) {
    if (trace_dispatch_sample()) log("fsn: v1.82 DISPATCHTRACE HLEENTRY fn=StartAudioOut sp=%llx x30=%llx host_sp=%llx", (unsigned long long)c.x[31], (unsigned long long)c.x[30], (unsigned long long)nce_host_sp_get());
    static uint64_t v300_n = 0;
    if (++v300_n == 1 || v300_n % 1000 == 0)
        log("fsn: v3.00 V300-AUDOUT %s count=%llu", "StartAudioOut", (unsigned long long)v300_n);
    std::lock_guard lk(g_out.lock);
    g_out.started = true;
    g_out.cv.notify_all();
    c.x[0] = 0;
}

void StopAudioOut(CPU& c) {
    if (trace_dispatch_sample()) log("fsn: v1.82 DISPATCHTRACE HLEENTRY fn=StopAudioOut sp=%llx x30=%llx host_sp=%llx", (unsigned long long)c.x[31], (unsigned long long)c.x[30], (unsigned long long)nce_host_sp_get());
    static uint64_t v300_n = 0;
    if (++v300_n == 1 || v300_n % 1000 == 0)
        log("fsn: v3.00 V300-AUDOUT %s count=%llu", "StopAudioOut", (unsigned long long)v300_n);
    std::lock_guard lk(g_out.lock);
    g_out.started = false;
}

void CloseAudioOut(CPU& c) {
    if (trace_dispatch_sample()) log("fsn: v1.82 DISPATCHTRACE HLEENTRY fn=CloseAudioOut sp=%llx x30=%llx host_sp=%llx", (unsigned long long)c.x[31], (unsigned long long)c.x[30], (unsigned long long)nce_host_sp_get());
    static uint64_t v300_n = 0;
    if (++v300_n == 1 || v300_n % 1000 == 0)
        log("fsn: v3.00 V300-AUDOUT %s count=%llu", "CloseAudioOut", (unsigned long long)v300_n);
    std::lock_guard lk(g_out.lock);
    g_out.started = false;
    g_out.queued.clear();
    g_out.released.clear();
    g_out.in_flight.store(0, std::memory_order_relaxed);
    g_out.event->signaled = false;
}

// v3.33: SetAudioOutVolume was NOT an HLE, so the game called the native sdk version, which reads a pointer
// field out of our AudioOut struct (only the opaque 0xA0D10 marker is filled) and dereferenced null -> SIGSEGV
// (v3.32 crash at sdk+1e7a20, fault address 0x0). This HLE never touches the struct.
void SetAudioOutVolume(CPU& c) {  // (AudioOut*, float) — volume arrives in a SIMD register, not read here
    if (trace_dispatch_sample()) log("fsn: v1.82 DISPATCHTRACE HLEENTRY fn=SetAudioOutVolume sp=%llx x30=%llx host_sp=%llx", (unsigned long long)c.x[31], (unsigned long long)c.x[30], (unsigned long long)nce_host_sp_get());
    static uint64_t v300_n = 0;
    if (++v300_n == 1 || v300_n % 1000 == 0)
        log("fsn: v3.00 V300-AUDOUT SetAudioOutVolume count=%llu", (unsigned long long)v300_n);
    // void: do not write c.x[0]; do not read any AudioOut field.
}

// v3.33: GetAudioOutPlayedSampleCount was the only other AudioOut function bound to "cross"; it reads the
// same HLE-made AudioOut object, so give it an HLE backed by our own played-sample counter.
void GetAudioOutPlayedSampleCount(CPU& c) {  // (const AudioOut*) -> uint64_t played samples
    if (trace_dispatch_sample()) log("fsn: v1.82 DISPATCHTRACE HLEENTRY fn=GetAudioOutPlayedSampleCount sp=%llx x30=%llx host_sp=%llx", (unsigned long long)c.x[31], (unsigned long long)c.x[30], (unsigned long long)nce_host_sp_get());
    std::lock_guard lk(g_out.lock);
    c.x[0] = g_out.played.load(std::memory_order_relaxed);
}

void SetAudioOutBufferInfo(CPU& c) {  // (AudioOutBuffer*, void* data, size_t capacity, size_t size)
    if (trace_dispatch_sample()) log("fsn: v1.82 DISPATCHTRACE HLEENTRY fn=SetAudioOutBufferInfo sp=%llx x30=%llx host_sp=%llx", (unsigned long long)c.x[31], (unsigned long long)c.x[30], (unsigned long long)nce_host_sp_get());
    static uint64_t v300_n = 0;
    if (++v300_n == 1 || v300_n % 1000 == 0)
        log("fsn: v3.00 V300-AUDOUT %s count=%llu", "SetAudioOutBufferInfo", (unsigned long long)v300_n);
    // v3.35: real Switch ABI layout (+0 pNext, +8 data, +16 capacity, +24 size, +32 offset).
    st<uint64_t>(c.x[0] + 0, 0);
    st<uint64_t>(c.x[0] + 8, c.x[1]);
    st<uint64_t>(c.x[0] + 16, c.x[2]);
    st<uint64_t>(c.x[0] + 24, c.x[3]);
    st<uint64_t>(c.x[0] + 32, 0);
}

void GetAudioOutBufferDataPointer(CPU& c) {
    if (trace_dispatch_sample()) log("fsn: v1.82 DISPATCHTRACE HLEENTRY fn=GetAudioOutBufferDataPointer sp=%llx x30=%llx host_sp=%llx", (unsigned long long)c.x[31], (unsigned long long)c.x[30], (unsigned long long)nce_host_sp_get());
    c.x[0] = ld<uint64_t>(c.x[0] + 8);
}

void AppendAudioOutBuffer(CPU& c) {  // (AudioOut*, AudioOutBuffer*)
    if (trace_dispatch_sample()) log("fsn: v1.82 DISPATCHTRACE HLEENTRY fn=AppendAudioOutBuffer sp=%llx x30=%llx host_sp=%llx", (unsigned long long)c.x[31], (unsigned long long)c.x[30], (unsigned long long)nce_host_sp_get());
    static uint64_t v300_n = 0;
    ++v300_n;
    // v3.35: diagnostic — for the first 20 calls also log the buffer's capacity and data size, real Switch ABI
    // layout (buf+8 data, buf+16 capacity, buf+24 size). Tells us whether the sink fills tiny buffers
    // (size 64, cap 16384) or allocates tiny ones (cap 64). Passive logging only; the every-1000th count
    // line is unchanged.
    if (v300_n <= 20)
        log("fsn: v3.00 V300-AUDOUT AppendAudioOutBuffer count=%llu cap=%llu size=%llu", (unsigned long long)v300_n,
            (unsigned long long)(c.x[1] ? ld<uint64_t>(c.x[1] + 16) : 0),
            (unsigned long long)(c.x[1] ? ld<uint64_t>(c.x[1] + 24) : 0));
    else if (v300_n % 1000 == 0)
        log("fsn: v3.00 V300-AUDOUT %s count=%llu", "AppendAudioOutBuffer", (unsigned long long)v300_n);
    std::lock_guard lk(g_out.lock);
    out_stats(c.x[1]);
    g_out.queued.push_back(c.x[1]);
    g_out.cv.notify_all();
    c.x[0] = 1;  // bool: appended
}

void GetReleasedAudioOutBuffer(CPU& c) {
    if (trace_dispatch_sample()) log("fsn: v1.82 DISPATCHTRACE HLEENTRY fn=GetReleasedAudioOutBuffer sp=%llx x30=%llx host_sp=%llx", (unsigned long long)c.x[31], (unsigned long long)c.x[30], (unsigned long long)nce_host_sp_get());
    static uint64_t v300_n = 0;
    if (++v300_n == 1 || v300_n % 1000 == 0)
        log("fsn: v3.00 V300-AUDOUT %s count=%llu", "GetReleasedAudioOutBuffer", (unsigned long long)v300_n);
    std::lock_guard lk(g_out.lock);
    if (g_out.released.empty()) {
        c.x[0] = 0;
        return;
    }
    c.x[0] = g_out.released.front();
    g_out.released.pop_front();
    if (g_out.released.empty()) g_out.event->signaled = false;
}

// v3.35: multi-arg overloads of GetReleasedAudioOutBuffer — share the released queue; write released
// buffer pointers into the caller's array (up to max entries) and return the count in c.x[0]; 0 when
// the queue is empty. OutFirst: (AudioOutBuffer** out, AudioOut*, int max); AoFirst: (AudioOut*,
// AudioOutBuffer** out, int max).
void GetReleasedAudioOutBuffer_OutFirst(CPU& c) {
    if (trace_dispatch_sample()) log("fsn: v1.82 DISPATCHTRACE HLEENTRY fn=GetReleasedAudioOutBuffer_OutFirst sp=%llx x30=%llx host_sp=%llx", (unsigned long long)c.x[31], (unsigned long long)c.x[30], (unsigned long long)nce_host_sp_get());
    static uint64_t v300_n = 0;
    if (++v300_n == 1 || v300_n % 1000 == 0)
        log("fsn: v3.00 V300-AUDOUT %s count=%llu", "GetReleasedAudioOutBuffer_OutFirst", (unsigned long long)v300_n);
    std::lock_guard lk(g_out.lock);
    uint64_t out = c.x[0];
    int max_count = int(c.x[2]);
    int n = 0;
    while (out && n < max_count && !g_out.released.empty()) {
        st<uint64_t>(out + uint64_t(n) * 8, g_out.released.front());
        g_out.released.pop_front();
        ++n;
    }
    if (g_out.released.empty()) g_out.event->signaled = false;
    c.x[0] = uint64_t(n);
}
void GetReleasedAudioOutBuffer_AoFirst(CPU& c) {
    if (trace_dispatch_sample()) log("fsn: v1.82 DISPATCHTRACE HLEENTRY fn=GetReleasedAudioOutBuffer_AoFirst sp=%llx x30=%llx host_sp=%llx", (unsigned long long)c.x[31], (unsigned long long)c.x[30], (unsigned long long)nce_host_sp_get());
    static uint64_t v300_n = 0;
    if (++v300_n == 1 || v300_n % 1000 == 0)
        log("fsn: v3.00 V300-AUDOUT %s count=%llu", "GetReleasedAudioOutBuffer_AoFirst", (unsigned long long)v300_n);
    std::lock_guard lk(g_out.lock);
    uint64_t out = c.x[1];
    int max_count = int(c.x[2]);
    int n = 0;
    while (out && n < max_count && !g_out.released.empty()) {
        st<uint64_t>(out + uint64_t(n) * 8, g_out.released.front());
        g_out.released.pop_front();
        ++n;
    }
    if (g_out.released.empty()) g_out.event->signaled = false;
    c.x[0] = uint64_t(n);
}

// What the output is, for games that ask (P5R's CRI mixer sizes its buffers from these; the sdk's own versions read
// the fields a real OpenDefaultAudioOut fills, which ours does not): 48 kHz, stereo, PcmInt16 (SampleFormat 2).
void GetAudioOutSampleRate(CPU& c) {
    if (trace_dispatch_sample()) log("fsn: v1.82 DISPATCHTRACE HLEENTRY fn=GetAudioOutSampleRate sp=%llx x30=%llx host_sp=%llx", (unsigned long long)c.x[31], (unsigned long long)c.x[30], (unsigned long long)nce_host_sp_get());
    c.x[0] = 48000;
}
void GetAudioOutChannelCount(CPU& c) {
    if (trace_dispatch_sample()) log("fsn: v1.82 DISPATCHTRACE HLEENTRY fn=GetAudioOutChannelCount sp=%llx x30=%llx host_sp=%llx", (unsigned long long)c.x[31], (unsigned long long)c.x[30], (unsigned long long)nce_host_sp_get());
    c.x[0] = 2;
}
void GetAudioOutSampleFormat(CPU& c) {
    if (trace_dispatch_sample()) log("fsn: v1.82 DISPATCHTRACE HLEENTRY fn=GetAudioOutSampleFormat sp=%llx x30=%llx host_sp=%llx", (unsigned long long)c.x[31], (unsigned long long)c.x[30], (unsigned long long)nce_host_sp_get());
    c.x[0] = 2;
}
void GetAudioOutBufferDataSize(CPU& c) {
    if (trace_dispatch_sample()) log("fsn: v1.82 DISPATCHTRACE HLEENTRY fn=GetAudioOutBufferDataSize sp=%llx x30=%llx host_sp=%llx", (unsigned long long)c.x[31], (unsigned long long)c.x[30], (unsigned long long)nce_host_sp_get());
    c.x[0] = ld<uint64_t>(c.x[0] + 24);
}
void GetAudioOutBufferBufferSize(CPU& c) {
    if (trace_dispatch_sample()) log("fsn: v1.82 DISPATCHTRACE HLEENTRY fn=GetAudioOutBufferBufferSize sp=%llx x30=%llx host_sp=%llx", (unsigned long long)c.x[31], (unsigned long long)c.x[30], (unsigned long long)nce_host_sp_get());
    c.x[0] = ld<uint64_t>(c.x[0] + 16);
}
void GetAudioOutBufferDataOffset(CPU& c) {
    if (trace_dispatch_sample()) log("fsn: v1.82 DISPATCHTRACE HLEENTRY fn=GetAudioOutBufferDataOffset sp=%llx x30=%llx host_sp=%llx", (unsigned long long)c.x[31], (unsigned long long)c.x[30], (unsigned long long)nce_host_sp_get());
    c.x[0] = ld<uint64_t>(c.x[0] + 32);
}
void GetAudioOutName(CPU& c) {
    if (trace_dispatch_sample()) log("fsn: v1.82 DISPATCHTRACE HLEENTRY fn=GetAudioOutName sp=%llx x30=%llx host_sp=%llx", (unsigned long long)c.x[31], (unsigned long long)c.x[30], (unsigned long long)nce_host_sp_get());
    static const char kName[] = "DeviceOut";
    c.x[0] = reinterpret_cast<uint64_t>(kName);
}

void ListAudioIns(CPU& c) {
    if (trace_dispatch_sample()) log("fsn: v1.82 DISPATCHTRACE HLEENTRY fn=ListAudioIns sp=%llx x30=%llx host_sp=%llx", (unsigned long long)c.x[31], (unsigned long long)c.x[30], (unsigned long long)nce_host_sp_get());
    c.x[0] = 0;
}
void audio_in_fail(CPU& c) {
    if (trace_dispatch_sample()) log("fsn: v1.82 DISPATCHTRACE HLEENTRY fn=audio_in_fail sp=%llx x30=%llx host_sp=%llx", (unsigned long long)c.x[31], (unsigned long long)c.x[30], (unsigned long long)nce_host_sp_get());
    c.x[0] = (1u << 9) | 153u;
}  // audio: not found
void zero(CPU& c) {
    if (trace_dispatch_sample()) log("fsn: v1.82 DISPATCHTRACE HLEENTRY fn=zero sp=%llx x30=%llx host_sp=%llx", (unsigned long long)c.x[31], (unsigned long long)c.x[30], (unsigned long long)nce_host_sp_get());
    c.x[0] = 0;
}

// SDK 16 (Super Mario Bros. Wonder): the AudioRenderer. The sdk carries the renderer's server side too and can
// reach it in process ("direct function call") instead of over IPC to audren:u: hand out that one.
// Both return nn::sf::SharedPointer<IAudioRendererManager> through x8.
void CreateAudioRendererManagerByHipc(CPU& c) {
    static uint64_t dfc = find_symbol("_ZN2nn5audio31CreateAudioRendererManagerByDfcEv");
    if (!dfc) fatal("CreateAudioRendererManagerByDfc not found");
    log("audio: AudioRenderer manager in process (DFC) instead of audren:u");
    // v1.81 DIAGFULL: passive logging only (no behavior change, no register/stack
    // writes, no change to the call). Open-enter count omitted: no accessor exists
    // without touching nce.cpp (frozen).
    static int s_n = 0;
    ++s_n;
    log("fsn: v1.81 DIAGFULL HLEDFC-ENTRY #%d: sp=%llx x29=%llx x30=%llx x23=%llx dfc=%llx host_sp=%llx", s_n, (unsigned long long)c.x[31], (unsigned long long)c.x[29], (unsigned long long)c.x[30], (unsigned long long)c.x[23], (unsigned long long)dfc, (unsigned long long)nce_host_sp_get());
    call(c, dfc);
    log("fsn: v1.81 DIAGFULL HLEDFC-RETURN #%d: sp=%llx x29=%llx x30=%llx x23=%llx host_sp=%llx", s_n, (unsigned long long)c.x[31], (unsigned long long)c.x[29], (unsigned long long)c.x[30], (unsigned long long)c.x[23], (unsigned long long)nce_host_sp_get());
}

// The AudioRenderer, in process (DFC). On the console the ADSP renders one audio frame every 5 ms and signals the
// renderer's system event, which paces the game's sound thread. In process nothing does that on its own: the
// renderer object (AudioRendererManagerImpl::AudioRendererImpl) has ExecuteAudioRendererRendering, which generates
// the frame's commands and runs the sdk's own DSP command processor on the calling thread, and its render system
// (impl + 0x60) signals its own event, which has no kernel object in process. A guest thread of ours renders every
// 5 ms and signals the game's event itself, then sends the frame's final mix to the host device.
constexpr uint64_t kRendererVtable = 0xd04910;     // sdk: vtable of the sf object wrapping AudioRendererImpl
constexpr uint64_t kExecuteRendering = 0x20cac8;   // sdk: AudioRendererImpl::ExecuteAudioRendererRendering

// The in-process render system hands the client a readable handle of 0 for the renderer's event (there is no
// kernel event behind it), so the SystemEvent the game waits on is ours: an InterProcessEventType keeps its
// readable handle at +0x14 and its writable one at +0x18 (nn::os::detail::WaitInterProcessEvent, sdk+1305a0).
std::shared_ptr<EventState> g_audio_frame = std::make_shared<EventState>();

std::mutex g_renderers_lock;
std::vector<uint64_t> g_renderers;  // AudioRendererImpl*

uint64_t sdk_base() {
    static uint64_t base = [] {
        const LoadedModule* m = module_at(find_symbol("nvnBootstrapLoader"));
        return m ? m->base : 0;
    }();
    return base;
}

// Forward: fault-safe guest reads, defined with the v2.99 FINDDUMP block below.
bool v299_safe_ld64(uint64_t a, uint64_t& out);
bool v299_safe_ld32(uint64_t a, uint32_t& out);

// The AudioRendererImpl behind an AudioRendererHandle: an sf object whose vtable pointer is that one, within two
// pointer hops of the handle. vptr comes from v300_resolve_vtable() (symbol first, Wonder constant as fallback).
// Every dereference is fault-safe: a pointer into an unmapped page declines, never SIGSEGVs the host.
uint64_t find_renderer(uint64_t handle, uint64_t vptr) {
    auto valid = [](uint64_t p) { return p >= kModuleBase && p < kKernelBase + kKernelSize && (p & 7) == 0; };
    for (uint64_t a = 0; a < 0x40; a += 8) {
        uint64_t p = 0;
        if (!v299_safe_ld64(handle + a, p) || !valid(p)) continue;
        uint64_t star = 0;
        if (v299_safe_ld64(p, star) && star == vptr) return p + 0x10;
        for (uint64_t b = 0; b < 0x40; b += 8) {
            uint64_t q = 0;
            if (!v299_safe_ld64(p + b, q) || !valid(q)) continue;
            uint64_t qs = 0;
            if (v299_safe_ld64(q, qs) && qs == vptr) return q + 0x10;
        }
    }
    return 0;
}

// ---- v3.00 shared state (declared here: the render thread and the Update
// hook below both read it, and they sit before the v3.00 helpers) ----
// The Wonder constants (kRendererVtable 0xd04910, kExecuteRendering 0x20cac8) are SDK 16.2;
// FSN's SDK is proven NOT 16.2 (it exports symbols 16.2 lacks), and the v2.99 dump proved
// the observed vtable value is 0x4010d05920, not 0x4010d04920. ACNHRecomp solved the same
// problem with "symbol first, Wonder constant as fallback" (Nycolazs/ACNHRecomp,
// runtime/src/hle_audio.cpp :260-296); the symbol strings below are character-identical
// to the ones exported by FSN's SDK (verified against the v2.99 FINDDUMP-SYM log).
constexpr const char* kRendererVtableSym =
    "_ZTVN2nn2sf6detail38ObjectImplFactoryWithStatefulAllocatorINS0_13InterfaceInfoINS_5audio6detail14IAudioRenderer"
    "EE4_tABINS7_5_tO2NINS4_6server24AudioRendererManagerImpl17AudioRendererImplEE4typeES6_E4typeENS0_24StatefulAllocat"
    "ionPolicyINS0_16ExpHeapAllocatorEEEE6ObjectE";
constexpr const char* kExecuteRenderingSym =
    "_ZN2nn5audio6server24AudioRendererManagerImpl17AudioRendererImpl29ExecuteAudioRendererRenderingEv";
constexpr const char* kGetExecutionModeSym =
    "_ZNK2nn5audio6server17AudioRenderSystem16GetExecutionModeEv";
constexpr const char* kGetRenderingDeviceSym =
    "_ZNK2nn5audio6server17AudioRenderSystem18GetRenderingDeviceEv";

// AudioRendererParameter field offsets, decoded from the game's own init
// function (fsn-audio-ghidra-analysis.md §4: +0x00 sample rate, +0x04 sample
// count, +0x08 mix buffer count). AudioRenderSystem fields (G1): +0x14 rate,
// +0x18 count, +0x1c mix count (measured in the v2.99 FINDDUMP-BACK dump).
constexpr uint64_t kParamRateOff = 0x00, kParamCountOff = 0x04, kParamMixOff = 0x08;
constexpr uint64_t kSysRateOff = 0x14, kSysCountOff = 0x18, kSysMixOff = 0x1c;

// A plain OpenAudioRenderer (not OpenAudioRendererForManualExecution) creates
// the system in Automatic mode on the Auto device; both enums number Auto = 0,
// Manual = 1, Cpu = 1 (the values the old code wrote). G2 therefore expects
// 0/0 on a fresh system. These are SDK defaults, not params fields: the
// parameter struct has no mode/device field (Ghidra decode: all 8 u32s are
// rate/count/mix/submix/voice/sink/effect/perfSize).
constexpr uint32_t kModeAuto = 0, kDeviceAuto = 0;

// Resolved v3.00 state (SDK properties, set at open; the render thread reads
// g_v300_exec / g_v300_render_stop).
uint64_t g_v300_vptr = 0;
bool g_v300_vptr_from_symbol = false;
uint64_t g_v300_vptr_sym = 0;
uint64_t g_v300_exec = 0;
const char* g_v300_exec_kind = "?";  // "member" (impl in x0) or "wonder" (impl in x0)
// First renderer found (the game opens exactly one; only the first is kept
// for the AUDIOUPDATE #1 cross-check).
uint64_t g_v300_impl = 0, g_v300_system = 0;
std::atomic<bool> g_v300_render_stop{false};
bool g_v300_u1_mismatch = false;

// ---- v2.99 FINDDUMP: one-run evidence for why find_renderer misses ----
// Fault-safe guest reads: guest addresses ARE host addresses (ld<> is a
// plain memcpy), so a raw ld<> on an unmapped page SIGSEGVs the host.
// process_vm_readv on our own pid copies through the kernel and returns
// -1/EFAULT instead of faulting, so every dump dereference goes through
// it. A failed read is logged as ok=0 and is never silently treated as 0.
// (bionic has process_vm_readv since API 23; minSdk here is 29.)
bool v299_safe_ld64(uint64_t a, uint64_t& out) {
    if ((a & 7) != 0) return false;
    struct iovec local{&out, sizeof out};
    struct iovec remote{reinterpret_cast<void*>(a), sizeof out};
    ssize_t n = process_vm_readv(getpid(), &local, 1, &remote, 1, 0);
    return n == (ssize_t)sizeof out;
}
bool v299_safe_ld32(uint64_t a, uint32_t& out) {
    if ((a & 3) != 0) return false;
    struct iovec local{&out, sizeof out};
    struct iovec remote{reinterpret_cast<void*>(a), sizeof out};
    ssize_t n = process_vm_readv(getpid(), &local, 1, &remote, 1, 0);
    return n == (ssize_t)sizeof out;
}

// Classify a guest pointer by region (module name+offset, work buffer,
// heap, stack, alias, kernel, other) instead of logging raw values.
void v299_classify(uint64_t p, uint64_t work, uint64_t work_size, char* buf, size_t n) {
    if (work && p >= work && p < work + work_size) {
        std::snprintf(buf, n, "work+0x%llx", (unsigned long long)(p - work));
        return;
    }
    if (const LoadedModule* m = module_at(p)) {
        uint64_t off = p - m->base;
        const char* name = m->info->name ? m->info->name : "?";
        if (std::strcmp(name, "sdk") == 0 && off >= m->info->bss && off < m->info->bss + m->info->bss_size)
            std::snprintf(buf, n, "sdk-bss+0x%llx", (unsigned long long)off);
        else
            std::snprintf(buf, n, "%s+0x%llx", name, (unsigned long long)off);
        return;
    }
    if (p >= kHeapBase && p < kHeapBase + kHeapMax) std::snprintf(buf, n, "heap");
    else if (p >= kStackBase && p < kStackBase + kStackSize) std::snprintf(buf, n, "stack");
    else if (p >= kAliasBase && p < kAliasBase + kAliasSize) std::snprintf(buf, n, "alias");
    else if (p >= kKernelBase && p < kKernelBase + kKernelSize) std::snprintf(buf, n, "kernel");
    else std::snprintf(buf, n, "other");
}

struct V299Cand { uint64_t p, star, star10; };
std::vector<V299Cand> g_v299_cands;  // H1 candidates from snapshot 1, cross-checked at snapshot 2
uint64_t g_v299_q0 = 0, g_v299_q1 = 0, g_v299_work = 0, g_v299_work_size = 0;

// Exported symbol names containing "audio" (names only). g_exports lives
// in loader.cpp's anonymous namespace (internal linkage), so the dump
// reads the per-module tables it is built from instead, with the same
// filter (!imported, named, bind != 0).
void v299_dump_audio_symbols() {
    static const uint64_t kBases[6] = {0x4000000000ull, 0x4010000000ull, 0x4020000000ull,
                                       0x4030000000ull, 0x4040000000ull, 0x4050000000ull};
    int total = 0;
    for (uint64_t base : kBases) {
        const LoadedModule* m = module_at(base);
        if (!m || !m->info) continue;
        for (size_t k = 0; k < m->info->symbol_count; k++) {
            const Symbol& s = m->info->symbols[k];
            if (s.imported || !s.name || !s.name[0] || s.bind == 0) continue;
            bool hit = false;
            for (const char* p = s.name; *p && !hit; p++) {
                if (std::tolower((unsigned char)*p) != 'a') continue;
                const char* want = "audio";
                size_t j = 0;
                while (want[j] && p[j] && std::tolower((unsigned char)p[j]) == want[j]) j++;
                if (want[j] == 0) hit = true;
            }
            if (!hit) continue;
            ++total;
            log("fsn: v2.99 FINDDUMP-SYM %s", s.name);
        }
    }
    log("fsn: v2.99 FINDDUMP-SYM-COUNT %d", total);
}

// Snapshot 1: at OpenAudioRenderer, after rc == 0, before find_renderer.
// Once per run, read-only + log; find_renderer still runs after it.
void v299_dump_open(uint64_t handle, uint64_t sysev, uint64_t param, uint64_t work, uint64_t size) {
    // v3.63 item 5 (Boot 2): boot diagnostic — off unless NX_FSN_DIAG_HOOKS=1.
    static const bool diag = [] {
        const char* e = std::getenv("NX_FSN_DIAG_HOOKS");
        return e != nullptr && e[0] == '1';
    }();
    if (!diag) return;
    static bool done = false;
    if (done) return;
    done = true;
    uint64_t sb = sdk_base();
    uint64_t vptr = sb + kRendererVtable + 0x10;
    log("fsn: v2.99 FINDDUMP-HEAD handle=%llx sdkbase=%llx vptr=%llx",
        (unsigned long long)handle, (unsigned long long)sb, (unsigned long long)vptr);
    // Open args + whether the handle's two qwords live in the work buffer.
    uint64_t q0 = 0, q1 = 0;
    bool ok0 = v299_safe_ld64(handle, q0), ok1 = v299_safe_ld64(handle + 8, q1);
    auto in_work = [&](uint64_t v, bool ok) -> long long {
        if (!ok || !work || size == 0 || v < work || v >= work + size) return -1;
        return (long long)(v - work);
    };
    log("fsn: v2.99 FINDDUMP-ARGS ev=%llx param=%llx work=%llx size=%llx q0=%llx ok=%d q0woff=%lld q1=%llx ok=%d q1woff=%lld",
        (unsigned long long)sysev, (unsigned long long)param, (unsigned long long)work, (unsigned long long)size,
        (unsigned long long)q0, ok0 ? 1 : 0, in_work(q0, ok0),
        (unsigned long long)q1, ok1 ? 1 : 0, in_work(q1, ok1));
    g_v299_q0 = q0; g_v299_q1 = q1; g_v299_work = work; g_v299_work_size = size;
    // Raw handle qwords (H) + one-hop (H1) + two-hop (H2, module range only).
    auto valid = [](uint64_t p) { return p >= kModuleBase && p < kKernelBase + kKernelSize && (p & 7) == 0; };
    for (uint64_t a = 0; a < 0x40; a += 8) {
        uint64_t val = 0;
        bool ok = v299_safe_ld64(handle + a, val);
        log("fsn: v2.99 FINDDUMP-H off=%02llx val=%016llx ok=%d",
            (unsigned long long)a, (unsigned long long)val, ok ? 1 : 0);
        if (!ok || !valid(val)) continue;
        uint64_t star = 0, star10 = 0;
        bool sok = v299_safe_ld64(val, star), t10ok = v299_safe_ld64(val + 0x10, star10);
        char reg[48];
        v299_classify(val, work, size, reg, sizeof reg);
        log("fsn: v2.99 FINDDUMP-H1 off=%02llx p=%016llx reg=%s star=%016llx sok=%d star10=%016llx t10ok=%d",
            (unsigned long long)a, (unsigned long long)val, reg,
            (unsigned long long)star, sok ? 1 : 0, (unsigned long long)star10, t10ok ? 1 : 0);
        if (sok) g_v299_cands.push_back({val, star, star10});
        for (uint64_t b = 0; b < 0x40; b += 8) {
            uint64_t q = 0;
            if (!v299_safe_ld64(val + b, q)) continue;
            if (!valid(q)) continue;
            uint64_t qs = 0;
            if (!v299_safe_ld64(q, qs)) continue;
            if (qs < kModuleBase || qs >= kModuleBase + 0x60000000ull) continue;  // module range only
            char qreg[48];
            v299_classify(q, work, size, qreg, sizeof qreg);
            log("fsn: v2.99 FINDDUMP-H2 off1=%02llx off2=%02llx q=%016llx reg=%s star=%016llx",
                (unsigned long long)a, (unsigned long long)b, (unsigned long long)q, qreg,
                (unsigned long long)qs);
        }
    }
    v299_dump_audio_symbols();
}

// Decode the immediate of common AArch64 forms. Logs decoded immediates
// ONLY (never raw instruction words): the caller of Update computes `this`
// from its own impl pointer, and the immediate is the relation.
bool v299_decode_imm(uint32_t w, char* out, size_t n) {
    uint32_t rd = w & 31, rn = (w >> 5) & 31;
    auto s21 = [](uint32_t immhi, uint32_t immlo) -> int64_t {
        uint32_t v = (immhi << 2) | immlo;
        if (v & 0x100000) return (int64_t)v - 0x200000;
        return (int64_t)v;
    };
    if ((w & 0x9F000000u) == 0x90000000u) {  // ADRP
        int64_t imm = s21((w >> 5) & 0x7FFFFu, (w >> 29) & 3u) << 12;
        std::snprintf(out, n, "adrp x%u,#%lld", rd, (long long)imm);
        return true;
    }
    if ((w & 0x9F000000u) == 0x10000000u) {  // ADR
        int64_t imm = s21((w >> 5) & 0x7FFFFu, (w >> 29) & 3u);
        std::snprintf(out, n, "adr x%u,#%lld", rd, (long long)imm);
        return true;
    }
    if ((w & 0x7F000000u) == 0x11000000u || (w & 0x7F000000u) == 0x51000000u ||
        (w & 0x7F000000u) == 0x31000000u || (w & 0x7F000000u) == 0x71000000u) {  // ADD/SUB (imm)
        const char* op = ((w >> 30) & 1) ? "sub" : "add";
        if ((w >> 29) & 1) op = ((w >> 30) & 1) ? "subs" : "adds";
        uint32_t imm12 = (w >> 10) & 0xFFFu;
        bool sh = ((w >> 22) & 1) != 0;
        std::snprintf(out, n, "%s x%u,x%u,#0x%x%s", op, rd, rn, imm12, sh ? "<<12" : "");
        return true;
    }
    if ((w & 0xFF800000u) == 0xD2800000u || (w & 0xFF800000u) == 0x92800000u ||
        (w & 0xFF800000u) == 0xF2800000u) {  // MOVZ/MOVN/MOVK
        uint32_t opc = (w >> 29) & 3u;
        const char* op = opc == 2 ? "movz" : (opc == 0 ? "movn" : "movk");
        uint32_t imm16 = (w >> 5) & 0xFFFFu, hw = (w >> 21) & 3u;
        std::snprintf(out, n, "%s x%u,#0x%x,lsl #%u", op, rd, imm16, hw * 16);
        return true;
    }
    if ((w & 0xFFC00000u) == 0xF9400000u || (w & 0xFFC00000u) == 0xF9000000u ||
        (w & 0xFFC00000u) == 0xB9400000u || (w & 0xFFC00000u) == 0xB9000000u) {  // LDR/STR (unsigned offset)
        bool is_load = ((w >> 22) & 1) != 0;
        uint32_t imm12 = (w >> 10) & 0xFFFu;
        uint32_t scale = ((w >> 30) & 3) == 3 ? 8 : 4;
        std::snprintf(out, n, "%s x%u,[x%u,#0x%x]", is_load ? "ldr" : "str", rd, rn, imm12 * scale);
        return true;
    }
    if ((w & 0x7F000000u) == 0x18000000u) {  // LDR (literal)
        uint32_t v = (w >> 5) & 0x7FFFFu;
        int64_t imm = (v & 0x40000) ? (int64_t)v - 0x80000 : (int64_t)v;
        std::snprintf(out, n, "ldr x%u,[pc,#%lld]", rd, (long long)(imm * 4));
        return true;
    }
    return false;
}

// Snapshot 2: at AUDIOUPDATE #1, where `this` is known. Cross-checks the
// snapshot-1 candidates against the live `this` (generalised rule 2: ANY
// offset, not only 0x10/0x60), scans for containment, dumps the
// back-references around `this`, and logs the LR/caller oracle.
void v299_dump_update1(uint64_t this_ptr, uint64_t lr) {
    static bool done = false;
    if (done) return;
    done = true;
    // 0x4010d88170 is the v2.96-measured Update `this`; comparison only,
    // never used for behavior.
    log("fsn: v2.99 FINDDUMP-U2 this=%llx known=%d lr=%llx",
        (unsigned long long)this_ptr, this_ptr == 0x4010d88170ull ? 1 : 0, (unsigned long long)lr);
    // Back-reference: 16 qwords around `this`; flag q0/q1 hits.
    for (int k = -8; k < 8; k++) {
        uint64_t addr = this_ptr + (uint64_t)(k * 8);
        uint64_t v = 0;
        bool ok = v299_safe_ld64(addr, v);
        int hit = (ok && (v == g_v299_q0 || v == g_v299_q1)) ? 1 : 0;
        log("fsn: v2.99 FINDDUMP-BACK off=%+d val=%016llx ok=%d q01=%d",
            k * 8, (unsigned long long)v, ok ? 1 : 0, hit);
    }
    for (const V299Cand& cd : g_v299_cands) {
        char reg[48];
        v299_classify(cd.p, g_v299_work, g_v299_work_size, reg, sizeof reg);
        int match = ((cd.star10 == this_ptr) || (cd.star10 + 0x60 == this_ptr)) ? 1 : 0;
        log("fsn: v2.99 FINDDUMP-XCHK p=%016llx reg=%s star=%016llx star10=%016llx match=%d",
            (unsigned long long)cd.p, reg, (unsigned long long)cd.star,
            (unsigned long long)cd.star10, match);
        for (uint64_t off = 0; off <= 0x100; off += 8) {
            uint64_t v = 0;
            if (!v299_safe_ld64(cd.p + off, v)) continue;
            int64_t lo = (int64_t)this_ptr - 0x200, hi = (int64_t)this_ptr + 0x200;
            if ((int64_t)v >= lo && (int64_t)v <= hi)
                log("fsn: v2.99 FINDDUMP-CONT p=%016llx off=0x%llx val=%016llx delta=%+lld",
                    (unsigned long long)cd.p, (unsigned long long)off, (unsigned long long)v,
                    (long long)((int64_t)v - (int64_t)this_ptr));
        }
    }
    // LR/caller oracle: decoded immediates only, 24 words before LR.
    for (int k = 1; k <= 24; k++) {
        uint32_t w = 0;
        if (!v299_safe_ld32(lr - 4ull * (uint64_t)k, w)) continue;
        char dec[64];
        if (v299_decode_imm(w, dec, sizeof dec))
            log("fsn: v2.99 FINDDUMP-LR idx=%d off=-%d %s", k, k * 4, dec);
    }
}

// ---- v3.00 AUDIO FIX helpers (Claude round 29, GOOD) ----
// Safety rule for the whole sequence: nothing is written to guest memory and
// no render thread is started until G1 (param-vs-system data check) and G2
// (mode/device validation) both pass. Any failure logs and stops here,
// leaving the v2.99 behavior (impl == 0, silence) intact.

bool v300_in_sdk(uint64_t a) {
    const LoadedModule* m = module_at(a);
    return m && m->info && m->info->name && std::strcmp(m->info->name, "sdk") == 0;
}

// Resolve the renderer vtable: exported symbol first, Wonder constant as
// fallback. The symbol is accepted only inside the SDK module, 8-aligned.
void v300_resolve_vtable() {
    uint64_t sym = find_symbol(kRendererVtableSym);
    bool ok = sym && (sym & 7) == 0 && v300_in_sdk(sym);
    g_v300_vptr_sym = sym;
    if (ok) {
        g_v300_vptr = sym + 0x10;
        g_v300_vptr_from_symbol = true;
    } else {
        g_v300_vptr = sdk_base() + kRendererVtable + 0x10;
        g_v300_vptr_from_symbol = false;
    }
    log("fsn: v3.00 V300-VTABLE sym=%llx symok=%d src=%s vptr=%llx",
        (unsigned long long)sym, ok ? 1 : 0, g_v300_vptr_from_symbol ? "symbol" : "wonder",
        (unsigned long long)g_v300_vptr);
}

// Diagnostic only (never a gate): after a failed scan with a symbol vptr,
// look for an object first-qword inside [sym, sym+0x100] that is not
// sym+0x10 — that would mean the +0x10 Itanium address-point guess is wrong
// for this class.
void v300_vtable_diag(uint64_t handle) {
    if (!g_v300_vptr_from_symbol || !g_v300_vptr_sym) return;
    auto valid = [](uint64_t p) { return p >= kModuleBase && p < kKernelBase + kKernelSize && (p & 7) == 0; };
    for (uint64_t a = 0; a < 0x40; a += 8) {
        uint64_t p = 0;
        if (!v299_safe_ld64(handle + a, p) || !valid(p)) continue;
        uint64_t star = 0;
        if (!v299_safe_ld64(p, star)) continue;
        if (star >= g_v300_vptr_sym && star < g_v300_vptr_sym + 0x100 && star != g_v300_vptr_sym + 0x10)
            log("fsn: v3.00 V300-VTABLE diag off=%02llx star=%llx sym=%llx (first qword near sym, not sym+0x10)",
                (unsigned long long)a, (unsigned long long)star, (unsigned long long)g_v300_vptr_sym);
    }
}

// Resolve the Execute address. COUPLED fallback (Claude round 29): the Wonder
// offset is allowed only when the vptr itself came from the Wonder constant
// (that implies a matching SDK). When the vptr came from the symbol, Execute
// MUST come from its symbol too; a missing symbol means no render thread.
// Returns false when no Execute address is available. kind: "member" (member
// function, impl in x0) or "wonder" (Wonder internal function, impl in x0).
// The free function _ZN2nn5audio29ExecuteAudioRendererRenderingENS0_19AudioRendererHandleE
// (handle by value in x0/x1) is exported but deliberately NOT used: it has a
// different calling convention, and the member symbol is the ACNH pattern
// and is exported in FSN's SDK.
bool v300_resolve_execute(bool vptr_from_symbol) {
    uint64_t sym = find_symbol(kExecuteRenderingSym);
    bool symok = sym && (sym & 7) == 0 && v300_in_sdk(sym);
    const char* src = nullptr;
    if (symok) {
        g_v300_exec = sym;
        g_v300_exec_kind = "member";
        src = "symbol";
    } else if (!vptr_from_symbol) {
        g_v300_exec = sdk_base() + kExecuteRendering;
        g_v300_exec_kind = "wonder";
        src = "wonder";
    } else {
        g_v300_exec = 0;
        g_v300_exec_kind = "missing";
        src = "missing";
    }
    log("fsn: v3.00 V300-EXEC addr=%llx sym=%llx symok=%d src=%s kind=%s",
        (unsigned long long)g_v300_exec, (unsigned long long)sym, symok ? 1 : 0, src,
        g_v300_exec_kind);
    return g_v300_exec != 0;
}

// Strict decode of a trivial getter: exactly `ldr w0, [x0, #imm12*4]`
// followed by `ret`. Anything else (including an `add x0, x0, #N` thunk) is
// "unknown". Returns the byte offset, or 0 on any mismatch (0 is never a
// valid offset: the range is 0x10..0x400).
uint64_t v300_decode_getter_off(uint64_t fn) {
    if (!fn) return 0;
    uint32_t w0 = 0, w1 = 0;
    if (!v299_safe_ld32(fn, w0) || !v299_safe_ld32(fn + 4, w1)) return 0;
    if ((w0 & 0xFFC003FFu) != 0xB9400000u) return 0;  // ldr w0, [x0, #imm]; Rn=x0, Rt=w0
    if (w1 != 0xD65F03C0u) return 0;                  // ret
    uint64_t off = (uint64_t)((w0 >> 10) & 0xFFFu) * 4;
    if (off < 0x10 || off > 0x400) return 0;
    return off;
}

// G1: the render system's rate/count/mix fields must equal the game's own
// parameters (ground truth from the open call). Any mismatch, or any failed
// read, means impl is not trusted: no write, no thread. param is the
// pre-call-saved AudioRendererParameter pointer (the SDK call clobbers x2).
bool v300_check_g1(uint64_t system, uint64_t param, uint64_t work_size) {
    uint32_t pr = 0, pc = 0, pm = 0, sr = 0, sc = 0, sm = 0;
    bool ok = param != 0 &&
              v299_safe_ld32(param + kParamRateOff, pr) && v299_safe_ld32(param + kParamCountOff, pc) &&
              v299_safe_ld32(param + kParamMixOff, pm) && v299_safe_ld32(system + kSysRateOff, sr) &&
              v299_safe_ld32(system + kSysCountOff, sc) && v299_safe_ld32(system + kSysMixOff, sm);
    // Soft signature (Claude round 29 Q4): an empty intrusive-list node at the
    // system head ([system+0] == [system+8] == system). Logged, never a gate.
    uint64_t h0 = 0, h8 = 0;
    bool selfptr = v299_safe_ld64(system, h0) && v299_safe_ld64(system + 8, h8) && h0 == system && h8 == system;
    bool pass = ok && pr == sr && pc == sc && pm == sm;
    log("fsn: v3.00 V300-G1 param=%u/%u/%u sys=%u/%u/%u selfptr=%d worksize=%llu pass=%d",
        pr, pc, pm, sr, sc, sm, selfptr ? 1 : 0, (unsigned long long)work_size, pass ? 1 : 0);
    return pass;
}

// G2 + device validation. mode_off comes from the strict GetExecutionMode
// decode; the device offset comes from the same strict decode of
// GetRenderingDevice when it is a trivial getter, else mode_off + 4 (the
// device is mode+4 in every SDK version ACNH documented). Both fields must
// read back the values a plain open leaves (Automatic/Auto = 0/0).
// dev_off/dev_src are outputs. Returns false on any failure.
bool v300_check_g2(uint64_t system, uint64_t mode_off, uint64_t& dev_off, const char*& dev_src,
                   uint32_t& mode_val, uint32_t& dev_val) {
    uint32_t mode = 0, dev = 0;
    bool okm = v299_safe_ld32(system + mode_off, mode);
    uint64_t gd = find_symbol(kGetRenderingDeviceSym);
    uint64_t doff = gd ? v300_decode_getter_off(gd) : 0;
    if (doff && doff != mode_off) {
        dev_off = doff;
        dev_src = "getter";
    } else {
        dev_off = mode_off + 4;
        dev_src = "adjacency";
    }
    bool okd = v299_safe_ld32(system + dev_off, dev);
    // The neighbor below the mode field, logged for the record (adjacency
    // ambiguity is judged offline; device = mode+4 holds in every SDK
    // version ACNH documented).
    uint32_t below = 0;
    bool okb = v299_safe_ld32(system + mode_off - 4, below);
    bool pass = okm && okd && mode == kModeAuto && dev == kDeviceAuto;
    mode_val = mode;
    dev_val = dev;
    log("fsn: v3.00 V300-G2 mode=%u/%u dev=%u/%u devoff=%llx devsrc=%s below=%u belowok=%d pass=%d",
        mode, kModeAuto, dev, kDeviceAuto, (unsigned long long)dev_off, dev_src,
        below, okb ? 1 : 0, pass ? 1 : 0);
    return pass;
}

// ---- the renderer's final mix to the host device ----
// The command list ends with a DeviceSink command (id 19) naming the final mix's buffers, but the sdk's DSP command
// processor skips it: on the console the ADSP's sink stage hands those buffers to the output device. So
// CommandListProcessor::Process is wrapped: after the real one has run the list, the sink's input mix buffers (s32
// samples in the PCM16 range, one buffer per channel) are summed into g_render.mix; the render thread converts each
// 5 ms frame to s16 stereo and queues it on the device. Command header: {u32 magic 0xcafebabe; u8 enabled; s8 id;
// s16 size; u32 estimated time}. DeviceSink (CommandBuffer::Generate<DeviceSink>, sdk+211e10): +0x128 the mix
// buffers (or the upsampler's), +0x130 input count, +0x134 s16 buffer index per input.
constexpr uint8_t kCmdDownMix6chTo2ch = 17, kCmdDeviceSink = 19;
constexpr int kFrame = 240;          // samples per 5 ms at 48 kHz
constexpr int kBlocks = 64;          // 320 ms of output blocks
constexpr uint32_t kMaxQueued = 12;  // 60 ms in the device queue: past that, frames are dropped
constexpr size_t kPrime = 4;         // after an underrun, 20 ms are gathered before playing again

struct RenderOut {
    std::mutex lock;
    int32_t mix[kFrame * 2] = {};
    bool mixed = false;
    int16_t blocks[kBlocks][kFrame * 2];
    std::vector<int> free, held;
    bool priming = true;
    // statistics since the last log, and the optional dump (NX_AUDIO_DUMP=file.wav: 10 s from the first sound)
    uint64_t frames = 0, dropped = 0, underruns = 0, silent = 0;
    double sum_sq = 0;
    int peak = 0;
    std::vector<int16_t> dump;
    RenderOut() {
        for (int k = kBlocks - 1; k >= 0; k--) free.push_back(k);
    }
};
RenderOut g_render;

bool render_owns(void* ctx) {
    auto p = static_cast<const uint8_t*>(ctx), b = reinterpret_cast<const uint8_t*>(g_render.blocks);
    return p >= b && p < b + sizeof g_render.blocks;
}

void render_block_done(void* ctx) {
    std::lock_guard lk(g_render.lock);
    g_render.free.push_back(int((static_cast<int16_t*>(ctx) - g_render.blocks[0]) / (kFrame * 2)));
}

void capture_device_sink(uint64_t proc) {  // proc: nn::audio::dsp::CommandListProcessor after Process
    uint64_t cmd = ld<uint64_t>(proc) + 0x20;  // the list header, then the commands (+8 is the cursor: at the end)
    uint32_t count = ld<uint32_t>(proc + 0x1c), samples = ld<uint32_t>(proc + 0x20), rate = ld<uint32_t>(proc + 0x28);
    uint32_t frames = rate == 48000 ? samples : kFrame;  // other rates: the upsampler's 48 kHz buffers
    bool downmixed = false;
    for (uint32_t i = 0; i < count && ld<uint32_t>(cmd) == 0xcafebabe; i++, cmd += ld<int16_t>(cmd + 6)) {
        if (!ld<uint8_t>(cmd + 4)) continue;
        uint8_t id = ld<uint8_t>(cmd + 5);
        if (id == kCmdDownMix6chTo2ch) downmixed = true;
        if (id != kCmdDeviceSink) continue;
        uint64_t buffers = ld<uint64_t>(cmd + 0x128);
        uint32_t inputs = ld<uint32_t>(cmd + 0x130);
        static bool once = false;
        if (!once) {
            once = true;
            log("audio: device sink '%s', %u inputs%s, %u samples at %u Hz", reinterpret_cast<const char*>(cmd + 0x20),
                inputs, downmixed ? " (downmixed to stereo)" : "", samples, rate);
        }
        if (!buffers || !inputs || frames != kFrame) continue;
        auto ch = [&](uint32_t k) {
            return reinterpret_cast<const int32_t*>(buffers + uint64_t(ld<int16_t>(cmd + 0x134 + 2 * k)) * frames * 4);
        };
        const int32_t* l = ch(0);
        const int32_t* r = inputs > 1 ? ch(1) : l;
        // Six channels without the sdk's own downmix (FL FR FC LFE RL RR): fold them to stereo here.
        const int32_t *c = nullptr, *rl = nullptr, *rr = nullptr;
        if (inputs >= 6 && !downmixed) c = ch(2), rl = ch(4), rr = ch(5);
        std::lock_guard lk(g_render.lock);
        for (int s = 0; s < kFrame; s++) {
            int64_t a = l[s], b = r[s];
            if (c) {
                a += (int64_t(c[s]) + rl[s]) * 707 / 1000;
                b += (int64_t(c[s]) + rr[s]) * 707 / 1000;
            }
            g_render.mix[2 * s] += int32_t(std::clamp<int64_t>(a, INT32_MIN, INT32_MAX));
            g_render.mix[2 * s + 1] += int32_t(std::clamp<int64_t>(b, INT32_MIN, INT32_MAX));
        }
        g_render.mixed = true;
    }
}

// AudioRenderSystem::Update (the game's RequestUpdate) takes the render system's mutex, but GenerateCommand runs
// without it: on the console both run on the audio system's side, one after the other. Here the game's sound thread
// updates while our render thread generates, and an effect being updated mid-generation crashed
// (EffectContext::UpdateStateByDspShared on a null effect). Both are serialized by this lock.
std::mutex g_render_system;

// One update per rendered frame, as on the console: an update copies the game's parameters and a new effect's
// "initialize" status rides on exactly one of them. Our render thread signals the game's audio event every 5 ms
// whether or not it rendered since the last update, so a sound thread that fell behind updated twice in a row, the
// second update overwrote the status, and the next render applied a LightLimiter whose state was never initialized
// (null pointers in ApplyLightLimiterEffect, an intermittent crash at startup; docs/nvn/DEBUG.md #28). An update
// now waits (at most 1 s, outside the lock) until a render ran since the previous one.
std::mutex g_pace_lock;
std::condition_variable g_pace_cv;
uint64_t g_renders = 0, g_renders_at_update = ~0ull;

void AudioRenderSystemUpdate(CPU& c) {
    v299_dump_update1(c.x[0], c.x[30]);  // snapshot 2 (once): `this` + LR oracle
    // v3.00 U1 check (once): the Update `this` must be the render system found
    // at open (impl + 0x60). A mismatch stops the render thread and refuses
    // further writes (none are planned after open; the stop is the action).
    {
        static bool checked = false;
        if (!checked && g_v300_impl != 0) {
            checked = true;
            uint64_t this_ptr = c.x[0];
            int match = (this_ptr == g_v300_system) ? 1 : 0;
            if (!match) {
                g_v300_u1_mismatch = true;
                g_v300_render_stop.store(true);
            }
            log("fsn: v3.00 V300-U1CHECK this=%llx system=%llx match=%d u1mismatch=%d",
                (unsigned long long)this_ptr, (unsigned long long)g_v300_system, match,
                g_v300_u1_mismatch ? 1 : 0);
        }
    }
    if (trace_dispatch_sample()) log("fsn: v1.82 DISPATCHTRACE HLEENTRY fn=AudioRenderSystemUpdate sp=%llx x30=%llx host_sp=%llx", (unsigned long long)c.x[31], (unsigned long long)c.x[30], (unsigned long long)nce_host_sp_get());
    // v2.96 AUDIO-CENSUS (passive): per-second update summary + first 3
    // updates' arg registers. Voice/format/rate/channel/wave-buffer/
    // effect/sink detail and the Opus-vs-self-decode question need the
    // update input/output layouts (not in-tree); this census gives the
    // audio build the call rate, the render pace, and the raw registers
    // to identify those structs from.
    {
        static uint64_t s_n = 0, s_last_n = 0, s_last_ns = 0, s_sec = 0, s_last_renders = 0, s_last_mix = 0;
        ++s_n;
        if (s_n <= 3)
            log("fsn: v2.96 AUDIOUPDATE #%llu x0=%llx x1=%llx x2=%llx x3=%llx x4=%llx x5=%llx",
                (unsigned long long)s_n, (unsigned long long)c.x[0], (unsigned long long)c.x[1],
                (unsigned long long)c.x[2], (unsigned long long)c.x[3], (unsigned long long)c.x[4],
                (unsigned long long)c.x[5]);
        uint64_t now = plat::monotonic_ns();
        if (s_last_ns == 0) { s_last_ns = now; s_last_renders = g_renders; { std::lock_guard lk(g_render.lock); s_last_mix = g_render.frames; } s_last_n = s_n; }
        else if (now - s_last_ns >= 1000000000ull) {
            ++s_sec;
            uint64_t renders = g_renders, mixf = 0;
            { std::lock_guard lk(g_render.lock); mixf = g_render.frames; }
            uint64_t nren = 0;
            { std::lock_guard lk(g_renderers_lock); nren = g_renderers.size(); }
            log("fsn: v2.96 AUDIOSEC sec=%llu updates=%llu renders=%llu renderers=%llu queued=%u mixframes=%llu",
                (unsigned long long)s_sec, (unsigned long long)(s_n - s_last_n),
                (unsigned long long)(renders - s_last_renders), (unsigned long long)nren,
                plat::audio_queued(), (unsigned long long)(mixf - s_last_mix));
            s_last_ns = now; s_last_renders = renders; s_last_mix = mixf; s_last_n = s_n;
        }
    }
    static uint64_t real = find_symbol("_ZN2nn5audio6server17AudioRenderSystem6UpdateEPvmS3_mPKvm");
    {
        std::unique_lock pk(g_pace_lock);
        static uint64_t waited = 0;
        if (g_renders == g_renders_at_update && waited++ < 5) log("audio: update waits for a render");
        // 1 s, not 50 ms: at boot, with every thread loading, a render took longer and the second update went through
        // (the limiter crash again, once in ~25 Windows runs). The render thread runs every 5 ms: 1 s only bounds a stall.
        if (!g_pace_cv.wait_for(pk, std::chrono::seconds(1), [] { return g_renders != g_renders_at_update; }))
            log("audio: no render for 1 s since the last update: updating anyway");
    }
    std::lock_guard lk(g_render_system);
    call(c, real);
    // Counted after the update, under the render lock (renders count themselves under it too): a render that began
    // before this update and ended after it no longer passes for one that used it (the limiter crash, DEBUG-2 #74).
    std::lock_guard pk(g_pace_lock);
    g_renders_at_update = g_renders;
}

void CommandListProcessorProcess(CPU& c) {
    if (trace_dispatch_sample()) log("fsn: v1.82 DISPATCHTRACE HLEENTRY fn=CommandListProcessorProcess sp=%llx x30=%llx host_sp=%llx", (unsigned long long)c.x[31], (unsigned long long)c.x[30], (unsigned long long)nce_host_sp_get());
    static uint64_t real = find_symbol("_ZN2nn5audio3dsp20CommandListProcessor7ProcessEv");
    uint64_t proc = c.x[0];
    call(c, real);
    capture_device_sink(proc);
}

void write_wav(const char* path, const std::vector<int16_t>& pcm) {
    FILE* f = std::fopen(path, "wb");
    if (!f) return;
    auto u32 = [&](uint32_t v) { std::fwrite(&v, 4, 1, f); };
    auto u16 = [&](uint16_t v) { std::fwrite(&v, 2, 1, f); };
    uint32_t bytes = uint32_t(pcm.size() * 2);
    std::fwrite("RIFF", 1, 4, f), u32(36 + bytes), std::fwrite("WAVEfmt ", 1, 8, f);
    u32(16), u16(1), u16(2), u32(48000), u32(48000 * 4), u16(4), u16(16);
    std::fwrite("data", 1, 4, f), u32(bytes), std::fwrite(pcm.data(), 2, pcm.size(), f);
    std::fclose(f);
    log("audio: wrote %s (%zu frames)", path, pcm.size() / 2);
}

// Called by the render thread after each 5 ms frame.
void render_submit() {
    static const bool device = device_open();
    static const char* dump_path = std::getenv("NX_AUDIO_DUMP");
    std::lock_guard lk(g_render.lock);
    RenderOut& o = g_render;
    if (!o.mixed) return;
    o.mixed = false;
    int16_t pcm[kFrame * 2];
    bool any = false;
    for (int s = 0; s < kFrame * 2; s++) {
        int v = std::clamp(o.mix[s], -32768, 32767);
        pcm[s] = int16_t(v);
        o.mix[s] = 0;
        o.peak = std::max(o.peak, std::abs(v));
        o.sum_sq += double(v) * v;
        any |= v != 0;
    }
    o.silent += !any;
    if (dump_path && o.dump.size() < 48000 * 2 * 10 && (any || !o.dump.empty())) {
        o.dump.insert(o.dump.end(), pcm, pcm + kFrame * 2);
        if (o.dump.size() >= 48000 * 2 * 10) write_wav(dump_path, o.dump);
    }
    if (++o.frames % 2000 == 0) {
        log("audio: mix out: peak %d, rms %.0f, %llu of 2000 frames silent, %llu dropped, %llu underruns, queue %u",
            o.peak, std::sqrt(o.sum_sq / (2000.0 * kFrame * 2)), (unsigned long long)o.silent,
            (unsigned long long)o.dropped, (unsigned long long)o.underruns, device ? plat::audio_queued() : 0);
        o.peak = 0, o.sum_sq = 0, o.silent = o.dropped = o.underruns = 0;
    }
    if (!device) return;
    // v3.39: while AudioOut is active, do NOT let the AudioRenderer's silence
    // blocks (200 Hz, 5 ms) fight the movie PCM over the single plat FIFO.
    // Suppress the renderer's submit when it is silence, or when AudioOut has
    // work in flight / queued. Real (non-silent) renderer audio still goes
    // through when AudioOut is idle.
    if (g_out.started && (!any || g_out.in_flight.load(std::memory_order_relaxed) > 0 || !g_out.queued.empty()))
        return;
    uint32_t queued = plat::audio_queued();
    if (queued + o.held.size() >= kMaxQueued || o.free.empty()) {  // the device fell behind: keep latency bounded
        o.dropped++;
        return;
    }
    if (queued == 0 && !o.priming) o.priming = true, o.underruns++;
    int k = o.free.back();
    o.free.pop_back();
    std::memcpy(o.blocks[k], pcm, sizeof pcm);
    o.held.push_back(k);
    if (o.priming && o.held.size() < kPrime) return;
    o.priming = false;
    for (int h : o.held) plat::audio_submit(o.blocks[h], sizeof pcm, o.blocks[h]);
    o.held.clear();
}

void audio_render_thread(CPU& c) {
    log("audio: render thread running (host_sp=%llx)", (unsigned long long)nce_host_sp_get());
    if (g_v300_exec == 0) {  // defensive: the thread only starts after a resolved Execute
        log("fsn: v3.00 V300-CIRCUIT render thread started with no Execute address, exiting");
        return;
    }
    // Absolute-deadline pacing (Claude round 29): `next` is an absolute target
    // advanced by 5 ms per frame, and only the remainder is slept — never a
    // fixed 5 ms sleep after the call. If the thread falls more than
    // kCatchUpFrames behind, the backlog is dropped (next = now + 5 ms) instead
    // of bursting frames to catch up. plat::sleep_ns is a relative sleep of a
    // computed remainder, which is equivalent to an absolute sleep here
    // because `next` itself never drifts.
    uint64_t next = plat::monotonic_ns();
    constexpr uint64_t kCatchUpNs = 5 * 5'000'000ull;  // 5 frames
    uint64_t frames = 0, busy_ns = 0, last_rc = 0;
    uint64_t exec_total = 0, exec_nonzero = 0, exec_first_nonzero = 0, exec_consec_nonzero = 0;
    uint64_t catchups = 0;
    uint64_t hist_val[8] = {}, hist_cnt[8] = {}, hist_other = 0;  // per-value histogram of nonzero results
    bool first_call = true;
    for (;;) {
        if (g_v300_render_stop.load()) {
            log("fsn: v3.00 V300-CIRCUIT render thread stopped (nonzero=%llu last=%llx)",
                (unsigned long long)exec_nonzero, (unsigned long long)last_rc);
            return;
        }
        next += 5'000'000;
        uint64_t now = plat::monotonic_ns();
        if (now > next + kCatchUpNs) {  // too far behind: drop the backlog
            next = now + 5'000'000;
            catchups++;
        }
        int64_t wait = int64_t(next - plat::monotonic_ns());
        if (wait > 0) plat::sleep_ns(wait);
        std::vector<uint64_t> list;
        {
            std::lock_guard lk(g_renderers_lock);
            list = g_renderers;
        }
        uint64_t t0 = plat::monotonic_ns();
        for (uint64_t impl : list) {
            uint64_t saved[31];
            std::memcpy(saved, c.x, sizeof saved);
            c.x[0] = impl;
            std::lock_guard lk(g_render_system);
            uint64_t exec = g_v300_exec;
            if (first_call)
                log("fsn: v3.00 V300-EXEC-FIRST begin impl=%llx exec=%llx",
                    (unsigned long long)impl, (unsigned long long)exec);
            call(c, exec);
            last_rc = c.x[0];
            if (first_call) {
                first_call = false;
                log("fsn: v3.00 V300-EXEC-FIRST end rc=%llx", (unsigned long long)last_rc);
            }
            std::memcpy(c.x, saved, sizeof saved);
            exec_total++;
            if (last_rc != 0) {
                exec_nonzero++;
                exec_consec_nonzero++;
                if (exec_first_nonzero == 0) exec_first_nonzero = last_rc;
                bool placed = false;
                for (int k = 0; k < 8; k++) {
                    if (hist_val[k] == last_rc) { hist_cnt[k]++; placed = true; break; }
                    if (hist_val[k] == 0) { hist_val[k] = last_rc; hist_cnt[k] = 1; placed = true; break; }
                }
                if (!placed) hist_other++;
            } else {
                exec_consec_nonzero = 0;
            }
            std::lock_guard pk(g_pace_lock);  // counted under the render lock (AudioRenderSystemUpdate)
            g_renders++;
            g_pace_cv.notify_all();
            if (exec_consec_nonzero >= 20) {  // circuit breaker
                log("fsn: v3.00 V300-CIRCUIT tripped after %llu consecutive nonzero results (last=%llx)",
                    (unsigned long long)exec_consec_nonzero, (unsigned long long)last_rc);
                g_v300_render_stop.store(true);
                break;
            }
        }
        busy_ns += plat::monotonic_ns() - t0;
        render_submit();
        if (++frames % 2000 == 0) {
            log("audio: %llu frames rendered, %.1f us each, last result %llx", (unsigned long long)frames,
                double(busy_ns) / 1000.0 / 2000.0, (unsigned long long)last_rc), busy_ns = 0;
            log("fsn: v3.00 V300-EXEC-HIST total=%llu nonzero=%llu first_nonzero=%llx catchups=%llu hist=%llx:%llu,%llx:%llu,%llx:%llu,%llx:%llu,%llx:%llu,%llx:%llu,%llx:%llu,%llx:%llu other=%llu",
                (unsigned long long)exec_total, (unsigned long long)exec_nonzero,
                (unsigned long long)exec_first_nonzero, (unsigned long long)catchups,
                (unsigned long long)hist_val[0], (unsigned long long)hist_cnt[0],
                (unsigned long long)hist_val[1], (unsigned long long)hist_cnt[1],
                (unsigned long long)hist_val[2], (unsigned long long)hist_cnt[2],
                (unsigned long long)hist_val[3], (unsigned long long)hist_cnt[3],
                (unsigned long long)hist_val[4], (unsigned long long)hist_cnt[4],
                (unsigned long long)hist_val[5], (unsigned long long)hist_cnt[5],
                (unsigned long long)hist_val[6], (unsigned long long)hist_cnt[6],
                (unsigned long long)hist_val[7], (unsigned long long)hist_cnt[7],
                (unsigned long long)hist_other);
        }
        g_audio_frame->signaled = true;
        notify_all();
    }
}

void start_render_thread(CPU& c) {
    uint64_t create = find_symbol("_ZN2nn2os12CreateThreadEPNS0_10ThreadTypeEPFvPvES3_S3_mi");
    uint64_t start = find_symbol("_ZN2nn2os11StartThreadEPNS0_10ThreadTypeE");
    if (!create || !start) {
        log("audio: nn::os::CreateThread/StartThread not found, no render thread");
        return;
    }
    uint64_t thread = kernel_alloc(0x1000), stack = kernel_alloc(0x40000);
    uint64_t saved[31];
    std::memcpy(saved, c.x, sizeof saved);
    c.x[0] = thread, c.x[1] = hle_address("__audio_render_thread"), c.x[2] = 0, c.x[3] = stack, c.x[4] = 0x40000;
    c.x[5] = 16;  // high priority, like the audio system's own threads
    call(c, create);
    uint64_t rc = c.x[0];
    c.x[0] = thread;
    if (rc == 0) call(c, start);
    std::memcpy(c.x, saved, sizeof saved);
    if (rc) log("audio: CreateThread failed (%llx)", (unsigned long long)rc);
}

// v3.00 open sequence (Claude round 29, exact order). Returns the impl, or 0
// when anything fails. On failure nothing is written and no thread starts:
// the v2.99 behavior (impl == 0, silence) is preserved. Called after the real
// OpenAudioRenderer returned rc == 0; param0/size0 are the pre-call-saved
// open args (the SDK call clobbers x2-x4).
uint64_t v300_try_open(CPU& c, uint64_t handle, uint64_t param0, uint64_t size0) {
    // 1. Resolve the vtable (symbol first, Wonder constant as fallback).
    v300_resolve_vtable();
    // 2. Scan for the renderer (fault-safe reads inside find_renderer).
    uint64_t impl = find_renderer(handle, g_v300_vptr);
    if (!impl) {
        v300_vtable_diag(handle);
        log("audio: v3.00 renderer not found (vptr=%llx src=%s)",
            (unsigned long long)g_v300_vptr, g_v300_vptr_from_symbol ? "symbol" : "wonder");
        return 0;
    }
    uint64_t system = impl + 0x60;
    // 3. G1 data check (params vs system fields) before any write.
    if (!v300_check_g1(system, param0, size0)) {
        log("audio: v3.00 G1 failed, impl not trusted");
        return 0;
    }
    // 4. Resolve Execute (coupled fallback: the Wonder offset only when the
    // vptr itself came from the Wonder constant).
    if (!v300_resolve_execute(g_v300_vptr_from_symbol)) {
        log("audio: v3.00 Execute symbol missing, no render thread");
        return 0;
    }
    // 5. Decode mode_off (strict ldr+ret) + G2 + device validation.
    uint64_t mode_off = 0;
    if (uint64_t gm = find_symbol(kGetExecutionModeSym)) mode_off = v300_decode_getter_off(gm);
    if (!mode_off) {
        log("fsn: v3.00 V300-MODEOFF off=0 src=fail");
        return 0;
    }
    uint64_t dev_off = 0;
    const char* dev_src = "?";
    uint32_t mode_val = 0, dev_val = 0;
    if (!v300_check_g2(system, mode_off, dev_off, dev_src, mode_val, dev_val)) {
        log("audio: v3.00 G2 failed, not writing mode/device");
        return 0;
    }
    log("fsn: v3.00 V300-MODEOFF off=%llx devoff=%llx src=getmode devsrc=%s",
        (unsigned long long)mode_off, (unsigned long long)dev_off, dev_src);
    // 6. Write mode + device 1,1 only after all checks passed; log before
    // and after (pre-write values were logged by V300-G2).
    // ExecuteAudioRendererRendering only renders in the manual execution mode on the CPU rendering device
    // (AudioRenderSystem::GetExecutionMode / GetRenderingDevice == 1); the game
    // opens the renderer in the automatic mode, where the ADSP renders on its own. Our 5 ms thread is that ADSP, so
    // the renderer is switched to manual/CPU; otherwise every call failed with 0x40299 and nothing was ever rendered
    // (streamed music never advanced, and the opening cutscene waited for it forever).
    st<uint32_t>(system + mode_off, 1);
    st<uint32_t>(system + dev_off, 1);
    uint32_t m2 = 0, d2 = 0;
    v299_safe_ld32(system + mode_off, m2);
    v299_safe_ld32(system + dev_off, d2);
    log("fsn: v3.00 V300-WRITE mode %u->%u dev %u->%u", mode_val, m2, dev_val, d2);
    // 7. Register + start the render thread (once).
    {
        std::lock_guard lk(g_renderers_lock);
        g_renderers.push_back(impl);
    }
    if (g_v300_impl == 0) { g_v300_impl = impl; g_v300_system = system; }
    static bool started = false;
    if (!started) {
        started = true;
        start_render_thread(c);
    }
    return impl;
}

// OpenAudioRenderer(AudioRendererHandle*, os::SystemEvent*, const AudioRendererParameter&, void* work, size_t)
void OpenAudioRenderer(CPU& c) {
    static uint64_t real = find_symbol(
        "_ZN2nn5audio17OpenAudioRendererEPNS0_19AudioRendererHandleEPNS_2os11SystemEventERKNS0_22AudioRendererParameterEPvm");
    uint64_t handle = c.x[0], sysev = c.x[1];
    // v2.99: the SDK call clobbers x2-x4, so the open args are saved here
    // (the v2.96 AUDIOPARAM census reads them after the call — the source
    // of the old "param NULL" misread — and is left untouched).
    uint64_t param0 = c.x[2], work0 = c.x[3], size0 = c.x[4];
    if (trace_dispatch_sample()) log("fsn: v1.82 DISPATCHTRACE HLEOPEN-ENTRY: sp=%llx x29=%llx x30=%llx x23=%llx handle=%llx sysev=%llx param=%llx work=%llx size=%llx real=%llx host_sp=%llx", (unsigned long long)c.x[31], (unsigned long long)c.x[29], (unsigned long long)c.x[30], (unsigned long long)c.x[23], (unsigned long long)c.x[0], (unsigned long long)c.x[1], (unsigned long long)c.x[2], (unsigned long long)c.x[3], (unsigned long long)c.x[4], (unsigned long long)real, (unsigned long long)nce_host_sp_get());
    call(c, real);
    if (c.x[0] == 0 && ld<uint32_t>(sysev + 0x14) == 0) {
        auto r = std::make_shared<KEvent>(), w = std::make_shared<KEvent>();
        r->state = w->state = g_audio_frame;
        st<uint32_t>(sysev + 0x14, handle_add(r));
        st<uint32_t>(sysev + 0x18, handle_add(w));
    }
    uint64_t rc = c.x[0];
    if (rc == 0) v299_dump_open(handle, sysev, param0, work0, size0);
    uint64_t impl = rc == 0 ? v300_try_open(c, handle, param0, size0) : 0;
    log("audio: renderer opened (result %llx), impl %llx", (unsigned long long)rc, (unsigned long long)impl);
    // v2.96 AUDIO-CENSUS (passive): the renderer parameter block's first
    // 64 bytes as raw hex. No AudioRendererParameter field offsets exist
    // in-tree, so NO layout is assumed here: the next (audio) build
    // decodes sample rate / sample count / mix buffers / voices /
    // effects / sinks / mix / revision from this dump. Fires even when
    // impl == 0 (the v2.95 case: find_renderer missed, the render thread
    // never starts, hence silence — the dump is what the audio build
    // needs to tell whether the parameters were sane).
    {
        uint64_t param = c.x[2];
        if (param) {
            uint64_t p0 = ld<uint64_t>(param), p1 = ld<uint64_t>(param + 8);
            uint64_t p2 = ld<uint64_t>(param + 16), p3 = ld<uint64_t>(param + 24);
            uint64_t p4 = ld<uint64_t>(param + 32), p5 = ld<uint64_t>(param + 40);
            uint64_t p6 = ld<uint64_t>(param + 48), p7 = ld<uint64_t>(param + 56);
            log("fsn: v2.96 AUDIOPARAM handle=%llx param=%llx work=%llx size=%llx result=%llx impl=%llx p64=%016llx %016llx %016llx %016llx %016llx %016llx %016llx %016llx",
                (unsigned long long)handle, (unsigned long long)param, (unsigned long long)c.x[3],
                (unsigned long long)c.x[4], (unsigned long long)rc, (unsigned long long)impl,
                (unsigned long long)p0, (unsigned long long)p1, (unsigned long long)p2, (unsigned long long)p3,
                (unsigned long long)p4, (unsigned long long)p5, (unsigned long long)p6, (unsigned long long)p7);
        } else {
            log("fsn: v2.96 AUDIOPARAM handle=%llx param=0 work=%llx size=%llx result=%llx impl=%llx",
                (unsigned long long)handle, (unsigned long long)c.x[3],
                (unsigned long long)c.x[4], (unsigned long long)rc, (unsigned long long)impl);
        }
    }
    if (!impl) { c.x[0] = rc; return; }  // v3.00: write + thread start already happened inside v300_try_open
    c.x[0] = rc;
}

// The audio device (output) side: one stereo output that never changes.
constexpr const char* kOutputName = "AudioTvOutput";

void AcquireAudioDeviceNotificationForOutput(CPU& c) {  // (os::SystemEvent*): an event that is never signaled
    if (trace_dispatch_sample()) log("fsn: v1.82 DISPATCHTRACE HLEENTRY fn=AcquireAudioDeviceNotificationForOutput sp=%llx x30=%llx host_sp=%llx", (unsigned long long)c.x[31], (unsigned long long)c.x[30], (unsigned long long)nce_host_sp_get());
    auto w = std::make_shared<KEvent>(), r = std::make_shared<KEvent>();
    r->state = w->state = std::make_shared<EventState>();
    uint32_t hr = handle_add(r), hw = handle_add(w);
    uint64_t attach = find_symbol("_ZN2nn2os17AttachSystemEventEPNS0_15SystemEventTypeEjbjbNS0_14EventClearModeE");
    uint64_t saved[8];
    for (int k = 0; k < 8; k++) saved[k] = c.x[k];
    c.x[1] = hr, c.x[2] = 1, c.x[3] = hw, c.x[4] = 1, c.x[5] = 1;  // x0: the SystemEvent's SystemEventType
    call(c, attach);
    for (int k = 0; k < 8; k++) c.x[k] = saved[k];
    c.x[0] = 0;
}

void ListAudioOutputDeviceName(CPU& c) {  // int (AudioDeviceName* names, int count): 256 chars each
    if (trace_dispatch_sample()) log("fsn: v1.82 DISPATCHTRACE HLEENTRY fn=ListAudioOutputDeviceName sp=%llx x30=%llx host_sp=%llx", (unsigned long long)c.x[31], (unsigned long long)c.x[30], (unsigned long long)nce_host_sp_get());
    if (int(c.x[1]) < 1) {
        c.x[0] = 0;
        return;
    }
    std::memset(reinterpret_cast<void*>(c.x[0]), 0, 256);
    std::strcpy(reinterpret_cast<char*>(c.x[0]), kOutputName);
    c.x[0] = 1;
}

void GetActiveAudioOutputDeviceName(CPU& c) {  // (AudioDeviceName*)
    if (trace_dispatch_sample()) log("fsn: v1.82 DISPATCHTRACE HLEENTRY fn=GetActiveAudioOutputDeviceName sp=%llx x30=%llx host_sp=%llx", (unsigned long long)c.x[31], (unsigned long long)c.x[30], (unsigned long long)nce_host_sp_get());
    std::memset(reinterpret_cast<void*>(c.x[0]), 0, 256);
    std::strcpy(reinterpret_cast<char*>(c.x[0]), kOutputName);
    c.x[0] = 0;
}

void two(CPU& c) {
    if (trace_dispatch_sample()) log("fsn: v1.82 DISPATCHTRACE HLEENTRY fn=two sp=%llx x30=%llx host_sp=%llx", (unsigned long long)c.x[31], (unsigned long long)c.x[30], (unsigned long long)nce_host_sp_get());
    c.x[0] = 2;
}

}  // namespace

NX_HLE("_ZN2nn5audio39AcquireAudioDeviceNotificationForOutputEPNS_2os11SystemEventE", AcquireAudioDeviceNotificationForOutput);
NX_HLE("_ZN2nn5audio25ListAudioOutputDeviceNameEPNS0_15AudioDeviceNameEi", ListAudioOutputDeviceName);
NX_HLE("_ZN2nn5audio30GetActiveAudioOutputDeviceNameEPNS0_15AudioDeviceNameE", GetActiveAudioOutputDeviceName);
NX_HLE("_ZN2nn5audio26SetAudioDeviceOutputVolumeEPKNS0_15AudioDeviceNameEf", zero);
NX_HLE("_ZN2nn5audio41GetActiveAudioDeviceChannelCountForOutputEv", two);
NX_HLE("_ZN2nn5audio27InitializeAudioOutParameterEPNS0_17AudioOutParameterE", InitializeAudioOutParameter);
NX_HLE("_ZN2nn5audio19OpenDefaultAudioOutEPNS0_8AudioOutEPNS_2os11SystemEventERKNS0_17AudioOutParameterE", OpenDefaultAudioOut);
NX_HLE("_ZN2nn5audio19OpenDefaultAudioOutEPNS0_8AudioOutERKNS0_17AudioOutParameterE", OpenDefaultAudioOut2Arg);
NX_HLE("_ZN2nn5audio13StartAudioOutEPNS0_8AudioOutE", StartAudioOut);
NX_HLE("_ZN2nn5audio12StopAudioOutEPNS0_8AudioOutE", StopAudioOut);
NX_HLE("_ZN2nn5audio13CloseAudioOutEPNS0_8AudioOutE", CloseAudioOut);
NX_HLE("_ZN2nn5audio17SetAudioOutVolumeEPNS0_8AudioOutEf", SetAudioOutVolume);
NX_HLE("_ZN2nn5audio28GetAudioOutPlayedSampleCountEPKNS0_8AudioOutE", GetAudioOutPlayedSampleCount);
NX_HLE("_ZN2nn5audio21SetAudioOutBufferInfoEPNS0_14AudioOutBufferEPvmm", SetAudioOutBufferInfo);
NX_HLE("_ZN2nn5audio28GetAudioOutBufferDataPointerEPKNS0_14AudioOutBufferE", GetAudioOutBufferDataPointer);
NX_HLE("_ZN2nn5audio20AppendAudioOutBufferEPNS0_8AudioOutEPNS0_14AudioOutBufferE", AppendAudioOutBuffer);
NX_HLE("_ZN2nn5audio25GetReleasedAudioOutBufferEPNS0_8AudioOutE", GetReleasedAudioOutBuffer);
// v3.35: multi-arg GetReleasedAudioOutBuffer overloads (defensive; the game imports only the
// single-arg variant, but the sink pool-recycle path needs these if it ever asks for them).
NX_HLE("_ZN2nn5audio25GetReleasedAudioOutBufferEPPNS0_14AudioOutBufferEPNS0_8AudioOutEi", GetReleasedAudioOutBuffer_OutFirst);
NX_HLE("_ZN2nn5audio25GetReleasedAudioOutBufferEPNS0_8AudioOutEPPNS0_14AudioOutBufferEi", GetReleasedAudioOutBuffer_AoFirst);
NX_HLE("_ZN2nn5audio21GetAudioOutSampleRateEPKNS0_8AudioOutE", GetAudioOutSampleRate);
NX_HLE("_ZN2nn5audio23GetAudioOutChannelCountEPKNS0_8AudioOutE", GetAudioOutChannelCount);
NX_HLE("_ZN2nn5audio23GetAudioOutSampleFormatEPKNS0_8AudioOutE", GetAudioOutSampleFormat);
NX_HLE("_ZN2nn5audio25GetAudioOutBufferDataSizeEPKNS0_14AudioOutBufferE", GetAudioOutBufferDataSize);
// v3.35: real Switch ABI AudioOutBuffer getters (+16 capacity, +32 offset). NOTE: the Itanium
// length prefixes are 27 (GetAudioOutBufferBufferSize and GetAudioOutBufferDataOffset are each
// 27 chars) — Argon's draft wrote 26, which would never match a game import.
NX_HLE("_ZN2nn5audio27GetAudioOutBufferBufferSizeEPKNS0_14AudioOutBufferE", GetAudioOutBufferBufferSize);
NX_HLE("_ZN2nn5audio27GetAudioOutBufferDataOffsetEPKNS0_14AudioOutBufferE", GetAudioOutBufferDataOffset);
NX_HLE("_ZN2nn5audio15GetAudioOutNameEPKNS0_8AudioOutE", GetAudioOutName);
NX_HLE("_ZN2nn5audio12ListAudioInsEPNS0_11AudioInInfoEi", ListAudioIns);
NX_HLE("_ZN2nn5audio11OpenAudioInEPNS0_7AudioInEPKcRKNS0_16AudioInParameterE", audio_in_fail);
NX_HLE("_ZN2nn5audio26InitializeAudioInParameterEPNS0_16AudioInParameterE", zero);
NX_HLE("_ZN2nn5audio32CreateAudioRendererManagerByHipcEv", CreateAudioRendererManagerByHipc);
NX_HLE("_ZN2nn5audio17OpenAudioRendererEPNS0_19AudioRendererHandleEPNS_2os11SystemEventERKNS0_22AudioRendererParameterEPvm", OpenAudioRenderer);
NX_HLE("__audio_render_thread", audio_render_thread);
NX_HLE("_ZN2nn5audio3dsp20CommandListProcessor7ProcessEv", CommandListProcessorProcess);
NX_HLE("_ZN2nn5audio6server17AudioRenderSystem6UpdateEPvmS3_mPKvm", AudioRenderSystemUpdate);

}  // namespace nx
