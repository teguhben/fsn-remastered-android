// nn::hid at the API level: player 1's Npad state comes from the platform (XInput + keyboard on Windows, game
// controllers + touch on Android). Vibration is accepted and dropped.
#include <array>
#include <atomic>
#include <deque>
#include <algorithm>
#include <cstring>
#include <mutex>
#include <map>
#include <set>
#include <string>
#include <vector>

#include <nx/runtime.h>

#include "platform.h"

namespace nx {

// v2.18 HID-COUNT (passive): count EVERY hid call (the "hid: reads"
// lines are deduped per (id, function) and hide repeats). Defined in
// nx scope, OUTSIDE the anonymous namespace, so game.cpp's looppost
// hook can read them via extern (same pattern as
// g_v157_openfile_count in game.cpp).
std::atomic<uint64_t> g_v218_hid_npad{0}, g_v218_hid_plural{0}, g_v218_hid_touch{0};

// v2.36: shared real-swap frame counter, defined in runtime/src/hle_vi.cpp
// (nx scope, outside the anonymous namespace there). Common frame clock
// for the v2.36 input logs.
extern uint64_t g_v236_frame;

// v3.59: the v310_asli_off_x() extern is GONE from the input layer —
// touch_map case 2 (Asli) no longer uses the renderer offset at all
// (the Asli frame is 1920x1080, same as Fit). The getter still lives
// in hle_vi.cpp for the renderer itself.

namespace {

using namespace plat;

constexpr uint32_t kStyleFullKey = 1u << 0;
uint64_t g_sampling = 0;

// Scripted input for automated runs: NX_INPUT="3300:A,3900:A,4200:Down" holds the button for 8 frames from the
// given presented frame.
struct Scripted {
    uint64_t frame;
    uint64_t buttons;
};

std::vector<Scripted> input_script() {
    std::vector<Scripted> v;
    const char* e = std::getenv("NX_INPUT");
    if (!e) return v;
    std::string s = e;
    size_t pos = 0;
    while (pos < s.size()) {
        size_t comma = s.find(',', pos);
        std::string item = s.substr(pos, comma == std::string::npos ? std::string::npos : comma - pos);
        size_t colon = item.find(':');
        if (colon != std::string::npos) {
            std::string b = item.substr(colon + 1);
            uint64_t bits = b == "A" ? kA : b == "B" ? kB : b == "X" ? kX : b == "Y" ? kY : b == "Plus" ? kPlus :
                            b == "Minus" ? kMinus : b == "Up" ? kUp : b == "Down" ? kDown : b == "Left" ? kLeft :
                            b == "Right" ? kRight : b == "L" ? kL : b == "R" ? kR : 0;
            v.push_back({std::strtoull(item.c_str(), nullptr, 10), bits});
        }
        if (comma == std::string::npos) break;
        pos = comma + 1;
    }
    return v;
}

PadState read() {
    PadState p;
    static const std::vector<Scripted> script = input_script();
    for (const auto& s : script)
        if (g_frame >= s.frame && g_frame < s.frame + 8) p.buttons |= s.buttons;
    read_pad(p);
    // Stick directions as buttons, like the hid sysmodule reports them.
    constexpr int32_t t = kStickMax / 2;
    if (p.lx < -t) p.buttons |= kStickLLeft;
    if (p.lx > t) p.buttons |= kStickLRight;
    if (p.ly > t) p.buttons |= kStickLUp;
    if (p.ly < -t) p.buttons |= kStickLDown;
    if (p.rx < -t) p.buttons |= kStickRLeft;
    if (p.rx > t) p.buttons |= kStickRRight;
    if (p.ry > t) p.buttons |= kStickRUp;
    if (p.ry < -t) p.buttons |= kStickRDown;
    return p;
}

// NpadFullKeyState / NpadJoyDualState / NpadHandheldState:
// {s64 sampling; u64 buttons; {s32 x, y} left; {s32 x, y} right; u32 attributes; pad}
// v2.36 ring entry (shared by NPAD/PLURAL/TOUCH): first/last frame + count
// per key. First occurrence logs fully; later ones only update the ring.
struct V236NpadEnt { uint64_t out; uint64_t first; uint64_t last; uint64_t count; };
void GetNpadState(CPU& c) {
    ++g_v218_hid_npad;
    uint64_t out = c.x[0];
    uint32_t id = ld<uint32_t>(c.x[1]);
    std::memset(reinterpret_cast<void*>(out), 0, 0x28);
    st<int64_t>(out, int64_t(++g_sampling));
    {
        static std::set<std::pair<uint32_t, std::string>> seen;
        static std::mutex m;
        std::lock_guard lk(m);
        if (seen.insert({id, hle_current_name()}).second) log("hid: reads id %#x via %s", id, hle_current_name());
    }
    // v2.36 NPAD (passive, approved; DeepSeek round 5): direct logging of
    // every GetNpadState call — id, destination pointer (maps slot<->id for
    // updatepad's five stack reads), guest caller LR, frame — aggregated
    // per (id, LR) as (first_frame, last_frame, count). Placed BEFORE the
    // id != 0 early return so non-zero-id reads are visible too. This is
    // the S1 discriminator for H3a/H3b: a non-zero id read from a
    // non-updatepad LR inside the prompt window names the culprit.
    {
        static std::map<std::pair<uint32_t, uint64_t>, V236NpadEnt> ring;
        static std::mutex m_npad;
        std::lock_guard lk(m_npad);
        auto key = std::make_pair(id, c.x[30]);
        auto it = ring.find(key);
        if (it == ring.end()) {
            if (ring.size() < 512) {
                ring[key] = {out, g_v236_frame, g_v236_frame, 1};
                log("hid: v2.36 NPAD id=%u out=%llx lr=%s frame=%llu", id,
                    (unsigned long long)out, describe(c.x[30]).c_str(), (unsigned long long)g_v236_frame);
            }
        } else {
            it->second.last = g_v236_frame;
            it->second.count++;
        }
    }
    if (id != 0) return;  // only player 1 is connected
    PadState p = read();
    static bool pressed = false;
    if (p.buttons && !pressed) log("hid: first buttons %llx", (unsigned long long)p.buttons), pressed = true;
    // v2.32 INPUT-POLL (passive, approved; Claude round 5): log button-mask and
    // stick edges with the guest caller (describe of x30, same pattern as
    // GetNpadStatesFullKey). Links each physical press to the guest function
    // that consumed it; cap 5000 edges (raised from 300 so a long run's
    // prompt-window edges are never cut off).
    {
        static uint64_t prev_mask = 0;
        static int64_t prev_lx = 0, prev_ly = 0;
        static int n_poll = 0;
        bool mask_edge = (p.buttons != prev_mask);
        bool stick_edge = ((p.lx != 0 || p.ly != 0) != (prev_lx != 0 || prev_ly != 0));
        if ((mask_edge || stick_edge) && n_poll < 5000) {
            ++n_poll;
            log("hid: v2.32 INPUT-POLL #%d mask=%llx lx=%d ly=%d lr=%s frame=%llu", n_poll,
                (unsigned long long)p.buttons, (int)p.lx, (int)p.ly, describe(c.x[30]).c_str(),
                (unsigned long long)g_v236_frame);
        }
        prev_mask = p.buttons; prev_lx = p.lx; prev_ly = p.ly;
    }
    st<uint64_t>(out + 8, p.buttons);
    st<int32_t>(out + 16, p.lx);
    st<int32_t>(out + 20, p.ly);
    st<int32_t>(out + 24, p.rx);
    st<int32_t>(out + 28, p.ry);
    st<uint32_t>(out + 32, 1);  // IsConnected
    // v2.33 SAMPLING (passive, approved; Claude round 6): first 20 samples per
    // overload name, showing the sampling-number jump pattern between polls of
    // the SAME style. The four id-0 styles share one counter, so a jump of
    // ~5 per frame is expected; a jump of exactly 1 would mean only one style
    // is polled. Decides the edge-detection candidate empirically.
    {
        static std::map<std::string, int> seen_sampling;
        static std::mutex m_sampling;
        std::lock_guard lk(m_sampling);
        std::string name = hle_current_name();
        int& n_sampling = seen_sampling[name];
        if (n_sampling < 20) {
            ++n_sampling;
            log("hid: v2.33 SAMPLING #%d via=%s id=%#x sampling=%llu buttons=%llx", n_sampling,
                name.c_str(), id, (unsigned long long)g_sampling, (unsigned long long)p.buttons);
        }
    }
}

// GetNpadStates(State* out, int count, const u32& id) -> number written: the newest first. One sample: the current
// one for player 1's full-key style, a not-connected one otherwise.
// GetNpadStates(State* out, int count, const u32& id) -> number written, newest first. Like the real hid, a history:
// Wonder ignores the return value and reads all 16 entries it asks for, telling new samples by their sampling
// numbers, so every call adds a sample and returns up to 16 of the latest (older entries stay as they were).
void GetNpadStatesFullKey(CPU& c) {
    ++g_v218_hid_plural;
    {
        static std::atomic<uint64_t> calls{0};
        uint64_t n = ++calls;
        if (n % 3000 == 0) log("hid: %llu full-key reads (lr %s)", (unsigned long long)n, describe(c.x[30]).c_str());
    }
    // v2.36 PLURAL (passive, approved; DeepSeek round 6): the caller's
    // REQUESTED id (id_ref at c.x[2]), not just a resolved id — the H8
    // mechanism (history valid only when the caller asks id 0) lives or
    // dies on this value. Aggregated per (id, LR) as first/last/count.
    {
        static std::map<std::pair<uint32_t, uint64_t>, V236NpadEnt> ring;
        static std::mutex m_pl;
        std::lock_guard lk(m_pl);
        uint32_t pid = ld<uint32_t>(c.x[2]);
        auto key = std::make_pair(pid, c.x[30]);
        auto it = ring.find(key);
        if (it == ring.end()) {
            if (ring.size() < 512) {
                ring[key] = {c.x[0], g_v236_frame, g_v236_frame, 1};
                log("hid: v2.36 PLURAL fn=%s id=%u out=%llx lr=%s frame=%llu", hle_current_name(), pid,
                    (unsigned long long)c.x[0], describe(c.x[30]).c_str(), (unsigned long long)g_v236_frame);
            }
        } else {
            it->second.last = g_v236_frame;
            it->second.count++;
        }
    }
    uint64_t out = c.x[0], id_ref = c.x[2];
    int n = int(c.x[1]);
    if (n < 1) {
        c.x[0] = 0;
        return;
    }
    static std::mutex m;
    static std::deque<std::array<uint8_t, 0x28>> history;
    std::lock_guard lk(m);
    c.x[0] = out;
    c.x[1] = id_ref;
    GetNpadState(c);  // the new sample, into out[0]
    if (ld<uint32_t>(id_ref) != 0) {
        c.x[0] = 1;
        return;
    }
    std::array<uint8_t, 0x28> now;
    std::memcpy(now.data(), reinterpret_cast<const void*>(out), now.size());
    history.push_front(now);
    if (history.size() > 16) history.pop_back();
    int count = std::min<int>(n, int(history.size()));
    for (int k = 1; k < count; k++) std::memcpy(reinterpret_cast<void*>(out + 0x28ull * k), history[k].data(), 0x28);
    c.x[0] = uint64_t(count);
}

void GetNpadStatesOther(CPU& c) {
    ++g_v218_hid_plural;
    {
        static std::set<std::pair<uint32_t, std::string>> seen;
        static std::mutex m;
        std::lock_guard lk(m);
        uint32_t id = ld<uint32_t>(c.x[2]);
        if (seen.insert({id, hle_current_name()}).second) log("hid: reads id %#x via %s (not connected)", id, hle_current_name());
    }
    // v2.36 PLURAL-OT: same (id, LR, first, last, count) record as the
    // full-key plural path, for the "other styles" plural call.
    {
        static std::map<std::pair<uint32_t, uint64_t>, V236NpadEnt> ring;
        static std::mutex m_plo;
        std::lock_guard lk(m_plo);
        uint32_t pid = ld<uint32_t>(c.x[2]);
        auto key = std::make_pair(pid, c.x[30]);
        auto it = ring.find(key);
        if (it == ring.end()) {
            if (ring.size() < 512) {
                ring[key] = {c.x[0], g_v236_frame, g_v236_frame, 1};
                log("hid: v2.36 PLURAL fn=%s id=%u out=%llx lr=%s frame=%llu", hle_current_name(), pid,
                    (unsigned long long)c.x[0], describe(c.x[30]).c_str(), (unsigned long long)g_v236_frame);
            }
        } else {
            it->second.last = g_v236_frame;
            it->second.count++;
        }
    }
    if (int(c.x[1]) < 1) {
        c.x[0] = 0;
        return;
    }
    std::memset(reinterpret_cast<void*>(c.x[0]), 0, 0x28);
    st<int64_t>(c.x[0], int64_t(g_sampling));
    c.x[0] = 1;
}

// MouseState {s64 sampling; s32 x, y, dx, dy, wheel dx, wheel dy; u32 buttons; u32 attributes}: no mouse.
void GetMouseStates(CPU& c) {
    if (int(c.x[1]) < 1) {
        c.x[0] = 0;
        return;
    }
    std::memset(reinterpret_cast<void*>(c.x[0]), 0, 0x28);
    st<int64_t>(c.x[0], int64_t(g_sampling));
    c.x[0] = 1;
}

// KeyboardState {s64 sampling; u64 modifiers; u8 keys[32]}: nothing pressed (the keyboard drives the pad).
void GetKeyboardState(CPU& c) {
    std::memset(reinterpret_cast<void*>(c.x[0]), 0, 0x30);
    st<int64_t>(c.x[0], int64_t(g_sampling));
}

void zero(CPU& c) { c.x[0] = 0; }
void one(CPU& c) { c.x[0] = 1; }

void GetNpadStyleSet(CPU& c) {
    static int logged = 0;
    if (logged++ < 4) log("hid: GetNpadStyleSet id %#x", ld<uint32_t>(c.x[0]));
    c.x[0] = ld<uint32_t>(c.x[0]) == 0 ? kStyleFullKey : 0;
}

void BindNpadStyleSetUpdateEvent(CPU& c) {  // (const u32& id, SystemEventType*, EventClearMode)
    uint64_t create = find_symbol("_ZN2nn2os17CreateSystemEventEPNS0_15SystemEventTypeENS0_14EventClearModeEb");
    uint64_t ev = c.x[1], mode = c.x[2];
    uint32_t id = ld<uint32_t>(c.x[0]);
    c.x[0] = ev;
    c.x[1] = mode;
    c.x[2] = 0;
    call(c, create);
    // Player 1's controller is there from the start: the style set "changed" (connected) once, and games wait for
    // this event before they look at the npad.
    static uint64_t signal = find_symbol("_ZN2nn2os17SignalSystemEventEPNS0_15SystemEventTypeE");
    if (signal) {
        c.x[0] = ev;
        call(c, signal);
    }
    log("hid: style set event bound for id %#x, signalled", id);
}

void GetVibrationDeviceHandles(CPU& c) { c.x[0] = 0; }  // no vibration devices
void ShowControllerSupport(CPU& c) {                     // (ControllerSupportResultInfo*, const Arg&)
    st<int8_t>(c.x[0], 1);        // player count
    st<uint32_t>(c.x[0] + 4, 0);  // selected npad id: No1
    c.x[0] = 0;
}
void noop(CPU& c) { c.x[0] = 0; }

// v3.01 TOUCH probe (DeepSeek round 24, GOOD): two stages.
// Stage 1 (passive, always on): per-second counter dump — total calls, per LR,
// per instantiation name, frame first/last. No behavior change.
// Stage 2 (gated, NX_TOUCH_NATIVE=1): fill count + touches[] from real Android
// touches (native_touch_snapshot); game-area taps become touch, overlay/stick
// taps stay pad-only, letterbox taps are dropped. Default: count=0, pad as before.
// TouchState 0x28 (libnx/eden/Ryujinx, cited not guessed): {u64 delta_time;
// u32 attributes; u32 finger_id; u32 x; u32 y; u32 diameter_x; u32 diameter_y;
// u32 rotation_angle; u32 reserved}. Header 0x10: {u64 sampling; s32 count;
// s32 reserved}. <16> total 0x290, <2> total 0x60 — the <2> buffer is small,
// so N MUST come from the instantiation name (never assume 16).
constexpr uint64_t kTouchStateSize = 0x28;
constexpr uint64_t kTouchHeaderSize = 0x10;

// N for this call, from the instantiation name (hle_current_name):
// ILm16E -> 16, ILm2E -> 2. Unparseable -> 2 (conservative: the <2> buffer is
// only 0x60 bytes; writing more would overflow guest memory). Parsed per call:
// the two instantiations share this handler and must not share a cached N.
int touch_state_n() {
    const char* raw = hle_current_name();
    const std::string name = raw ? raw : "";
    if (name.find("ILm16E") != std::string::npos) return 16;
    if (name.find("ILm2E") != std::string::npos) return 2;
    static bool warned = false;
    if (!warned) {
        warned = true;
        log("hid: v3.01 TOUCH unknown instantiation name [%s], cap N=2", name.c_str());
    }
    return 2;
}

// Display mode for the touch mapping, read the same way hle_vi.cpp does
// (NX_DISPLAY_MODE: "stretch" = Penuh, "original" = Asli, anything else = Fit).
// 0 = Fit, 1 = Penuh, 2 = Asli.
int touch_display_mode() {
    static const int m = [] {
        const char* e = std::getenv("NX_DISPLAY_MODE");
        if (e && std::strcmp(e, "stretch") == 0) return 1;
        if (e && std::strcmp(e, "original") == 0) return 2;
        return 0;
    }();
    return m;
}

// Map Android screen pixels (2400x1080) to game touch coords (1280x720).
// False for taps outside the game area (letterbox): those are dropped, never
// clamped into the game area. In-area results are clamped to 0..1279 / 0..719
// for rounding at the far edge.
bool touch_map(float ax, float ay, uint32_t& tx, uint32_t& ty) {
    float fx = 0, fy = 0;
    uint32_t sw = 2400, sh = 1080;
    plat::screen_size(sw, sh);
    const float fsw = float(sw), fsh = float(sh);
    switch (touch_display_mode()) {
        case 1:  // Penuh
            fx = ax * 1280.0f / fsw; fy = ay * 720.0f / fsh; break;
        case 2:  // Asli (v3.59: the Asli frame is 1920x1080 — same geometry
            // as Fit, proven by the phone test (nx_1_419p.log: ASLI-CENTER
            // frame=1920x1080 off_x=240). Fall through to the Fit min-scale
            // mapping below; the old 1280-wide offset math is WRONG.
        default: { // Fit (16:9, v3.58: same min-scale as the renderer)
            const float scale = std::min(fsw / 1280.0f, fsh / 720.0f);
            const float gw = 1280.0f * scale;
            const float gh = 720.0f * scale;
            const float ox = (fsw - gw) * 0.5f;
            const float oy = (fsh - gh) * 0.5f;
            if (ax < ox || ax >= ox + gw || ay < oy || ay >= oy + gh) return false;
            fx = (ax - ox) * 1280.0f / gw;
            fy = (ay - oy) * 720.0f / gh;
            break;
        }
    }
    tx = uint32_t(std::clamp(fx, 0.0f, 1279.0f));
    ty = uint32_t(std::clamp(fy, 0.0f, 719.0f));
    return true;
}

// Stage 2 slot table: sequence -> slot index (finger_id). A slot stays
// alive 3 polls after its finger lifts (a single-frame touch may be missed
// by the game's per-frame poll), then frees.
// v3.02 item 13: slots match on the per-tap SEQUENCE (NativeTouch::seq),
// not on the Android pointer id. Android REUSES pointer ids — every new
// single-finger tap is id 0 — so matching on id let a rapid re-tap reuse
// the previous tap's held slot (no new TOUCH-DOWN, one long touch instead
// of two taps). A re-tap has a new seq, so it gets a fresh slot; the held
// slot keeps counting down and frees on schedule. Matching on id alone
// cannot tell a re-tap from a continuing touch: the HLE only sees
// per-poll snapshots, and a lift between two polls is invisible to it —
// only the native side, which sees the UP/DOWN events, can give each tap
// a distinct identity.
struct V301TouchSlot {
    int32_t android_id = -1;
    int32_t seq = -1;
    uint32_t x = 0, y = 0;
    int hold = 0;
};
V301TouchSlot g_v301_touch_slots[16];

// TouchScreenState<N>: {int64 samplingNumber; int32 count; int32 reserved; TouchState touches[N]}. No touches.
void GetTouchScreenState(CPU& c) {
    ++g_v218_hid_touch;
    // v2.36 TOUCH (passive, approved; DeepSeek round 6): upgraded from
    // first + every-3000th to (LR, first_frame, last_frame, count) + frame.
    // The count below stays 0 by design; what v2.36 tests is WHETHER the
    // game polls touch inside the prompt window (H6a) and from which
    // caller, so first/last/count per LR is the discriminating record.
    {
        static std::map<uint64_t, V236NpadEnt> ring;
        static std::mutex m_t;
        std::lock_guard lk(m_t);
        auto it = ring.find(c.x[30]);
        if (it == ring.end()) {
            if (ring.size() < 512) {
                ring[c.x[30]] = {c.x[0], g_v236_frame, g_v236_frame, 1};
                log("hid: v2.36 TOUCH lr=%s frame=%llu", describe(c.x[30]).c_str(), (unsigned long long)g_v236_frame);
            }
        } else {
            it->second.last = g_v236_frame;
            it->second.count++;
        }
    }
    // ---- v3.01 TOUCH Stage 1: per-second counter dump (passive) ----
    // Window state lives in function statics; the dump fires when a second has
    // elapsed since the last dump, printing the finished window's totals.
    static std::mutex s1_m;
    static uint64_t s1_last_ns = 0, s1_total = 0, s1_native = 0, s1_drops = 0, s1_overlay = 0;
    static uint64_t s1_first_frame = 0, s1_last_frame = 0;
    static std::map<uint64_t, uint64_t> s1_lr;
    static std::map<std::string, uint64_t> s1_name;
    static std::set<int32_t> s1_prev_seqs;  // snapshot seqs of the previous poll (transition detection)
    static int s1_prev_count = 0;          // count of the previous poll (FILL log on change only)
    const std::string inst_name = hle_current_name() ? hle_current_name() : "";
    {
        std::lock_guard lk(s1_m);
        const uint64_t now = monotonic_ns();
        if (s1_last_ns == 0) { s1_last_ns = now; s1_first_frame = g_v236_frame; s1_last_frame = g_v236_frame; }
        if (now - s1_last_ns >= 1'000'000'000ULL && s1_total > 0) {
            std::string lrs, names;
            size_t shown = 0;
            for (const auto& kv : s1_lr) {
                if (shown++ >= 8) break;
                if (!lrs.empty()) lrs += ",";
                lrs += describe(kv.first) + "=" + std::to_string(kv.second);
            }
            for (const auto& kv : s1_name) {
                if (!names.empty()) names += ",";
                names += kv.first + "=" + std::to_string(kv.second);
            }
            log("hid: v3.01 TOUCH-SEC total=%llu native=%llu drops=%llu overlay=%llu lrs=%zu[%s] names[%s] frame=%llu..%llu",
                (unsigned long long)s1_total, (unsigned long long)s1_native, (unsigned long long)s1_drops,
                (unsigned long long)s1_overlay, s1_lr.size(), lrs.c_str(), names.c_str(),
                (unsigned long long)s1_first_frame, (unsigned long long)s1_last_frame);
            s1_total = s1_native = s1_drops = s1_overlay = 0;
            s1_lr.clear(); s1_name.clear();
            s1_last_ns = now; s1_first_frame = g_v236_frame; s1_last_frame = g_v236_frame;
        }
        ++s1_total;
        ++s1_lr[c.x[30]];
        ++s1_name[inst_name];
        s1_last_frame = g_v236_frame;
    }

    // ---- v3.01 TOUCH Stage 2 (gated) ----
    const uint64_t out = c.x[0];
    const int n = touch_state_n();
    // Zero the whole header + touches array before writing (no stale data).
    std::memset(reinterpret_cast<void*>(out), 0, kTouchHeaderSize + kTouchStateSize * uint64_t(n));
    // Sampling advances per touch poll (the SDK's per-call sample); the shared
    // counter is the same one GetNpadState advances.
    st<int64_t>(out, int64_t(++g_sampling));
    if (!native_touch_mode()) return;  // default: count=0, pad-from-touch as before
    NativeTouch snap[16];
    const size_t m = native_touch_snapshot(snap, 16);
    {
        std::lock_guard lk(s1_m);
        std::set<int32_t> cur_seqs;
        bool seen[16] = {};
        for (size_t k = 0; k < m; k++) {
            const NativeTouch& t = snap[k];
            cur_seqs.insert(t.seq);
            const bool is_new = s1_prev_seqs.find(t.seq) == s1_prev_seqs.end();
            if (!t.game_area) {  // overlay button / stick: pad only
                if (is_new) ++s1_overlay;
                continue;
            }
            uint32_t tx = 0, ty = 0;
            if (!touch_map(t.x, t.y, tx, ty)) {
                if (is_new) {
                    ++s1_drops;
                    log("hid: v3.01 TOUCH-DROP reason=letterbox ax=%.0f ay=%.0f mode=%d", t.x, t.y, touch_display_mode());
                }
                continue;
            }
            int slot = -1;
            // v3.02 item 13: match on the per-tap sequence. A held slot
            // (previous tap lifted, hold counting down) keeps its old seq,
            // so a re-tap — same Android id, new seq — does NOT match it
            // and gets a fresh slot below, with its own TOUCH-DOWN.
            for (int s = 0; s < n; s++)
                if (g_v301_touch_slots[s].seq == t.seq) { slot = s; break; }
            if (slot < 0) {
                for (int s = 0; s < n; s++)
                    if (g_v301_touch_slots[s].android_id < 0) { slot = s; break; }
                if (slot < 0) {
                    if (is_new) {
                        ++s1_drops;
                        log("hid: v3.01 TOUCH-DROP reason=overflow id=%d seq=%d n=%d", t.id, t.seq, n);
                    }
                    continue;
                }
                g_v301_touch_slots[slot].android_id = t.id;
                g_v301_touch_slots[slot].seq = t.seq;
                log("hid: v3.01 TOUCH-DOWN finger=%d id=%d seq=%d x=%u y=%u n=%d sampling=%llu frame=%llu",
                    slot, t.id, t.seq, tx, ty, n, (unsigned long long)g_sampling, (unsigned long long)g_v236_frame);
            }
            g_v301_touch_slots[slot].x = tx;
            g_v301_touch_slots[slot].y = ty;
            g_v301_touch_slots[slot].hold = 3;
            seen[slot] = true;
        }
        // Lifted slots: hold 3 polls after the finger lifts, then free.
        for (int s = 0; s < n; s++) {
            if (g_v301_touch_slots[s].android_id < 0 || seen[s]) continue;
            if (g_v301_touch_slots[s].hold > 0) { g_v301_touch_slots[s].hold--; continue; }
            log("hid: v3.01 TOUCH-UP finger=%d id=%d seq=%d x=%u y=%u sampling=%llu frame=%llu",
                s, g_v301_touch_slots[s].android_id, g_v301_touch_slots[s].seq, g_v301_touch_slots[s].x, g_v301_touch_slots[s].y,
                (unsigned long long)g_sampling, (unsigned long long)g_v236_frame);
            g_v301_touch_slots[s].android_id = -1;
            g_v301_touch_slots[s].seq = -1;
        }
        s1_prev_seqs = cur_seqs;
        int count = 0;
        for (int s = 0; s < n; s++) {
            if (g_v301_touch_slots[s].android_id < 0) continue;
            const uint64_t base = out + kTouchHeaderSize + uint64_t(count) * kTouchStateSize;
            st<uint64_t>(base + 0x00, g_sampling);   // delta_time = sampling (Ryujinx pattern)
            st<uint32_t>(base + 0x08, 0);            // attributes
            st<uint32_t>(base + 0x0c, uint32_t(s));  // finger_id = slot index
            st<uint32_t>(base + 0x10, g_v301_touch_slots[s].x);
            st<uint32_t>(base + 0x14, g_v301_touch_slots[s].y);
            st<uint32_t>(base + 0x18, 0);            // diameter_x (no Android major/minor carried)
            st<uint32_t>(base + 0x1c, 0);            // diameter_y
            st<uint32_t>(base + 0x20, 0);            // rotation_angle
            st<uint32_t>(base + 0x24, 0);            // reserved
            ++count;
        }
        st<int32_t>(out + 8, count);
        if (count > 0) ++s1_native;
        if (count != s1_prev_count) {
            s1_prev_count = count;
            log("hid: v3.01 TOUCH-FILL count=%d n=%d sampling=%llu frame=%llu", count, n,
                (unsigned long long)g_sampling, (unsigned long long)g_v236_frame);
        }
    }
}

// SixAxisSensorState (0x5c bytes used): deltaTime, samplingNumber, acceleration, angularVelocity, angle (Float3 each),
// direction (3 x Float3), attributes. A controller at rest: no motion, identity orientation.
void GetSixAxisSensorState(CPU& c) {
    const uint64_t s = c.x[0];
    for (uint64_t k = 0; k < 0x5c; k += 4) st<uint32_t>(s + k, 0);
    st<int64_t>(s + 8, int64_t(g_sampling));
    st<float>(s + 0x34, 1.0f);  // direction.x = (1, 0, 0)
    st<float>(s + 0x44, 1.0f);  // direction.y = (0, 1, 0)
    st<float>(s + 0x54, 1.0f);  // direction.z = (0, 0, 1)
}

}  // namespace

NX_HLE("_ZN2nn3hid14InitializeNpadEv", noop);
NX_HLE("_ZN2nn3hid24SetSupportedNpadStyleSetENS_4util10BitFlagSetILi32ENS0_12NpadStyleTagEEE", noop);
NX_HLE("_ZN2nn3hid18SetNpadJoyHoldTypeENS0_15NpadJoyHoldTypeE", noop);
NX_HLE("_ZN2nn3hid22SetSupportedNpadIdTypeEPKjm", noop);
NX_HLE("_ZN2nn3hid27BindNpadStyleSetUpdateEventERKjPNS_2os15SystemEventTypeENS3_14EventClearModeE", BindNpadStyleSetUpdateEvent);
NX_HLE("_ZN2nn3hid15GetNpadStyleSetERKj", GetNpadStyleSet);
NX_HLE("_ZN2nn3hid12GetNpadStateEPNS0_16NpadFullKeyStateERKj", GetNpadState);
NX_HLE("_ZN2nn3hid12GetNpadStateEPNS0_16NpadJoyDualStateERKj", GetNpadState);
NX_HLE("_ZN2nn3hid12GetNpadStateEPNS0_17NpadHandheldStateERKj", GetNpadState);
// v1.88 HID-JOY: singular JoyLeft/JoyRight were unhooked (only
// FullKey/JoyDual/Handheld singular were) -> the real SDK
// GetNpadState<JoyLeft> aborted in updateVibDevice (v1.87 run).
// Same handler as the other singular variants; 0x28 layout is
// consistent with the plural JoyLeft path (GetNpadStatesOther).
NX_HLE("_ZN2nn3hid12GetNpadStateEPNS0_16NpadJoyLeftStateERKj", GetNpadState);
NX_HLE("_ZN2nn3hid12GetNpadStateEPNS0_17NpadJoyRightStateERKj", GetNpadState);
NX_HLE("_ZN2nn3hid25GetVibrationDeviceHandlesEPNS0_21VibrationDeviceHandleEiRKjNS_4util10BitFlagSetILi32ENS0_12NpadStyleTagEEE", GetVibrationDeviceHandles);
NX_HLE("_ZN2nn3hid25InitializeVibrationDeviceERKNS0_21VibrationDeviceHandleE", noop);
NX_HLE("_ZN2nn3hid22GetVibrationDeviceInfoEPNS0_19VibrationDeviceInfoERKNS0_21VibrationDeviceHandleE", noop);
NX_HLE("_ZN2nn3hid21ShowControllerSupportEPNS0_27ControllerSupportResultInfoERKNS0_20ControllerSupportArgE", ShowControllerSupport);
// SDK 16 (Super Mario Bros. Wonder)
NX_HLE("_ZN2nn3hid13GetNpadStatesEPNS0_16NpadFullKeyStateEiRKj", GetNpadStatesFullKey);
NX_HLE("_ZN2nn3hid13GetNpadStatesEPNS0_16NpadJoyDualStateEiRKj", GetNpadStatesOther);
NX_HLE("_ZN2nn3hid13GetNpadStatesEPNS0_16NpadJoyLeftStateEiRKj", GetNpadStatesOther);
NX_HLE("_ZN2nn3hid13GetNpadStatesEPNS0_17NpadHandheldStateEiRKj", GetNpadStatesOther);
NX_HLE("_ZN2nn3hid13GetNpadStatesEPNS0_17NpadJoyRightStateEiRKj", GetNpadStatesOther);
NX_HLE("_ZN2nn3hid15InitializeMouseEv", noop);
NX_HLE("_ZN2nn3hid14GetMouseStatesEPNS0_10MouseStateEi", GetMouseStates);
NX_HLE("_ZN2nn3hid18InitializeKeyboardEv", noop);
NX_HLE("_ZN2nn3hid16GetKeyboardStateEPNS0_13KeyboardStateE", GetKeyboardState);
NX_HLE("_ZN2nn3hid14DisconnectNpadERKj", noop);
NX_HLE("_ZN2nn3hid18SwapNpadAssignmentERKjS2_", noop);
NX_HLE("_ZN2nn3hid30SetNpadJoyAssignmentModeSingleERKj", noop);
NX_HLE("_ZN2nn3hid21StartLrAssignmentModeEv", noop);
NX_HLE("_ZN2nn3hid20StopLrAssignmentModeEv", noop);
NX_HLE("_ZN2nn3hid20GetNpadJoyAssignmentERKj", zero);  // dual
NX_HLE("_ZN2nn3hid20IsVibrationPermittedEv", one);
NX_HLE("_ZN2nn3hid18SendVibrationValueERKNS0_21VibrationDeviceHandleERKNS0_14VibrationValueE", noop);
NX_HLE("_ZN2nn3hid23GetSixAxisSensorHandlesEPNS0_19SixAxisSensorHandleEiRKjNS_4util10BitFlagSetILi32ENS0_12NpadStyleTagEEE", noop);
NX_HLE("_ZN2nn3hid18StartSixAxisSensorERKNS0_19SixAxisSensorHandleE", noop);
NX_HLE("_ZN2nn3hid22GetSixAxisSensorStatesEPNS0_18SixAxisSensorStateEiRKNS0_19SixAxisSensorHandleE", zero);
// SDK 13 (Persona 5 Royal)
NX_HLE("_ZN2nn3hid21InitializeTouchScreenEv", noop);
NX_HLE("_ZN2nn3hid19GetTouchScreenStateILm16EEEvPNS0_16TouchScreenStateIXT_EEE", GetTouchScreenState);
// v1.91 HID-TOUCH2: onUpdateNX calls the <2> instantiation (aborted
// 0x52ca in the v1.90 run); the handler is N-agnostic (writes only
// samplingNumber + count=0, never the touches array), so the <2>
// struct's smaller size is safe.
NX_HLE("_ZN2nn3hid19GetTouchScreenStateILm2EEEvPNS0_16TouchScreenStateIXT_EEE", GetTouchScreenState);
NX_HLE("_ZN2nn3hid21GetSixAxisSensorStateEPNS0_18SixAxisSensorStateERKNS0_19SixAxisSensorHandleE", GetSixAxisSensorState);
NX_HLE("_ZN2nn3hid17StopSixAxisSensorERKNS0_19SixAxisSensorHandleE", noop);
NX_HLE("_ZN2nn3hid34ResetSixAxisSensorFusionParametersERKNS0_19SixAxisSensorHandleE", noop);
NX_HLE("_ZN2nn3hid28SetNpadJoyAssignmentModeDualERKj", noop);

}  // namespace nx
