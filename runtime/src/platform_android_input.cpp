#include <cstdlib>
#include <cstdio>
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
#include <dlfcn.h>
#include <fcntl.h>
#include <jni.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cmath>
#include <cstdarg>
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
#include "touch_layout.h"

// Android input: game controllers and touch (split from platform_android.cpp).
namespace nx::plat {

// ---- input: game controllers + touch --------------------------------------------------------------------------
// Touch: games with a drawn layout (touch_layout.cpp) use its buttons, and
// the stick lives in its rest circle (v3.05 drag-only: a tap there is native
// touch, a drag past 20px is the stick; FSN: the four face buttons A/B/X/Y
// in the top-right corner, the stick rest bottom-left). Games without a
// layout keep the fallback: left half = virtual stick, right half = four
// button zones. In native touch mode (NX_TOUCH_NATIVE=1, v3.01) a tap not
// on a drawn button is game-area touch on the WHOLE screen — touch and the
// drawn buttons work at the same time, like the emulator. Outside native
// mode a non-button tap still produces a pad button via the fallback zones,
// so tap-to-advance keeps working.

namespace {
std::mutex g_in;
std::atomic<bool> g_native_touch_log_pending{false};
PadState g_pad_buttons;  // controller state
enum Stick : uint8_t { kNoStick, kLeftStick, kRightStick };
struct Touch {
    int32_t id;
    float x0, y0, x, y;
    Stick stick;
    uint64_t button;
    uint64_t down_ns;
    // v3.01 TOUCH: a tap in the game area (not on a drawn button / stick, and
    // in the no-layout fallback the right half) — touch only in native mode,
    // never a pad button. Set at down time; read_pad + the snapshot use it.
    bool game_area = false;
    // v3.05 DRAG-ONLY STICK: a touch that went down inside the stick rest
    // circle and has not yet moved past kStickDragPx. While pending it is
    // native touch (a tap there is a tap); past the threshold it becomes
    // the stick for the rest of its life (see the MOVE branch).
    bool stick_pending = false;
    // v3.02 item 13: per-tap sequence, unique for the run. Android REUSES
    // pointer ids (every new single-finger tap is id 0), so the HLE slot
    // table matches on this, not on id — otherwise a rapid re-tap reuses
    // the previous tap's held slot and merges into one long touch.
    int32_t seq = 0;
};
std::vector<Touch> g_touches;
// Monotonic per-tap sequence (assigned at DOWN, never reused in a run).
int32_t g_touch_seq = 0;
// v3.05 DRAG-ONLY STICK: a pending stick touch becomes the stick once the
// finger has moved this far from the down point (pixels); less than this
// on lift, it was a tap, and the native touch it already was stands.
constexpr float kStickDragPx = 20.f;
// A quick tap still reaches the game: a button let go sooner than kMinHoldNs after it went down stays held until
// then (some P5R menus missed taps of 100-200 ms that the game had read on several frames).
struct Latch {
    uint64_t button, until_ns;
};
std::vector<Latch> g_latched;
constexpr uint64_t kMinHoldNs = 150'000'000;

void release_touch(const Touch& t, uint64_t now) {
    if (t.button && now < t.down_ns + kMinHoldNs) g_latched.push_back({t.button, t.down_ns + kMinHoldNs});
}
float g_w = 1, g_h = 1;
bool g_gamepad = false;  // the last input came from a controller: the drawn touch controls hide

// v3.02 item 9: physical gamepad face-button layout. NX_PAD_LAYOUT=xbox
// (launcher row; default nintendo): Xbox = direct mapping, Nintendo = the
// swapped mapping the Switch uses (A is the right face button on Xbox, the
// bottom one on a Switch controller). Only the four face buttons differ;
// L/R/ZL/ZR/Start/Select/d-pad/keyboard are the same in both. BACK is not
// mapped at all (v3.04: it goes to Java for the Menu dialog).
bool pad_layout_xbox() {
    static const bool xbox = [] {
        const char* e = std::getenv("NX_PAD_LAYOUT");
        return e && std::strcmp(e, "xbox") == 0;
    }();
    return xbox;
}

uint64_t key_to_button(int32_t k) {
    // Face buttons first: the two layouts differ only here.
    if (pad_layout_xbox()) {
        switch (k) {
            case AKEYCODE_BUTTON_A: return kA;
            case AKEYCODE_BUTTON_B: return kB;
            case AKEYCODE_BUTTON_X: return kX;
            case AKEYCODE_BUTTON_Y: return kY;
            default: break;
        }
    } else {
        switch (k) {
            case AKEYCODE_BUTTON_A: return kB;  // bottom face button = Nintendo B
            case AKEYCODE_BUTTON_B: return kA;  // right face button = Nintendo A
            case AKEYCODE_BUTTON_X: return kY;
            case AKEYCODE_BUTTON_Y: return kX;
            default: break;
        }
    }
    switch (k) {
        case AKEYCODE_BUTTON_L1: return kL;
        case AKEYCODE_BUTTON_R1: return kR;
        case AKEYCODE_BUTTON_L2: return kZL;
        case AKEYCODE_BUTTON_R2: return kZR;
        case AKEYCODE_BUTTON_START: return kPlus;
        case AKEYCODE_BUTTON_SELECT: return kMinus;
        case AKEYCODE_BUTTON_THUMBL: return kStickL;
        case AKEYCODE_BUTTON_THUMBR: return kStickR;
        case AKEYCODE_DPAD_LEFT: return kLeft;
        case AKEYCODE_DPAD_UP: return kUp;
        case AKEYCODE_DPAD_RIGHT: return kRight;
        case AKEYCODE_DPAD_DOWN: return kDown;
        // v3.04: BACK is deliberately NOT mapped here. key_to_button
        // returning 0 makes on_input return 0 (not handled), so the
        // framework dispatches the key to Java, where GameActivity's
        // OnBackInvokedCallback / onBackPressed shows the "Menu" dialog
        // (Lanjut / Keluar dari aplikasi). Mapping it to kMinus here
        // consumed it natively, so Back could never open a menu. Minus
        // still comes from the gamepad's SELECT button and from the
        // drawn "−" button (the v3.04 gamepad), so nothing is lost.
        // A keyboard: Enter / Space confirm (A), Escape goes back (B). (Some tablets keep BUTTON_B for their stylus.)
        case AKEYCODE_ENTER: case AKEYCODE_NUMPAD_ENTER: case AKEYCODE_SPACE: case AKEYCODE_DPAD_CENTER: return kA;
        case AKEYCODE_ESCAPE: return kB;
        default: return 0;
    }
}

uint64_t touch_button(float x, float y) {
    float nx_ = x / g_w, ny = y / g_h;
    if (ny < 0.2f) return nx_ < 0.6f ? (nx_ < 0.45f ? kL : kPlus) : (nx_ > 0.85f ? kR : kZR);
    bool up = ny < 0.6f, right = nx_ > 0.8f;
    if (up) return right ? kX : kY;
    return right ? kA : kB;
}

}  // namespace

static void flush_native_touch_log();

int32_t on_input(android_app*, AInputEvent* e) {
    std::unique_lock lk(g_in);
    char deferred[24][256] = {};
    size_t deferred_n = 0;
    auto defer = [&](const char* fmt, ...) {
        if (deferred_n >= 24) return;
        va_list ap; va_start(ap, fmt);
        std::vsnprintf(deferred[deferred_n], sizeof deferred[deferred_n], fmt, ap);
        va_end(ap);
        ++deferred_n;
    };
    auto finish = [&](int32_t result) {
        lk.unlock();
        flush_native_touch_log();
        for (size_t i = 0; i < deferred_n; ++i) log("%s", deferred[i]);
        return result;
    };
    // v2.19-diag-input (PASSIVE: log only, no behavior change). The tap test proved no button ever
    // reached GetNpadState; this finds out whether input events reach us at all.
    static int v219_events = 0;
    static int v219_down = 0;
    static int v219_up = 0;
    static bool v219_init = false;
    if (!v219_init) {
        v219_init = true;
        size_t drawn = 0;
        touch_buttons(drawn);
        defer("fsn: v2.19 INPUT-INIT touch_enabled=%d drawn=%zu", touch_enabled() ? 1 : 0, drawn);
    }
    if (++v219_events % 1000 == 0)
        defer("fsn: v2.19 INPUT-COUNT n=%d touches=%zu", v219_events, g_touches.size());
    int32_t type = AInputEvent_getType(e);
    int32_t src = AInputEvent_getSource(e);
    if (type == AINPUT_EVENT_TYPE_KEY) {
        uint64_t b = key_to_button(AKeyEvent_getKeyCode(e));
        if (!b) return finish(0);
        g_gamepad = true;
        if (AKeyEvent_getAction(e) == AKEY_EVENT_ACTION_DOWN)
            g_pad_buttons.buttons |= b;
        else if (AKeyEvent_getAction(e) == AKEY_EVENT_ACTION_UP)
            g_pad_buttons.buttons &= ~b;
        return finish(1);
    }
    if (type != AINPUT_EVENT_TYPE_MOTION) return finish(0);
    if ((src & AINPUT_SOURCE_JOYSTICK) == AINPUT_SOURCE_JOYSTICK) {
        g_gamepad = true;
        auto axis = [&](int32_t a) {
            float v = AMotionEvent_getAxisValue(e, a, 0);
            return std::fabs(v) < 0.15f ? 0 : int32_t(std::clamp(v, -1.f, 1.f) * kStickMax);
        };
        g_pad_buttons.lx = axis(AMOTION_EVENT_AXIS_X);
        g_pad_buttons.ly = -axis(AMOTION_EVENT_AXIS_Y);
        g_pad_buttons.rx = axis(AMOTION_EVENT_AXIS_Z);
        g_pad_buttons.ry = -axis(AMOTION_EVENT_AXIS_RZ);
        float hx = AMotionEvent_getAxisValue(e, AMOTION_EVENT_AXIS_HAT_X, 0);
        float hy = AMotionEvent_getAxisValue(e, AMOTION_EVENT_AXIS_HAT_Y, 0);
        g_pad_buttons.buttons &= ~(kLeft | kRight | kUp | kDown | kZL | kZR);
        if (hx < -0.5f) g_pad_buttons.buttons |= kLeft;
        if (hx > 0.5f) g_pad_buttons.buttons |= kRight;
        if (hy < -0.5f) g_pad_buttons.buttons |= kUp;
        if (hy > 0.5f) g_pad_buttons.buttons |= kDown;
        if (AMotionEvent_getAxisValue(e, AMOTION_EVENT_AXIS_LTRIGGER, 0) > 0.4f ||
            AMotionEvent_getAxisValue(e, AMOTION_EVENT_AXIS_BRAKE, 0) > 0.4f)
            g_pad_buttons.buttons |= kZL;
        if (AMotionEvent_getAxisValue(e, AMOTION_EVENT_AXIS_RTRIGGER, 0) > 0.4f ||
            AMotionEvent_getAxisValue(e, AMOTION_EVENT_AXIS_GAS, 0) > 0.4f)
            g_pad_buttons.buttons |= kZR;
        return finish(1);
    }
    if ((src & AINPUT_SOURCE_TOUCHSCREEN) != AINPUT_SOURCE_TOUCHSCREEN) return finish(0);
    // v3.02 item 1: NX_TOUCH_SHOW=0 (on-screen controls off) used to return
    // here and ignore ALL touches — that killed native touch too. Touches
    // are now always recorded (the native snapshot needs them); what the
    // toggle suppresses is the drawn overlay + pad synthesis from touches
    // (see read_pad), never the touch itself.
    int32_t action = AMotionEvent_getAction(e);
    int32_t kind = action & AMOTION_EVENT_ACTION_MASK;
    size_t index = size_t((action & AMOTION_EVENT_ACTION_POINTER_INDEX_MASK) >> AMOTION_EVENT_ACTION_POINTER_INDEX_SHIFT);
    const uint64_t now = monotonic_ns();
    if (ANativeWindow* w = android_window()) {
        g_w = float(ANativeWindow_getWidth(w));
        g_h = float(ANativeWindow_getHeight(w));
    }
    if (kind == AMOTION_EVENT_ACTION_DOWN || kind == AMOTION_EVENT_ACTION_POINTER_DOWN) {
        float x = AMotionEvent_getX(e, index), y = AMotionEvent_getY(e, index);
        g_gamepad = false;
        size_t drawn = 0;
        touch_buttons(drawn);
        const int32_t seq = ++g_touch_seq;  // v3.02 item 13: unique per tap (see Touch::seq)
        if (drawn) {  // a drawn layout (touch_layout.cpp): its buttons first, then the drag-only stick, then
            // native touch / the fallback zones.
            // v3.55 item 3: with the buttons OFF, skip the button hit-test
            // entirely — a tap on a former button position is a screen tap,
            // not a dead zone (Tes 3: 31 taps died on invisible buttons).
            uint64_t b = touch_enabled() ? touch_hit(x / g_w, y / g_h, g_w / g_h) : 0;
            const bool native = native_touch_mode();
            // v3.05 DRAG-ONLY STICK: a touch starting inside the stick rest
            // circle is PENDING — it becomes the stick only if it drags
            // past kStickDragPx (MOVE branch). v3.55 item 2: a tap there is
            // NOTHING in either mode (game_area=false) — it never becomes a
            // screen tap, so pressing the stick circle can't tap the dialogue
            // or menu underneath it. Outside the circle the old split stays:
            // in native mode a tap not on a drawn button is game-area touch
            // on the WHOLE screen (v3.02 item 12); outside native mode the
            // left half is the stick and a non-button tap still produces a
            // pad button via the fallback zones, so tap-to-advance keeps
            // working exactly as in v3.01.
            float sx, sy, sr;
            touch_stick_rest(sx, sy, sr);
            // v3.50: NX_TOUCH_HIDDEN=STICK hides the stick completely (draw + input):
            // a touch in the rest circle / left half then falls through to native touch
            // / the fallback zones, exactly as if there were no stick.
            bool in_stick = touch_enabled() && !b && !touch_hidden("STICK") && std::hypot(x - sx * g_w, y - sy * g_h) <= sr * g_h;
            bool left = !b && !in_stick && !native && !touch_hidden("STICK") && touch_stick_side(x / g_w);
            Stick stick = b ? kNoStick : left ? kLeftStick : (!in_stick && !native && touch_right_stick()) ? kRightStick : kNoStick;
            bool game_area;
            uint64_t btn;
            const char* route;
            if (b) { game_area = false; btn = b; route = "button"; }
            else if (in_stick) { game_area = false; btn = 0; route = "stick?"; }  // v3.55 item 2: never a screen tap
            else if (native) { game_area = true; btn = 0; route = "native"; }
            else if (stick != kNoStick) { game_area = false; btn = 0; route = "stick"; }
            else { game_area = false; btn = touch_button(x, y); route = "zone"; }
            // v3.01 TOUCH: track game-area taps too (button=0, stick=kNoStick) so
            // the native-touch snapshot can see them; read_pad ignores them
            // (no pad effect) and the overlay never draws them.
            // v3.05: the touch-down line is UNCAPPED (the v2.19 INPUT-DOWN
            // line above is capped at 200) — it diagnoses the "fast tap
            // goes to menu" report: one tap must produce exactly one route.
            g_touches.push_back({AMotionEvent_getPointerId(e, index), x, y, x, y, stick, btn, now,
                                 game_area, in_stick, seq});
            defer("fsn: v3.05 INPUT-DOWN id=%d seq=%d x=%.0f y=%.0f route=%s", AMotionEvent_getPointerId(e, index),
                seq, x, y, route);
            if (v219_down < 200) {
                ++v219_down;
                defer("fsn: v2.19 INPUT-DOWN drawn x=%.0f y=%.0f b=0x%llx stick=%d touches=%zu", x, y,
                    (unsigned long long)btn, (int)stick, g_touches.size());
            }
        } else {
            bool left = x < g_w * 0.5f;
            // v3.02 item 12: in native mode the whole screen is game area
            // (touch); outside native mode the old split stays (left half =
            // stick, right half = fallback button zones, so tap-to-advance
            // keeps working exactly as in v3.01).
            const bool native = native_touch_mode();
            Stick stick = (!native && left) ? kLeftStick : kNoStick;
            uint64_t btn = native ? 0 : (left ? 0 : touch_button(x, y));
            // v3.01 TOUCH: no drawn layout for FSN, so the right half is the
            // game area (touch only in native mode); the left half is the stick.
            g_touches.push_back({AMotionEvent_getPointerId(e, index), x, y, x, y, stick,
                                 btn, now, native || !left, false, seq});
            defer("fsn: v3.05 INPUT-DOWN id=%d seq=%d x=%.0f y=%.0f route=%s", AMotionEvent_getPointerId(e, index),
                seq, x, y, native ? "native" : (left ? "stick" : "zone"));
            if (v219_down < 200) {
                ++v219_down;
                defer("fsn: v2.19 INPUT-DOWN fallback x=%.0f y=%.0f left=%d button=0x%llx touches=%zu", x, y,
                    left ? 1 : 0, (unsigned long long)btn, g_touches.size());
            }
        }
    } else if (kind == AMOTION_EVENT_ACTION_UP || kind == AMOTION_EVENT_ACTION_POINTER_UP ||
               kind == AMOTION_EVENT_ACTION_CANCEL) {
        int32_t id = AMotionEvent_getPointerId(e, index);
        const bool all = kind == AMOTION_EVENT_ACTION_UP || kind == AMOTION_EVENT_ACTION_CANCEL;
        g_touches.erase(std::remove_if(g_touches.begin(), g_touches.end(),
                                       [&](const Touch& t) {
                                           if (!all && t.id != id) return false;
                                           // v3.01 TOUCH: in native mode a game-area tap must not
                                           // latch a pad button on release (that would be
                                           // double input: touch + pad from one tap).
                                           // v3.02 item 1: with the on-screen controls off there is
                                           // no pad button to latch for (read_pad ignores touch
                                           // input then), so don't create the latch either.
                                           if (touch_enabled() && !(native_touch_mode() && t.game_area)) release_touch(t, now);
                                           return true;
                                       }),
                        g_touches.end());
        if (v219_up < 200) {
            ++v219_up;
            defer("fsn: v2.19 INPUT-UP touches=%zu latched=%zu", g_touches.size(), g_latched.size());
        }
    } else if (kind == AMOTION_EVENT_ACTION_MOVE) {
        for (size_t k = 0; k < AMotionEvent_getPointerCount(e); k++) {
            int32_t id = AMotionEvent_getPointerId(e, k);
            for (auto& t : g_touches)
                if (t.id == id) {
                    t.x = AMotionEvent_getX(e, k);
                    t.y = AMotionEvent_getY(e, k);
                    // v3.05 DRAG-ONLY STICK: a pending touch becomes the
                    // stick once it moves past kStickDragPx from the down
                    // point; it stays the stick for the rest of its life,
                    // and stops being native touch (game_area=false), so
                    // the HID side releases the tap the game briefly saw.
                    if (t.stick_pending && std::hypot(t.x - t.x0, t.y - t.y0) > kStickDragPx) {
                        t.stick_pending = false;
                        t.stick = kLeftStick;
                        t.game_area = false;
                        defer("fsn: v3.05 INPUT-STICK id=%d seq=%d x=%.0f y=%.0f", t.id, t.seq, t.x, t.y);
                    }
                }
        }
    }
    return finish(1);
}

bool headless() {  // NX_HEADLESS (platform.h)
    static const bool on = std::getenv("NX_HEADLESS") != nullptr;
    return on;
}

// v3.01 TOUCH probe (DeepSeek round 24, GOOD): native touchscreen mode.
// NX_TOUCH_NATIVE=1 (config.txt NX_* lines become environment variables, like
// NX_DISPLAY_MODE): GetTouchScreenState is filled from real taps and pad
// synthesis from game-area touches is suppressed. Unset/0: old behavior.
bool native_touch_mode() {
    static const bool on = [] {
        const char* e = std::getenv("NX_TOUCH_NATIVE");
        bool on = e && e[0] == '1';
        return on;
    }();
    // v3.64 item 7: arm the one-time log only on the FIRST call — this
    // runs on every touch poll, and arming it every time made
    // flush_native_touch_log() print "TOUCH native mode ON" on every
    // poll (12,534 identical lines in nx_2_8rn7.log). Touch behavior
    // is unchanged; only the log frequency changes.
    if (on) {
        static std::atomic<bool> s_v364_touch_log_armed{false};
        if (!s_v364_touch_log_armed.exchange(true, std::memory_order_relaxed))
            g_native_touch_log_pending.store(true, std::memory_order_relaxed);
    }
    return on;
}

static void flush_native_touch_log() {
    if (g_native_touch_log_pending.exchange(false, std::memory_order_relaxed))
        log("fsn: v3.01 TOUCH native mode ON (NX_TOUCH_NATIVE=1)");
}

// Snapshot of the touches currently down (screen pixels, pointer id, game-area
// classification, per-tap sequence). The HID side maps sequences to finger
// slots; this function only copies, it never changes touch state. Locks g_in
// like read_pad.
size_t native_touch_snapshot(NativeTouch* out, size_t max) {
    std::lock_guard lk(g_in);
    size_t n = 0;
    for (const auto& t : g_touches) {
        if (n >= max) break;
        out[n++] = {t.id, t.x, t.y, t.game_area, t.seq};
    }
    return n;
}

void read_pad(PadState& p) {
    std::unique_lock lk(g_in);
    p.buttons |= g_pad_buttons.buttons;
    if (g_pad_buttons.lx || g_pad_buttons.ly) {
        p.lx = g_pad_buttons.lx;
        p.ly = g_pad_buttons.ly;
    }
    p.rx = g_pad_buttons.rx;
    p.ry = g_pad_buttons.ry;
    float radius = std::max(1.f, g_h * 0.12f);
    size_t drawn = 0;
    touch_buttons(drawn);
    const uint64_t now = monotonic_ns();
    g_latched.erase(std::remove_if(g_latched.begin(), g_latched.end(), [&](const Latch& l) { return now >= l.until_ns; }),
                    g_latched.end());
    // v3.02 item 1: with the on-screen controls off (NX_TOUCH_SHOW=0), no
    // touch-derived pad input at all — no latched buttons, no buttons, no
    // stick from touches. The physical gamepad above still applies, and the
    // native-touch snapshot (v3.01) is untouched: it reads g_touches
    // directly, so tap-to-advance keeps working in native mode.
    // (A plain return here would skip input_script below, so the touch
    // loops are wrapped instead.)
    if (touch_enabled()) {
    for (const auto& l : g_latched) p.buttons |= l.button;
    for (const auto& t : g_touches) {
        // v3.01 TOUCH: in native mode a game-area tap is touch-only — it must
        // not synthesize a pad button or move a stick. (Outside native mode
        // this changes nothing: game-area touches carry button=0 already.)
        if (native_touch_mode() && t.game_area) continue;
        float dx = (t.x - t.x0) / radius, dy = (t.y - t.y0) / radius;
        if (t.stick == kLeftStick) {
            p.lx = int32_t(std::clamp(dx, -1.f, 1.f) * kStickMax);
            p.ly = int32_t(std::clamp(-dy, -1.f, 1.f) * kStickMax);
            // A drawn layout's stick pushed nearly all the way may hold a button too (Wonder: Y, dash), so running
            // needs no second thumb on the right side.
            if (drawn && std::abs(dx) > 0.85f) p.buttons |= touch_stick_full_button();
        } else if (t.stick == kRightStick) {
            p.rx = int32_t(std::clamp(dx, -1.f, 1.f) * kStickMax);
            p.ry = int32_t(std::clamp(-dy, -1.f, 1.f) * kStickMax);
        } else {
            p.buttons |= t.button;
        }
    }
    }  // touch_enabled(): no touch-derived pad input with the controls off
    input_script(p);  // NX_INPUT_SCRIPT (config.txt): scripted runs on the phone, as on the Mac
    lk.unlock();
    flush_native_touch_log();
}

// The drawn layout's buttons (brighter while pressed) and the stick under the thumb; nothing while a controller is
// in use or for games without a drawn layout.
size_t touch_overlay(OverlayShape* out, size_t max) {
    size_t n = 0, k = 0;
    const TouchButton* b = touch_buttons(n);
    if (!n) return 0;
    std::lock_guard lk(g_in);
    if (g_gamepad || !touch_enabled()) return 0;
    // v3.49: no idle dimming (Eden has none; a VN idles for minutes while reading, so dimming hid the controls exactly when the player looks at them). shade is just the opacity setting now.
    const float shade = touch_opacity_scale();
    const Touch* stick = nullptr;
    const Touch* camera = nullptr;
    uint64_t held = 0;
    for (const auto& t : g_touches) {
        if (t.stick == kLeftStick) stick = &t;
        if (t.stick == kRightStick) camera = &t;
        held |= t.button;
    }
    for (const auto& l : g_latched) held |= l.button;
    for (size_t i = 0; i < n && k < max; i++)
        out[k++] = {b[i].x, b[i].y, b[i].r, std::min(1.0f, (held & b[i].button ? 0.62f : 0.46f) * shade), b[i].label};  // v3.51: was 0.8/0.6 — abu-abu solid #757575 (0.46*255=117 di hitam, shade 1.0); held 0.62 ~35% lebih terang
    // A stick under the thumb: its ring where the finger went down and the knob where it is now.
    auto draw_stick = [&](const Touch& t) {
        if (k + 2 > max) return;
        float r = 0.12f, dx = (t.x - t.x0) / g_h, dy = (t.y - t.y0) / g_h;
        float len = std::hypot(dx, dy), s = len > r ? r / len : 1.f;
        out[k++] = {t.x0 / g_w, t.y0 / g_h, r, std::min(1.0f, 0.14f * shade)};
        // v3.53: the knob gets its own PNG (tex=kOverlayTexKnob). It shares label 0 with the outer ring,
        // so it cannot be told apart by label; see platform.h. (A new glyph value 25 was rejected: kFont
        // in nvn_present.cpp has only 25 entries and the NVN path packs labels into alpha + 4*label.)
        out[k] = {(t.x0 / g_h + dx * s) * g_h / g_w, t.y0 / g_h + dy * s, 0.082f, std::min(1.0f, 0.29f * shade)};  // v3.51: knob was 0.45 — 0.29*255=74 = #4A4A4E, lebih gelap dari disc (desain Rin)
        out[k++].tex = kOverlayTexKnob;
    };
    if (stick && !touch_hidden("STICK")) {
        draw_stick(*stick);
    } else if (k < max && !touch_hidden("STICK")) {  // v3.05: the stick rest is ALWAYS drawn (native mode too) — the drag-only stick
        // lives there, so the rest must be visible to be found; semi-transparent (0.14, like the active ring).
        // (v3.02 item 12 hid it in native mode because the whole screen was touch and no stick existed there.)
        // v3.07: raised to 0.4 — at 0.14 the rest was nearly invisible (idle dimming cut it to ~0.05), and the
        // user reports the stick "hilang atau sembunyi". At 0.4 it is clearly visible even when idle (0.14).
        // v3.50: rest 0.4 -> 0.6 (with the button alpha); hidden (NX_TOUCH_HIDDEN=STICK) = not drawn at all.
        // v3.51: rest 0.6 -> 0.46 (sama seperti tombol unheld, abu-abu #757575).
        float sx, sy, sr;
        touch_stick_rest(sx, sy, sr);
        out[k++] = {sx, sy, sr, std::min(1.0f, 0.46f * shade)};
    }
    if (camera) draw_stick(*camera);
    return k;
}

}  // namespace nx::plat
