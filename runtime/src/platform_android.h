// Shared between the Android platform files (platform_android*.cpp).
#pragma once

#include <android/input.h>
#include <android/native_window.h>
#include <android_native_app_glue.h>

namespace nx::plat {

ANativeWindow* android_window();                   // platform_android.cpp: the current window, or null
ANativeWindow* acquire_window();                   // platform_android.cpp: acquired reference (or null); release with release_window()
// v3.67: park the game thread while minimized — wait until a window is active again (0% CPU sleep).
bool wait_for_active_window(uint64_t timeout_ms);  // platform_android.cpp: true = window active now
int32_t on_input(android_app*, AInputEvent* e);    // platform_android_input.cpp: the glue's input callback

}  // namespace nx::plat
