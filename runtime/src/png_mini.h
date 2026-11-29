// Minimal PNG decoder (v3.53) — decodes ONLY what our own generator emits:
// 8-bit, colour type 6 (RGBA), non-interlaced, zlib-compressed IDAT.
// No libpng dependency (none exists in this repo); uses the zlib that is
// already linked for the Android target (CMakeLists: "android log aaudio
// mediandk z EGL dl"). Deterministic: decoded pixels must equal the PIL
// pixels of the source PNG byte-for-byte (verified by the host unit test
// and by the FNV-1a hash logged at upload time).
#pragma once

#include <cstddef>
#include <cstdint>

struct PngRgba {
    int w = 0;
    int h = 0;
    unsigned char* rgba = nullptr;  // w*h*4, top row first; free with png_mini_free
};

// Returns false on any malformed input (wrong signature, not 8-bit RGBA,
// interlaced, bad zlib stream, truncated data, filter type > 4).
bool png_mini_decode_rgba(const unsigned char* png, std::size_t len, PngRgba* out);
void png_mini_free(PngRgba* img);

// FNV-1a 32-bit (offset 2166136261, prime 16777619) — the same hash the
// Python generator computes over the PIL-decoded RGBA bytes.
uint32_t png_fnv1a(const unsigned char* data, std::size_t len);
