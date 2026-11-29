// Minimal PNG decoder (v3.53) — see png_mini.h. Only 8-bit RGBA,
// non-interlaced PNGs (exactly what gen_overlay_png.py emits).
#include "png_mini.h"

#include <cstdlib>
#include <cstring>
#include <zlib.h>

namespace {

uint32_t be32(const unsigned char* p) {
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}

bool paeth_predictor(int a, int b, int c, int& out) {
    int p = a + b - c;
    int pa = p > a ? p - a : a - p;
    int pb = p > b ? p - b : b - p;
    int pc = p > c ? p - c : c - p;
    out = (pa <= pb && pa <= pc) ? a : (pb <= pc ? b : c);
    return true;
}

}  // namespace

uint32_t png_fnv1a(const unsigned char* data, std::size_t len) {
    uint32_t h = 2166136261u;
    for (std::size_t i = 0; i < len; i++) {
        h ^= data[i];
        h *= 16777619u;
    }
    return h;
}

bool png_mini_decode_rgba(const unsigned char* png, std::size_t len, PngRgba* out) {
    if (!png || !out || len < 8) return false;
    static const unsigned char kSig[8] = {137, 80, 78, 71, 13, 10, 26, 10};
    if (std::memcmp(png, kSig, 8) != 0) return false;

    std::size_t pos = 8;
    int width = 0, height = 0;
    int bit_depth = 0, color_type = 0, interlace = 0;
    // Our PNGs have a single IDAT chunk; accept several and concatenate via a small buffer.
    unsigned char* idat_buf = nullptr;
    std::size_t idat_buf_len = 0;

    while (pos + 12 <= len) {
        uint32_t chunk_len = be32(png + pos);
        if (pos + 12 + chunk_len > len) { std::free(idat_buf); return false; }
        const unsigned char* type = png + pos + 4;
        const unsigned char* data = png + pos + 8;
        if (std::memcmp(type, "IHDR", 4) == 0) {
            if (chunk_len != 13) { std::free(idat_buf); return false; }
            width = int(be32(data));
            height = int(be32(data + 4));
            bit_depth = data[8];
            color_type = data[9];
            // data[10] compression must be 0, data[11] filter must be 0.
            if (data[10] != 0 || data[11] != 0) { std::free(idat_buf); return false; }
            interlace = data[12];
            if (bit_depth != 8 || color_type != 6 || interlace != 0) {
                std::free(idat_buf);
                return false;  // not one of our generator's PNGs
            }
            if (width <= 0 || height <= 0 || width > 4096 || height > 4096) {
                std::free(idat_buf);
                return false;
            }
        } else if (std::memcmp(type, "IDAT", 4) == 0) {
            unsigned char* nb = static_cast<unsigned char*>(std::realloc(idat_buf, idat_buf_len + chunk_len));
            if (!nb) { std::free(idat_buf); return false; }
            idat_buf = nb;
            std::memcpy(idat_buf + idat_buf_len, data, chunk_len);
            idat_buf_len += chunk_len;
        } else if (std::memcmp(type, "IEND", 4) == 0) {
            break;
        }
        pos += 12 + chunk_len;
    }
    if (width == 0 || !idat_buf) { std::free(idat_buf); return false; }

    const std::size_t stride = std::size_t(width) * 4;
    const std::size_t raw_len = (stride + 1) * std::size_t(height);
    unsigned char* raw = static_cast<unsigned char*>(std::malloc(raw_len));
    if (!raw) { std::free(idat_buf); return false; }
    uLongf dest_len = static_cast<uLongf>(raw_len);
    int zr = uncompress(raw, &dest_len, idat_buf, static_cast<uLong>(idat_buf_len));
    std::free(idat_buf);
    if (zr != Z_OK || dest_len != raw_len) { std::free(raw); return false; }

    unsigned char* rgba = static_cast<unsigned char*>(std::malloc(stride * std::size_t(height)));
    if (!rgba) { std::free(raw); return false; }
    for (int y = 0; y < height; y++) {
        const unsigned char* row = raw + std::size_t(y) * (stride + 1);
        unsigned char* dst = rgba + std::size_t(y) * stride;
        int filter = row[0];
        const unsigned char* src = row + 1;
        const unsigned char* prev = (y == 0) ? nullptr : (rgba + std::size_t(y - 1) * stride);
        switch (filter) {
            case 0:
                std::memcpy(dst, src, stride);
                break;
            case 1:
                for (std::size_t i = 0; i < stride; i++) {
                    int a = (i >= 4) ? dst[i - 4] : 0;
                    dst[i] = static_cast<unsigned char>(src[i] + a);
                }
                break;
            case 2:
                for (std::size_t i = 0; i < stride; i++) {
                    int b = prev ? prev[i] : 0;
                    dst[i] = static_cast<unsigned char>(src[i] + b);
                }
                break;
            case 3:
                for (std::size_t i = 0; i < stride; i++) {
                    int a = (i >= 4) ? dst[i - 4] : 0;
                    int b = prev ? prev[i] : 0;
                    dst[i] = static_cast<unsigned char>(src[i] + ((a + b) >> 1));
                }
                break;
            case 4:
                for (std::size_t i = 0; i < stride; i++) {
                    int a = (i >= 4) ? dst[i - 4] : 0;
                    int b = prev ? prev[i] : 0;
                    int c = (i >= 4 && prev) ? prev[i - 4] : 0;
                    int pr;
                    paeth_predictor(a, b, c, pr);
                    dst[i] = static_cast<unsigned char>(src[i] + pr);
                }
                break;
            default:
                std::free(raw);
                std::free(rgba);
                return false;
        }
    }
    std::free(raw);
    out->w = width;
    out->h = height;
    out->rgba = rgba;
    return true;
}

void png_mini_free(PngRgba* img) {
    if (!img) return;
    std::free(img->rgba);
    img->rgba = nullptr;
    img->w = img->h = 0;
}
