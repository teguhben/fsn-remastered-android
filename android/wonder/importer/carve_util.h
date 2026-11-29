// carve_util.h -- helpers for the v20/v22 RomFS carver (Until Then, Godot 4.3.1
// godot-nx). Header-only, no dependency on the importer: the same code is
// used by nximport.cpp (phone extractor + host CLI) and by a standalone
// test harness on the VM.
//
// What it implements:
//   * MD5 (RFC 1321) -- for the .import map.
//   * GST2 (.ctex, CompressedTexture2D) godot-nx header parse + mipmap
//     chain trace (ported from ~/workspace/until-then-survey/carver/
//     gst2_nx.py, verified against the 20 real headers of the v21
//     samples: 19 valid + 1 invalid, cross-validated against VP8L).
//     The STOCK Godot 4.3 parser (carver.py::parse_gst2) was REMOVED
//     in v22: it read the wrong layout (height as u32, mipmap_limit,
//     payload at +36) and validated 0/48,165 GST2 files in v20.
//   * RSRC (.res/.scn) godot-nx header parse (ported from
//     rsrc_nx.py, verified on the 1 MiB level-start sample: 2,115
//     valid + 1 invalid). Extent = next SRSRC (computed by the carve
//     loop, not the parser -- there is no total-length field).
//   * GDSC (.gdc) godot-nx header parse + first-identifier search
//     (ported from gdsc_nx.py, verified on the 128 KiB project-binary
//     sample: 15/15 valid). Extent = next file of any known kind
//     (computed by the carve loop, not the parser).
//   * .import blob parse ("[remap]" + path="res://...").
//   * Minimal streaming ustar writer (one pass, no seeking).
//
// Deliberately NOT implemented: GSTL (only 55 occurrences in the v18
// census, and the one v19 sample did not parse as stock -- see the
// carver REPORT.md). The RSRC post-type block (19 bytes) and string
// table are NOT parsed (unsolved -- see rsrc-gdsc-analysis.md);
// the carve only validates the header and records the type name.
//
// godot-nx GST2 rules (full report: gst2-godotnx-analysis.md):
//   Header is NOT fixed-size: the first blob-size u32 sits 39..57 bytes
//   after the magic. Height is a u16 at +12 (not u32). The field at +20
//   (stock mipmap_limit) holds 0x00FFFFFF/0xFFFFFFFF -- NOT validated.
//   The field at +16 is NOT a FormatBits value -- NOT validated. Width
//   is u32@8, except 2 files where it is a single byte @8 followed by
//   "04 00 97" (height then exists only in the VP8L header). The payload
//   tail (10 bytes before the blob-0 size u32) is [u16 h][u32 mm]
//   [u32 fmt] when it reads cleanly (4/20 files: not readable -- mm/fmt
//   then stay unknown, -1). Each mipmap level is a separate blob (u32
//   size + data); level 0 is always a complete RIFF WebP, later blobs
//   are RIFF WebP or raw VP8L (preceded by a 17..26 byte binary header
//   whose contents are NOT validated -- only its VP8L is found). Blob
//   sizes come from the RIFF header itself (the u32 before RIFF
//   overstates the size on 2 files). Total length = end of the last
//   blob found - magic offset. An incomplete chain is NORMAL (only
//   1/20 complete in the samples): the file is still carved (level 0 +
//   consecutive blobs found) and marked partial -- level 0 is the main
//   image data. Validation: magic + version == 1 + header width/height
//   EXACTLY matching the VP8L dims of blob level 0 + each following
//   blob exactly half the previous level's dims (floor, min 1).

#pragma once

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace carve {

// ---------------------------------------------------------------------------
// MD5 (RFC 1321). Compact, standard implementation.
// ---------------------------------------------------------------------------

class Md5 {
public:
    Md5() { reset(); }
    void reset() {
        h_[0] = 0x67452301u; h_[1] = 0xefcdab89u;
        h_[2] = 0x98badcfeu; h_[3] = 0x10325476u;
        bits_ = 0;
        buf_len_ = 0;
    }
    void update(const uint8_t* data, size_t len) {
        bits_ += (uint64_t)len * 8;
        while (len > 0) {
            size_t take = 64 - buf_len_;
            if (take > len) take = len;
            std::memcpy(buf_ + buf_len_, data, take);
            buf_len_ += take;
            data += take;
            len -= take;
            if (buf_len_ == 64) {
                block(buf_);
                buf_len_ = 0;
            }
        }
    }
    void finish(uint8_t out[16]) {
        uint64_t bits = bits_;  // original message bit length
        uint8_t pad = 0x80;
        update(&pad, 1);
        uint8_t zero = 0;
        while (buf_len_ != 56) update(&zero, 1);
        // buf_len_ is exactly 56 now; the 8 length bytes fill the block.
        uint8_t lenbuf[8];
        for (int i = 0; i < 8; i++) lenbuf[i] = (uint8_t)(bits >> (8 * i));
        update(lenbuf, 8);
        for (int i = 0; i < 4; i++) {
            out[4 * i] = (uint8_t)(h_[i] & 0xff);
            out[4 * i + 1] = (uint8_t)((h_[i] >> 8) & 0xff);
            out[4 * i + 2] = (uint8_t)((h_[i] >> 16) & 0xff);
            out[4 * i + 3] = (uint8_t)((h_[i] >> 24) & 0xff);
        }
    }

private:
    static uint32_t rol(uint32_t x, int s) { return (x << s) | (x >> (32 - s)); }
    void block(const uint8_t* p) {
        static const uint32_t K[64] = {
            0xd76aa478u, 0xe8c7b756u, 0x242070dbu, 0xc1bdceeeu,
            0xf57c0fafu, 0x4787c62au, 0xa8304613u, 0xfd469501u,
            0x698098d8u, 0x8b44f7afu, 0xffff5bb1u, 0x895cd7beu,
            0x6b901122u, 0xfd987193u, 0xa679438eu, 0x49b40821u,
            0xf61e2562u, 0xc040b340u, 0x265e5a51u, 0xe9b6c7aau,
            0xd62f105du, 0x02441453u, 0xd8a1e681u, 0xe7d3fbc8u,
            0x21e1cde6u, 0xc33707d6u, 0xf4d50d87u, 0x455a14edu,
            0xa9e3e905u, 0xfcefa3f8u, 0x676f02d9u, 0x8d2a4c8au,
            0xfffa3942u, 0x8771f681u, 0x6d9d6122u, 0xfde5380cu,
            0xa4beea44u, 0x4bdecfa9u, 0xf6bb4b60u, 0xbebfbc70u,
            0x289b7ec6u, 0xeaa127fau, 0xd4ef3085u, 0x04881d05u,
            0xd9d4d039u, 0xe6db99e5u, 0x1fa27cf8u, 0xc4ac5665u,
            0xf4292244u, 0x432aff97u, 0xab9423a7u, 0xfc93a039u,
            0x655b59c3u, 0x8f0ccc92u, 0xffeff47du, 0x85845dd1u,
            0x6fa87e4fu, 0xfe2ce6e0u, 0xa3014314u, 0x4e0811a1u,
            0xf7537e82u, 0xbd3af235u, 0x2ad7d2bbu, 0xeb86d391u,
        };
        static const int S[64] = {
            7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
            5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
            4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
            6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
        };
        uint32_t m[16];
        for (int i = 0; i < 16; i++)
            m[i] = (uint32_t)p[4 * i] | ((uint32_t)p[4 * i + 1] << 8) |
                   ((uint32_t)p[4 * i + 2] << 16) | ((uint32_t)p[4 * i + 3] << 24);
        uint32_t a = h_[0], b = h_[1], c = h_[2], d = h_[3];
        for (int i = 0; i < 64; i++) {
            uint32_t f;
            int g;
            if (i < 16) { f = (b & c) | (~b & d); g = i; }
            else if (i < 32) { f = (d & b) | (~d & c); g = (5 * i + 1) & 15; }
            else if (i < 48) { f = b ^ c ^ d; g = (3 * i + 5) & 15; }
            else { f = c ^ (b | ~d); g = (7 * i) & 15; }
            uint32_t tmp = d;
            d = c;
            c = b;
            b = b + rol(a + f + K[i] + m[g], S[i]);
            a = tmp;
        }
        h_[0] += a; h_[1] += b; h_[2] += c; h_[3] += d;
    }
    uint32_t h_[4];
    uint64_t bits_;
    uint8_t buf_[64];
    size_t buf_len_;
};

inline std::string md5_hex(const uint8_t* data, size_t len) {
    uint8_t out[16];
    Md5 m;
    m.update(data, len);
    m.finish(out);
    static const char* hexd = "0123456789abcdef";
    std::string s;
    s.reserve(32);
    for (int i = 0; i < 16; i++) {
        s.push_back(hexd[out[i] >> 4]);
        s.push_back(hexd[out[i] & 15]);
    }
    return s;
}

// ---------------------------------------------------------------------------
// Image::Format table (core/io/image.h, Godot 4.3) + data size.
// ---------------------------------------------------------------------------

struct ImageFormatInfo {
    const char* name;
    int bpp;              // bytes per pixel, or -1 for block-compressed
    int block_w, block_h, block_bytes;  // only when bpp == -1
};

inline const ImageFormatInfo* image_format_info(uint32_t fmt) {
    static const ImageFormatInfo kFormats[37] = {
        {"L8", 1, 0, 0, 0}, {"LA8", 2, 0, 0, 0}, {"R8", 1, 0, 0, 0},
        {"RG8", 2, 0, 0, 0}, {"RGB8", 3, 0, 0, 0}, {"RGBA8", 4, 0, 0, 0},
        {"RGBA4444", 2, 0, 0, 0}, {"RGB565", 2, 0, 0, 0}, {"RF", 4, 0, 0, 0},
        {"RGF", 8, 0, 0, 0}, {"RGBF", 12, 0, 0, 0}, {"RGBAF", 16, 0, 0, 0},
        {"RH", 2, 0, 0, 0}, {"RGH", 4, 0, 0, 0}, {"RGBH", 6, 0, 0, 0},
        {"RGBAH", 8, 0, 0, 0}, {"RGBE9995", 4, 0, 0, 0},
        {"DXT1", -1, 4, 4, 8}, {"DXT3", -1, 4, 4, 16}, {"DXT5", -1, 4, 4, 16},
        {"RGTC_R", -1, 4, 4, 8}, {"RGTC_RG", -1, 4, 4, 16},
        {"BPTC_RGBA", -1, 4, 4, 16}, {"BPTC_RGBF", -1, 4, 4, 16},
        {"ETC", -1, 4, 4, 8}, {"ETC2_R11", -1, 4, 4, 8},
        {"ETC2_R11S", -1, 4, 4, 8}, {"ETC2_RG11", -1, 4, 4, 16},
        {"ETC2_RG11S", -1, 4, 4, 16}, {"ETC2_RGB8", -1, 4, 4, 8},
        {"ETC2_RGBA8", -1, 4, 4, 16}, {"ETC2_RGB8A1", -1, 4, 4, 8},
        {"ETC2_RA_AS_RG11", -1, 4, 4, 16},
        {"ASTC_4x4", -1, 4, 4, 16}, {"ASTC_4x4_HDR", -1, 4, 4, 16},
        {"ASTC_8x8", -1, 8, 8, 16}, {"ASTC_8x8_HDR", -1, 8, 8, 16},
    };
    if (fmt >= 37) return nullptr;
    return &kFormats[fmt];
}

// (v22: image_data_size -- the stock Godot 4.3 IMAGE-payload size
// computation -- lives in the LEGACY section below with the stock
// GST2 parser. godot-nx .ctex blobs are all WebP (RIFF or raw VP8L);
// their sizes come from the RIFF header / the u32 size prefix, never
// from a format table.)

// ---------------------------------------------------------------------------
// GST2 (.ctex, CompressedTexture2D) -- godot-nx variant.
//
// Port of ~/workspace/until-then-survey/carver/gst2_nx.py (parse_gst2_nx),
// verified against the 20 real headers of the v21 samples (19 valid +
// 1 invalid, cross-validated against the VP8L dims of blob level 0).
// The stock Godot 4.3 layout (36-byte header + 16-byte payload at +36)
// does NOT apply here: v20 validated 0/48,165 GST2 files with it.
// ---------------------------------------------------------------------------

inline uint32_t rd32le(const uint8_t* p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
inline uint16_t rd16le(const uint8_t* p) {
    return (uint16_t)(p[0] | (p[1] << 8));
}

// godot-nx GST2 constants (match gst2_nx.py).
static const uint32_t kGst2NxMaxDim = 16384;
static const uint32_t kGst2NxMaxMipmaps = 16;
// Scan window for the next mipmap blob after the previous blob ends.
// The binary header before a raw VP8L blob measures 17..26 bytes; 32
// covers that plus the 4-byte size prefix, with less room to reach the
// next file's header (v24: was 64 -- see v23 report §8.2; matches
// gst2_nx.py NEXT_BLOB_SCAN only in spirit, the C++ walk is stricter).
static const size_t kGst2NxNextBlobScan = 32;
// Max distance of the first RIFF from the magic (measured 39..57;
// 256 gives margin -- matches gst2_nx.py FIRST_RIFF_SCAN).
static const size_t kGst2NxFirstRiffScan = 256;

struct Gst2NxInfo {
    uint64_t total_len = 0;
    uint32_t version = 0, width = 0, height = 0;
    int32_t mipmaps = -1;       // -1 = ekor payload tidak terbaca
    int32_t image_format = -1;  // -1 = tidak terbaca; 4=RGB8, 5=RGBA8, ...
    uint32_t blob_count = 0;    // incl. level 0
    uint32_t skipped_levels = 0;
    bool chain_complete = false;
    bool partial = false;       // !chain_complete
    uint32_t blob0_size_u32 = 0;
    bool blob0_size_u32_matches_riff = false;
};

// Decode a VP8L lossless header at p (byte 0x2f + u32 LE, LSB-first:
// 14 bit w-1, 14 bit h-1, 1 bit alpha, 3 bit version == 0).
// Needs 5 bytes at p. Returns false when not a valid VP8L header.
inline bool vp8l_dims_at(const uint8_t* p, size_t avail, uint32_t* w, uint32_t* h, uint32_t* alpha) {
    if (avail < 5 || p[0] != 0x2f) return false;
    uint32_t v = rd32le(p + 1);
    uint32_t tw = (v & 0x3fffu) + 1;
    uint32_t th = ((v >> 14) & 0x3fffu) + 1;
    uint32_t ta = (v >> 28) & 1u;
    uint32_t ver = (v >> 29) & 7u;
    if (tw < 1 || tw > kGst2NxMaxDim || th < 1 || th > kGst2NxMaxDim) return false;
    if (ver != 0) return false;
    *w = tw; *h = th; *alpha = ta;
    return true;
}

// Validate a RIFF WebP blob at p. `header_avail` = bytes readable at p
// (must cover the 25-byte header: RIFF + WEBP + VP8L + VP8L dims).
// `max_total` = bytes the blob may occupy from p (level_size - p):
// the blob's own size (8 + riff_size) must fit in it -- the size u32
// before the RIFF is NOT trusted (it overstates the size on 2 files).
// Returns the blob total size and dims, or false.
inline bool riff_webp_at(const uint8_t* p, size_t header_avail, uint64_t max_total,
                         uint64_t* total, uint32_t* w, uint32_t* h) {
    if (header_avail < 25) return false;
    if (std::memcmp(p, "RIFF", 4) != 0 || std::memcmp(p + 8, "WEBP", 4) != 0) return false;
    uint32_t riff_size = rd32le(p + 4);
    uint64_t tot = 8ull + riff_size;
    if (tot > max_total) return false;
    if (std::memcmp(p + 12, "VP8L", 4) != 0) return false;
    uint32_t alpha = 0;
    if (!vp8l_dims_at(p + 20, header_avail - 20, w, h, &alpha)) return false;
    *total = tot;
    return true;
}

// Parse a GST2 godot-nx file at level offset `off`, fetching bytes
// through `read`. `read(level_off, buf, n)` returns false when the bytes
// cannot be read (out of range / I/O error). `level_size` is the size of
// the whole data level (bounds for blob sizes). Returns 0 on success
// (info filled, total_len included), -1 on failure (reason set).
// The parse is reader-based (like the v20 stock parser) so a file that
// straddles the 1 MiB scan-chunk boundary still parses.
template <typename Reader>
int gst2_nx_parse_at(uint64_t off, Reader&& read, uint64_t level_size, Gst2NxInfo* info, const char** reason) {
    // --- probe: 512 bytes from off (or fewer near the end of the level) ---
    uint8_t probe[512];
    size_t probe_len = 0;
    if (off < level_size) {
        size_t want = (size_t)std::min<uint64_t>(512, level_size - off);
        if (read(off, probe, want)) probe_len = want;
    }
    if (probe_len < 24) { *reason = "header tidak bisa dibaca"; return -1; }
    if (std::memcmp(probe, "GST2", 4) != 0) { *reason = "bukan GST2"; return -1; }
    uint32_t version = rd32le(probe + 4);
    if (version != 1) { *reason = "version tidak valid"; return -1; }

    // --- blob level 0 first (first RIFF): its VP8L dims are ground truth ---
    size_t r_off = 0;
    bool found_riff = false;
    {
        size_t search_end = std::min<size_t>(4 + kGst2NxFirstRiffScan, probe_len);
        for (size_t i = 4; i + 4 <= search_end; i++) {
            if (std::memcmp(probe + i, "RIFF", 4) == 0) { r_off = i; found_riff = true; break; }
        }
    }
    if (!found_riff) { *reason = "RIFF tidak ditemukan"; return -1; }
    uint64_t r = off + r_off;
    uint64_t blob_size_pos = r - 4;
    uint32_t blob0_size_u32 = rd32le(probe + r_off - 4);
    uint64_t total0 = 0;
    uint32_t w0 = 0, h0 = 0;
    if (!riff_webp_at(probe + r_off, probe_len - r_off, level_size - r, &total0, &w0, &h0)) {
        *reason = "blob level 0 bukan RIFF WebP VP8L"; return -1;
    }

    // --- width: u8@8 when bytes 9-11 are 04 00 97, else u16@8 ---
    // (Do NOT require bytes 9-11 == 00 00 00: widths >= 256 such as
    // 293 = 25 01 00 00 have byte 9 == 01. v24.1: bytes 10-11 are flags,
    // not width -- 59 files have byte 10 == 0x04, making u32@8 read
    // w0|0x40000. Widths fit in u16 (max 16384), so u16@8 is exact.)
    uint32_t width = 0;
    if (probe_len >= 12 && probe[9] == 0x04 && probe[10] == 0x00 && probe[11] == 0x97) {
        width = probe[8];
    } else {
        uint32_t w16 = rd16le(probe + 8);
        if (w16 >= 1 && w16 <= kGst2NxMaxDim) width = w16;
    }
    if (width == 0 || width != w0) { *reason = "lebar tidak cocok dengan VP8L"; return -1; }

    // --- height: u16@12; 0 means "not in the header, VP8L only" ---
    // v24.1: bit 11 (0x800) of the height u16 is a flag, not part of the
    // height: 3792/3798 "tinggi tidak valid" files in the Until Then
    // level have height_hdr == vp8l_h | 0x800 exactly. Accept it (the
    // VP8L dims stay ground truth) without breaking plain heights.
    uint16_t height_hdr = rd16le(probe + 12);
    uint32_t height = 0;
    if (height_hdr >= 1 && height_hdr <= kGst2NxMaxDim && height_hdr == h0) {
        height = height_hdr;
    } else if (height_hdr == 0) {
        height = h0;
    } else if ((height_hdr & (uint16_t)~0x800u) == h0) {
        height = h0;
    } else {
        *reason = "tinggi tidak valid"; return -1;
    }

    // --- payload tail: [u16 h][u32 mm][u32 fmt] just before the blob-0 size u32 ---
    int32_t mm = -1, fmt = -1;
    if (blob_size_pos >= off + 14 && blob_size_pos <= off + probe_len) {
        const uint8_t* t = probe + (blob_size_pos - 10 - off);
        uint16_t th = rd16le(t);
        uint32_t tmm = rd32le(t + 2);
        uint32_t tfmt = rd32le(t + 6);
        if (th == height && tmm <= kGst2NxMaxMipmaps && tfmt <= 36) {
            mm = (int32_t)tmm; fmt = (int32_t)tfmt;
        }
    }

    // --- mipmap chain: expected dims per level (halving floor, min 1) ---
    uint32_t dims_w[32], dims_h[32];
    int n_levels = 1;
    dims_w[0] = w0; dims_h[0] = h0;
    {
        uint32_t w = w0, h = h0;
        while (w > 1 || h > 1) {
            w = std::max(1u, w / 2); h = std::max(1u, h / 2);
            dims_w[n_levels] = w; dims_h[n_levels] = h;
            n_levels++;
        }
    }

    uint64_t blob0_end = r + total0;
    uint32_t max_blobs = (mm >= 0) ? (uint32_t)mm : kGst2NxMaxMipmaps;
    uint32_t blob_count = 1;
    uint32_t last_level = 0;
    uint32_t skipped_total = 0;
    uint64_t pos = blob0_end;
    uint32_t last_w = w0, last_h = h0;
    while (blob_count - 1 < max_blobs) {
        // Read the scan window ONCE: [pos-4, pos+128). The 4 bytes
        // before pos hold the size prefix of a blob starting at pos;
        // the 64-byte scan window plus the 25-byte RIFF header after
        // its last candidate fit in 128 bytes.
        uint8_t win[132];
        size_t win_len = 0;
        uint64_t win_start = (pos >= 4) ? pos - 4 : 0;
        if (win_start < level_size) {
            size_t want = (size_t)std::min<uint64_t>(132, level_size - win_start);
            if (read(win_start, win, want)) win_len = want;
        }
        if (win_len < 5) break;
        size_t p0_rel = (size_t)(pos - win_start);  // == 4 normally
        size_t scan_len = std::min(kGst2NxNextBlobScan, win_len > p0_rel ? win_len - p0_rel : 0);
        bool found = false;
        uint32_t found_level = 0, found_w = 0, found_h = 0, found_skip = 0;
        uint64_t found_end = 0;
        // v24: only try the NEXT level (tl = last_level + 1). The old
        // loop also tried farther levels ("a level may be missing"),
        // which let the walk swallow the NEXT file's blob when its
        // dims were a quarter/eighth of this file's -- inflating
        // total_len past the end of the file (v23 report §8.2). A file
        // whose level is skipped by the exporter now stops earlier
        // (more partial), but total_len never passes a blob that is
        // not the direct continuation.
        uint32_t tl = last_level + 1;
        if (tl < (uint32_t)n_levels) {
            uint32_t ew = dims_w[tl], eh = dims_h[tl];
            for (size_t pr = p0_rel; pr < p0_rel + scan_len && pr + 4 <= win_len; pr++) {
                const uint8_t* cp = win + pr;
                size_t cavail = win_len - pr;
                if (pr < 4) continue;  // no size prefix before this candidate
                if (std::memcmp(cp, "RIFF", 4) == 0) {
                    uint64_t tot = 0; uint32_t dw = 0, dh = 0;
                    uint32_t sz_prefix = rd32le(win + pr - 4);
                    if (riff_webp_at(cp, cavail, level_size - (win_start + pr), &tot, &dw, &dh)
                            && dw == ew && dh == eh && sz_prefix == tot) {
                        found = true; found_level = tl; found_w = dw; found_h = dh;
                        found_end = win_start + pr + tot; found_skip = tl - last_level - 1;
                        break;
                    }
                }
                if (cp[0] == 0x2f) {
                    uint32_t dw = 0, dh = 0, da = 0;
                    if (vp8l_dims_at(cp, cavail, &dw, &dh, &da) && dw == ew && dh == eh) {
                        uint32_t sz = rd32le(win + pr - 4);
                        uint64_t abs_p = win_start + pr;
                        if (sz >= 1 && sz <= (64u << 20) && abs_p + sz <= level_size) {
                            found = true; found_level = tl; found_w = dw; found_h = dh;
                            found_end = abs_p + sz; found_skip = tl - last_level - 1;
                            break;
                        }
                    }
                }
            }
        }
        if (!found) break;
        blob_count++;
        skipped_total += found_skip;
        last_level = found_level;
        last_w = found_w; last_h = found_h;
        pos = found_end;
        if (last_w == 1 && last_h == 1) break;
    }

    uint64_t total_len = pos - off;
    bool chain_complete = ((mm >= 0 && last_level == (uint32_t)mm) ||
                           (last_w == 1 && last_h == 1)) &&
                          (skipped_total == 0);
    info->total_len = total_len;
    info->version = version; info->width = width; info->height = height;
    info->mipmaps = mm; info->image_format = fmt;
    info->blob_count = blob_count;
    info->skipped_levels = skipped_total;
    info->chain_complete = chain_complete;
    info->partial = !chain_complete;
    info->blob0_size_u32 = blob0_size_u32;
    info->blob0_size_u32_matches_riff = (blob0_size_u32 == total0);
    return 0;
}

// Buffer-based convenience wrapper: `p` is the GST2 file itself (avail
// bytes). Only usable when the whole file is in the buffer -- the
// standalone test uses this.
inline int gst2_nx_parse(const uint8_t* p, size_t avail, Gst2NxInfo* info, const char** reason) {
    auto reader = [&](uint64_t o, uint8_t* buf, size_t n) -> bool {
        if (o + n > avail) return false;
        std::memcpy(buf, p + o, n);
        return true;
    };
    return gst2_nx_parse_at(0, reader, avail, info, reason);
}

// ---------------------------------------------------------------------------
// RSRC (.res/.scn) -- godot-nx variant.
//
// Port of ~/workspace/until-then-survey/carver/rsrc_nx.py
// (parse_rsrc_nx), verified on the 1 MiB level-start sample
// (2,115 valid + 1 invalid -- the invalid one at 236720 has
// tlen=1800555). Full analysis: rsrc-gdsc-analysis.md §1.
//
// godot-nx RSRC rules:
//   Magic "SRSRC" (5 bytes), NOT stock "RSRC" (4 bytes).
//   Mystery bytes [5..9] = 00 01 00 f4 <tlen>; the first 4 are constant,
//   byte 9 == tlen (type string length, incl. terminator).
//   ver_major=4, ver_minor=3, ver_format=6 (u32 LE at +10/+14/+18).
//   tlen = u32 at +22; the type string (tlen bytes at +26) is the type
//   name + 1 terminator byte; the terminator == tlen+23 and the byte at
//   (type_end+2) == tlen+20 -- all three encode tlen, consistently in
//   all 12 resource types of the sample. Only the first two are
//   VALIDATED here (mystery[4] == tlen, terminator == tlen+23);
//   post_type[2] is recorded, not validated (the 19-byte post-type
//   block is unsolved -- see the analysis).
//   The type name must be printable ASCII (letters/digits/space).
//   There is NO total-length field: the file extent is the next SRSRC
//   (computed by the carve loop), the content end is the last nonzero
//   byte + 1, and the standalone "RSRC" footer (present in 48.9% of
//   files, always exactly 1 per file, footer+4 == content end) marks
//   the content end exactly when present. The parser only validates
//   the header and extracts the type name; extent/footer/content_end
//   are computed by the carve loop after re-reading the extent.
//
// tlen bound: the task specifies 1..256 (Python used 2..40; all real
// types in the sample are 9..19, and the one false positive has
// tlen=1800555, rejected by both). tlen==1 would mean an empty type
// name, which Python's _is_printable_name rejects (len > 0), so the
// effective range here is 2..256.
// ---------------------------------------------------------------------------

struct RsrcNxInfo {
    std::string type_name;
    uint32_t type_len = 0;      // tlen = len(type name) + 1
    uint32_t ver_major = 0, ver_minor = 0, ver_format = 0;
    uint8_t terminator = 0;     // == tlen + 23
    uint8_t post_type_byte2 = 0;  // recorded, NOT validated (== tlen+20 in the sample)
};

// Parse an RSRC godot-nx header at level offset `off`, fetching bytes
// through `read` (same reader convention as gst2_nx_parse_at).
// Returns 0 on success (info filled), -1 on failure (reason set).
template <typename Reader>
int rsrc_nx_parse_at(uint64_t off, Reader&& read, uint64_t level_size, RsrcNxInfo* info, const char** reason) {
    // Probe: 512 bytes (the header needs at most 26 + 256 = 282).
    uint8_t probe[512];
    size_t probe_len = 0;
    if (off < level_size) {
        size_t want = (size_t)std::min<uint64_t>(512, level_size - off);
        if (read(off, probe, want)) probe_len = want;
    }
    if (probe_len < 26) { *reason = "header tidak bisa dibaca"; return -1; }
    if (std::memcmp(probe, "SRSRC", 5) != 0) { *reason = "bukan SRSRC"; return -1; }
    if (!(probe[5] == 0x00 && probe[6] == 0x01 && probe[7] == 0x00 && probe[8] == 0xf4)) {
        *reason = "byte misteri tidak cocok"; return -1;
    }
    uint32_t ver_major = rd32le(probe + 10);
    uint32_t ver_minor = rd32le(probe + 14);
    uint32_t ver_format = rd32le(probe + 18);
    if (ver_major != 4 || ver_minor != 3 || ver_format != 6) {
        *reason = "versi tidak valid"; return -1;
    }
    uint32_t tlen = rd32le(probe + 22);
    if (tlen < 2 || tlen > 256) { *reason = "panjang tipe tidak valid"; return -1; }
    if (probe_len < 26u + tlen) { *reason = "string tipe terpotong"; return -1; }
    // Compare as integers (no uint8_t wrap): tlen can be up to 256,
    // and Python compares mystery[4] != tlen / terminator != tlen+23
    // as plain integers too.
    if ((uint32_t)probe[9] != tlen) { *reason = "byte misteri ke-5 bukan tlen"; return -1; }
    const uint8_t* tstr = probe + 26;
    uint8_t terminator = tstr[tlen - 1];
    if ((uint32_t)terminator != tlen + 23) { *reason = "terminator tipe tidak cocok"; return -1; }
    for (uint32_t i = 0; i + 1 < tlen; i++) {
        uint8_t c = tstr[i];
        bool ok = (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') ||
                  (c >= 'a' && c <= 'z') || c == ' ';
        if (!ok) { *reason = "nama tipe bukan ASCII printable"; return -1; }
    }
    info->type_name.assign((const char*)tstr, tlen - 1);
    info->type_len = tlen;
    info->ver_major = ver_major; info->ver_minor = ver_minor; info->ver_format = ver_format;
    info->terminator = terminator;
    size_t type_end = 26u + tlen;
    info->post_type_byte2 = (probe_len > type_end + 2) ? probe[type_end + 2] : 0;
    return 0;
}

// Buffer-based convenience wrapper (standalone test).
inline int rsrc_nx_parse(const uint8_t* p, size_t avail, RsrcNxInfo* info, const char** reason) {
    auto reader = [&](uint64_t o, uint8_t* buf, size_t n) -> bool {
        if (o + n > avail) return false;
        std::memcpy(buf, p + o, n);
        return true;
    };
    return rsrc_nx_parse_at(0, reader, avail, info, reason);
}

// ---------------------------------------------------------------------------
// GDSC (.gdc) -- godot-nx variant.
//
// Port of ~/workspace/until-then-survey/carver/gdsc_nx.py
// (parse_gdsc_nx + _find_first_identifier + _xor_b6_decode), verified
// on the 128 KiB project-binary sample (15/15 valid). Full analysis:
// rsrc-gdsc-analysis.md §2.
//
// godot-nx GDSC rules:
//   Magic "GDSC" (4 bytes, same as stock).
//   Version is stored as u16 (=100, Godot 4.3 tokenizer version) +
//   u16 (=1, meaning unknown), NOT as a u32 (which reads 65636 and
//   stock would reject as > 100). Validate the two u16s separately.
//   field8 (u32@8) and field12 (u32@12) are RECORDED, never validated:
//   field8 is (X<<8)|0x93 in 13/15 files, field12 is a multiple of 256
//   in 14/15 -- their meaning is unknown and 2 files break each pattern.
//   Identifiers are UTF-32LE with every byte XOR 0xB6 (like stock).
//   The first identifier is found by a 4-mode search (strict/loose x
//   length-prefixed/raw-run), best-effort: a file whose identifier
//   cannot be read is STILL valid (only the header validates).
//   There is NO total-length field and NO Zstd magic in the first 64
//   bytes: the file extent is the next file of any known kind
//   (GDSC / [remap] / ECFG / SRSRC / GST2 / GSTL -- computed by the
//   carve loop), and the content end is the last nonzero byte + 1.
// ---------------------------------------------------------------------------

struct GdscNxInfo {
    uint32_t version = 0;       // u16@4, must be 100
    uint32_t flags = 0;         // u16@6, must be 1
    uint32_t field8 = 0, field12 = 0;  // recorded, NOT validated
    std::string first_identifier;      // "" when not found
    bool has_identifier = false;
    bool identifier_clean = false;     // all chars strictly clean
    uint32_t first_identifier_rel = 0;
    uint32_t first_identifier_len = 0;
};

// Decode one XOR-0xB6 UTF-32LE identifier of `len` characters at probe
// position `pos`. strict=true requires every character to be a clean
// printable-ASCII codepoint (high bytes 0 after XOR); strict=false also
// accepts characters whose low byte is printable (high bytes overwritten
// by binary data) and marks the result not clean. Returns false when
// the identifier cannot be decoded at all. (gdsc_nx.py::_xor_b6_decode)
inline bool gdsc_xor_b6_decode(const uint8_t* d, size_t n, size_t pos, uint32_t len, bool strict,
                               std::string* out, bool* clean, uint32_t* n_clean) {
    if (len < 1 || len > 64) return false;
    if (pos + (size_t)len * 4 > n) return false;
    out->clear();
    *clean = true;
    *n_clean = 0;
    for (uint32_t k = 0; k < len; k++) {
        const uint8_t* raw = d + pos + (size_t)k * 4;
        uint8_t dec0 = raw[0] ^ 0xb6, dec1 = raw[1] ^ 0xb6,
                dec2 = raw[2] ^ 0xb6, dec3 = raw[3] ^ 0xb6;
        uint32_t cp = (uint32_t)dec0 | ((uint32_t)dec1 << 8) |
                      ((uint32_t)dec2 << 16) | ((uint32_t)dec3 << 24);
        if (cp >= 0x20 && cp <= 0x7e && dec1 == 0 && dec2 == 0 && dec3 == 0) {
            out->push_back((char)dec0);
            (*n_clean)++;
        } else if (!strict && dec0 >= 0x20 && dec0 <= 0x7e) {
            out->push_back((char)dec0);
            *clean = false;
        } else {
            return false;
        }
    }
    return true;
}

// Find the first identifier after the GDSC header in the probe buffer
// (probe positions, 0 == file start; the scan window is the first 256
// bytes). Ports gdsc_nx.py::_find_first_identifier exactly, including
// its loop bounds (Mode 1 strict: rel 12..end-5; Mode 1 loose: rel
// 12..min(end-5, 39); Mode 2: rel 12..end-13). Returns false when
// nothing is found. (gdsc_nx.py::_find_first_identifier)
inline bool gdsc_find_first_identifier(const uint8_t* d, size_t n,
                                       uint32_t* rel, uint32_t* len, std::string* name, bool* clean) {
    size_t end = std::min<size_t>(n, 256);
    if (end < 16) return false;
    // Mode 1 strict: [u32 len][identifier, all clean].
    for (size_t p = 12; p + 4 < end; p++) {
        uint32_t ln = rd32le(d + p);
        if (ln >= 1 && ln <= 64) {
            std::string s; bool cl = true; uint32_t nc = 0;
            if (gdsc_xor_b6_decode(d, n, p + 4, ln, true, &s, &cl, &nc)) {
                *rel = (uint32_t)p; *len = ln; *name = s; *clean = cl;
                return true;
            }
        }
    }
    // Mode 1 loose: same, but only near the header (rel 12..39) and at
    // least 2/3 of the characters clean.
    for (size_t p = 12; p < std::min(end - 4, (size_t)40); p++) {
        uint32_t ln = rd32le(d + p);
        if (ln >= 1 && ln <= 64) {
            std::string s; bool cl = true; uint32_t nc = 0;
            if (gdsc_xor_b6_decode(d, n, p + 4, ln, false, &s, &cl, &nc)) {
                if (nc * 3 >= ln * 2) {
                    *rel = (uint32_t)p; *len = ln; *name = s; *clean = cl;
                    return true;
                }
            }
        }
    }
    // Mode 2 (raw run, no length prefix): strict first, then loose.
    // Note: like Python, the strict run requires dec[1]==0 and
    // dec[2]==0 plus cp in 0x20..0x7E (which forces dec[3]==0).
    for (int strict_i = 0; strict_i < 2; strict_i++) {
        bool strict = (strict_i == 0);
        for (size_t p = 12; p + 12 < end; p++) {
            std::string chars;
            bool cl = true;
            uint32_t nc = 0;
            size_t q = p;
            while (q + 4 <= end && chars.size() < 64) {
                uint8_t dec0 = d[q] ^ 0xb6, dec1 = d[q + 1] ^ 0xb6,
                        dec2 = d[q + 2] ^ 0xb6, dec3 = d[q + 3] ^ 0xb6;
                uint32_t cp = (uint32_t)dec0 | ((uint32_t)dec1 << 8) |
                              ((uint32_t)dec2 << 16) | ((uint32_t)dec3 << 24);
                if (cp >= 0x20 && cp <= 0x7e && dec1 == 0 && dec2 == 0) {
                    chars.push_back((char)dec0);
                    nc++;
                    q += 4;
                } else if (!strict && dec0 >= 0x20 && dec0 <= 0x7e) {
                    chars.push_back((char)dec0);
                    cl = false;
                    q += 4;
                } else {
                    break;
                }
            }
            if (chars.size() >= 3) {
                if (strict || nc * 3 >= (uint32_t)chars.size() * 2) {
                    *rel = (uint32_t)p; *len = (uint32_t)chars.size(); *name = chars; *clean = cl;
                    return true;
                }
            }
        }
    }
    return false;
}

// Parse a GDSC godot-nx header at level offset `off`, fetching bytes
// through `read` (same reader convention as gst2_nx_parse_at).
// Returns 0 on success (info filled), -1 on failure (reason set).
// A missing first identifier does NOT fail the parse (best-effort).
template <typename Reader>
int gdsc_nx_parse_at(uint64_t off, Reader&& read, uint64_t level_size, GdscNxInfo* info, const char** reason) {
    // Probe: 512 bytes (the header needs 16; the identifier scan needs 256).
    uint8_t probe[512];
    size_t probe_len = 0;
    if (off < level_size) {
        size_t want = (size_t)std::min<uint64_t>(512, level_size - off);
        if (read(off, probe, want)) probe_len = want;
    }
    if (probe_len < 16) { *reason = "header tidak bisa dibaca"; return -1; }
    if (std::memcmp(probe, "GDSC", 4) != 0) { *reason = "bukan GDSC"; return -1; }
    uint32_t version = rd16le(probe + 4);
    uint32_t flags = rd16le(probe + 6);
    if (version != 100 || flags != 1) { *reason = "versi/flags tidak valid"; return -1; }
    info->version = version;
    info->flags = flags;
    info->field8 = rd32le(probe + 8);
    info->field12 = rd32le(probe + 12);
    uint32_t rel = 0, ilen = 0;
    std::string name;
    bool clean = false;
    if (gdsc_find_first_identifier(probe, probe_len, &rel, &ilen, &name, &clean)) {
        info->has_identifier = true;
        info->first_identifier = name;
        info->identifier_clean = clean;
        info->first_identifier_rel = rel;
        info->first_identifier_len = ilen;
    } else {
        info->has_identifier = false;
        info->first_identifier.clear();
        info->identifier_clean = false;
        info->first_identifier_rel = 0;
        info->first_identifier_len = 0;
    }
    return 0;
}

// Buffer-based convenience wrapper (standalone test).
inline int gdsc_nx_parse(const uint8_t* p, size_t avail, GdscNxInfo* info, const char** reason) {
    auto reader = [&](uint64_t o, uint8_t* buf, size_t n) -> bool {
        if (o + n > avail) return false;
        std::memcpy(buf, p + o, n);
        return true;
    };
    return gdsc_nx_parse_at(0, reader, avail, info, reason);
}

// ---------------------------------------------------------------------------
// LEGACY -- stock Godot 4.3 GST2 parser (v20). DEAD CODE, do not use.
//
// This is the parser v20 used. It is WRONG for godot-nx (it validated
// 0/48,165 GST2 files) and the active carve path (v22 block) uses the
// nx parser above. It is kept ONLY so the dead v20 carve block in
// nximport.cpp (guarded by kDiagGen < 21, never taken since v21) still
// compiles -- a regular `if` body must type-check even when its
// condition is a constant false. The optimizer eliminates it from the
// .so (verified by the string checks: the stock-only reason strings
// "dimensi tidak valid" / "mipmap_limit tidak valid" must be absent
// from the .so). Fully deleting it would require deleting the v20
// block; the dead-code history convention keeps the block, so the
// parser stays as legacy. See gst2-godotnx-analysis.md §6 for why
// the stock layout fails on godot-nx.
// ---------------------------------------------------------------------------

struct Gst2Info {
    uint64_t total_len = 0;
    uint32_t version = 0, width = 0, height = 0, df = 0, mipmap_limit = 0;
    uint32_t data_format = 0;  // 0=IMAGE 1=PNG 2=WEBP 3=BASIS_UNIVERSAL
    uint32_t img_w = 0, img_h = 0, mipmaps = 0, image_format = 0;
    uint64_t payload_bytes = 0;
};

inline const char* gst2_data_format_name(uint32_t df) {
    switch (df) {
        case 0: return "IMAGE";
        case 1: return "PNG";
        case 2: return "WEBP";
        case 3: return "BASIS_UNIVERSAL";
        default: return "UNKNOWN";
    }
}

// Total image data bytes over all mipmap levels, mirroring
// Image::get_image_data_size(). Returns -1 for an unknown format.
// (Only used by the legacy stock parser below.)
inline int64_t image_data_size(uint32_t w, uint32_t h, uint32_t fmt, uint32_t mipmaps) {
    const ImageFormatInfo* info = image_format_info(fmt);
    if (!info) return -1;
    uint32_t levels = mipmaps ? (mipmaps + 1) : 1;
    uint64_t total = 0;
    uint32_t cw = w, ch = h;
    for (uint32_t l = 0; l < levels; l++) {
        if (info->bpp >= 0) {
            total += (uint64_t)cw * ch * (uint64_t)info->bpp;
        } else {
            uint32_t bw = (cw + (uint32_t)info->block_w - 1) / (uint32_t)info->block_w;
            uint32_t bh = (ch + (uint32_t)info->block_h - 1) / (uint32_t)info->block_h;
            if (bw < 1) bw = 1;
            if (bh < 1) bh = 1;
            total += (uint64_t)bw * bh * (uint64_t)info->block_bytes;
        }
        cw = cw / 2; if (cw < 1) cw = 1;
        ch = ch / 2; if (ch < 1) ch = 1;
    }
    if (total > (uint64_t)0x7fffffff) return -1;
    return (int64_t)total;
}

// Parse a stock-layout GST2 file at level offset `off`, fetching bytes
// through `read`. Returns 0 on success, -1 on failure (reason set).
// LEGACY -- only the dead v20 block calls this.
template <typename Reader>
int gst2_parse_at(uint64_t off, Reader&& read, Gst2Info* info, const char** reason) {
    uint8_t hdr[52];
    if (!read(off, hdr, 52)) { *reason = "header tidak bisa dibaca"; return -1; }
    if (std::memcmp(hdr, "GST2", 4) != 0) { *reason = "bukan GST2"; return -1; }
    uint32_t version = rd32le(hdr + 4);
    uint32_t width = rd32le(hdr + 8);
    uint32_t height = rd32le(hdr + 12);
    uint32_t df = rd32le(hdr + 16);
    uint32_t mipmap_limit = rd32le(hdr + 20);
    if (version == 0 || version > 1) { *reason = "version tidak valid"; return -1; }
    if (width < 1 || width > 16384 || height < 1 || height > 16384) { *reason = "dimensi tidak valid"; return -1; }
    if (mipmap_limit > 16) { *reason = "mipmap_limit tidak valid"; return -1; }
    uint32_t data_format = rd32le(hdr + 36);
    uint32_t w = rd16le(hdr + 40);
    uint32_t h = rd16le(hdr + 42);
    uint32_t mipmaps = rd32le(hdr + 44);
    uint32_t fmt = rd32le(hdr + 48);
    if (data_format > 3) { *reason = "data_format tidak valid"; return -1; }
    if (w < 1 || w > 16384 || h < 1 || h > 16384) { *reason = "dimensi payload tidak valid"; return -1; }
    if (mipmaps > 16) { *reason = "mipmaps tidak valid"; return -1; }
    if (fmt > 36) { *reason = "image format tidak dikenal"; return -1; }
    uint64_t total = 36 + 16;
    uint64_t payload_bytes = 0;
    if (data_format == 1 || data_format == 2) {  // PNG / WEBP
        uint64_t pos = off + 52;
        for (uint32_t i = 0; i < mipmaps + 1; i++) {
            uint8_t szbuf[4];
            if (!read(pos, szbuf, 4)) { *reason = "size field tidak bisa dibaca"; return -1; }
            uint32_t sz = rd32le(szbuf);
            payload_bytes += sz;
            total += 4 + sz;
            if (total > (64ULL << 20)) { *reason = "panjang total melebihi 64 MiB"; return -1; }
            pos += 4 + sz;
        }
    } else if (data_format == 3) {  // BASIS_UNIVERSAL
        uint8_t szbuf[4];
        if (!read(off + 52, szbuf, 4)) { *reason = "size field tidak bisa dibaca"; return -1; }
        uint32_t sz = rd32le(szbuf);
        payload_bytes = sz;
        total += 4 + sz;
    } else {  // IMAGE: raw data, size computed from format+dims
        int64_t sz = image_data_size(w, h, fmt, mipmaps);
        if (sz < 0) { *reason = "ukuran image tidak bisa dihitung"; return -1; }
        payload_bytes = (uint64_t)sz;
        total += (uint64_t)sz;
    }
    if (total < 52) { *reason = "panjang total terlalu kecil"; return -1; }
    if (total > (64ULL << 20)) { *reason = "panjang total melebihi 64 MiB"; return -1; }
    info->total_len = total;
    info->version = version; info->width = width; info->height = height;
    info->df = df; info->mipmap_limit = mipmap_limit;
    info->data_format = data_format; info->img_w = w; info->img_h = h;
    info->mipmaps = mipmaps; info->image_format = fmt;
    info->payload_bytes = payload_bytes;
    return 0;
}

// Buffer-based convenience wrapper. LEGACY -- only the v20 test used it.
inline int gst2_parse(const uint8_t* p, size_t avail, Gst2Info* info, const char** reason) {
    auto reader = [&](uint64_t o, uint8_t* buf, size_t n) -> bool {
        if (o + n > avail) return false;
        std::memcpy(buf, p + o, n);
        return true;
    };
    return gst2_parse_at(0, reader, info, reason);
}

// ---------------------------------------------------------------------------
// .import blob parse.
// ---------------------------------------------------------------------------

struct ImportInfo {
    std::string path;        // raw path bytes (may contain binary bytes)
    std::string path_clean;  // printable ASCII (0x20-0x7E) only
    bool has_binary = false;
    bool has_path = false;
    size_t file_len = 0;     // length of the .import file itself, from "[remap]"
    size_t path_line_end = 0;  // offset just past the path= line (v24: the skip cap -- the risky binary bytes live in the path value itself, already passed)
};

// Escape non-printable bytes as \xNN so the raw path stays readable and
// reversible in a text map file.
inline std::string escape_path(const std::string& s) {
    static const char* hexd = "0123456789abcdef";
    std::string out;
    for (unsigned char c : s) {
        if (c >= 0x20 && c <= 0x7e) {
            out.push_back((char)c);
        } else {
            out += "\\x";
            out.push_back(hexd[c >> 4]);
            out.push_back(hexd[c & 15]);
        }
    }
    return out;
}

// Parse one .import file starting at p (points at "[remap]"), avail bytes
// available. A .import is a small text file: "[remap]", blank line(s),
// then key=value lines. The file ends at the end of its last content
// line (blank / comment / key=value); binary padding and the next file's
// magic end it.
//
// CORRECTION vs the Python prototype (carver.py): carver.py took the blob
// as "until the next '\n[' or 4096 bytes" and the LAST path= in it. In
// this level there is almost never a "\n[" between files (files are
// separated by zero padding + 2 bytes, not newlines), so carver.py's blob
// was always the full 4089 bytes -- spanning MANY subsequent files --
// and it reported a LATER file's path (e.g. for the .import at offset
// 684 it reported offset 796's path). That also made adjacent pairs
// look like "duplicates" (the REPORT's "2x duplicate" claim is wrong:
// 695 [remap] in the project-binary sample have 694 UNIQUE first-paths,
// 0 duplicates). This parser takes the FIRST path= (the file's own
// path) and stops the file at its last content line, so the MD5 below
// identifies the .import file itself, not a 4 KiB window.
//
// The path value is extracted quote-aware: the closing '"' is searched
// across lines, so binary bytes inside the value (including a possible
// '\n') do not break it.
inline bool parse_import_file(const uint8_t* p, size_t avail, ImportInfo* info) {
    info->path.clear(); info->path_clean.clear();
    info->has_binary = false; info->has_path = false; info->file_len = 0; info->path_line_end = 0;
    if (avail < 7 || std::memcmp(p, "[remap]", 7) != 0) return false;
    size_t pos = 7;  // after "[remap]"
    size_t file_end = 7;
    while (pos < avail) {
        // end of the current line (index of '\n', or avail)
        size_t eol = pos;
        while (eol < avail && p[eol] != '\n') eol++;
        // trim leading/trailing whitespace (space/tab/\r)
        size_t s = pos, e = eol;
        while (s < e && (p[s] == ' ' || p[s] == '\t' || p[s] == '\r')) s++;
        while (e > s && (p[e - 1] == ' ' || p[e - 1] == '\t' || p[e - 1] == '\r')) e--;
        size_t next = (eol < avail) ? eol + 1 : eol;
        if (e == s || p[s] == ';' || p[s] == '#') {
            file_end = next;  // blank / comment line: part of the file
            pos = next;
            continue;
        }
        // find '=' in the trimmed line
        size_t eq = s;
        while (eq < e && p[eq] != '=') eq++;
        if (eq >= e) break;  // not a key=value line: file ends here
        // key must be a valid identifier
        size_t ks = s, ke = eq;
        while (ke > ks && (p[ke - 1] == ' ' || p[ke - 1] == '\t')) ke--;
        bool key_ok = (ke > ks);
        for (size_t i = ks; i < ke && key_ok; i++) {
            uint8_t c = p[i];
            if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                  (c >= '0' && c <= '9') || c == '_'))
                key_ok = false;
        }
        if (!key_ok) break;  // not a valid line: file ends here
        std::string key((const char*)p + ks, ke - ks);
        if (key == "path" && !info->has_path) {
            size_t vs = eq + 1;
            while (vs < e && (p[vs] == ' ' || p[vs] == '\t')) vs++;
            if (vs < e && p[vs] == '"') {
                vs++;
                // closing quote, searched across lines (value may
                // contain binary bytes, including '\n')
                size_t q = vs;
                while (q < avail && p[q] != '"') q++;
                if (q < avail) {
                    info->path.assign((const char*)p + vs, q - vs);
                    info->has_path = true;
                    for (unsigned char c : info->path) {
                        if (c >= 0x20 && c <= 0x7e) info->path_clean.push_back((char)c);
                    }
                    info->has_binary = (info->path_clean.size() != info->path.size());
                    // the line ends at the '\n' after the closing quote
                    size_t le = q;
                    while (le < avail && p[le] != '\n') le++;
                    file_end = (le < avail) ? le + 1 : le;
                    info->path_line_end = file_end;  // v24: end of the path= line
                    pos = file_end;
                    continue;
                }
                // no closing quote in the buffer: value = rest of line
                info->path.assign((const char*)p + vs, e - vs);
            } else {
                info->path.assign((const char*)p + vs, e - vs);
            }
            info->has_path = true;
            for (unsigned char c : info->path) {
                if (c >= 0x20 && c <= 0x7e) info->path_clean.push_back((char)c);
            }
            info->has_binary = (info->path_clean.size() != info->path.size());
            info->path_line_end = next;  // v24: end of the path= line (no closing quote: rest of the line)
        }
        file_end = next;
        pos = next;
    }
    info->file_len = file_end;
    return info->has_path;
}

// ---------------------------------------------------------------------------
// Minimal streaming ustar writer (no seeking; entries appended in order).
// ---------------------------------------------------------------------------

inline bool tar_write_entry(FILE* f, const char* name, const uint8_t* data, uint64_t size,
                            std::string* err) {
    if (std::strlen(name) > 100) { *err = "nama tar terlalu panjang"; return false; }
    if (size >= (1ULL << 33)) { *err = "file tar terlalu besar"; return false; }
    uint8_t hdr[512];
    std::memset(hdr, 0, sizeof hdr);
    std::memcpy(hdr, name, std::strlen(name));
    std::memcpy(hdr + 100, "0000644\0", 8);
    std::memcpy(hdr + 108, "0000000\0", 8);
    std::memcpy(hdr + 116, "0000000\0", 8);
    // size: 11 octal digits + NUL
    {
        char tmp[16];
        std::snprintf(tmp, sizeof tmp, "%011llo", (unsigned long long)size);
        std::memcpy(hdr + 124, tmp, 11);
    }
    std::memcpy(hdr + 136, "00000000000\0", 12);  // mtime 0
    std::memset(hdr + 148, ' ', 8);               // chksum placeholder
    hdr[156] = '0';                               // regular file
    std::memcpy(hdr + 257, "ustar\0", 6);
    std::memcpy(hdr + 263, "00", 2);
    // checksum over the header with the chksum field as spaces
    uint32_t sum = 0;
    for (int i = 0; i < 512; i++) sum += hdr[i];
    {
        char tmp[16];
        std::snprintf(tmp, sizeof tmp, "%06o", sum);
        std::memcpy(hdr + 148, tmp, 6);
        hdr[154] = '\0';
        hdr[155] = ' ';
    }
    if (std::fwrite(hdr, 1, 512, f) != 512) { *err = "gagal tulis header tar"; return false; }
    uint64_t left = size;
    const uint8_t* p = data;
    while (left > 0) {
        size_t chunk = left > (1u << 20) ? (1u << 20) : (size_t)left;
        if (std::fwrite(p, 1, chunk, f) != chunk) { *err = "gagal tulis data tar"; return false; }
        p += chunk;
        left -= chunk;
    }
    uint64_t pad = (512 - (size % 512)) % 512;
    static const uint8_t zeros[512] = {0};
    if (pad > 0 && std::fwrite(zeros, 1, (size_t)pad, f) != pad) { *err = "gagal tulis padding tar"; return false; }
    return true;
}

inline bool tar_finish(FILE* f, std::string* err) {
    static const uint8_t zeros[1024] = {0};
    if (std::fwrite(zeros, 1, 1024, f) != 1024) { *err = "gagal tulis akhir tar"; return false; }
    return true;
}

}  // namespace carve
