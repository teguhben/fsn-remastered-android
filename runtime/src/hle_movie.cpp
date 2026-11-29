// nn::movie at the API level. The library is the game's subsdk0, which is not recompiled: its imports land here.
// P5R's CRI Mana Switch backend (CriVpdSwitch, main+1276000..127a000) drives its VP9 decoder like Android's
// MediaCodec in asynchronous mode, from three threads:
//   - setup: Decoder(type, format, mode, priority), CreateVp9DecoderConfigurationData(w, h, fps * 1000, md) (true
//     on success), Configure(md) (0), RegisterClientEvents(events), Start();
//   - an event thread waits on DecoderEvents {input available, output available, format changed, error} (four
//     nn::os::EventType*), then takes indices with AcquireInputBufferIndex(&index, &more) and
//     AcquireOutputBufferIndex(&index, &pts, &flags, &more) (flag 4: end of stream) until they fail;
//   - a feeder fills GetInputBuffer(index) and calls SendInputBufferForDecode(index, offset, size, pts, flags); a
//     consumer passes its own frame memory to GetOutputBuffer(index, buffer), which the decoder fills, reads the
//     NV12 layout with GetOutputBufferFormat (format 4) and gives the index back with ReleaseOutputBufferIndex.
// Objects: Decoder (0x10, the game's operator new) holds our vtable and an id; Buffer (0x40) +0 offset, +4 size,
// +0x18 capacity, +0x28 base; MediaData (8 bytes) points at a host-side map of values.
//
// Decoding: on Android the device's own VP9 decoder (AMediaCodec, ByteBuffer mode, polled from the calls above: the
// feeder's sends, the event thread's acquires and the consumer's releases, and every 2 ms by a guest thread of ours
// that signals the output event), its pictures converted to tight NV12.
// Elsewhere, or when the device has no VP9 decoder, each input frame comes out as a black frame (NV12 Y 16, UV 128)
// of the same timestamp, so a video plays black for its length and the game goes on.
#include <algorithm>
#include <array>
#include <atomic>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#if defined(__aarch64__)
#include <arm_neon.h>
#endif

#if defined(__ANDROID__)
#include <media/NdkMediaCodec.h>
#include <media/NdkMediaExtractor.h>
#include <media/NdkMediaDataSource.h>
#include <media/NdkMediaFormat.h>
#endif

#include <nx/runtime.h>

#include "game_image.h"
#include "platform.h"

namespace nx {

// v3.23: file-serving fallback accessors for ext_read_romfs (defined
// elsewhere, nx scope): pack fallback in games/fsn/game.cpp (v1.99),
// trio fallback wrapper in runtime/src/hle_fs.cpp (v3.23). Declared here
// in nx scope — NOT inside the anonymous namespace below — so they link
// to the nx-scope definitions.
bool pack_bytes_for_open(const std::string& rel, std::vector<char>& out);
bool trio_bytes_for_open(const std::string& rel, std::vector<uint8_t>& out,
                         std::string& hit_key, std::string& hit_trio);

namespace {

// ---- MediaData ---------------------------------------------------------------------------------------------------

struct MediaValue {
    int32_t i = 0;
    int64_t i64 = 0;                  // v3.21: int64 keys (durationUs, sample-time, ...)
    int32_t rect[4] = {};
    std::string s;
    std::vector<uint8_t> data;        // v3.21: binary blobs (csd-0 / csd-1)
    bool is_rect = false;
};
using MediaMap = std::map<std::string, MediaValue>;

MediaMap* media(uint64_t md) { return md ? reinterpret_cast<MediaMap*>(ld<uint64_t>(md)) : nullptr; }

void md_set(uint64_t md, const char* key, int32_t v) {
    if (MediaMap* m = media(md)) {
        (*m)[key].i = v;
        (*m)[key].i64 = v;
    }
}

// v3.21: set an int64 value (also mirrors into the int32 slot, truncated).
void md_set64(uint64_t md, const char* key, int64_t v) {
    if (MediaMap* m = media(md)) {
        (*m)[key].i64 = v;
        (*m)[key].i = static_cast<int32_t>(v);
    }
}

// v3.21: set a string value.
void md_set_str(uint64_t md, const char* key, const std::string& v) {
    if (MediaMap* m = media(md)) (*m)[key].s = v;
}

// v3.21: set a binary blob value.
void md_set_data(uint64_t md, const char* key, const uint8_t* p, size_t n) {
    if (MediaMap* m = media(md)) (*m)[key].data.assign(p, p + n);
}

void md_set_rect(uint64_t md, const char* key, int32_t l, int32_t t, int32_t r, int32_t b) {
    if (MediaMap* m = media(md)) {
        MediaValue& v = (*m)[key];
        v.is_rect = true, v.rect[0] = l, v.rect[1] = t, v.rect[2] = r, v.rect[3] = b;
    }
}

bool md_get(uint64_t md, const char* key, int32_t& out) {
    MediaMap* m = media(md);
    auto it = m ? m->find(key) : MediaMap::iterator{};
    if (!m || it == m->end() || it->second.is_rect) return false;
    out = it->second.i;
    return true;
}

void MediaDataCtor(CPU& c) { st<uint64_t>(c.x[0], reinterpret_cast<uint64_t>(new MediaMap)); }
void MediaDataDtor(CPU& c) {
    delete media(c.x[0]);
    st<uint64_t>(c.x[0], 0);
}
void MediaDataClear(CPU& c) {
    if (MediaMap* m = media(c.x[0])) m->clear();
}
// bool FindInt32(const char* key, int32_t* out) const
void MediaDataFindInt32(CPU& c) {
    int32_t v = 0;
    bool found = md_get(c.x[0], reinterpret_cast<const char*>(c.x[1]), v);
    if (found && c.x[2]) st<int32_t>(c.x[2], v);
    c.x[0] = found;
}
// bool FindRect(const char* key, int32_t* left, int32_t* top, int32_t* right, int32_t* bottom) const
void MediaDataFindRect(CPU& c) {
    MediaMap* m = media(c.x[0]);
    auto it = m ? m->find(reinterpret_cast<const char*>(c.x[1])) : MediaMap::iterator{};
    bool found = m && it != m->end() && it->second.is_rect;
    for (int k = 0; k < 4 && found; k++)
        if (c.x[2 + k]) st<int32_t>(c.x[2 + k], it->second.rect[k]);
    c.x[0] = found;
}

// v3.21: bool FindInt64(const char* key, int64_t* out) const
void MediaDataFindInt64(CPU& c) {
    MediaMap* m = media(c.x[0]);
    auto it = m ? m->find(reinterpret_cast<const char*>(c.x[1])) : MediaMap::iterator{};
    bool found = m && it != m->end() && !it->second.is_rect;
    if (found && c.x[2]) st<int64_t>(c.x[2], it->second.i64);
    c.x[0] = found;
}
// v3.21: bool FindString(const char* key, const char** out) const
// Returns a pointer to the MediaValue's own std::string storage (c_str()); the
// string stays alive as long as the MediaMap entry is not modified/erased.
void MediaDataFindString(CPU& c) {
    MediaMap* m = media(c.x[0]);
    auto it = m ? m->find(reinterpret_cast<const char*>(c.x[1])) : MediaMap::iterator{};
    bool found = m && it != m->end() && !it->second.s.empty();
    if (found && c.x[2]) st<uint64_t>(c.x[2], reinterpret_cast<uint64_t>(it->second.s.c_str()));
    c.x[0] = found;
}
// v3.21: bool FindData(const char* key, const void** out, size_t* size) const
void MediaDataFindData(CPU& c) {
    MediaMap* m = media(c.x[0]);
    auto it = m ? m->find(reinterpret_cast<const char*>(c.x[1])) : MediaMap::iterator{};
    bool found = m && it != m->end() && !it->second.data.empty();
    if (found) {
        if (c.x[2]) st<uint64_t>(c.x[2], reinterpret_cast<uint64_t>(it->second.data.data()));
        if (c.x[3]) st<uint64_t>(c.x[3], it->second.data.size());
    }
    c.x[0] = found;
}
// v3.21: void SetInt32(const char* key, int32_t value)
void MediaDataSetInt32(CPU& c) {
    md_set(c.x[0], reinterpret_cast<const char*>(c.x[1]), static_cast<int32_t>(c.x[2]));
}
// v3.21: void SetInt64(const char* key, int64_t value)
void MediaDataSetInt64(CPU& c) {
    md_set64(c.x[0], reinterpret_cast<const char*>(c.x[1]), static_cast<int64_t>(c.x[2]));
}
// v3.21: void SetString(const char* key, const char* value)
void MediaDataSetString(CPU& c) {
    const char* v = reinterpret_cast<const char*>(c.x[2]);
    md_set_str(c.x[0], reinterpret_cast<const char*>(c.x[1]), v ? v : "");
}
// v3.21: void SetData(const char* key, const void* data, size_t size)
void MediaDataSetData(CPU& c) {
    md_set_data(c.x[0], reinterpret_cast<const char*>(c.x[1]), reinterpret_cast<const uint8_t*>(c.x[2]),
                static_cast<size_t>(c.x[3]));
}

// ---- Buffer ------------------------------------------------------------------------------------------------------

constexpr uint64_t kBufOffset = 0x0, kBufSize = 0x4, kBufInt64 = 0x8, kBufInt32 = 0x10, kBufUint32 = 0x14,
                   kBufCapacity = 0x18, kBufBase = 0x28;

// v3.38: ownership tracked in a HOST-side set keyed by the Buffer's guest address.
// v3.37 stored the flag at [Buffer+0x20] inside the guest struct — that offset is
// NOT free (the game uses it), so a stray non-zero byte there made BufferDtor
// free() a pointer that was never calloc'd -> heap corruption -> SIGABRT in
// MoviePlayer::OnPrepare (v3.37 crash log nx_0_r1v2.log, sig=6). The set can
// never be corrupted by the game because the game cannot see host memory.
// Mutex: Buffer methods can run on the pump/audio threads as well as main.
static std::unordered_set<uint64_t> g_bufOwned;
static std::mutex g_bufOwnedMutex;
static void BufFreeOwned(uint64_t buf) {  // free the owned block, if any, and unmark
    std::lock_guard<std::mutex> lk(g_bufOwnedMutex);
    if (g_bufOwned.erase(buf))
        std::free(reinterpret_cast<void*>(ld<uint64_t>(buf + kBufBase)));
}
static void BufMarkOwned(uint64_t buf) {
    std::lock_guard<std::mutex> lk(g_bufOwnedMutex);
    g_bufOwned.insert(buf);
}
static void BufClearOwned(uint64_t buf) {  // copy does NOT own: unmark the dest
    std::lock_guard<std::mutex> lk(g_bufOwnedMutex);
    g_bufOwned.erase(buf);
}

void BufferCtor(CPU& c) {
    BufFreeOwned(c.x[0]);  // re-construction safety: free a previous owned block
    std::memset(reinterpret_cast<void*>(c.x[0]), 0, 0x40);
}
void BufferDtor(CPU& c) {
    BufFreeOwned(c.x[0]);
    std::memset(reinterpret_cast<void*>(c.x[0]), 0, 0x40);
}
void BufferSetDataAndCapacity(CPU& c) {  // (void* data, size_t capacity)
    BufFreeOwned(c.x[0]);
    st<uint64_t>(c.x[0] + kBufBase, c.x[1]);
    st<uint64_t>(c.x[0] + kBufCapacity, c.x[2]);
    st<int32_t>(c.x[0] + kBufOffset, 0);
    st<int32_t>(c.x[0] + kBufSize, 0);
}
void BufferSetRange(CPU& c) {  // (int offset, int size)
    st<int32_t>(c.x[0] + kBufOffset, int32_t(c.x[1]));
    st<int32_t>(c.x[0] + kBufSize, int32_t(c.x[2]));
}
void BufferBase(CPU& c) { c.x[0] = ld<uint64_t>(c.x[0] + kBufBase); }
void BufferCapacity(CPU& c) { c.x[0] = ld<uint64_t>(c.x[0] + kBufCapacity); }
// v3.24: the 12 missing movie::Buffer methods (6,717 "missing import called" in the v3.23 log;
// the input handlers gate on Size()<=0 -> EOS, so every frame was sent as 0 bytes).
// Size()/Offset() CERTAIN (Capstone-verified call sites); ctors/assign HIGH; Get/Set*Data and
// SetNvnDev/SetNvnSync BEST INFERENCE (flagged as uncertainty — no getter observed in the log).
void BufferSize(CPU& c) { c.x[0] = ld<int32_t>(c.x[0] + kBufSize); }
void BufferOffset(CPU& c) { c.x[0] = ld<int32_t>(c.x[0] + kBufOffset); }
// v3.34: Data() was the one Buffer accessor never registered (Size/Offset were v3.24).
// Returns the payload pointer (base+offset), mirroring BufferBase + offset.
void BufferData(CPU& c) { c.x[0] = ld<uint64_t>(c.x[0] + kBufBase) + uint64_t(ld<int32_t>(c.x[0] + kBufOffset)); }
void BufferCtorSize(CPU& c) {  // (size_t size): allocate owned memory, capacity=size
    BufFreeOwned(c.x[0]);  // free a previous owned block, if re-constructed
    std::memset(reinterpret_cast<void*>(c.x[0]), 0, 0x40);
    void* mem = c.x[1] ? std::calloc(1, c.x[1]) : nullptr;
    st<uint64_t>(c.x[0] + kBufBase, reinterpret_cast<uint64_t>(mem));
    st<uint64_t>(c.x[0] + kBufCapacity, c.x[1]);
    if (mem) BufMarkOwned(c.x[0]);
}
void BufferCtorPtr(CPU& c) {  // (void* data, size_t capacity): same as SetDataAndCapacity
    BufFreeOwned(c.x[0]);
    st<uint64_t>(c.x[0] + kBufBase, c.x[1]);
    st<uint64_t>(c.x[0] + kBufCapacity, c.x[2]);
    st<int32_t>(c.x[0] + kBufOffset, 0);
    st<int32_t>(c.x[0] + kBufSize, 0);
}
void BufferCopyCtor(CPU& c) {  // (const Buffer& src): memcpy the 0x40 bytes; copy does NOT own
    std::memcpy(reinterpret_cast<void*>(c.x[0]), reinterpret_cast<const void*>(c.x[1]), 0x40);
    BufClearOwned(c.x[0]);
}
void BufferAssign(CPU& c) {  // (const Buffer& src) -> this
    if (c.x[0] != c.x[1]) {
        BufFreeOwned(c.x[0]);
        std::memcpy(reinterpret_cast<void*>(c.x[0]), reinterpret_cast<const void*>(c.x[1]), 0x40);
        BufClearOwned(c.x[0]);
    }
}
// v3.37: Get/Set*Data are struct METADATA fields (PTS int64, flags uint32, buffer
// index int32), NOT payload at base+offset — the old payload writes corrupted PCM
// (and no-op'd when base==0). Verified vs Argon's v3.36 diagnosis (Capstone).
void BufferGetInt64Data(CPU& c) { c.x[0] = ld<uint64_t>(c.x[0] + kBufInt64); }
void BufferSetInt64Data(CPU& c) { st<uint64_t>(c.x[0] + kBufInt64, c.x[1]); }
void BufferGetUint32Data(CPU& c) { c.x[0] = ld<uint32_t>(c.x[0] + kBufUint32); }
void BufferSetUint32Data(CPU& c) { st<uint32_t>(c.x[0] + kBufUint32, static_cast<uint32_t>(c.x[1])); }
void BufferGetInt32Data(CPU& c) { c.x[0] = static_cast<uint64_t>(static_cast<int64_t>(ld<int32_t>(c.x[0] + kBufInt32))); }
void BufferSetInt32Data(CPU& c) { st<int32_t>(c.x[0] + kBufInt32, static_cast<int32_t>(c.x[1])); }
void BufferSetNvnDev(CPU& c) {  // BEST INFERENCE: unused tail of the 0x40 object (+0x30)
    st<uint64_t>(c.x[0] + 0x30, c.x[1]);
}
void BufferSetNvnSync(CPU& c) {  // BEST INFERENCE: unused tail of the 0x40 object (+0x38)
    st<uint64_t>(c.x[0] + 0x38, c.x[1]);
}

// ---- Decoder -----------------------------------------------------------------------------------------------------

enum Event { kInputAvailable, kOutputAvailable, kFormatChanged, kError };
constexpr int kInputs = 4, kMaxOutputs = 32;
// Output slots offered to the game (GetOutputBufferSize). CriVpdSwitch keeps the pictures it took until it shows
// them, and feeds no more input while it holds nearly all: with 8, P5R's opening film (after New Game) played ~4 s
// and froze ~4 s over and over, 7 of the 8 held and no input sent. With 16 it plays through at 30 pictures a second.
// NX_MOVIE_OUTPUTS=<n> (2..32): another count.
int output_slots() {
    static const int n = [] {
        const char* e = std::getenv("NX_MOVIE_OUTPUTS");
        return e ? std::clamp(std::atoi(e), 2, kMaxOutputs) : 16;
    }();
    return n;
}
constexpr uint32_t kEndOfStream = 4;
constexpr uint32_t kTryAgain = 0x1001;  // any non-zero status: CriVpdSwitch waits for the next event

struct Decoder {
    uint32_t type = 0, format = 0, mode = 0;
    uint64_t events[4] = {};
    int32_t width = 0, height = 0, max_input = 0;
    // v3.21: codec identity from the track's MediaData (multi-codec; was hardcoded VP9).
    std::string mime;                    // e.g. "video/avc", "video/x-vnd.on2.vp9", "audio/mp4a-latm"
    std::vector<uint8_t> csd0, csd1;    // codec-specific data (SPS/PPS for AVC, AudioSpecificConfig for AAC)
    int32_t sample_rate = 0, channels = 0;  // audio decoders only
    bool is_audio() const { return mime.rfind("audio/", 0) == 0; }
    std::vector<uint8_t> inputs[kInputs];
    std::deque<int> free_inputs;
    // v3.34: input backpressure — indices the game sent but whose return to free_inputs is held
    // back until to_codec has room (below kInputs). Freed by pump(); see DecoderSendInputBufferForDecode.
    std::vector<int> pending_free_inputs;
    struct Output {
        int64_t pts = 0;
        uint32_t flags = 0;
        bool busy = false;
    } outputs[kMaxOutputs];
    std::deque<int> ready;                              // outputs to acquire
    std::deque<std::pair<int64_t, uint32_t>> pending;  // black frames made with every output slot busy
    std::vector<uint8_t> frames[kMaxOutputs];              // a slot's decoded picture (tight NV12); empty: black
    bool started = false, format_sent = false;
    uint64_t frames_in = 0, frames_out = 0, decoded = 0;
    // Per-window counts for the movie: line (pump thread, every 2 s while the decoder runs).
    struct Stats {
        uint64_t sent = 0, decoded = 0, acquired = 0, got = 0, released = 0, empty_acquires = 0;
        uint64_t convert_ns = 0, copy_ns = 0, send_wait_ns = 0, max_got_gap_ns = 0;
    } win;
    uint64_t last_got_ns = 0, win_from_ns = 0, last_sent_ns = 0;
    int64_t last_sent_pts = 0, last_got_pts = 0;
    bool starve_logged = false;  // NX_MOVIE_DUMP: threads logged for this pause in the input
#if defined(__ANDROID__)
    AMediaCodec* codec = nullptr;
    struct Input {
        std::vector<uint8_t> data;
        int64_t pts;
        uint32_t flags;
    };
    std::deque<Input> to_codec;  // sent by the game, not yet taken by the codec
    int32_t color = 0, codec_stride = 0, codec_rows = 0, crop_left = 0, crop_top = 0;
    std::string codec_name;
    bool is_planar = false;
    bool eos_sent = false;   // the game's end of stream went to the codec
    bool codec_eos = false;  // the end-of-stream picture came out
#endif

    // CriVpdSwitch puts its UV texture right after width x height bytes of Y, whatever offsets we report: rows of
    // exactly the width, no padding.
    int32_t stride() const { return width; }
    int32_t rows() const { return height; }
    uint64_t nv12_size() const { return uint64_t(stride()) * rows() * 3 / 2; }

    int free_slot() const {
        for (int k = 0; k < output_slots(); k++)
            if (!outputs[k].busy) return k;
        return -1;
    }
    // A black frame into a free output slot (or the pending queue when all are taken).
    void emit(int64_t pts, uint32_t flags) {
        if (int k = free_slot(); k >= 0) {
            outputs[k] = {pts, flags, true};
            frames[k].clear();
            ready.push_back(k);
            return;
        }
        pending.emplace_back(pts, flags);
    }
    void reset_queues() {
        free_inputs.clear();
        pending_free_inputs.clear();  // v3.34: never re-issue a held-back index after a reset
        for (int k = 0; k < kInputs; k++) free_inputs.push_back(k);
        for (auto& o : outputs) o = {};
        ready.clear(), pending.clear();
        win = {}, win_from_ns = last_got_ns = last_sent_ns = 0;
#if defined(__ANDROID__)
        to_codec.clear();
        eos_sent = codec_eos = false;
#endif
    }
};

#if defined(__ANDROID__)
constexpr int32_t kColorI420 = 19, kColorNV12 = 21, kColorFlexible = 0x7F420888, kColorQcom32m = 0x7FA30C04;

// The codec's picture (color format `color`, rows of `stride` bytes, `rows` rows per plane) into tight NV12 of the
// video's size, from the crop origin. I420 is interleaved; every other format is taken as semi-planar (NV12 and the
// Qualcomm/MediaTek variants with aligned strides, which is what ByteBuffer decoders hand out).
void to_nv12(const Decoder& d, const uint8_t* src, size_t size, std::vector<uint8_t>& out) {
    const int32_t w = d.width, h = d.height;
    int32_t stride = d.codec_stride > 0 ? d.codec_stride : w, rows = d.codec_rows > 0 ? d.codec_rows : h;
    if (d.color == kColorQcom32m && d.codec_stride <= 0) stride = (w + 127) & ~127, rows = (h + 31) & ~31;
    out.resize(size_t(w) * h * 3 / 2);
    const size_t y0 = size_t(d.crop_top) * stride + d.crop_left;
    for (int32_t r = 0; r < h; r++) {
        size_t at = y0 + size_t(r) * stride;
        if (at + w > size) return;
        std::memcpy(out.data() + size_t(r) * w, src + at, size_t(w));
    }
    uint8_t* uv = out.data() + size_t(w) * h;
    const size_t chroma = size_t(stride) * rows;
    if (d.is_planar || d.color == kColorI420) {
        const size_t cs = size_t(stride) / 2, plane = cs * (size_t(rows) / 2);
        for (int32_t r = 0; r < h / 2; r++) {
            size_t at = chroma + size_t(d.crop_top / 2 + r) * cs + d.crop_left / 2;
            if (at + plane + w / 2 > size) return;
            for (int32_t x = 0; x < w / 2; x++)
                uv[size_t(r) * w + 2 * x] = src[at + x], uv[size_t(r) * w + 2 * x + 1] = src[at + plane + x];
        }
        return;
    }
    for (int32_t r = 0; r < h / 2; r++) {
        size_t at = chroma + size_t(d.crop_top / 2 + r) * stride + (d.crop_left & ~1);
        if (at + w > size) return;
        std::memcpy(uv + size_t(r) * w, src + at, size_t(w));
    }
}

void read_codec_format(Decoder& d) {
    AMediaFormat* f = AMediaCodec_getOutputFormat(d.codec);
    if (!f) return;
    AMediaFormat_getInt32(f, "color-format", &d.color);
    AMediaFormat_getInt32(f, "stride", &d.codec_stride);
    AMediaFormat_getInt32(f, "slice-height", &d.codec_rows);
    int32_t l = 0, t = 0, r = 0, b = 0;
    if (AMediaFormat_getRect(f, "crop", &l, &t, &r, &b)) d.crop_left = l, d.crop_top = t;

    // COLOR_FormatYUV420Flexible (0x7F420888) is requested in make_codec().
    // MediaTek (c2.mtk.*, OMX.MTK.*) and Google software decoders (c2.android.*, OMX.google.*)
    // output Planar I420 in ByteBuffer mode while leaving color-format as 0x7F420888.
    // Qualcomm (c2.qti.*, OMX.qcom.*) and Exynos output Semi-Planar NV12.
    if (d.color == kColorI420) {
        d.is_planar = true;
    } else if (d.color == kColorFlexible || d.color == 0) {
        d.is_planar = (d.codec_name.find(".mtk.") != std::string::npos ||
                       d.codec_name.find(".MTK.") != std::string::npos ||
                       d.codec_name.find(".android.") != std::string::npos ||
                       d.codec_name.find(".google.") != std::string::npos);
    } else {
        d.is_planar = false;
    }

    log("movie: codec output: color format %#x (planar %d), stride %d, slice height %d, crop at %d,%d (%s)", d.color,
        d.is_planar, d.codec_stride, d.codec_rows, d.crop_left, d.crop_top, AMediaFormat_toString(f));
    AMediaFormat_delete(f);
}

// v3.31: latest decoded video picture (tight RGBA8, 4 bytes/pixel, row stride = w*4) + its size,
// for the video texture's ReadTexels. Converted once per frame in pump() (decoder thread) so
// ReadTexels is a fast memcpy; v3.30 converted NV12 on the render thread on every call and
// choked the game loop to 1-9 fps. Updated whenever a video decoder stores a frame (pump, the
// to_nv12 branch below); read by nvn_objects.cpp via movie_latest_video_frame() (defined in nx
// scope after movie_video_size). Guarded by a mutex — the decoder pump runs on its own thread.
// Declared here (before pump, which is the first user) rather than near g_movie_video_w/h,
// because pump sits above that point in the file.
std::mutex g_movie_latest_mu;
std::vector<uint8_t> g_movie_latest_rgba;
int32_t g_movie_latest_w = 0, g_movie_latest_h = 0;

// v3.40: NEON NV12->RGBA8 (BT.601 limited range). The scalar loop (v3.31) is kept
// as the reference implementation (used for the #else fallback, the tail, and the
// one-time on-device self-check). The NEON path reproduces it bit-for-bit:
//   C=Y-16, D=U-128, E=V-128;
//   R=(298*C+409*E+128)>>8; G=(298*C-100*D-208*E+128)>>8; B=(298*C+516*D+128)>>8;
//   clamp [0,255], alpha 255, RGBA order.
// UV is NV12 interleaved at half resolution: pixel x uses UV row y/2, byte (x&~1)
// for U and (x&~1)+1 for V.
static void nv12_to_rgba_scalar(const uint8_t* yuv, int32_t fw, int32_t fh, uint8_t* rgba) {
    const uint64_t y_size = uint64_t(fw) * uint64_t(fh);
    for (int32_t y = 0; y < fh; y++) {
        uint8_t* out_row = rgba + uint64_t(y) * fw * 4;
        for (int32_t x = 0; x < fw; x++) {
            int Y = yuv[uint64_t(y) * fw + x];
            int U = yuv[y_size + uint64_t(y / 2) * fw + (x & ~1)];
            int V = yuv[y_size + uint64_t(y / 2) * fw + (x & ~1) + 1];
            int C = Y - 16, D = U - 128, E = V - 128;
            int R = (298 * C + 409 * E + 128) >> 8;
            int G = (298 * C - 100 * D - 208 * E + 128) >> 8;
            int B = (298 * C + 516 * D + 128) >> 8;
            R = R < 0 ? 0 : R > 255 ? 255 : R;
            G = G < 0 ? 0 : G > 255 ? 255 : G;
            B = B < 0 ? 0 : B > 255 ? 255 : B;
            out_row[x * 4 + 0] = uint8_t(R);
            out_row[x * 4 + 1] = uint8_t(G);
            out_row[x * 4 + 2] = uint8_t(B);
            out_row[x * 4 + 3] = 255;
        }
    }
}

#if defined(__aarch64__)
// Convert 8 pixels (x..x+7, x a multiple of 8) of one row with NEON.
// y_row: Y plane row (fw bytes). uv_row: UV plane row y/2 (fw bytes, interleaved
// U/V). out: RGBA destination for these 8 pixels (32 bytes). Loads exactly 8 Y
// bytes and 8 UV bytes (no overread); int32 intermediates throughout (298*C
// reaches 71222, which would overflow int16).
static inline void nv12_to_rgba_8_neon(const uint8_t* y_row, const uint8_t* uv_row, uint8_t* out) {
    // Y -> int32 (two lanes of 4).
    uint8x8_t y8 = vld1_u8(y_row);
    int16x8_t y16 = vreinterpretq_s16_u16(vmovl_u8(y8));
    int32x4_t y_lo = vmovl_s16(vget_low_s16(y16));
    int32x4_t y_hi = vmovl_s16(vget_high_s16(y16));
    int32x4_t c_lo = vsubq_s32(y_lo, vdupq_n_s32(16));
    int32x4_t c_hi = vsubq_s32(y_hi, vdupq_n_s32(16));
    // UV: load 4 pairs (8 bytes), deinterleave, duplicate each U/V to 2 pixels
    // (U0,U0,U1,U1,U2,U2,U3,U3) matching the scalar (x&~1) indexing.
    uint8x8_t uv8 = vld1_u8(uv_row);
    uint8x8x2_t uz = vuzp_u8(uv8, uv8);
    uint8x8_t u_dup = vzip_u8(uz.val[0], uz.val[0]).val[0];
    uint8x8_t v_dup = vzip_u8(uz.val[1], uz.val[1]).val[0];
    int16x8_t u16 = vreinterpretq_s16_u16(vmovl_u8(u_dup));
    int16x8_t v16 = vreinterpretq_s16_u16(vmovl_u8(v_dup));
    int32x4_t d_lo = vsubq_s32(vmovl_s16(vget_low_s16(u16)), vdupq_n_s32(128));
    int32x4_t d_hi = vsubq_s32(vmovl_s16(vget_high_s16(u16)), vdupq_n_s32(128));
    int32x4_t e_lo = vsubq_s32(vmovl_s16(vget_low_s16(v16)), vdupq_n_s32(128));
    int32x4_t e_hi = vsubq_s32(vmovl_s16(vget_high_s16(v16)), vdupq_n_s32(128));
    // int32 multiply-accumulate. The +128 rounding is already added in the
    // accumulation (vdupq_n_s32(128)), so the shift must be a PLAIN arithmetic
    // shift (vshrq_n_s32) — NOT vrshrq (which would add ANOTHER 128 and be off
    // by one half the time). vshrq_n_s32(x,8) == (x)>>8 exactly matches the
    // scalar (298*C+409*E+128)>>8.
    int32x4_t r_lo = vshrq_n_s32(vmlaq_n_s32(vmlaq_n_s32(vdupq_n_s32(128), c_lo, 298), e_lo, 409), 8);
    int32x4_t r_hi = vshrq_n_s32(vmlaq_n_s32(vmlaq_n_s32(vdupq_n_s32(128), c_hi, 298), e_hi, 409), 8);
    int32x4_t g_lo = vshrq_n_s32(vmlsq_n_s32(vmlsq_n_s32(vmlaq_n_s32(vdupq_n_s32(128), c_lo, 298), d_lo, 100), e_lo, 208), 8);
    int32x4_t g_hi = vshrq_n_s32(vmlsq_n_s32(vmlsq_n_s32(vmlaq_n_s32(vdupq_n_s32(128), c_hi, 298), d_hi, 100), e_hi, 208), 8);
    int32x4_t b_lo = vshrq_n_s32(vmlaq_n_s32(vmlaq_n_s32(vdupq_n_s32(128), c_lo, 298), d_lo, 516), 8);
    int32x4_t b_hi = vshrq_n_s32(vmlaq_n_s32(vmlaq_n_s32(vdupq_n_s32(128), c_hi, 298), d_hi, 516), 8);
    // Saturating narrow int32 -> uint16 -> uint8 (clamp [0,255]).
    uint8x8_t r8 = vqmovn_u16(vcombine_u16(vqmovun_s32(r_lo), vqmovun_s32(r_hi)));
    uint8x8_t g8 = vqmovn_u16(vcombine_u16(vqmovun_s32(g_lo), vqmovun_s32(g_hi)));
    uint8x8_t b8 = vqmovn_u16(vcombine_u16(vqmovun_s32(b_lo), vqmovun_s32(b_hi)));
    uint8x8x4_t px;
    px.val[0] = r8;
    px.val[1] = g8;
    px.val[2] = b8;
    px.val[3] = vdup_n_u8(255);
    vst4_u8(out, px);
}

// Full-frame NEON conversion: 8 pixels per iteration, scalar tail for the
// remainder of each row (same formula). Correct for any width/height.
static void nv12_to_rgba_neon(const uint8_t* yuv, int32_t fw, int32_t fh, uint8_t* rgba) {
    const uint64_t y_size = uint64_t(fw) * uint64_t(fh);
    const int32_t x_vec = fw & ~7;  // largest multiple of 8 <= fw
    for (int32_t y = 0; y < fh; y++) {
        const uint8_t* y_row = yuv + uint64_t(y) * fw;
        const uint8_t* uv_row = yuv + y_size + uint64_t(y / 2) * fw;
        uint8_t* out_row = rgba + uint64_t(y) * fw * 4;
        for (int32_t x = 0; x < x_vec; x += 8)
            nv12_to_rgba_8_neon(y_row + x, uv_row + (x & ~1), out_row + x * 4);
        // Tail: pixels beyond the vector width, scalar (same formula).
        for (int32_t x = x_vec; x < fw; x++) {
            int Y = y_row[x];
            int U = uv_row[x & ~1];
            int V = uv_row[(x & ~1) + 1];
            int C = Y - 16, D = U - 128, E = V - 128;
            int R = (298 * C + 409 * E + 128) >> 8;
            int G = (298 * C - 100 * D - 208 * E + 128) >> 8;
            int B = (298 * C + 516 * D + 128) >> 8;
            R = R < 0 ? 0 : R > 255 ? 255 : R;
            G = G < 0 ? 0 : G > 255 ? 255 : G;
            B = B < 0 ? 0 : B > 255 ? 255 : B;
            out_row[x * 4 + 0] = uint8_t(R);
            out_row[x * 4 + 1] = uint8_t(G);
            out_row[x * 4 + 2] = uint8_t(B);
            out_row[x * 4 + 3] = 255;
        }
    }
}
#endif

// Feeds the codec what it will take, then takes its pictures into free output slots (waiting up to `wait_us` for the
// first). True when an output became ready. If `freed_inputs` is non-null, pending input indices are returned to
// free_inputs as the codec queue drains, and *freed_inputs is set true when any was returned — the caller must then
// signal kInputAvailable (it is never cleared here, so several pump calls can share one flag). Pass null when the
// caller cannot signal: the indices stay pending and the pump thread frees them within 2 ms.
bool pump(Decoder& d, int64_t wait_us, bool* freed_inputs = nullptr) {
    if (!d.codec) return false;
    while (!d.to_codec.empty()) {
        ssize_t i = AMediaCodec_dequeueInputBuffer(d.codec, 0);
        if (i < 0) break;
        size_t cap = 0;
        uint8_t* buf = AMediaCodec_getInputBuffer(d.codec, size_t(i), &cap);
        Decoder::Input& in = d.to_codec.front();
        size_t n = buf ? std::min(cap, in.data.size()) : 0;
        if (n) std::memcpy(buf, in.data.data(), n);
        AMediaCodec_queueInputBuffer(d.codec, size_t(i), 0, n, uint64_t(in.pts),
                                     (in.flags & kEndOfStream) ? AMEDIACODEC_BUFFER_FLAG_END_OF_STREAM : 0);
        d.to_codec.pop_front();
    }
    // v3.34: input backpressure — return held-back indices only while the codec queue has room. Each freed index
    // will be refilled by the game and rejoin to_codec, so release at most kInputs - to_codec.size() per call to
    // keep the queue bounded at kInputs (releasing all pending at once could push it to to_codec + pending).
    if (freed_inputs) {
        size_t room = d.to_codec.size() < size_t(kInputs) ? size_t(kInputs) - d.to_codec.size() : 0;
        while (room-- > 0 && !d.pending_free_inputs.empty()) {
            d.free_inputs.push_back(d.pending_free_inputs.back());
            d.pending_free_inputs.pop_back();
            *freed_inputs = true;
        }
    }
    bool any = false;
    for (int slot; (slot = d.free_slot()) >= 0;) {
        AMediaCodecBufferInfo info{};
        ssize_t o = AMediaCodec_dequeueOutputBuffer(d.codec, &info, any ? 0 : wait_us);
        if (o == AMEDIACODEC_INFO_OUTPUT_FORMAT_CHANGED) {
            read_codec_format(d);
            continue;
        }
        if (o == AMEDIACODEC_INFO_OUTPUT_BUFFERS_CHANGED) continue;
        if (o < 0) break;
        size_t size = 0;
        uint8_t* buf = AMediaCodec_getOutputBuffer(d.codec, size_t(o), &size);
        const uint64_t t0 = plat::monotonic_ns();
        if (buf && info.size > 0) {
            if (d.is_audio()) {
                // v3.21: audio decoders carry raw PCM, not NV12.
                d.frames[slot].assign(buf + info.offset, buf + info.offset + size_t(info.size));
            } else {
                to_nv12(d, buf + info.offset, size_t(info.size), d.frames[slot]);
                // v3.31: convert the decoded VIDEO frame to RGBA8 ONCE here (decoder/pump
                // thread) and cache it, so TextureReadTexels is a fast memcpy instead of
                // converting ~2M pixels on the game's render thread on every call (v3.30
                // choked the game loop to 1-9 fps). The slot still owns its NV12 frame.
                // BT.601 limited range (the HLE's black frame is NV12 Y=16, UV=128, i.e.
                // studio swing), integer arithmetic, clamp [0,255], alpha 255, RGBA order.
                {
                    const int32_t fw = d.width, fh = d.height;
                    const uint8_t* yuv = d.frames[slot].data();
                    const uint64_t y_size = uint64_t(fw) * uint64_t(fh);
                    std::vector<uint8_t> rgba;
                    if (fw > 0 && fh > 0 && d.frames[slot].size() >= y_size * 3 / 2) {
                        rgba.resize(y_size * 4);
#if defined(__aarch64__)
                        nv12_to_rgba_neon(yuv, fw, fh, rgba.data());
                        // v3.40: one-time on-device self-check — run the scalar
                        // reference on this same first frame and compare
                        // byte-for-byte. 0 = bit-identical. Runs once only.
                        static bool s_neon_checked = false;
                        if (!s_neon_checked) {
                            s_neon_checked = true;
                            std::vector<uint8_t> ref(y_size * 4);
                            nv12_to_rgba_scalar(yuv, fw, fh, ref.data());
                            int max_diff = 0;
                            for (size_t i = 0; i < ref.size(); i++) {
                                int dd = int(rgba[i]) - int(ref[i]);
                                if (dd < 0) dd = -dd;
                                if (dd > max_diff) max_diff = dd;
                            }
                            log("movie: NEON self-check max diff = %d (0 = bit-identical)", max_diff);
                        }
#else
                        nv12_to_rgba_scalar(yuv, fw, fh, rgba.data());
#endif
                    }
                    std::lock_guard<std::mutex> lk(g_movie_latest_mu);
                    if (!rgba.empty()) {
                        g_movie_latest_rgba = std::move(rgba);
                        g_movie_latest_w = fw;
                        g_movie_latest_h = fh;
                    }
                }
            }
        } else {
            d.frames[slot].clear();
        }
        d.win.convert_ns += plat::monotonic_ns() - t0;
        d.win.decoded++;
        AMediaCodec_releaseOutputBuffer(d.codec, size_t(o), false);
        const bool eos = info.flags & AMEDIACODEC_BUFFER_FLAG_END_OF_STREAM;
        d.codec_eos |= eos;
        d.outputs[slot] = {info.presentationTimeUs, eos ? kEndOfStream : 0u, true};
        d.ready.push_back(slot);
        d.decoded += info.size > 0;
        any = true;
    }
    return any;
}

// The device's decoder for the track's mime (null: none, black frames / silence).
// v3.21: multi-codec — was hardcoded VP9 only. The mime comes from the track's
// MediaData (DecoderConfigure); empty mime falls back to VP9.
AMediaCodec* make_codec(Decoder& d) {
    const std::string mime = d.mime.empty() ? "video/x-vnd.on2.vp9" : d.mime;
    const bool audio = mime.rfind("audio/", 0) == 0;
    if (!audio && mime.rfind("video/", 0) != 0) {
        log("movie: unsupported mime '%s': no decoder", mime.c_str());
        return nullptr;
    }
    AMediaCodec* c = AMediaCodec_createDecoderByType(mime.c_str());
    if (!c) {
        log("movie: no device decoder for '%s'", mime.c_str());
        return nullptr;
    }
    AMediaFormat* f = AMediaFormat_new();
    AMediaFormat_setString(f, AMEDIAFORMAT_KEY_MIME, mime.c_str());
    if (audio) {
        if (d.sample_rate > 0) AMediaFormat_setInt32(f, AMEDIAFORMAT_KEY_SAMPLE_RATE, d.sample_rate);
        if (d.channels > 0) AMediaFormat_setInt32(f, AMEDIAFORMAT_KEY_CHANNEL_COUNT, d.channels);
        if (!d.csd0.empty()) AMediaFormat_setBuffer(f, "csd-0", d.csd0.data(), d.csd0.size());
    } else {
        AMediaFormat_setInt32(f, AMEDIAFORMAT_KEY_WIDTH, d.width);
        AMediaFormat_setInt32(f, AMEDIAFORMAT_KEY_HEIGHT, d.height);
        AMediaFormat_setInt32(f, AMEDIAFORMAT_KEY_MAX_INPUT_SIZE, d.max_input);
        AMediaFormat_setInt32(f, AMEDIAFORMAT_KEY_COLOR_FORMAT, 0x7F420888);  // COLOR_FormatYUV420Flexible
        if (!d.csd0.empty()) AMediaFormat_setBuffer(f, "csd-0", d.csd0.data(), d.csd0.size());
        if (!d.csd1.empty()) AMediaFormat_setBuffer(f, "csd-1", d.csd1.data(), d.csd1.size());
    }
    media_status_t st = AMediaCodec_configure(c, f, nullptr, nullptr, 0);
    AMediaFormat_delete(f);
    if (st != AMEDIA_OK) {
        log("movie: the %s decoder refused %dx%d (%d): %s", audio ? "audio" : "video", d.width, d.height, int(st),
            audio ? "silence" : "black frames");
        AMediaCodec_delete(c);
        return nullptr;
    }
    char* name = nullptr;
    if (AMediaCodec_getName(c, &name) == AMEDIA_OK && name) {
        log("movie: %s decoder %s (%s)", audio ? "audio" : "video", mime.c_str(), name);
        d.codec_name = name;
        d.is_planar = (!audio) && (d.codec_name.find(".mtk.") != std::string::npos ||
                       d.codec_name.find(".MTK.") != std::string::npos ||
                       d.codec_name.find(".android.") != std::string::npos ||
                       d.codec_name.find(".google.") != std::string::npos);
        AMediaCodec_releaseName(c, name);
    }
    return c;
}
#endif

}  // namespace

// For the per-present film trace (NX_TRACE_VIDEO, nvn_queue.cpp): pictures the game took, and the last one's pts.
std::atomic<uint64_t> g_movie_gots{0};
std::atomic<int64_t> g_movie_last_pts{0};

// v3.27: video track dimensions for the Open-dimension fix (game.cpp
// v327_open_hook). Set by ext_open from the first video track of the
// most recently opened extractor; the game's SelectVideoTrack leaves
// [MoviePlayer+0xe4]/[+0xe8] at -1, so Open gets invalid dimensions
// and its texture setup bails (v3.26 DIAG: w=0 h=0 buf=0). Defined in
// nx scope — NOT inside the anonymous namespace below — so the
// game.cpp declaration links (same pattern as g_movie_gots above).
// v3.63 item 4 (Bug 5): atomic — written by ext_open (movie thread) and
// read by movie_video_size (game/render thread) with no lock between them.
std::atomic<int32_t> g_movie_video_w{0};
std::atomic<int32_t> g_movie_video_h{0};
bool movie_video_size(int32_t* w, int32_t* h) {
    if (!w || !h) return false;
    int32_t mw = g_movie_video_w.load(std::memory_order_relaxed);
    int32_t mh = g_movie_video_h.load(std::memory_order_relaxed);
    if (mw > 0 && mh > 0) {
        *w = mw;
        *h = mh;
        return true;
    }
    return false;
}

// v3.31: latest decoded video picture (tight RGBA8, 4 bytes/pixel) + its size, for the video
// texture's ReadTexels. The snapshot variables (g_movie_latest_mu / g_movie_latest_rgba /
// g_movie_latest_w/h) live just before pump() above — pump runs before this point in the file,
// so they are declared there. Read by nvn_objects.cpp via movie_latest_video_frame(). Defined
// in nx scope, NOT inside the anonymous namespace below, so the nvn_objects.cpp declaration
// links (same pattern as movie_video_size above).
// Copy the latest decoded video picture (tight RGBA8, w*h*4 bytes) into `out` with its
// width/height. Returns false when no video frame has been decoded yet.
bool movie_latest_video_frame(std::vector<uint8_t>& out, int32_t& w, int32_t& h) {
    std::lock_guard<std::mutex> lk(g_movie_latest_mu);
    if (g_movie_latest_rgba.empty()) return false;
    out = g_movie_latest_rgba;
    w = g_movie_latest_w;
    h = g_movie_latest_h;
    return true;
}

namespace {

// NX_TRACE_VIDEO: each decoder event (acquired, taken, released) with its time, for the film's cadence.
void ev_trace(const char* what, int index, int extra = -1) {
    static long left = std::getenv("NX_TRACE_VIDEO") ? 3 * std::atol(std::getenv("NX_TRACE_VIDEO")) : 0;
    if (left <= 0) return;
    left--;
    log("movie trace: %s %d (%d) at %.1f ms, thread %lld", what, index, extra, double(plat::monotonic_ns() % 1000000000000ull) / 1e6,
        (long long)plat::current_thread_id());
}

std::mutex g_lock;
std::unordered_map<uint64_t, std::unique_ptr<Decoder>> g_decoders;
uint64_t g_next_id = 1;

Decoder* decoder(uint64_t self) {
    auto it = g_decoders.find(ld<uint64_t>(self + 8));
    return it == g_decoders.end() ? nullptr : it->second.get();
}

// The SDK's own nn::os::SignalEvent, outside our lock (the woken threads call back in).
void signal(CPU& c, uint64_t event) {
    static const uint64_t fn = find_symbol("_ZN2nn2os11SignalEventEPNS0_9EventTypeE");
    if (!event || !fn) return;
    c.x[0] = event;
    call(c, fn);
}

void signal_all(CPU& c, const std::vector<uint64_t>& events) {
    for (uint64_t e : events) signal(c, e);
}

// D2 (+0x00) and D0 (+0x08): the deleting one frees the object with the game's operator delete.
void DecoderDtor(CPU& c) {
    std::lock_guard lk(g_lock);
    auto it = g_decoders.find(ld<uint64_t>(c.x[0] + 8));
    if (it == g_decoders.end()) return;
#if defined(__ANDROID__)
    if (it->second->codec) AMediaCodec_delete(it->second->codec);
#endif
    g_decoders.erase(it);
}
void DecoderDeletingDtor(CPU& c) {
    const uint64_t self = c.x[0];
    DecoderDtor(c);
    static const uint64_t del = find_symbol("_ZdlPv");
    if (del) {
        c.x[0] = self;
        call(c, del);
    }
}

// Status Configure(MediaData*)
void DecoderConfigure(CPU& c) {
    std::lock_guard lk(g_lock);
    Decoder* d = decoder(c.x[0]);
    if (!d) return void(c.x[0] = kTryAgain);
    md_get(c.x[1], "width", d->width);
    md_get(c.x[1], "height", d->height);
    md_get(c.x[1], "max-input-size", d->max_input);
    // v3.21: codec identity from the track's MediaData (multi-codec).
    if (MediaMap* m = media(c.x[1])) {
        auto it = m->find("mime");
        if (it != m->end() && !it->second.s.empty()) d->mime = it->second.s;
        auto it0 = m->find("csd-0");
        if (it0 != m->end()) d->csd0 = it0->second.data;
        auto it1 = m->find("csd-1");
        if (it1 != m->end()) d->csd1 = it1->second.data;
    }
    md_get(c.x[1], "sample-rate", d->sample_rate);
    md_get(c.x[1], "channel-count", d->channels);
    if (d->max_input <= 0) d->max_input = 2 << 20;
    if (d->is_audio())
        log("movie: audio decoder configured '%s', %d Hz x %d ch, input buffers of %d bytes (csd0=%zu)",
            d->mime.c_str(), d->sample_rate, d->channels, d->max_input, d->csd0.size());
    else
        log("movie: decoder configured '%s' %dx%d, input buffers of %d bytes (csd0=%zu csd1=%zu)", d->mime.c_str(),
            d->width, d->height, d->max_input, d->csd0.size(), d->csd1.size());
#if defined(__ANDROID__)
    if (!d->codec && (d->is_audio() || (d->width > 0 && d->height > 0))) d->codec = make_codec(*d);
#endif
    c.x[0] = 0;
}

// Status RegisterClientEvents(DecoderEvents*)
void DecoderRegisterClientEvents(CPU& c) {
    std::lock_guard lk(g_lock);
    if (Decoder* d = decoder(c.x[0]))
        for (int k = 0; k < 4; k++) d->events[k] = c.x[1] ? ld<uint64_t>(c.x[1] + 8ull * k) : 0;
    c.x[0] = 0;
}

void put_format(const Decoder& d, uint64_t md) {
    if (d.is_audio()) {
        md_set(md, "channel-count", d.channels > 0 ? d.channels : 2);
        md_set(md, "sample-rate", d.sample_rate > 0 ? d.sample_rate : 48000);
        md_set(md, "pcm-encoding", 2);
        return;
    }
    md_set(md, "width", d.width);
    md_set(md, "height", d.height);
    md_set(md, "stride", d.stride());
    md_set(md, "slice-height", d.rows());
    md_set_rect(md, "crop", 0, 0, d.width - 1, d.height - 1);
    md_set(md, "nv12-y-stride", d.stride());
    md_set(md, "nv12-y-offset", 0);
    md_set(md, "nv12-uv-stride", d.stride());
    md_set(md, "nv12-uv-offset", d.stride() * d.rows());
}

// Status GetOutputFormat(MediaData*)
void DecoderGetOutputFormat(CPU& c) {
    std::lock_guard lk(g_lock);
    Decoder* d = decoder(c.x[0]);
    if (d) put_format(*d, c.x[1]);
    c.x[0] = d ? 0 : kTryAgain;
}

#if defined(__ANDROID__)
// The codec's pictures come out on their own time, a few to tens of milliseconds after their input. The calls above
// only take them when the game makes one, and CriVpdSwitch waits for the output event before it feeds much more: a
// picture that came out after the last call stalled the video for good (the casino opening after New Game, 424
// frames in, at ~15 fps until then). This guest thread drains every started codec every 2 ms and signals the event.
void movie_pump_thread(CPU& c) {
    log("movie: pump thread running");
    for (;;) {
        plat::sleep_ns(2'000'000);
        std::vector<uint64_t> events;
        bool dump = false;
        {
            std::lock_guard lk(g_lock);
            const uint64_t now = plat::monotonic_ns();
            for (auto& [id, d] : g_decoders) {
                bool freed = false;  // v3.34: pump() freed a held-back input index — wake the feeder
                if (d->started && d->codec && pump(*d, 0, &freed)) events.push_back(d->events[kOutputAvailable]);
                if (freed) events.push_back(d->events[kInputAvailable]);
                if (!d->started) continue;
                // NX_MOVIE_DUMP=<n>: the first n times a playing film gets no input for a second, where every guest
                // thread is (what the game's reader waits for).
                static int dumps_left = std::getenv("NX_MOVIE_DUMP") ? std::atoi(std::getenv("NX_MOVIE_DUMP")) : 0;
                if (dumps_left > 0 && d->last_sent_ns && !d->eos_sent && !d->starve_logged &&
                    now - d->last_sent_ns > 1'000'000'000ull) {
                    int busy = 0;
                    std::string held;
                    for (const auto& o : d->outputs)
                        if (o.busy) busy++, held += " " + std::to_string(o.pts / 1000);
                    log("movie: no input for %.0f ms (%llu frames in, last pts %lld ms, last taken %lld ms; ready %zu, "
                        "slots busy %d, their pts in ms:%s): threads follow", double(now - d->last_sent_ns) / 1e6,
                        (unsigned long long)d->frames_in, (long long)(d->last_sent_pts / 1000),
                        (long long)(d->last_got_pts / 1000), d->ready.size(), busy, held.c_str());
                    d->starve_logged = true, dumps_left--, dump = true;
                }
                if (!d->win_from_ns) d->win_from_ns = now;
                if (now - d->win_from_ns < 2'000'000'000ull) continue;
                // What the video did over the window: pictures the game sent, the codec decoded, the game took
                // (got = copied into its memory, about one per shown frame) and the longest wait between two.
                const auto& w = d->win;
                const double s = double(now - d->win_from_ns) / 1e9;
                int busy = 0;
                for (const auto& o : d->outputs) busy += o.busy;
                log("movie: per s: sent %.1f, decoded %.1f, acquired %.1f (+%.1f empty), got %.1f, released %.1f; "
                    "longest gap between gots %.0f ms; convert %.2f ms, copy %.2f ms, send wait %.2f ms per picture; "
                    "queued for the codec %zu, ready %zu, slots busy %d",
                    w.sent / s, w.decoded / s, w.acquired / s, w.empty_acquires / s, w.got / s, w.released / s,
                    double(w.max_got_gap_ns) / 1e6, w.decoded ? double(w.convert_ns) / 1e6 / double(w.decoded) : 0.0,
                    w.got ? double(w.copy_ns) / 1e6 / double(w.got) : 0.0,
                    w.sent ? double(w.send_wait_ns) / 1e6 / double(w.sent) : 0.0, d->to_codec.size(), d->ready.size(), busy);
                d->win = {};
                d->win_from_ns = now;
            }
        }
        if (dump) log_guest_threads();
        signal_all(c, events);
    }
}

void start_pump_thread(CPU& c) {
    static bool started = false;
    if (started) return;
    started = true;
    uint64_t create = find_symbol("_ZN2nn2os12CreateThreadEPNS0_10ThreadTypeEPFvPvES3_S3_mi");
    uint64_t start = find_symbol("_ZN2nn2os11StartThreadEPNS0_10ThreadTypeE");
    if (!create || !start) return log("movie: nn::os::CreateThread/StartThread not found, no pump thread");
    uint64_t thread = kernel_alloc(0x1000), stack = kernel_alloc(0x20000);
    uint64_t saved[31];
    std::memcpy(saved, c.x, sizeof saved);
    c.x[0] = thread, c.x[1] = hle_address("__movie_pump_thread"), c.x[2] = 0, c.x[3] = stack, c.x[4] = 0x20000;
    c.x[5] = 16;  // high priority: it only polls
    call(c, create);
    uint64_t rc = c.x[0];
    c.x[0] = thread;
    if (rc == 0) call(c, start);
    std::memcpy(c.x, saved, sizeof saved);
    if (rc) log("movie: CreateThread failed (%llx)", (unsigned long long)rc);
}
#endif

// Status Start(), Stop(), Reset(), Flush()
void DecoderStart(CPU& c) {
    uint64_t input_event = 0;
    {
        std::lock_guard lk(g_lock);
        if (Decoder* d = decoder(c.x[0])) {
            d->reset_queues();
            d->started = true;
            input_event = d->events[kInputAvailable];
#if defined(__ANDROID__)
            if (d->codec && AMediaCodec_start(d->codec) != AMEDIA_OK) {
                log("movie: the VP9 decoder did not start: black frames");
                AMediaCodec_delete(d->codec);
                d->codec = nullptr;
            }
#endif
        }
    }
#if defined(__ANDROID__)
    start_pump_thread(c);
#endif
    signal(c, input_event);
    c.x[0] = 0;
}
void DecoderStop(CPU& c) {
    std::lock_guard lk(g_lock);
    if (Decoder* d = decoder(c.x[0])) {
        log("movie: decoder stopped at present %llu, %.1f s, after %llu frames in, %llu out (%llu decoded)",
            (unsigned long long)g_frame.load(), double(plat::monotonic_ns()) / 1e9, (unsigned long long)d->frames_in,
            (unsigned long long)d->frames_out, (unsigned long long)d->decoded);
#if defined(__ANDROID__)
        if (d->codec && d->started) AMediaCodec_stop(d->codec);
#endif
        d->started = false;
        d->reset_queues();
    }
    c.x[0] = 0;
}
void DecoderFlush(CPU& c) {
    uint64_t input_event = 0;
    {
        std::lock_guard lk(g_lock);
        if (Decoder* d = decoder(c.x[0])) {
#if defined(__ANDROID__)
            if (d->codec && d->started) AMediaCodec_flush(d->codec);
#endif
            d->reset_queues();
            d->format_sent = false;
            input_event = d->started ? d->events[kInputAvailable] : 0;
        }
    }
    signal(c, input_event);
    c.x[0] = 0;
}

// Status AcquireInputBufferIndex(int* index, int* more)
void DecoderAcquireInputBufferIndex(CPU& c) {
    std::lock_guard lk(g_lock);
    Decoder* d = decoder(c.x[0]);
    if (!d || !d->started || d->free_inputs.empty()) return void(c.x[0] = kTryAgain);
    int index = d->free_inputs.front();
    d->free_inputs.pop_front();
    if (c.x[1]) st<int32_t>(c.x[1], index);
    if (c.x[2]) st<int32_t>(c.x[2], int32_t(d->free_inputs.size()));
    c.x[0] = 0;
}

// Status GetInputBuffer(int index, Buffer*)
void DecoderGetInputBuffer(CPU& c) {
    std::lock_guard lk(g_lock);
    Decoder* d = decoder(c.x[0]);
    int index = int(c.x[1]);
    if (!d || index < 0 || index >= kInputs || !c.x[2]) return void(c.x[0] = kTryAgain);
    auto& mem = d->inputs[index];
    if (mem.size() < size_t(d->max_input)) mem.assign(size_t(d->max_input), 0);
    st<uint64_t>(c.x[2] + kBufBase, reinterpret_cast<uint64_t>(mem.data()));
    st<uint64_t>(c.x[2] + kBufCapacity, mem.size());
    st<int32_t>(c.x[2] + kBufOffset, 0);
    st<int32_t>(c.x[2] + kBufSize, 0);
    c.x[0] = 0;
}

// Status SendInputBufferForDecode(int index, int offset, int size, int64_t pts, uint32_t flags)
void DecoderSendInputBufferForDecode(CPU& c) {
    std::vector<uint64_t> events;
    {
        std::lock_guard lk(g_lock);
        Decoder* d = decoder(c.x[0]);
        int index = int(c.x[1]);
        if (!d || index < 0 || index >= kInputs) return void(c.x[0] = kTryAgain);
        const int64_t pts = int64_t(c.x[4]);
        const uint32_t flags = uint32_t(c.x[5]);
        if (d->frames_in++ == 0)
            log("movie: first input frame, %d bytes, pts %lld, flags %#x", int(c.x[3]), (long long)pts, flags);
        bool output = true;
        bool input_available = false;  // v3.34: set when an input index returns to free_inputs (directly or via pump)
#if defined(__ANDROID__)
        if (d->codec) {
            // The bytes are the game's (its input buffer goes back at once): copied for the codec. A picture usually
            // comes out a frame or two later; at the end of the stream everything still inside is waited for.
            const uint8_t* src = d->inputs[index].data() + std::max<int64_t>(0, int64_t(c.x[2]));
            size_t n = std::min<size_t>(size_t(std::max<int64_t>(0, int64_t(c.x[3]))),
                                        d->inputs[index].size() - std::min<size_t>(d->inputs[index].size(), size_t(c.x[2])));
            d->to_codec.push_back({std::vector<uint8_t>(src, src + n), pts, flags & kEndOfStream});
            d->eos_sent |= (flags & kEndOfStream) != 0;
            const uint64_t t0 = plat::monotonic_ns();
            // v3.34: do NOT wait up to 4 ms while holding g_lock; the pump thread already polls every 2 ms
            // and drains to_codec. The EOS loop below (pump 20000) is UNCHANGED.
            output = pump(*d, 0, &input_available);
            for (int k = 0; (flags & kEndOfStream) && !d->codec_eos && k < 100 && d->free_slot() >= 0; k++)
                output |= pump(*d, 20000, &input_available);
            d->win.send_wait_ns += plat::monotonic_ns() - t0;
            d->win.sent++;
            d->last_sent_ns = plat::monotonic_ns(), d->starve_logged = false, d->last_sent_pts = pts;
        } else
#endif
            d->emit(pts, flags & kEndOfStream);
        // v3.34: input backpressure — return the index at once only while the codec queue has room; otherwise hold
        // it in pending_free_inputs until pump() drains to_codec (the pump thread frees it and signals
        // kInputAvailable within 2 ms). No packets are dropped; the game gets kTryAgain while no slot is free.
#if defined(__ANDROID__)
        if (d->codec && d->to_codec.size() >= size_t(kInputs)) {
            d->pending_free_inputs.push_back(index);
        } else {
            d->free_inputs.push_back(index);
            input_available = true;
        }
#else
        d->free_inputs.push_back(index);
        input_available = true;
#endif
        if (!d->format_sent) d->format_sent = true, events.push_back(d->events[kFormatChanged]);
        if (output) events.push_back(d->events[kOutputAvailable]);
        if (input_available) events.push_back(d->events[kInputAvailable]);
    }
    signal_all(c, events);
    c.x[0] = 0;
}

// Status AcquireOutputBufferIndex(int* index, int64_t* pts, uint32_t* flags, int* more)
void DecoderAcquireOutputBufferIndex(CPU& c) {
    std::lock_guard lk(g_lock);
    Decoder* d = decoder(c.x[0]);
#if defined(__ANDROID__)
    // v3.34: plain pump(*d, 0) on purpose — this path collects no events, so it must not free held-back input
    // indices (the feeder would never wake); the pump thread frees them and signals within 2 ms.
    if (d && d->ready.empty()) pump(*d, 0);
#endif
    if (d && d->ready.empty()) d->win.empty_acquires++;
    if (!d || d->ready.empty()) return void(c.x[0] = kTryAgain);
    int index = d->ready.front();
    d->ready.pop_front();
    ev_trace("acquired", index, int(d->ready.size()));
    d->win.acquired++;
    if (c.x[1]) st<int32_t>(c.x[1], index);
    if (c.x[2]) st<int64_t>(c.x[2], d->outputs[index].pts);
    if (c.x[3]) st<uint32_t>(c.x[3], d->outputs[index].flags);
    if (c.x[4]) st<int32_t>(c.x[4], int32_t(d->ready.size()));
    c.x[0] = 0;
}

// The frame into the client's memory: black NV12 at our layout (GetOutputBufferFormat).
void fill_black(const Decoder& d, uint64_t buffer) {
    uint8_t* base = reinterpret_cast<uint8_t*>(ld<uint64_t>(buffer + kBufBase));
    uint64_t cap = ld<uint64_t>(buffer + kBufCapacity);
    if (!base || !cap) return;
    uint64_t y = std::min<uint64_t>(cap, uint64_t(d.stride()) * d.rows());
    std::memset(base, 16, y);
    std::memset(base + y, 128, std::min<uint64_t>(cap - y, d.nv12_size() - y));
    st<int32_t>(buffer + kBufOffset, 0);
    st<int32_t>(buffer + kBufSize, int32_t(std::min<uint64_t>(cap, d.nv12_size())));
}

// Status GetOutputBuffer(int index, Buffer*) and GetOutputBuffer(int index, Buffer*, MediaData*)
void DecoderGetOutputBuffer(CPU& c) {
    std::lock_guard lk(g_lock);
    Decoder* d = decoder(c.x[0]);
    int index = int(c.x[1]);
    if (!d || index < 0 || index >= output_slots() || !d->outputs[index].busy || !c.x[2]) return void(c.x[0] = kTryAgain);
    static bool said = false;
    if (!said) said = true, log("movie: output format %u (4: NV12), frame %dx%d", d->format, d->width, d->height);
    const std::vector<uint8_t>& frame = d->frames[index];
    uint8_t* base = reinterpret_cast<uint8_t*>(ld<uint64_t>(c.x[2] + kBufBase));
    uint64_t cap = ld<uint64_t>(c.x[2] + kBufCapacity);
    const uint64_t t0 = plat::monotonic_ns();
    if (d->is_audio()) {
        // v3.21: audio decoders carry raw PCM, not NV12 — copy the bytes as-is;
        // an empty frame is silence (size 0), not NV12 black.
        // v3.35: if the caller hands us a Buffer with no storage yet (base==0 or cap==0),
        // point the Buffer at the decoder's internal frame instead of copying nothing.
        uint64_t copied = 0;
        if (!frame.empty()) {
            if (base && cap) {
                copied = std::min<uint64_t>(cap, frame.size());
                std::memcpy(base, frame.data(), copied);
            } else {
                copied = frame.size();
                st<uint64_t>(c.x[2] + kBufBase, reinterpret_cast<uint64_t>(frame.data()));
                st<uint64_t>(c.x[2] + kBufCapacity, copied);
            }
        }
        st<int32_t>(c.x[2] + kBufOffset, 0);
        st<int32_t>(c.x[2] + kBufSize, int32_t(copied));
        static int s_aud_log = 0;
        if (++s_aud_log <= 10)
            log("movie: audio GetOutputBuffer idx=%d frame=%zu base=%p cap=%llu -> size=%llu",
                index, frame.size(), (void*)base, (unsigned long long)cap, (unsigned long long)copied);
    } else {
        // The game's textures over this memory are write-watched (a fault per 4 KB page otherwise: 760 per 1080p frame).
        if (base && cap) plat::write_watch_will_write(reinterpret_cast<uint64_t>(base), std::min<uint64_t>(cap, d->nv12_size()));
        if (!frame.empty() && base && cap) {  // a decoded picture
            std::memcpy(base, frame.data(), std::min<uint64_t>(cap, frame.size()));
            st<int32_t>(c.x[2] + kBufOffset, 0);
            st<int32_t>(c.x[2] + kBufSize, int32_t(std::min<uint64_t>(cap, frame.size())));
        } else {
            fill_black(*d, c.x[2]);
        }
    }
    const uint64_t t1 = plat::monotonic_ns();
    d->win.copy_ns += t1 - t0;
    d->win.got++;
    d->last_got_pts = d->outputs[index].pts;
    g_movie_last_pts = d->last_got_pts, g_movie_gots++;
    ev_trace("taken", index, int(reinterpret_cast<uint64_t>(base) & 0xfffffff));
    if (d->last_got_ns) d->win.max_got_gap_ns = std::max(d->win.max_got_gap_ns, t1 - d->last_got_ns);
    d->last_got_ns = t1;
    d->frames_out++;
    c.x[0] = 0;
}
void DecoderGetOutputBufferWithFormat(CPU& c) {
    const uint64_t self = c.x[0], md = c.x[3];
    DecoderGetOutputBuffer(c);
    std::lock_guard lk(g_lock);
    if (Decoder* d = decoder(self); d && c.x[0] == 0) put_format(*d, md);
}

// Status GetOutputBufferSize(int* size, int* ?)
void DecoderGetOutputBufferSize(CPU& c) {
    std::lock_guard lk(g_lock);
    Decoder* d = decoder(c.x[0]);
    if (!d) return void(c.x[0] = kTryAgain);
    if (c.x[1]) st<int32_t>(c.x[1], d->is_audio() ? 16384 : int32_t(d->nv12_size()));
    if (c.x[2]) st<int32_t>(c.x[2], output_slots());
    c.x[0] = 0;
}

// Status ReleaseOutputBufferIndex(int index)
void DecoderReleaseOutputBufferIndex(CPU& c) {
    uint64_t output_event = 0;
    uint64_t input_event = 0;  // v3.34: pump() may free a held-back input index below
    {
        std::lock_guard lk(g_lock);
        Decoder* d = decoder(c.x[0]);
        int index = int(c.x[1]);
        if (d && index >= 0 && index < output_slots()) {
            d->outputs[index].busy = false;
            d->win.released++;
            ev_trace("released", index);
            if (!d->pending.empty()) {  // a slot is free again for a frame that waited
                auto [pts, flags] = d->pending.front();
                d->pending.pop_front();
                d->emit(pts, flags);
                output_event = d->events[kOutputAvailable];
            }
#if defined(__ANDROID__)
            // A picture the codec held for want of a slot; after the end of stream, the last ones are waited for.
            bool freed = false;
            for (int k = 0; k < (d->eos_sent && !d->codec_eos ? 50 : 1) && d->codec; k++)
                if (pump(*d, d->eos_sent && !d->codec_eos ? 20000 : 0, &freed)) {
                    output_event = d->events[kOutputAvailable];
                    break;
                }
            if (freed) input_event = d->events[kInputAvailable];
#endif
        }
    }
    signal(c, output_event);
    signal(c, input_event);
    c.x[0] = 0;
}

// Status GetOutputBufferFormat(int index, MediaData*)
void DecoderGetOutputBufferFormat(CPU& c) {
    std::lock_guard lk(g_lock);
    Decoder* d = decoder(c.x[0]);
    if (d) put_format(*d, c.x[2]);
    c.x[0] = d ? 0 : kTryAgain;
}

void DecoderGetLastError(CPU& c) { c.x[0] = 0; }

const std::array<const char*, 19> kVtable = {
    "movie::Decoder::~Decoder", "movie::Decoder::~Decoder (deleting)", "movie::Decoder::Configure",
    "movie::Decoder::RegisterClientEvents", "movie::Decoder::GetOutputFormat", "movie::Decoder::Start",
    "movie::Decoder::Stop", "movie::Decoder::Reset", "movie::Decoder::Flush",
    "movie::Decoder::AcquireInputBufferIndex", "movie::Decoder::GetInputBuffer",
    "movie::Decoder::SendInputBufferForDecode", "movie::Decoder::AcquireOutputBufferIndex",
    "movie::Decoder::GetOutputBuffer", "movie::Decoder::GetOutputBufferSize",
    "movie::Decoder::ReleaseOutputBufferIndex", "movie::Decoder::GetLastError",
    "movie::Decoder::GetOutputBuffer (format)", "movie::Decoder::GetOutputBufferFormat"};

// Decoder::Decoder(DecoderType, DecoderOutputFormat, DecoderMode, int priority)
void DecoderCtor(CPU& c) {
    static uint64_t vtable[kVtable.size()];
    static std::once_flag once;
    std::call_once(once, [] {
        for (size_t k = 0; k < kVtable.size(); k++) vtable[k] = hle_address(kVtable[k]);
    });
    const uint64_t self = c.x[0];
    auto d = std::make_unique<Decoder>();
    d->type = uint32_t(c.x[1]), d->format = uint32_t(c.x[2]), d->mode = uint32_t(c.x[3]);
    log("movie: Decoder(type %u, output format %u, mode %u, priority %d) at present %llu, %.1f s", d->type, d->format,
        d->mode, int(c.x[4]), (unsigned long long)g_frame.load(), double(plat::monotonic_ns()) / 1e9);
    std::lock_guard lk(g_lock);
    const uint64_t id = g_next_id++;
    g_decoders[id] = std::move(d);
    st<uint64_t>(self, reinterpret_cast<uint64_t>(vtable));
    st<uint64_t>(self + 8, id);
}

// bool CreateVp9DecoderConfigurationData(int width, int height, int frame rate x 1000, MediaData*)
void CreateVp9DecoderConfigurationData(CPU& c) {
    const int32_t w = int32_t(c.x[0]), h = int32_t(c.x[1]);
    const uint64_t md = c.x[3];
    if (MediaMap* m = media(md)) (*m)["mime"].s = "video/x-vnd.on2.vp9";
    md_set(md, "width", w);
    md_set(md, "height", h);
    md_set(md, "frame-rate", int32_t(c.x[2]));
    md_set(md, "max-input-size", std::max(1 << 20, w * h * 3 / 2));
    c.x[0] = 1;
}

int32_t g_priority = 16;
void SetAllocator(CPU& c) { c.x[0] = 0; }  // our buffers are host memory
void SetCoreMask(CPU& c) { c.x[0] = 0; }
void SetThreadPriority(CPU& c) {
    g_priority = int32_t(c.x[0]);
    c.x[0] = 0;
}
void GetThreadPriority(CPU& c) { c.x[0] = uint32_t(g_priority); }

// ---- movie::Extractor (HLE, v3.21 Path B Argon) --------------------------------------------------
// The native Extractor lives in subsdk3, whose init_array never runs, so its SetDataSource deadlocks on
// uninitialized sync objects. The HLE replacement demuxes with Android's AMediaExtractor over the in-memory
// file bytes (read from the RomFS image, the same file the game's ClientStreamReader wraps).
// Vtable slot map (evidence: MAIN call-site decodes + the v3.20 log's subsdk3 exports; see build report):
//   0x00 dtor (complete) — standard Itanium position, not observed
//   0x08 dtor (deleting) — standard Itanium position, not observed
//   0x10 SetDataSource(const char*) — PROVEN (MoviePlayer::SetDataSource PKc 0x400007e95c)
//   0x18 SetDataSource(const void*, int) — PROVEN (MoviePlayer::SetDataSource PKvi 0x400007eea8)
//   0x20 GetTrackCount(int*) — PROVEN (0x4000080770)
//   0x28 GetTrackConfiguration(int, MediaData*) — PROVEN (SelectVideoTrack 0x4000080620)
//   0x30 SelectTrack(int) — PROVEN (SelectVideoTrack)
//   0x38 UnselectTrack(int) — PROVEN (UnSelectTrack 0x4000080924)
//   0x40 SeekTo(long) — PROVEN (Seek 0x4000081034)
//   0x48 GetTrackIndexForAvailableData(unsigned long*) — PROVEN (CheckForInputBuffers 0x4000082b80)
//   0x50 Read(Buffer*) — PROVEN (ReadInputDataFromExtractorSendTodecoder 0x4000082a54)
//   0x58 Advance() — PROVEN (same function)
//   0x60 GetSampleTime(long*) — PROVEN (same function)
//   0x68 GetSampleMetaData(MediaData*) — BEST EFFORT, never observed called
//   0x70 GetBufferedRange(long*, long*) — BEST EFFORT, never observed called
//   0x78 SetDataSource(ClientStreamReader*, const char*) — PROVEN (blr at 0x400007ee6c)
constexpr uint32_t kMovieError = 0x4000;  // the game's own movie error result

struct HleExtractor {
#if defined(__ANDROID__)
    AMediaExtractor* ex = nullptr;
    AMediaDataSource* ds = nullptr;
#endif
    std::vector<uint8_t> stream_buf;      // the whole file in memory
    std::vector<MediaMap> track_configs;  // game-visible track index -> MediaData fields
    std::vector<size_t> track_map;        // game-visible track index -> AMediaExtractor track index
    int64_t duration_us = 0;
};

std::unordered_map<uint64_t, std::unique_ptr<HleExtractor>> g_extractors;
uint64_t g_next_ext_id = 1;

HleExtractor* extractor(uint64_t self) {
    if (!self) return nullptr;
    uint64_t id = ld<uint64_t>(self + 8);
    auto it = g_extractors.find(id);
    return it != g_extractors.end() ? it->second.get() : nullptr;
}

#if defined(__ANDROID__)
ssize_t ext_read_at(void* userdata, off64_t offset, void* buffer, size_t size) {
    auto* e = static_cast<HleExtractor*>(userdata);
    if (!e || offset < 0 || size_t(offset) >= e->stream_buf.size()) return -1;
    size_t n = std::min(size, e->stream_buf.size() - size_t(offset));
    std::memcpy(buffer, e->stream_buf.data() + offset, n);
    return ssize_t(n);
}
ssize_t ext_get_size(void* userdata) {
    auto* e = static_cast<HleExtractor*>(userdata);
    return e ? ssize_t(e->stream_buf.size()) : 0;
}
void ext_close(void* userdata) { (void)userdata; }  // the HleExtractor owns the buffer; nothing to close

void copy_amediaformat_to_mediamap(AMediaFormat* fmt, MediaMap& out) {
    auto set_i = [&out](const char* key, int32_t v) {
        out[key].i = v;
        out[key].i64 = v;
    };
    const char* s = nullptr;
    int32_t i32 = 0;
    int64_t i64 = 0;
    void* buf = nullptr;
    size_t buf_size = 0;
    if (AMediaFormat_getString(fmt, AMEDIAFORMAT_KEY_MIME, &s) && s) out["mime"].s = s;
    if (AMediaFormat_getInt32(fmt, AMEDIAFORMAT_KEY_WIDTH, &i32)) set_i("width", i32);
    if (AMediaFormat_getInt32(fmt, AMEDIAFORMAT_KEY_HEIGHT, &i32)) set_i("height", i32);
    if (AMediaFormat_getInt32(fmt, AMEDIAFORMAT_KEY_SAMPLE_RATE, &i32)) set_i("sample-rate", i32);
    if (AMediaFormat_getInt32(fmt, AMEDIAFORMAT_KEY_CHANNEL_COUNT, &i32)) set_i("channel-count", i32);
    if (AMediaFormat_getInt32(fmt, AMEDIAFORMAT_KEY_BIT_RATE, &i32)) set_i("bit-rate", i32);
    if (AMediaFormat_getInt32(fmt, AMEDIAFORMAT_KEY_FRAME_RATE, &i32)) set_i("frame-rate", i32);
    if (AMediaFormat_getInt32(fmt, AMEDIAFORMAT_KEY_MAX_INPUT_SIZE, &i32)) set_i("max-input-size", i32);
    if (AMediaFormat_getInt64(fmt, AMEDIAFORMAT_KEY_DURATION, &i64)) {
        out["durationUs"].i64 = i64;
        out["durationUs"].i = int32_t(i64);
    }
    if (AMediaFormat_getBuffer(fmt, "csd-0", &buf, &buf_size) && buf && buf_size)
        out["csd-0"].data.assign(static_cast<uint8_t*>(buf), static_cast<uint8_t*>(buf) + buf_size);
    if (AMediaFormat_getBuffer(fmt, "csd-1", &buf, &buf_size) && buf && buf_size)
        out["csd-1"].data.assign(static_cast<uint8_t*>(buf), static_cast<uint8_t*>(buf) + buf_size);
    if (AMediaFormat_getBuffer(fmt, "csd-2", &buf, &buf_size) && buf && buf_size)
        out["csd-2"].data.assign(static_cast<uint8_t*>(buf), static_cast<uint8_t*>(buf) + buf_size);
}
#endif

// Read a RomFS file (guest path like "rom:/data/root/data/opv/opv01.mkv") into a buffer.
// The RomFS key must match the dumped path exactly (nxgame.h: "As dumped"), so the
// guest path is mapped to TRIO-TRY candidates (hle_fs.cpp v204_trio_bytes_for_open):
// candidate[0] is the path as-is, candidate[1] is "root/data/" + core where core is
// the path with leading data/ root/ .smash/ segments stripped repeatedly.
// Images are tried base-first, update-second (v2.49 convention); a short read from
// an image whose blocks live in the other falls through to the next candidate/image.
// v3.23: mirrors the file-serving fallback order in hle_fs.cpp OpenFile — the file
// may live INSIDE a pack, not as a top-level RomFS entry (v3.22 proved
// root/data/opv/opv01.mkv is a trio-pack entry, not a RomFS entry):
//   Layer 1: RomFS find per candidate (base then update, existing).
//   Layer 2: pack_bytes_for_open per candidate (.dat fileinfo packs).
//   Layer 3: trio_bytes_for_open(rel) once (FPD .bin trio packs; it maps
//   candidates internally — caller passes rel only).
bool ext_read_romfs(const std::string& guest_path, std::vector<uint8_t>& out) {
    std::string rel = guest_path;
    if (rel.rfind("rom:", 0) == 0) rel = rel.substr(4);
    rel = game_image_path(rel);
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
    if (cands.size() > 1)
        log("movie: Extractor: reading '%s' as candidates [%s | %s]", guest_path.c_str(), cands[0].c_str(),
            cands[1].c_str());
    else
        log("movie: Extractor: reading '%s' as candidates [%s]", guest_path.c_str(), cands[0].c_str());
    const nxi::GameImage* imgs[2] = {game_image(), update_image()};
    // Layer 1: RomFS find per candidate (base then update); full read required.
    for (const std::string& k : cands) {
        for (const nxi::GameImage* img : imgs) {
            if (!img) continue;
            const nxi::GameImage::Entry* e = img->find(k);
            if (!e || e->size == 0) continue;
            out.resize(e->size);
            uint64_t n = img->read(*e, 0, out.data(), e->size);
            if (n == e->size) {
                log("movie: Extractor: read '%s' via RomFS key=[%s] size=%llu", guest_path.c_str(), k.c_str(),
                    (unsigned long long)e->size);
                return true;
            }
            log("movie: Extractor: short read of '%s' (%llu of %llu bytes)", k.c_str(), (unsigned long long)n,
                (unsigned long long)e->size);
            out.clear();
        }
    }
    // Layer 2: .dat pack fallback per candidate (mirrors OpenFile hle_fs.cpp:1621).
    for (const std::string& k : cands) {
        std::vector<char> pack_bytes;
        if (pack_bytes_for_open(k, pack_bytes)) {
            out.assign(pack_bytes.begin(), pack_bytes.end());
            log("movie: Extractor: read '%s' via pack key=[%s] size=%zu", guest_path.c_str(), k.c_str(),
                pack_bytes.size());
            return true;
        }
    }
    // Layer 3: trio .bin pack fallback (mirrors OpenFile hle_fs.cpp:1642);
    // candidate mapping happens inside trio_bytes_for_open — pass rel only.
    std::string hit_key, hit_trio;
    if (trio_bytes_for_open(rel, out, hit_key, hit_trio)) {
        log("movie: Extractor: read '%s' via TRIO key=[%s] trio=[%s] size=%zu", guest_path.c_str(),
            hit_key.c_str(), hit_trio.c_str(), out.size());
        return true;
    }
    if (cands.size() > 1)
        log("movie: Extractor: no entry for '%s' (tried candidates [%s | %s]; layers RomFS / pack / TRIO)",
            guest_path.c_str(), cands[0].c_str(), cands[1].c_str());
    else
        log("movie: Extractor: no entry for '%s' (tried candidates [%s]; layers RomFS / pack / TRIO)",
            guest_path.c_str(), cands[0].c_str());
    return false;
}

#if defined(__ANDROID__)
// Open the in-memory file with AMediaExtractor and parse its tracks into track_configs
// (game-visible) + track_map (game index -> real index). Returns 0 on success.
// Called with g_lock held; the data-source callbacks only memcpy from stream_buf.
uint32_t ext_open(HleExtractor* e, std::vector<uint8_t>&& buf, const std::string& path) {
    if (e->ex) AMediaExtractor_delete(e->ex);
    if (e->ds) AMediaDataSource_delete(e->ds);
    e->ex = nullptr;
    e->ds = nullptr;
    e->track_configs.clear();
    e->track_map.clear();
    e->duration_us = 0;
    e->stream_buf = std::move(buf);
    e->ex = AMediaExtractor_new();
    if (!e->ex) return kMovieError;
    e->ds = AMediaDataSource_new();
    if (!e->ds) {
        AMediaExtractor_delete(e->ex);
        e->ex = nullptr;
        return kMovieError;
    }
    AMediaDataSource_setUserdata(e->ds, e);
    AMediaDataSource_setReadAt(e->ds, ext_read_at);
    AMediaDataSource_setGetSize(e->ds, ext_get_size);
    AMediaDataSource_setClose(e->ds, ext_close);
    if (AMediaExtractor_setDataSourceCustom(e->ex, e->ds) != AMEDIA_OK) {
        log("movie: Extractor: AMediaExtractor cannot open '%s' (%zu bytes)", path.c_str(), e->stream_buf.size());
        AMediaExtractor_delete(e->ex);
        e->ex = nullptr;
        AMediaDataSource_delete(e->ds);
        e->ds = nullptr;
        return kMovieError;
    }
    size_t n = AMediaExtractor_getTrackCount(e->ex);
    for (size_t i = 0; i < n; i++) {
        AMediaFormat* fmt = AMediaExtractor_getTrackFormat(e->ex, i);
        if (!fmt) continue;
        MediaMap mm;
        copy_amediaformat_to_mediamap(fmt, mm);
        int64_t dur = 0;
        if (AMediaFormat_getInt64(fmt, AMEDIAFORMAT_KEY_DURATION, &dur) && dur > e->duration_us)
            e->duration_us = dur;
        const std::string& mime = mm["mime"].s;
        if (mime == "audio/opus") {
            // The game's classifier only knows AAC + Vorbis; an Opus track would never
            // be selected, so hide it entirely and let the video play.
            log("movie: Extractor: track %zu is Opus audio — hidden from the game", i);
            AMediaFormat_delete(fmt);
            continue;
        }
        e->track_map.push_back(i);
        e->track_configs.push_back(std::move(mm));
        AMediaFormat_delete(fmt);
    }
    // v3.27: remember the first video track's dimensions for the
    // Open-dimension fix (movie_video_size above). Reset first so a
    // later open without a video track does not leave stale values.
    g_movie_video_w.store(0, std::memory_order_relaxed);
    g_movie_video_h.store(0, std::memory_order_relaxed);
    for (const MediaMap& mm : e->track_configs) {
        auto mit = mm.find("mime");
        if (mit == mm.end() || mit->second.s.rfind("video/", 0) != 0) continue;
        auto wit = mm.find("width");
        auto hit = mm.find("height");
        if (wit != mm.end() && hit != mm.end() && wit->second.i > 0 && hit->second.i > 0) {
            g_movie_video_w.store(wit->second.i, std::memory_order_relaxed);
            g_movie_video_h.store(hit->second.i, std::memory_order_relaxed);
        }
        break;
    }
    log("movie: Extractor opened '%s' (%zu bytes, %zu tracks, %zu visible, duration %.1f s)", path.c_str(),
        e->stream_buf.size(), n, e->track_configs.size(), double(e->duration_us) / 1e6);
    return e->track_configs.empty() ? kMovieError : 0;
}
#endif

// The Extractor vtable, in its order (see the slot map above).
static const std::array<const char*, 16> kExtVtable = {
    "movie::Extractor::~Extractor",                    // 0x00
    "movie::Extractor::~Extractor (deleting)",         // 0x08
    "movie::Extractor::SetDataSource",                 // 0x10 (const char*)
    "movie::Extractor::SetDataSource (data)",          // 0x18 (const void*, int)
    "movie::Extractor::GetTrackCount",                 // 0x20
    "movie::Extractor::GetTrackConfiguration",         // 0x28
    "movie::Extractor::SelectTrack",                   // 0x30
    "movie::Extractor::UnselectTrack",                 // 0x38
    "movie::Extractor::SeekTo",                        // 0x40
    "movie::Extractor::GetTrackIndexForAvailableData", // 0x48
    "movie::Extractor::Read",                          // 0x50
    "movie::Extractor::Advance",                       // 0x58
    "movie::Extractor::GetSampleTime",                 // 0x60
    "movie::Extractor::GetSampleMetaData",             // 0x68 (best effort)
    "movie::Extractor::GetBufferedRange",              // 0x70 (best effort)
    "movie::Extractor::SetDataSource (reader)",        // 0x78 (ClientStreamReader*, const char*)
};

void ExtractorCtor(CPU& c) {
    static uint64_t vtable[kExtVtable.size()];
    static std::once_flag once;
    std::call_once(once, [] {
        for (size_t k = 0; k < kExtVtable.size(); k++) vtable[k] = hle_address(kExtVtable[k]);
    });
    const uint64_t self = c.x[0];
    auto e = std::make_unique<HleExtractor>();
    std::lock_guard lk(g_lock);
    const uint64_t id = g_next_ext_id++;
    g_extractors[id] = std::move(e);
    st<uint64_t>(self, reinterpret_cast<uint64_t>(vtable));
    st<uint64_t>(self + 8, id);
    log("movie: Extractor() id %llu at 0x%llx", (unsigned long long)id, (unsigned long long)self);
}

void ExtractorDtor(CPU& c) {
    const uint64_t self = c.x[0];
    std::lock_guard lk(g_lock);
    uint64_t id = ld<uint64_t>(self + 8);
    auto it = g_extractors.find(id);
    if (it == g_extractors.end()) return;
    HleExtractor* e = it->second.get();
#if defined(__ANDROID__)
    if (e->ex) AMediaExtractor_delete(e->ex);
    if (e->ds) AMediaDataSource_delete(e->ds);
#endif
    g_extractors.erase(it);
    st<uint64_t>(self + 8, 0);
}

void ExtractorDeletingDtor(CPU& c) {
    const uint64_t self = c.x[0];
    ExtractorDtor(c);
    static const uint64_t del = find_symbol("_ZdlPv");
    if (del) {
        c.x[0] = self;
        call(c, del);
    }
}

// No-op: the HLE Extractor is set up in SetDataSource, not Init.
void ExtractorInit(CPU& c) { c.x[0] = 0; }

// Status SetDataSource(const char* path)
void ExtractorSetDataSourcePath(CPU& c) {
    const uint64_t self = c.x[0];
    std::string path = c.x[1] ? std::string(reinterpret_cast<const char*>(c.x[1])) : std::string();
    std::vector<uint8_t> buf;
    bool ok = ext_read_romfs(path, buf);
    std::lock_guard lk(g_lock);
    HleExtractor* e = extractor(self);
    if (!e) return void(c.x[0] = kMovieError);
    if (!ok || buf.empty()) {
        log("movie: Extractor::SetDataSource(path): cannot read '%s'", path.c_str());
        return void(c.x[0] = kMovieError);
    }
#if defined(__ANDROID__)
    c.x[0] = ext_open(e, std::move(buf), path);
#else
    (void)e;
    c.x[0] = kMovieError;
#endif
}

// Status SetDataSource(const void* data, int size)
void ExtractorSetDataSourceData(CPU& c) {
    const uint64_t self = c.x[0];
    const uint8_t* data = reinterpret_cast<const uint8_t*>(c.x[1]);
    const int64_t size = int64_t(int32_t(c.x[2]));
    std::vector<uint8_t> buf;
    if (data && size > 0) buf.assign(data, data + size);
    std::lock_guard lk(g_lock);
    HleExtractor* e = extractor(self);
    if (!e) return void(c.x[0] = kMovieError);
    if (buf.empty()) {
        log("movie: Extractor::SetDataSource(data): empty data");
        return void(c.x[0] = kMovieError);
    }
#if defined(__ANDROID__)
    c.x[0] = ext_open(e, std::move(buf), "<memory>");
#else
    (void)e;
    c.x[0] = kMovieError;
#endif
}

// Status SetDataSource(ClientStreamReader* reader, const char* path)
// The game's reader is not used: the bytes come from the RomFS image, the same file it wraps.
void ExtractorSetDataSourceReader(CPU& c) {
    const uint64_t self = c.x[0];
    const uint64_t reader = c.x[1];
    std::string path = c.x[2] ? std::string(reinterpret_cast<const char*>(c.x[2])) : std::string();
    // Read the file first (slow I/O, no lock held).
    std::vector<uint8_t> buf;
    bool ok = ext_read_romfs(path, buf);
    std::lock_guard lk(g_lock);
    HleExtractor* e = extractor(self);
    if (!e) return void(c.x[0] = kMovieError);
    if (!ok || buf.empty()) {
        log("movie: Extractor::SetDataSource: cannot read '%s' (reader 0x%llx)", path.c_str(),
            (unsigned long long)reader);
        return void(c.x[0] = kMovieError);
    }
#if defined(__ANDROID__)
    c.x[0] = ext_open(e, std::move(buf), path);
#else
    (void)e;
    c.x[0] = kMovieError;
#endif
}

// Status GetTrackCount(int* out)
void ExtractorGetTrackCount(CPU& c) {
    std::lock_guard lk(g_lock);
    HleExtractor* e = extractor(c.x[0]);
    if (!e) return void(c.x[0] = kMovieError);
    if (c.x[1]) st<int32_t>(c.x[1], int32_t(e->track_configs.size()));
    c.x[0] = 0;
}

// Status GetTrackConfiguration(int index, MediaData* md)
void ExtractorGetTrackConfiguration(CPU& c) {
    std::lock_guard lk(g_lock);
    HleExtractor* e = extractor(c.x[0]);
    const int index = int32_t(c.x[1]);
    if (!e || index < 0 || size_t(index) >= e->track_configs.size() || !c.x[2])
        return void(c.x[0] = kMovieError);
    if (MediaMap* m = media(c.x[2])) *m = e->track_configs[size_t(index)];
    c.x[0] = 0;
}

// Status SelectTrack(int index)
void ExtractorSelectTrack(CPU& c) {
    std::lock_guard lk(g_lock);
    HleExtractor* e = extractor(c.x[0]);
    const int index = int32_t(c.x[1]);
    if (!e || index < 0 || size_t(index) >= e->track_map.size()) return void(c.x[0] = kMovieError);
#if defined(__ANDROID__)
    c.x[0] = AMediaExtractor_selectTrack(e->ex, e->track_map[size_t(index)]) == AMEDIA_OK ? 0 : kMovieError;
#else
    c.x[0] = kMovieError;
#endif
}

// Status UnselectTrack(int index)
void ExtractorUnselectTrack(CPU& c) {
    std::lock_guard lk(g_lock);
    HleExtractor* e = extractor(c.x[0]);
    const int index = int32_t(c.x[1]);
    if (!e || index < 0 || size_t(index) >= e->track_map.size()) return void(c.x[0] = kMovieError);
#if defined(__ANDROID__)
    c.x[0] = AMediaExtractor_unselectTrack(e->ex, e->track_map[size_t(index)]) == AMEDIA_OK ? 0 : kMovieError;
#else
    c.x[0] = kMovieError;
#endif
}

// Status SeekTo(long positionUs)
void ExtractorSeekTo(CPU& c) {
    std::lock_guard lk(g_lock);
    HleExtractor* e = extractor(c.x[0]);
    if (!e) return void(c.x[0] = kMovieError);
#if defined(__ANDROID__)
    c.x[0] = AMediaExtractor_seekTo(e->ex, int64_t(c.x[1]), AMEDIAEXTRACTOR_SEEK_NEXT_SYNC) == AMEDIA_OK
                 ? 0
                 : kMovieError;
#else
    c.x[0] = kMovieError;
#endif
}

// Status GetTrackIndexForAvailableData(unsigned long* out)
void ExtractorGetTrackIndexForAvailableData(CPU& c) {
    std::lock_guard lk(g_lock);
    HleExtractor* e = extractor(c.x[0]);
    if (!e) return void(c.x[0] = kMovieError);
#if defined(__ANDROID__)
    int real = AMediaExtractor_getSampleTrackIndex(e->ex);
    if (real < 0) return void(c.x[0] = kMovieError);
    for (size_t k = 0; k < e->track_map.size(); k++) {
        if (e->track_map[k] == size_t(real)) {
            if (c.x[1]) st<uint64_t>(c.x[1], uint64_t(k));
            return void(c.x[0] = 0);
        }
    }
    c.x[0] = kMovieError;
#else
    c.x[0] = kMovieError;
#endif
}

// Status Read(Buffer* buf)
// v3.24 diagnostic: log the FIRST successful read only, and every failure with its reason.
void ExtractorRead(CPU& c) {
    std::lock_guard lk(g_lock);
    HleExtractor* e = extractor(c.x[0]);
    if (!e || !c.x[1]) {
        log("movie: Extractor: Read fail, no extractor or null buffer");
        return void(c.x[0] = kMovieError);
    }
#if defined(__ANDROID__)
    uint8_t* base = reinterpret_cast<uint8_t*>(ld<uint64_t>(c.x[1] + kBufBase));
    uint64_t cap = ld<uint64_t>(c.x[1] + kBufCapacity);
    if (!base || !cap) {
        log("movie: Extractor: Read fail, no base/cap");
        return void(c.x[0] = kMovieError);
    }
    ssize_t n = AMediaExtractor_readSampleData(e->ex, base, size_t(cap));
    if (n < 0) {
        log("movie: Extractor: Read fail, readSampleData=%lld", (long long)n);
        return void(c.x[0] = kMovieError);
    }
    static bool s_read_ok_logged = false;
    if (!s_read_ok_logged) {
        s_read_ok_logged = true;
        log("movie: Extractor: Read ok, %llu bytes", (unsigned long long)n);
    }
    st<int32_t>(c.x[1] + kBufOffset, 0);
    st<int32_t>(c.x[1] + kBufSize, int32_t(n));
    c.x[0] = 0;
#else
    c.x[0] = kMovieError;
#endif
}

// Status Advance()
void ExtractorAdvance(CPU& c) {
    std::lock_guard lk(g_lock);
    HleExtractor* e = extractor(c.x[0]);
    if (!e) return void(c.x[0] = kMovieError);
#if defined(__ANDROID__)
    (void)AMediaExtractor_advance(e->ex);
    c.x[0] = 0;
#else
    c.x[0] = kMovieError;
#endif
}

// Status GetSampleTime(long* out)
void ExtractorGetSampleTime(CPU& c) {
    std::lock_guard lk(g_lock);
    HleExtractor* e = extractor(c.x[0]);
    if (!e) return void(c.x[0] = kMovieError);
#if defined(__ANDROID__)
    if (c.x[1]) st<int64_t>(c.x[1], AMediaExtractor_getSampleTime(e->ex));
    c.x[0] = 0;
#else
    c.x[0] = kMovieError;
#endif
}

// Status GetSampleMetaData(MediaData* md) — best effort: never observed called.
void ExtractorGetSampleMetaData(CPU& c) {
    std::lock_guard lk(g_lock);
    HleExtractor* e = extractor(c.x[0]);
    if (!e || !c.x[1]) return void(c.x[0] = kMovieError);
#if defined(__ANDROID__)
    md_set64(c.x[1], "sample-time", AMediaExtractor_getSampleTime(e->ex));
    md_set(c.x[1], "sample-flags", int32_t(AMediaExtractor_getSampleFlags(e->ex)));
    c.x[0] = 0;
#else
    c.x[0] = kMovieError;
#endif
}

// Status GetBufferedRange(long* start, long* end) — best effort: never observed called.
// A local file is fully buffered: [0, duration].
void ExtractorGetBufferedRange(CPU& c) {
    std::lock_guard lk(g_lock);
    HleExtractor* e = extractor(c.x[0]);
    if (!e) return void(c.x[0] = kMovieError);
    if (c.x[1]) st<int64_t>(c.x[1], 0);
    if (c.x[2]) st<int64_t>(c.x[2], e->duration_us);
    c.x[0] = 0;
}

}  // namespace

NX_HLE("_ZN5movie12SetAllocatorEPFPvmmS0_EPFvS0_S0_EPFS0_S0_mS0_ES0_", SetAllocator);
NX_HLE("_ZN5movie11SetCoreMaskEm", SetCoreMask);
NX_HLE("_ZN5movie17SetThreadPriorityEi", SetThreadPriority);
NX_HLE("_ZN5movie17GetThreadPriorityEv", GetThreadPriority);
NX_HLE("_ZN5movie33CreateVp9DecoderConfigurationDataEiiiPNS_9MediaDataE", CreateVp9DecoderConfigurationData);
NX_HLE("_ZN5movie9MediaDataC1Ev", MediaDataCtor);
NX_HLE("_ZN5movie9MediaDataD1Ev", MediaDataDtor);
NX_HLE("_ZN5movie9MediaData5ClearEv", MediaDataClear);
NX_HLE("_ZNK5movie9MediaData9FindInt32EPKcPi", MediaDataFindInt32);
NX_HLE("_ZNK5movie9MediaData8FindRectEPKcPiS3_S3_S3_", MediaDataFindRect);
NX_HLE("_ZNK5movie9MediaData9FindInt64EPKcPl", MediaDataFindInt64);
NX_HLE("_ZNK5movie9MediaData10FindStringEPKcPS2_", MediaDataFindString);
NX_HLE("_ZNK5movie9MediaData8FindDataEPKcPPKvPm", MediaDataFindData);
NX_HLE("_ZN5movie9MediaData8SetInt32EPKci", MediaDataSetInt32);
NX_HLE("_ZN5movie9MediaData8SetInt64EPKcl", MediaDataSetInt64);
NX_HLE("_ZN5movie9MediaData9SetStringEPKcS2_", MediaDataSetString);
NX_HLE("_ZN5movie9MediaData7SetDataEPKcPKvm", MediaDataSetData);
NX_HLE("_ZN5movie6BufferC1Ev", BufferCtor);
NX_HLE("_ZN5movie6BufferD1Ev", BufferDtor);
NX_HLE("_ZN5movie6Buffer18SetDataAndCapacityEPvm", BufferSetDataAndCapacity);
NX_HLE("_ZN5movie6Buffer8SetRangeEii", BufferSetRange);
NX_HLE("_ZNK5movie6Buffer4BaseEv", BufferBase);
NX_HLE("_ZNK5movie6Buffer8CapacityEv", BufferCapacity);
// v3.24: the 12 missing Buffer methods (Get/Set*Data, SetNvnDev/Sync = best inference).
NX_HLE("_ZNK5movie6Buffer4SizeEv", BufferSize);
NX_HLE("_ZNK5movie6Buffer6OffsetEv", BufferOffset);
NX_HLE("_ZNK5movie6Buffer4DataEv", BufferData);
NX_HLE("_ZN5movie6BufferC1Em", BufferCtorSize);
NX_HLE("_ZN5movie6BufferC1EPvm", BufferCtorPtr);
NX_HLE("_ZN5movie6BufferC1ERKS0_", BufferCopyCtor);
NX_HLE("_ZN5movie6BufferaSERKS0_", BufferAssign);
NX_HLE("_ZNK5movie6Buffer12GetInt64DataEv", BufferGetInt64Data);
NX_HLE("_ZN5movie6Buffer12SetInt64DataEl", BufferSetInt64Data);
NX_HLE("_ZNK5movie6Buffer13GetUint32DataEv", BufferGetUint32Data);
NX_HLE("_ZN5movie6Buffer13SetUint32DataEj", BufferSetUint32Data);
NX_HLE("_ZNK5movie6Buffer12GetInt32DataEv", BufferGetInt32Data);
NX_HLE("_ZN5movie6Buffer12SetInt32DataEi", BufferSetInt32Data);
NX_HLE("_ZN5movie6Buffer9SetNvnDevEPv", BufferSetNvnDev);
NX_HLE("_ZN5movie6Buffer10SetNvnSyncEPv", BufferSetNvnSync);
NX_HLE("_ZN5movie7DecoderC1ENS_11DecoderTypeENS_19DecoderOutputFormatENS_11DecoderModeEi", DecoderCtor);
// The vtable's entries (kVtable), in its order: subsdk0's _ZTVN5movie7DecoderE.
NX_HLE("movie::Decoder::~Decoder", DecoderDtor);
NX_HLE("movie::Decoder::~Decoder (deleting)", DecoderDeletingDtor);
NX_HLE("movie::Decoder::Configure", DecoderConfigure);
NX_HLE("movie::Decoder::RegisterClientEvents", DecoderRegisterClientEvents);
NX_HLE("movie::Decoder::GetOutputFormat", DecoderGetOutputFormat);
NX_HLE("movie::Decoder::Start", DecoderStart);
NX_HLE("movie::Decoder::Stop", DecoderStop);
NX_HLE("movie::Decoder::Reset", DecoderStop);
NX_HLE("movie::Decoder::Flush", DecoderFlush);
NX_HLE("movie::Decoder::AcquireInputBufferIndex", DecoderAcquireInputBufferIndex);
NX_HLE("movie::Decoder::GetInputBuffer", DecoderGetInputBuffer);
NX_HLE("movie::Decoder::SendInputBufferForDecode", DecoderSendInputBufferForDecode);
NX_HLE("movie::Decoder::AcquireOutputBufferIndex", DecoderAcquireOutputBufferIndex);
NX_HLE("movie::Decoder::GetOutputBuffer", DecoderGetOutputBuffer);
NX_HLE("movie::Decoder::GetOutputBufferSize", DecoderGetOutputBufferSize);
NX_HLE("movie::Decoder::ReleaseOutputBufferIndex", DecoderReleaseOutputBufferIndex);
NX_HLE("movie::Decoder::GetLastError", DecoderGetLastError);
NX_HLE("movie::Decoder::GetOutputBuffer (format)", DecoderGetOutputBufferWithFormat);
NX_HLE("movie::Decoder::GetOutputBufferFormat", DecoderGetOutputBufferFormat);
// v3.21 Path B Argon: HLE movie::Extractor (AMediaExtractor). The ctor/dtor mangled
// names are what MAIN imports; the "movie::Extractor::..." names are the vtable slots.
NX_HLE("_ZN5movie9ExtractorC1ENS_13ContainerTypeE", ExtractorCtor);
NX_HLE("_ZN5movie9ExtractorC2ENS_13ContainerTypeE", ExtractorCtor);
NX_HLE("_ZN5movie9ExtractorC1ENS_13ContainerTypeEi", ExtractorCtor);
NX_HLE("_ZN5movie9ExtractorC2ENS_13ContainerTypeEi", ExtractorCtor);
NX_HLE("_ZN5movie9ExtractorD1Ev", ExtractorDtor);
NX_HLE("_ZN5movie9ExtractorD2Ev", ExtractorDtor);
NX_HLE("_ZN5movie9ExtractorD0Ev", ExtractorDeletingDtor);
NX_HLE("_ZN5movie9Extractor4InitENS_13ContainerTypeEi", ExtractorInit);
NX_HLE("movie::Extractor::~Extractor", ExtractorDtor);
NX_HLE("movie::Extractor::~Extractor (deleting)", ExtractorDeletingDtor);
NX_HLE("movie::Extractor::SetDataSource", ExtractorSetDataSourcePath);
NX_HLE("movie::Extractor::SetDataSource (data)", ExtractorSetDataSourceData);
NX_HLE("movie::Extractor::GetTrackCount", ExtractorGetTrackCount);
NX_HLE("movie::Extractor::GetTrackConfiguration", ExtractorGetTrackConfiguration);
NX_HLE("movie::Extractor::SelectTrack", ExtractorSelectTrack);
NX_HLE("movie::Extractor::UnselectTrack", ExtractorUnselectTrack);
NX_HLE("movie::Extractor::SeekTo", ExtractorSeekTo);
NX_HLE("movie::Extractor::GetTrackIndexForAvailableData", ExtractorGetTrackIndexForAvailableData);
NX_HLE("movie::Extractor::Read", ExtractorRead);
NX_HLE("movie::Extractor::Advance", ExtractorAdvance);
NX_HLE("movie::Extractor::GetSampleTime", ExtractorGetSampleTime);
NX_HLE("movie::Extractor::GetSampleMetaData", ExtractorGetSampleMetaData);
NX_HLE("movie::Extractor::GetBufferedRange", ExtractorGetBufferedRange);
NX_HLE("movie::Extractor::SetDataSource (reader)", ExtractorSetDataSourceReader);
#if defined(__ANDROID__)
NX_HLE("__movie_pump_thread", movie_pump_thread);
#endif

}  // namespace nx
