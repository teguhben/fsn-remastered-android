// On-device importer (nximport.h). Formats, as Atmosphere/hactool read them:
//   NSP     PFS0: "PFS0", file count, string table size; 0x18-byte entries {offset, size, name offset}; data after it.
//   XCI     gamecard image: 0x1000 header, "HEAD" at 0x100, root HFS0 offset at 0x130 (its header size at 0x138). HFS0 is PFS0
//           with 0x40-byte entries {offset, size, name offset, hashed size, reserved, SHA-256}. The root holds the
//           partitions update / normal / secure (/ logo); the game's NCAs sit in secure (and normal). The update
//           partition carries the console firmware, not the game's patch: it is skipped. A cartridge has no tickets
//           (standard crypto: key area key from prod.keys). A split image (.xc0 .xc1 / .xci.00 .xci.01) is joined.
//   NCA3    0xC00 header, AES-XTS (header_key, 0x200 sectors, big-endian tweak). Section table at 0x240, fs headers at
//           0x400 + 0x200 * i (SHA-256 of each at 0x280). Body: AES-CTR, counter = upper IV (fs header 0x140, u64 LE:
//           generation | secure value << 32) : (absolute NCA offset >> 4). Key: key area slot 2 (key_area_key_*_rev)
//           or the title key (ticket 0x180, decrypted with titlekek_rev; or title.keys).
//   sparse  base NCA of an update-split title (fs header 0x148): a bucket tree {virtual, physical, storage} mapping the
//           section; storage 0 = data at physical_offset + physical, decrypted with its *virtual* counter; storage 1 =
//           zeros (the update replaces it). The table itself sits at physical_offset + table offset and is decrypted
//           with the sparse generation (<< 16) in place of the upper IV's generation.
//   BKTR    the update's patch RomFS (fs header 0x100): an indirect bucket tree {virtual, physical, storage} over
//           storage 0 = the base RomFS section, storage 1 = this section's data, which is AES-CTR-Ex: a second bucket
//           tree {offset, encryption, generation} gives the generation of each piece of the counter.
//   IVFC    RomFS hash tree: levels 0..n-2 hash the next level (SHA-256 per 2^order block, the last block padded with
//           zeros); level 0 is hashed by the master hash in the fs header. The last level is the RomFS image.
//   NSO     "NSO0", three LZ4 segments (text, ro, data) with SHA-256 of each decompressed segment.
#include "nximport.h"

#include <fcntl.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <sstream>
#include <stdexcept>

#include "carve_util.h"
#include "nxcrypto.h"
#include "nxgame.h"

#ifdef __APPLE__
#define fdatasync fsync  // macOS (host test build) has no fdatasync
#endif

namespace nxi {

namespace {

struct Fail : std::runtime_error {
    using std::runtime_error::runtime_error;
};
struct Cancelled {};

[[noreturn]] void fail(const char* fmt, ...) {
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    throw Fail(buf);
}

// v3.65 item 11: zero key material even when an exception leaves the scope
// early (a plain secure_zero() at the end of the function is skipped then).
struct KeyZeroer {
    uint8_t* p;
    size_t n;
    ~KeyZeroer() { secure_zero(p, n); }
};

inline uint16_t rd16(const uint8_t* p) { return uint16_t(p[0] | p[1] << 8); }
inline uint32_t rd32(const uint8_t* p) { return uint32_t(p[0]) | uint32_t(p[1]) << 8 | uint32_t(p[2]) << 16 | uint32_t(p[3]) << 24; }
inline uint64_t rd64(const uint8_t* p) { return uint64_t(rd32(p)) | uint64_t(rd32(p + 4)) << 32; }
inline void wr_be64(uint8_t* p, uint64_t v) {
    for (int i = 0; i < 8; i++) p[i] = uint8_t(v >> (56 - 8 * i));
}
inline void wr_be32(uint8_t* p, uint32_t v) {
    for (int i = 0; i < 4; i++) p[i] = uint8_t(v >> (24 - 8 * i));
}

std::string hex(const uint8_t* p, size_t n) {
    static const char* d = "0123456789abcdef";
    std::string s;
    for (size_t i = 0; i < n; i++) s += d[p[i] >> 4], s += d[p[i] & 15];
    return s;
}
std::string lower(std::string s) {
    for (char& c : s) c = char(tolower(uint8_t(c)));
    return s;
}
bool ends_with(const std::string& s, const char* suf) {
    size_t n = strlen(suf);
    return s.size() >= n && s.compare(s.size() - n, n, suf) == 0;
}
std::string tid_str(uint64_t t) {
    char b[20];
    snprintf(b, sizeof b, "%016llX", (unsigned long long)t);
    return b;
}

// ---- storages: a readable byte range; read() throws on any short read ----

struct Storage {
    uint64_t size = 0;
    virtual ~Storage() = default;
    virtual void read(uint64_t off, void* dst, size_t n) = 0;
};

struct FdStorage : Storage {
    int fd;
    std::string name;
    FdStorage(int f, std::string n) : fd(f), name(std::move(n)) {
        struct stat st{};
        if (fstat(fd, &st) != 0) fail("%s: cannot stat (%s)", name.c_str(), strerror(errno));
        size = uint64_t(st.st_size);
    }
    void read(uint64_t off, void* dst, size_t n) override {
        if (off > size || n > size - off) fail("%s: read past the end (offset %llu)", name.c_str(), (unsigned long long)off);
        uint8_t* p = static_cast<uint8_t*>(dst);
        while (n) {
            ssize_t r = pread(fd, p, n, off_t(off));
            if (r < 0 && errno == EINTR) continue;
            if (r <= 0) fail("%s: read error at %llu (%s)", name.c_str(), (unsigned long long)off, r < 0 ? strerror(errno) : "end of file");
            p += r, off += uint64_t(r), n -= size_t(r);
        }
    }
};

struct SubStorage : Storage {
    Storage* parent;
    uint64_t base;
    SubStorage(Storage* p, uint64_t b, uint64_t s) : parent(p), base(b) {
        size = s;
        if (b > p->size || s > p->size - b) fail("a content entry lies outside its container (truncated NSP/XCI?)");
    }
    void read(uint64_t off, void* dst, size_t n) override {
        if (off > size || n > size - off) fail("read past the end of a content entry");
        parent->read(base + off, dst, n);
    }
};

// Several files read as one (a split XCI).
struct CatStorage : Storage {
    std::vector<Storage*> parts;
    std::vector<uint64_t> start;
    explicit CatStorage(std::vector<Storage*> p) : parts(std::move(p)) {
        for (Storage* s : parts) start.push_back(size), size += s->size;
    }
    void read(uint64_t off, void* dst, size_t n) override {
        if (off > size || n > size - off) fail("read past the end of the split image");
        uint8_t* out = static_cast<uint8_t*>(dst);
        while (n) {
            size_t i = size_t(std::upper_bound(start.begin(), start.end(), off) - start.begin()) - 1;
            uint64_t in = off - start[i];
            size_t m = size_t(std::min<uint64_t>(n, parts[i]->size - in));
            parts[i]->read(in, out, m);
            out += m, off += m, n -= m;
        }
    }
};

constexpr size_t kChunk = 4u << 20;

// AES-CTR section: counter = upper IV : ((abs + offset) >> 4).
void ctr_read(Storage* raw, uint64_t raw_off, uint64_t ctr_off, const Aes128& key, const uint8_t upper[8], void* dst,
              size_t n, std::vector<uint8_t>& buf) {
    // raw_off/ctr_off address the first byte wanted; decrypt from the 16-byte block that contains it
    if ((raw_off - ctr_off) & 15) fail("encrypted data not aligned with its counter");
    uint64_t skip = ctr_off & 15;
    uint8_t* out = static_cast<uint8_t*>(dst);
    while (n) {
        size_t want = std::min<size_t>(n, kChunk);
        size_t span = size_t((skip + want + 15) & ~uint64_t(15));
        uint64_t rstart = raw_off - skip;
        size_t avail = size_t(std::min<uint64_t>(span, raw->size - rstart));
        buf.resize(span);
        raw->read(rstart, buf.data(), avail);
        if (avail < span) std::memset(buf.data() + avail, 0, span - avail);
        uint8_t iv[16];
        std::memcpy(iv, upper, 8);
        wr_be64(iv + 8, (ctr_off - skip) >> 4);
        aes_ctr(key, iv, buf.data(), span);
        std::memcpy(out, buf.data() + skip, want);
        out += want, n -= want, raw_off += want, ctr_off += want;
        skip = ctr_off & 15;
    }
}

struct CtrStorage : Storage {
    Storage* nca;
    uint64_t abs;
    const Aes128* key;
    uint8_t upper[8];
    CtrStorage(Storage* n, uint64_t a, uint64_t s, const Aes128* k, const uint8_t up[8]) : nca(n), abs(a), key(k) {
        size = s;
        std::memcpy(upper, up, 8);
    }
    void read(uint64_t off, void* dst, size_t n) override {
        if (off > size || n > size - off) fail("read past the end of an NCA section");
        // v3.65 item 4: the scratch buffer was a shared member (two threads
        // reading the same section raced on resize + memcpy); thread-local
        // keeps the reuse without the sharing. A plain local would reallocate
        // on every asset read during gameplay.
        thread_local std::vector<uint8_t> buf;
        ctr_read(nca, abs + off, abs + off, *key, upper, dst, n, buf);
    }
};

// ---- bucket trees (Atmosphere fssystem_bucket_tree): 0x4000-byte nodes; node 0 (+ L2 nodes) index the entry sets,
// each entry set is {index, count, end offset} + entries. We read every entry set in order.

struct BucketTree {
    std::vector<uint8_t> entries;  // count * entry_size
    size_t entry_size = 0;
    int32_t count = 0;
    uint64_t end = 0;
    const uint8_t* entry(size_t i) const { return entries.data() + i * entry_size; }
};

BucketTree parse_bucket_tree(const std::vector<uint8_t>& table, size_t entry_size, int32_t count, const char* what) {
    const size_t node = 0x4000;
    BucketTree t;
    t.entry_size = entry_size;
    t.count = count;
    if (count <= 0) return t;
    const int32_t per_set = int32_t((node - 0x10) / entry_size);
    // v3.65 item 3: the entry count comes from the file; check it against
    // the table before reserving, and compute the set count in 64-bit
    // (the int32 arithmetic overflowed for counts near INT_MAX).
    if (uint64_t(uint32_t(count)) * entry_size > table.size())
        fail("%s: bucket tree claims %d entries but the table is too small", what, count);
    const uint64_t sets64 = (uint64_t(uint32_t(count)) + uint64_t(per_set) - 1) / uint64_t(per_set);
    if (sets64 > INT32_MAX) fail("%s: too many entry sets", what);
    const int32_t sets = int32_t(sets64);
    const int32_t per_node = int32_t((node - 0x10) / 8);
    uint64_t l2 = 0;
    if (sets64 > uint64_t(per_node)) {
        uint64_t l2_count = (sets64 + uint64_t(per_node) - 1) / uint64_t(per_node);
        l2 = (sets64 - (uint64_t(per_node) - (l2_count - 1)) + uint64_t(per_node) - 1) / uint64_t(per_node);
    }
    const size_t set_base = node * size_t(1 + l2);
    if (table.size() < 0x10) fail("%s: table too small", what);
    t.end = rd64(table.data() + 8);  // node 0 header: {index, count, end offset}
    t.entries.reserve(size_t(count) * entry_size);
    for (int32_t s = 0; s < sets; s++) {
        size_t b = set_base + size_t(s) * node;
        if (b + node > table.size()) fail("%s: table truncated", what);
        int32_t idx = int32_t(rd32(table.data() + b)), n = int32_t(rd32(table.data() + b + 4));
        if (idx != s || n <= 0 || n > per_set) fail("%s: bad entry set %d (wrong key or damaged NSP)", what, s);
        t.entries.insert(t.entries.end(), table.begin() + long(b + 0x10), table.begin() + long(b + 0x10 + size_t(n) * entry_size));
    }
    if (t.entries.size() != size_t(count) * entry_size) fail("%s: %zu entries, header says %d", what, t.entries.size() / entry_size, count);
    return t;
}

// Sparse base section (storage 0 = data at physical_offset + p, decrypted with the virtual counter; 1 = zeros).
struct SparseStorage : Storage {
    Storage* nca;
    uint64_t abs, phys;
    const Aes128* key;
    uint8_t upper[8];
    std::vector<uint64_t> v, p;
    std::vector<int32_t> si;
    void read(uint64_t off, void* dst, size_t n) override {
        if (off > size || n > size - off) fail("read past the end of the sparse section");
        // v3.65 item 4: thread-local scratch (see CtrStorage).
        thread_local std::vector<uint8_t> buf;
        uint8_t* out = static_cast<uint8_t*>(dst);
        while (n) {
            size_t i = size_t(std::upper_bound(v.begin(), v.end(), off) - v.begin()) - 1;
            uint64_t seg_end = i + 1 < v.size() ? v[i + 1] : size;
            size_t m = size_t(std::min<uint64_t>(n, seg_end - off));
            if (si[i] == 0)
                ctr_read(nca, phys + p[i] + (off - v[i]), abs + off, *key, upper, out, m, buf);
            else
                std::memset(out, 0, m);
            out += m, off += m, n -= m;
        }
    }
};

// The update's physical data: AES-CTR-Ex (generation per piece).
struct CtrExStorage : Storage {
    Storage* nca;
    uint64_t abs;
    const Aes128* key;
    uint8_t upper[8];  // the fs header's; bytes 4..7 replaced by each piece's generation
    std::vector<uint64_t> off_;
    std::vector<uint8_t> enc_;
    std::vector<uint32_t> gen_;
    uint64_t covered = 0;  // the pieces cover [0, covered); after it (the tables) the fs header's own counter
    void read(uint64_t off, void* dst, size_t n) override {
        if (off > size || n > size - off) fail("read past the end of the patch section");
        // v3.65 item 4: thread-local scratch (see CtrStorage).
        thread_local std::vector<uint8_t> buf;
        uint8_t* out = static_cast<uint8_t*>(dst);
        while (n) {
            uint8_t iv_up[8];
            std::memcpy(iv_up, upper, 8);
            uint64_t seg_end = size;
            bool plain = false;
            if (off < covered && !off_.empty()) {
                size_t i = size_t(std::upper_bound(off_.begin(), off_.end(), off) - off_.begin());
                if (i == 0) fail("patch section: no counter entry for offset %llu", (unsigned long long)off);
                i--;
                seg_end = i + 1 < off_.size() ? off_[i + 1] : covered;
                wr_be32(iv_up + 4, gen_[i]);
                plain = enc_[i] == 1;
            }
            size_t m = size_t(std::min<uint64_t>(n, seg_end - off));
            if (plain)
                nca->read(abs + off, out, m);
            else
                ctr_read(nca, abs + off, abs + off, *key, iv_up, out, m, buf);
            out += m, off += m, n -= m;
        }
    }
};

struct IndirectStorage : Storage {
    Storage* st[2];
    std::vector<uint64_t> v, p;
    std::vector<int32_t> si;
    void read(uint64_t off, void* dst, size_t n) override {
        if (off > size || n > size - off) fail("read past the end of the patched RomFS");
        uint8_t* out = static_cast<uint8_t*>(dst);
        while (n) {
            size_t i = size_t(std::upper_bound(v.begin(), v.end(), off) - v.begin());
            if (i == 0) fail("patched RomFS: no entry for offset %llu", (unsigned long long)off);
            i--;
            uint64_t seg_end = i + 1 < v.size() ? v[i + 1] : size;
            size_t m = size_t(std::min<uint64_t>(n, seg_end - off));
            int32_t s = si[i];
            if (s != 0 && s != 1) fail("patched RomFS: bad storage index %d", s);
            st[s]->read(p[i] + (off - v[i]), out, m);
            out += m, off += m, n -= m;
        }
    }
};

// ---- keys ----

// section; when the base was not picked, those reads must fail loudly with
// a clear message, never silently return zeros or crash on a null pointer.
struct FailingStorage : Storage {
    void read(uint64_t, void*, size_t) override {
        fail("this update's RomFS is a patch over the base game: this block lives in the base NSP, which was not "
             "picked (list the base game, or pick base + update together in a future version)");
    }
};

struct Keys {
    std::map<std::string, std::vector<uint8_t>> named;  // prod.keys
    std::map<std::string, std::array<uint8_t, 16>> title;  // rights id (lower hex) -> plain title key
    ~Keys() {
        for (auto& [k, v] : named) secure_zero(v.data(), v.size());
        for (auto& [k, v] : title) secure_zero(v.data(), v.size());
    }

    static bool parse_hex(const std::string& s, std::vector<uint8_t>& out) {
        if (s.size() % 2) return false;
        out.resize(s.size() / 2);
        for (size_t i = 0; i < out.size(); i++) {
            auto nib = [](char c) -> int {
                if (c >= '0' && c <= '9') return c - '0';
                c = char(tolower(uint8_t(c)));
                if (c >= 'a' && c <= 'f') return c - 'a' + 10;
                return -1;
            };
            int a = nib(s[2 * i]), b = nib(s[2 * i + 1]);
            if (a < 0 || b < 0) return false;
            out[i] = uint8_t(a << 4 | b);
        }
        return true;
    }
    static void each_line(const std::string& text, const std::function<void(std::string, std::string)>& fn) {
        std::istringstream in(text);
        std::string line;
        while (std::getline(in, line)) {
            auto eq = line.find('=');
            if (eq == std::string::npos) continue;
            auto trim = [](std::string s) {
                size_t a = s.find_first_not_of(" \t\r\n"), b = s.find_last_not_of(" \t\r\n");
                return a == std::string::npos ? std::string() : s.substr(a, b - a + 1);
            };
            fn(lower(trim(line.substr(0, eq))), trim(line.substr(eq + 1)));
        }
    }
    void load_prod(const std::string& text) {
        each_line(text, [&](std::string k, std::string v) {
            std::vector<uint8_t> b;
            if (parse_hex(v, b) && !b.empty()) named[k] = std::move(b);
        });
    }
    void load_title(const std::string& text) {
        each_line(text, [&](std::string k, std::string v) {
            std::vector<uint8_t> b;
            if (k.size() == 32 && parse_hex(v, b) && b.size() == 16) {
                std::array<uint8_t, 16> a;
                std::memcpy(a.data(), b.data(), 16);
                title[k] = a;
                secure_zero(b.data(), b.size());
            }
        });
    }
    bool get(const std::string& name, size_t len, uint8_t* out) const {
        auto it = named.find(name);
        if (it == named.end() || it->second.size() != len) return false;
        std::memcpy(out, it->second.data(), len);
        return true;
    }
    static std::string idx(const char* base, int rev) {
        char b[64];
        snprintf(b, sizeof b, "%s_%02x", base, rev);
        return b;
    }
    // AES-ECB decrypt one 16-byte block of src with key k.
    static void unwrap(const uint8_t k[16], const uint8_t src[16], uint8_t out[16]) {
        Aes128 a;
        a.set_key(k);
        a.decrypt_block(src, out);
    }
    // Missing derived keys from master_key_xx + the public sources (hactool pki.c), so a keys file with only master
    // keys works too.
    bool derive(const std::string& name, uint8_t out[16]) const {
        if (get(name, 16, out)) return true;
        int rev = -1;
        auto tail = name.rfind('_');
        if (tail != std::string::npos) rev = int(strtol(name.c_str() + tail + 1, nullptr, 16));
        uint8_t mk[16], src[16];
        if (rev < 0 || !get(idx("master_key", rev), 16, mk)) return false;
        bool ok = false;
        if (name.rfind("titlekek_", 0) == 0 && get("titlekek_source", 16, src)) {
            unwrap(mk, src, out);
            ok = true;
        } else if (name.rfind("key_area_key_", 0) == 0) {
            std::string which = name.substr(13, tail - 13);  // application / ocean / system
            uint8_t kek_src[16], key_src[16], kek[16], srckek[16];
            if (get("key_area_key_" + which + "_source", 16, src) && get("aes_kek_generation_source", 16, kek_src) &&
                get("aes_key_generation_source", 16, key_src)) {
                unwrap(mk, kek_src, kek);
                unwrap(kek, src, srckek);
                unwrap(srckek, key_src, out);
                ok = true;
            }
            secure_zero(kek, 16), secure_zero(srckek, 16);
        }
        secure_zero(mk, 16), secure_zero(src, 16);
        return ok;
    }
    bool header_key(uint8_t out[32]) const {
        if (get("header_key", 32, out)) return true;
        // header_kek = generate_kek(header_kek_source, master_key_00, aes_kek_generation_source,
        // aes_key_generation_source); header_key = header_key_source decrypted with it (hactool pki.c)
        uint8_t mk[16], kek_src[16], key_src[16], hkek_src[16], kek[16], srckek[16], hkek[16], hsrc[32];
        bool ok = get("master_key_00", 16, mk) && get("aes_kek_generation_source", 16, kek_src) &&
                  get("aes_key_generation_source", 16, key_src) && get("header_kek_source", 16, hkek_src) &&
                  get("header_key_source", 32, hsrc);
        if (ok) {
            unwrap(mk, kek_src, kek);
            unwrap(kek, hkek_src, srckek);
            unwrap(srckek, key_src, hkek);
            unwrap(hkek, hsrc, out);
            unwrap(hkek, hsrc + 16, out + 16);
        }
        secure_zero(mk, 16), secure_zero(kek, 16), secure_zero(srckek, 16), secure_zero(hkek, 16), secure_zero(hsrc, 32);
        secure_zero(key_src, 16);
        return ok;
    }
};

struct Ticket {
    uint8_t enc_key[16];
    uint8_t type;  // 0 common, 1 personalized (needs the console's RSA key: not usable here)
    // v3.65 item 11: the map holds its own copy, so zeroing this one is safe.
    ~Ticket() { secure_zero(enc_key, sizeof enc_key); }
};

// ---- NCA ----

struct Section {
    bool present = false;
    uint64_t off = 0, size = 0;
    const uint8_t* fs = nullptr;  // 0x200 fs header
    uint8_t upper[8];
    uint8_t partition() const { return fs[2]; }
    uint8_t crypt() const { return fs[4]; }
    bool is_patch() const { return rd32(fs + 0x110) == 0x52544B42 && rd32(fs + 0x118) > 0; }   // indirect "BKTR"
    bool is_sparse() const { return rd32(fs + 0x158) == 0x52544B42 && rd32(fs + 0x160) > 0; }  // sparse "BKTR"
};

struct Nca {
    std::string name;
    std::string src;  // the NSP/XCI it came from
    std::unique_ptr<SubStorage> file;
    uint8_t hdr[0xC00];
    uint8_t content_type = 0;
    uint64_t title_id = 0;
    int rev = 0;
    bool has_rights = false;
    uint8_t rights[16];
    Aes128 key;
    bool key_ok = false;
    std::string key_problem;
    Section sec[4];
    std::vector<std::unique_ptr<Storage>> owned;
    // v3.65 item 11: Aes128's own destructor also wipes the round keys; this
    // is belt-and-braces (the object is plain data, no vtable).
    ~Nca() { secure_zero(hdr, sizeof hdr); secure_zero(&key, sizeof key); }
};

// v6 diagnostics for the phone extractor (see last_diagnose): which key
// source was used for each program NCA and what the picked base NCA's
// sections look like. Never key material — only ids, presence and types.
std::string g_diag;
std::mutex g_diag_m;  // v3.65 item 10: g_diag is written from the import worker and read via last_diagnose()
// Append one piece to the diagnostics (thread-safe). All writers must use this; no direct append remains.
void diag_add(const std::string& s) {
    std::lock_guard<std::mutex> lk(g_diag_m);
    g_diag += s;
}
// Clear the diagnostics at the start of an open/import (thread-safe).
void diag_clear() {
    std::lock_guard<std::mutex> lk(g_diag_m);
    g_diag.clear();
}

// v19: folder for the RomFS sample dumps (see set_sample_dump_dir).
// Empty by default: the game and the host CLI never set it, so they
// never dump anything.
std::string g_sample_dump_dir;

// v20: folder for the RomFS carve output (see set_carve_out_dir): the
// tar archive + index/map files + project.binary. Empty by default:
// the game and the host CLI never set it, so they never carve anything.
std::string g_carve_out_dir;

std::unique_ptr<Nca> open_nca(Storage* nsp, uint64_t off, uint64_t size, const std::string& name, const Keys& keys,
                              const uint8_t header_key[32], const std::map<std::string, Ticket>& tickets) {
    auto n = std::make_unique<Nca>();
    n->name = name;
    n->file = std::make_unique<SubStorage>(nsp, off, size);
    if (size < 0xC00) return nullptr;
    n->file->read(0, n->hdr, 0xC00);
    Aes128 k1, k2;
    k1.set_key(header_key);
    k2.set_key(header_key + 16);
    aes_xts_decrypt(k1, k2, 0, 0x200, n->hdr, 0xC00);
    if (std::memcmp(n->hdr + 0x200, "NCA3", 4) != 0) {
        if (std::memcmp(n->hdr + 0x200, "NCA2", 4) == 0 || std::memcmp(n->hdr + 0x200, "NCA0", 4) == 0)
            fail("%s: old NCA format (NCA2/NCA0) is not supported", name.c_str());
        fail("%s: the NCA header does not decrypt (header_key in prod.keys is wrong or missing)", name.c_str());
    }
    const uint8_t* h = n->hdr + 0x200;
    n->content_type = h[5];
    n->title_id = rd64(h + 0x10);
    int gen = std::max<int>(h[6], h[0x20]);
    n->rev = gen ? gen - 1 : 0;
    std::memcpy(n->rights, h + 0x30, 16);
    for (int i = 0; i < 16; i++) n->has_rights |= n->rights[i] != 0;
    for (int i = 0; i < 4; i++) {
        uint32_t start = rd32(h + 0x40 + 16 * i), end = rd32(h + 0x44 + 16 * i);
        if (!start && !end) continue;
        Section& s = n->sec[i];
        s.present = true;
        s.off = uint64_t(start) * 0x200;
        s.size = uint64_t(end - start) * 0x200;
        s.fs = n->hdr + 0x400 + 0x200 * i;
        uint8_t digest[32];
        sha256(s.fs, 0x200, digest);
        if (std::memcmp(digest, h + 0x80 + 0x20 * i, 32) != 0) fail("%s: fs header %d hash mismatch (damaged NSP)", name.c_str(), i);
        for (int j = 0; j < 8; j++) s.upper[j] = s.fs[0x147 - j];  // u64 LE -> big-endian upper counter half
    }
    // the content key
    uint8_t ck[16];
    KeyZeroer ck_zero{ck, sizeof ck};  // v3.65 item 11: zeroed even if a later step throws
    const char* key_src = nullptr;  // v6: which source supplied the key (for the diagnostics)
    if (n->has_rights) {
        std::string rid = hex(n->rights, 16);
        auto t = tickets.find(rid);
        auto tk = keys.title.find(rid);
        // Key priority (v6 — reverted from v4): the TICKET first, title.keys
        // only as a fallback. v4 preferred title.keys (Yuzu/Nyushu order),
        // but Until Then proved the Nyushu title.keys entry for this title
        // is STALE/WRONG: with it the ExeFS hash fails, with the ticket key
        // the ExeFS hash passes (v3). A title.keys line is only a claim;
        // the ticket is the key the NSP itself carries. The v3 error
        // (RomFS header) is a separate, later failure with the RIGHT key.
        if (t != tickets.end() && t->second.type == 0) {
            uint8_t kek[16];
            if (keys.derive(Keys::idx("titlekek", n->rev), kek)) {
                Keys::unwrap(kek, t->second.enc_key, ck);
                n->key_ok = true;
                key_src = "tiket";
            } else {
                n->key_problem = "prod.keys has no " + Keys::idx("titlekek", n->rev) + " (newer keys needed)";
            }
            secure_zero(kek, 16);
        }
        if (!n->key_ok && tk != keys.title.end()) {
            std::memcpy(ck, tk->second.data(), 16);
            n->key_ok = true;
            key_src = "title.keys";
        }
        if (!n->key_ok && n->key_problem.empty())
            n->key_problem = "no ticket in the NSP/XCI and no line for rights id " + rid + " in title.keys";
        // v6 diagnostics (program NCAs only): never key material.
        if (n->content_type == 0) {
            diag_add( n->name + " title=" + tid_str(n->title_id) + " rights=" + rid + " rev=" + std::to_string(n->rev)
                + " tiket=" + (t != tickets.end() ? (t->second.type == 0 ? "ada" : "ada(tipe1)") : "tidak")
                + " titlekeys=" + (tk != keys.title.end() ? "ada" : "tidak")
                + " kunci=" + (key_src ? key_src : "-")
                + " key_ok=" + (n->key_ok ? "ya" : "tidak"));
            if (!n->key_problem.empty()) diag_add( " masalah=" + n->key_problem);
            diag_add( "\n");
        }
    } else {
        static const char* kinds[3] = {"key_area_key_application", "key_area_key_ocean", "key_area_key_system"};
        uint8_t kak[16];
        int which = h[7] < 3 ? h[7] : 0;
        if (keys.derive(Keys::idx(kinds[which], n->rev), kak)) {
            Keys::unwrap(kak, h + 0x100 + 0x20, ck);  // key area slot 2: the AES-CTR key
            n->key_ok = true;
            key_src = "key-area";
        } else {
            n->key_problem = "prod.keys has no " + Keys::idx(kinds[which], n->rev) + " (newer keys needed)";
        }
        secure_zero(kak, 16);
        if (n->content_type == 0) {
            diag_add( n->name + " title=" + tid_str(n->title_id) + " tanpa-hak kunci=" + (key_src ? key_src : "-")
                + " key_ok=" + (n->key_ok ? "ya" : "tidak"));
            if (!n->key_problem.empty()) diag_add( " masalah=" + n->key_problem);
            diag_add( "\n");
        }
    }
    if (n->key_ok) n->key.set_key(ck);
    return n;
}

// The decrypted section as stored (for a patch section: its *physical* bytes, i.e. CTR-Ex; tables are plain CTR).
Storage* plain_section(Nca& n, int i) {
    Section& s = n.sec[i];
    if (!n.key_ok) fail("%s: %s", n.name.c_str(), n.key_problem.c_str());
    uint8_t c = s.crypt();
    if (c == 1) {
        n.owned.push_back(std::make_unique<SubStorage>(n.file.get(), s.off, s.size));
    } else if (c == 3 || c == 4) {
        n.owned.push_back(std::make_unique<CtrStorage>(n.file.get(), s.off, s.size, &n.key, s.upper));
    } else {
        fail("%s: section %d uses encryption type %d, which this importer does not handle", n.name.c_str(), i, c);
    }
    return n.owned.back().get();
}

Storage* sparse_section(Nca& n, int i) {
    Section& s = n.sec[i];
    if (!n.key_ok) fail("%s: %s", n.name.c_str(), n.key_problem.c_str());
    const uint8_t* fs = s.fs;
    uint64_t b_off = rd64(fs + 0x148), b_size = rd64(fs + 0x150);
    int32_t count = int32_t(rd32(fs + 0x160));
    uint64_t phys = rd64(fs + 0x168);
    uint16_t gen = rd16(fs + 0x170);
    auto sp = std::make_unique<SparseStorage>();
    sp->nca = n.file.get();
    sp->abs = s.off;
    sp->phys = phys;
    sp->key = &n.key;
    std::memcpy(sp->upper, s.upper, 8);
    // v3.65 item 3: the table size comes from the fs header; cap it before allocating.
    if (b_size > (16ull << 20)) fail("%s: sparse table too large (%llu bytes)", n.name.c_str(), (unsigned long long)b_size);
    std::vector<uint8_t> table(b_size);
    uint8_t up[8];
    std::memcpy(up, s.upper, 4);
    wr_be32(up + 4, uint32_t(gen) << 16);
    std::vector<uint8_t> buf;
    ctr_read(n.file.get(), phys + b_off, phys + b_off, n.key, up, table.data(), table.size(), buf);
    BucketTree t = parse_bucket_tree(table, 0x14, count, "sparse table");
    if (t.end != s.size) fail("%s: sparse table covers %llu bytes, the section has %llu", n.name.c_str(), (unsigned long long)t.end, (unsigned long long)s.size);
    for (int32_t e = 0; e < count; e++) {
        const uint8_t* p = t.entry(size_t(e));
        sp->v.push_back(rd64(p));
        sp->p.push_back(rd64(p + 8));
        sp->si.push_back(int32_t(rd32(p + 16)));
    }
    if (sp->v.empty() || sp->v[0] != 0) fail("%s: sparse table does not start at 0", n.name.c_str());
    sp->size = t.end;
    n.owned.push_back(std::move(sp));
    return n.owned.back().get();
}

// The patched section: indirect over (base section, CTR-Ex physical data).
Storage* patched_section(Nca& n, int i, Storage* base) {
    Section& s = n.sec[i];
    if (!n.key_ok) fail("%s: %s", n.name.c_str(), n.key_problem.c_str());
    const uint8_t* fs = s.fs;
    Storage* plain = plain_section(n, i);  // tables: plain CTR
    uint64_t ind_off = rd64(fs + 0x100), ind_size = rd64(fs + 0x108);
    int32_t ind_count = int32_t(rd32(fs + 0x118));
    uint64_t ex_off = rd64(fs + 0x120), ex_size = rd64(fs + 0x128);
    int32_t ex_count = int32_t(rd32(fs + 0x138));
    if (rd32(fs + 0x130) != 0x52544B42) fail("%s: patch section without its AES-CTR-Ex table", n.name.c_str());
    // v3.65 item 3: the table sizes come from the fs header; cap them before allocating.
    if (ind_size > (16ull << 20) || ex_size > (16ull << 20))
        fail("%s: patch tables too large (%llu + %llu bytes)", n.name.c_str(),
             (unsigned long long)ind_size, (unsigned long long)ex_size);
    std::vector<uint8_t> ind(ind_size), ex(ex_size);
    plain->read(ind_off, ind.data(), ind.size());
    plain->read(ex_off, ex.data(), ex.size());
    BucketTree ti = parse_bucket_tree(ind, 0x14, ind_count, "indirect table");
    BucketTree te = parse_bucket_tree(ex, 0x10, ex_count, "AES-CTR-Ex table");

    auto cx = std::make_unique<CtrExStorage>();
    cx->nca = n.file.get();
    cx->abs = s.off;
    cx->key = &n.key;
    std::memcpy(cx->upper, s.upper, 8);
    cx->size = s.size;
    cx->covered = te.end;
    for (int32_t e = 0; e < ex_count; e++) {
        const uint8_t* p = te.entry(size_t(e));
        cx->off_.push_back(rd64(p));
        cx->enc_.push_back(p[8]);
        cx->gen_.push_back(rd32(p + 12));
    }
    Storage* phys = cx.get();
    n.owned.push_back(std::move(cx));

    auto in = std::make_unique<IndirectStorage>();
    in->st[0] = base;
    in->st[1] = phys;
    for (int32_t e = 0; e < ind_count; e++) {
        const uint8_t* p = ti.entry(size_t(e));
        in->v.push_back(rd64(p));
        in->p.push_back(rd64(p + 8));
        in->si.push_back(int32_t(rd32(p + 16)));
    }
    in->size = ti.end;
    if (in->v.empty() || in->v[0] != 0) fail("%s: indirect table does not start at 0", n.name.c_str());
    n.owned.push_back(std::move(in));
    return n.owned.back().get();
}

// ---- IVFC (RomFS hash tree) ----

struct VerifiedLevel {
    Storage* st = nullptr;
    uint64_t off = 0, size = 0;
    uint32_t bs = 0;
    std::vector<uint8_t> hashes;  // the previous level: one SHA-256 per block of this one
    // Host CLI only (--no-ivfc-verify): ignore SHA-256 mismatches instead of
    // failing. Default off: normal behaviour is unchanged.
    bool no_verify = false;
    bool hash_warned = false;  // one warning per level, in g_diag
    uint64_t hash_bad = 0;     // data blocks whose SHA-256 did not match
    uint64_t ivfc_bad = 0;     // hash-level blocks whose SHA-256 did not match (set by open_ivfc)
    // cache
    uint64_t c_start = ~0ull;
    std::vector<uint8_t> cache;
    std::vector<uint8_t> pad;

    void load(uint64_t start) {
        uint64_t chunk = std::max<uint64_t>(kChunk / bs, 1) * bs;
        c_start = start / chunk * chunk;
        size_t n = size_t(std::min<uint64_t>(chunk, size - c_start));
        cache.resize(n);
        st->read(off + c_start, cache.data(), n);
        for (size_t b = 0; b < n; b += bs) {
            uint64_t blk = (c_start + b) / bs;
            if ((blk + 1) * 32 > hashes.size()) fail("RomFS hash table too short");
            uint8_t d[32];
            size_t m = std::min<size_t>(bs, n - b);
            if (m == bs) {
                sha256(cache.data() + b, bs, d);
            } else {  // last block: zero padded
                pad.assign(bs, 0);
                std::memcpy(pad.data(), cache.data() + b, m);
                sha256(pad.data(), bs, d);
            }
            if (std::memcmp(d, hashes.data() + blk * 32, 32) != 0) {
                if (!no_verify)
                    fail("RomFS block %llu fails its SHA-256 check (wrong title key, wrong base/update pair, or a damaged NSP)",
                         (unsigned long long)blk);
                ++hash_bad;
                if (!hash_warned) {
                    hash_warned = true;
                    diag_add( "RomFS block " + std::to_string(blk) +
                              " fails its SHA-256 check, ignored (--no-ivfc-verify)\n");
                }
            }
        }
    }
    void read(uint64_t pos, void* dst, size_t n) {
        if (pos > size || n > size - pos) fail("read past the end of the RomFS");
        uint8_t* out = static_cast<uint8_t*>(dst);
        while (n) {
            if (c_start == ~0ull || pos < c_start || pos >= c_start + cache.size()) load(pos);
            size_t in = size_t(pos - c_start), m = std::min(n, cache.size() - in);
            std::memcpy(out, cache.data() + in, m);
            out += m, pos += m, n -= m;
        }
    }
};

// Loads and checks the hash levels; returns the data level (the RomFS image) ready for verified reads.
// no_verify (host CLI only, --no-ivfc-verify): on a hash mismatch, warn in
// g_diag and continue instead of failing. Default off: normal behaviour unchanged.
std::unique_ptr<VerifiedLevel> open_ivfc(Storage* sec, const uint8_t* fs, const std::string& what, bool no_verify = false) {
    const uint8_t* iv = fs + 0x8;
    if (rd32(iv) != 0x43465649) fail("%s: RomFS section without an IVFC header", what.c_str());
    uint32_t levels = rd32(iv + 0xC);
    if (levels < 2 || levels > 7) fail("%s: IVFC with %u levels", what.c_str(), levels);
    uint32_t nl = levels - 1;  // stored levels; the last one is the data
    std::vector<uint8_t> prev(iv + 0xC0, iv + 0xC0 + 0x20);  // master hash
    std::vector<uint8_t> cur;
    uint64_t ivfc_bad = 0;
    for (uint32_t l = 0; l + 1 < nl; l++) {
        const uint8_t* lv = iv + 0x10 + 0x18 * l;
        uint64_t off = rd64(lv), size = rd64(lv + 8);
        // v3.65 item 6: a shift >= 32 is UB (and would make bs 0 on ARM);
        // the block-size exponent comes straight from the fs header.
        uint32_t sh = rd32(lv + 16);
        if (sh >= 32) fail("%s: IVFC level %u has an impossible block size", what.c_str(), l);
        uint32_t bs = 1u << sh;
        if (size > (256ull << 20)) fail("%s: IVFC level %u too large", what.c_str(), l);
        cur.assign(size, 0);
        sec->read(off, cur.data(), cur.size());
        std::vector<uint8_t> blk(bs);
        bool warned = false;
        for (uint64_t b = 0; b * bs < size; b++) {
            size_t m = size_t(std::min<uint64_t>(bs, size - b * bs));
            std::fill(blk.begin(), blk.end(), 0);
            std::memcpy(blk.data(), cur.data() + b * bs, m);
            uint8_t d[32];
            sha256(blk.data(), bs, d);
            if ((b + 1) * 32 > prev.size() || std::memcmp(d, prev.data() + b * 32, 32) != 0) {
                if (!no_verify) fail("%s: IVFC level %u fails its hash check (wrong key?)", what.c_str(), l);
                ++ivfc_bad;
                if (!warned) {
                    warned = true;
                    diag_add( what + ": IVFC level " + std::to_string(l) + " hash mismatch ignored (--no-ivfc-verify)\n");
                }
            }
        }
        prev.swap(cur);
    }
    const uint8_t* lv = iv + 0x10 + 0x18 * (nl - 1);
    auto d = std::make_unique<VerifiedLevel>();
    d->st = sec;
    d->off = rd64(lv);
    d->size = rd64(lv + 8);
    // v3.65 item 6: guard the shift (see the level loop above).
    // NOTE (builder, 27 Nov): the contract's 256 MiB cap for the data level
    // was NOT applied — it is wrong for this level. The hash levels are
    // small by construction, but the data level IS the whole RomFS image
    // (gigabytes for FSN), so a 256 MiB cap would reject every real game
    // with a RomFS over 256 MiB. The correct bound here is the section
    // size, enforced by the subtraction check below.
    uint32_t sh = rd32(lv + 16);
    if (sh >= 32) fail("%s: IVFC data level has an impossible block size", what.c_str());
    d->bs = 1u << sh;
    d->hashes = std::move(prev);
    d->no_verify = no_verify;
    d->ivfc_bad = ivfc_bad;
    if (d->off > sec->size || d->size > sec->size - d->off) fail("%s: RomFS lies outside its section", what.c_str());
    return d;
}

// ---- LZ4 block ----

bool lz4_decompress(const uint8_t* src, size_t n, uint8_t* dst, size_t cap) {
    const uint8_t *ip = src, *iend = src + n;
    uint8_t *op = dst, *oend = dst + cap;
    while (ip < iend) {
        uint8_t token = *ip++;
        size_t lit = token >> 4;
        if (lit == 15) {
            uint8_t b;
            do {
                if (ip >= iend) return false;
                b = *ip++;
                lit += b;
            } while (b == 255);
        }
        if (size_t(iend - ip) < lit || size_t(oend - op) < lit) return false;
        std::memcpy(op, ip, lit);
        op += lit, ip += lit;
        if (ip >= iend) break;  // the last sequence has only literals
        if (iend - ip < 2) return false;
        size_t offset = size_t(ip[0] | ip[1] << 8);
        ip += 2;
        if (offset == 0 || offset > size_t(op - dst)) return false;
        size_t ml = token & 15;
        if (ml == 15) {
            uint8_t b;
            do {
                if (ip >= iend) return false;
                b = *ip++;
                ml += b;
            } while (b == 255);
        }
        ml += 4;
        if (size_t(oend - op) < ml) return false;
        const uint8_t* m = op - offset;
        for (size_t k = 0; k < ml; k++) op[k] = m[k];
        op += ml;
    }
    return op == oend;
}

// NSO -> flat text|ro|data image (tools/nso2bin.py).
std::vector<uint8_t> nso_to_flat(const std::vector<uint8_t>& nso, const std::string& name) {
    if (nso.size() < 0x100 || std::memcmp(nso.data(), "NSO0", 4) != 0) fail("%s: not an NSO", name.c_str());
    uint32_t flags = rd32(nso.data() + 0xC);
    uint64_t end = 0;
    for (int i = 0; i < 3; i++) {
        const uint8_t* s = nso.data() + 0x10 + 0x10 * i;
        end = std::max<uint64_t>(end, uint64_t(rd32(s + 4)) + rd32(s + 8));
    }
    if (end > (1ull << 30)) fail("%s: implausible NSO size", name.c_str());
    std::vector<uint8_t> img(end, 0);
    for (int i = 0; i < 3; i++) {
        const uint8_t* s = nso.data() + 0x10 + 0x10 * i;
        uint32_t foff = rd32(s), moff = rd32(s + 4), size = rd32(s + 8);
        uint32_t csize = rd32(nso.data() + 0x60 + 4 * i);
        if (uint64_t(foff) > nso.size() || csize > nso.size() - foff) fail("%s: segment %d outside the file", name.c_str(), i);
        if (flags & (1u << i)) {
            if (!lz4_decompress(nso.data() + foff, csize, img.data() + moff, size)) fail("%s: segment %d does not decompress", name.c_str(), i);
        } else {
            if (csize != size) fail("%s: segment %d size mismatch", name.c_str(), i);
            std::memcpy(img.data() + moff, nso.data() + foff, size);
        }
        if (flags & (8u << i)) {
            uint8_t d[32];
            sha256(img.data() + moff, size, d);
            if (std::memcmp(d, nso.data() + 0xA0 + 0x20 * i, 32) != 0) fail("%s: segment %d fails its SHA-256 check", name.c_str(), i);
        }
    }
    return img;
}

// ---- containers: PFS0 (NSP, 0x18-byte entries) and HFS0 (XCI, 0x40-byte entries) ----

struct ContEntry {
    std::string name;
    uint64_t off, size;  // absolute in the storage that was read
};

// The file table of the PFS0/HFS0 at `base` of `st`.
std::vector<ContEntry> read_pfs(Storage* st, uint64_t base, bool hfs, const std::string& label) {
    const char* magic = hfs ? "HFS0" : "PFS0";
    const size_t esz = hfs ? 0x40 : 0x18;
    uint8_t h[16];
    if (base > st->size || 16 > st->size - base) fail("%s: too small to be a %s", label.c_str(), magic);
    st->read(base, h, 16);
    if (std::memcmp(h, magic, 4) != 0) fail("%s: not an %s (no %s header)", label.c_str(), hfs ? "HFS0 partition" : "NSP (not an XCI? gamecard images need the .xci extension)", magic);
    uint32_t count = rd32(h + 4), strsz = rd32(h + 8);
    if ((count == 0 && !hfs) || count > 4096 || strsz > (1u << 20)) fail("%s: implausible %s header", label.c_str(), magic);
    std::vector<uint8_t> tab(size_t(count) * esz + strsz);
    if (base > st->size || 16 > st->size - base || tab.size() > st->size - base - 16) fail("%s: truncated %s header", label.c_str(), magic);
    st->read(base + 16, tab.data(), tab.size());
    uint64_t data = base + 16 + tab.size();
    std::vector<ContEntry> out;
    for (uint32_t i = 0; i < count; i++) {
        const uint8_t* e = tab.data() + i * esz;
        uint32_t so = rd32(e + 16);
        if (so >= strsz) fail("%s: bad name in the %s", label.c_str(), magic);
        const char* nm = reinterpret_cast<const char*>(tab.data() + count * esz + so);
        out.push_back({std::string(nm, strnlen(nm, strsz - so)), data + rd64(e), rd64(e + 8)});
        if (out.back().off > st->size || out.back().size > st->size - out.back().off) fail("%s: %s entry %s lies outside the file (truncated?)", label.c_str(), magic, out.back().name.c_str());
    }
    return out;
}

// The files of a gamecard image that can hold the game: every file of the "secure" and "normal" partitions.
std::vector<ContEntry> read_xci(Storage* st, const std::string& label, std::string* parts_log) {
    uint8_t h[0x148];
    if (st->size < 0x1000) fail("%s: too small to be an XCI", label.c_str());
    st->read(0, h, sizeof h);
    if (std::memcmp(h + 0x100, "HEAD", 4) != 0)
        fail("%s: not an XCI (no HEAD at 0x100); a split image needs all its parts (.xc0 .xc1 ...) in the folder", label.c_str());
    uint64_t root = rd64(h + 0x130), root_hdr = rd64(h + 0x138);
    if (root < 0x200 || root > st->size) fail("%s: bad root partition offset in the XCI header", label.c_str());
    std::vector<ContEntry> parts = read_pfs(st, root, true, label);
    if (root_hdr && root_hdr > st->size - 16) fail("%s: bad root partition header size", label.c_str());
    std::vector<ContEntry> out;
    bool secure = false;
    for (const ContEntry& p : parts) {
        std::string pn = lower(p.name);
        if (parts_log) *parts_log += (parts_log->empty() ? "" : ", ") + p.name;
        if (pn != "secure" && pn != "normal") continue;  // update: firmware; logo: cartridge art
        secure |= pn == "secure";
        std::vector<ContEntry> files = read_pfs(st, p.off, true, label + "/" + p.name);
        out.insert(out.end(), files.begin(), files.end());
    }
    if (!secure) fail("%s: the XCI has no secure partition (damaged or not a game card image)", label.c_str());
    return out;
}

// ---- output ----

void mkdirs(const std::string& path) {
    std::string cur;
    size_t pos = 0;
    while (pos != std::string::npos) {
        pos = path.find('/', pos + 1);
        cur = path.substr(0, pos);
        if (cur.empty()) continue;
        if (mkdir(cur.c_str(), 0775) != 0 && errno != EEXIST) fail("cannot create folder %s (%s)", cur.c_str(), strerror(errno));
    }
}

struct Writer {
    std::string final_path, part;
    int fd = -1;
    uint32_t crc = 0;
    uint64_t written = 0;
    explicit Writer(const std::string& path) : final_path(path), part(path + ".part") {
        fd = ::open(part.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0664);
        if (fd < 0) fail("cannot write %s (%s)", part.c_str(), strerror(errno));
    }
    void write(const void* data, size_t n) {
        crc = crc32_update(crc, data, n);
        const uint8_t* p = static_cast<const uint8_t*>(data);
        while (n) {
            ssize_t w = ::write(fd, p, n);
            if (w < 0 && errno == EINTR) continue;
            if (w <= 0) fail("write error on %s (%s)", final_path.c_str(), w < 0 ? strerror(errno) : "disk full?");
            p += w, n -= size_t(w), written += uint64_t(w);
        }
    }
    void commit() {
        if (fdatasync(fd) != 0 && errno != EINVAL && errno != EROFS) fail("sync of %s failed (%s)", final_path.c_str(), strerror(errno));
        ::close(fd);
        fd = -1;
        // v3.65 item 14: a failed rename used to leave the .part file behind
        // (the destructor only unlinks while fd is still open).
        if (rename(part.c_str(), final_path.c_str()) != 0) {
            unlink(part.c_str());
            fail("cannot rename %s (%s)", part.c_str(), strerror(errno));
        }
    }
    ~Writer() {
        if (fd >= 0) {
            ::close(fd);
            unlink(part.c_str());
        }
    }
};

uint64_t file_size(const std::string& p) {
    struct stat st{};
    return stat(p.c_str(), &st) == 0 && S_ISREG(st.st_mode) ? uint64_t(st.st_size) : ~0ull;
}

std::string read_small(Storage& s, uint64_t max) {
    if (s.size > max) fail("file too large to be a key file");
    std::string t(s.size, '\0');
    s.read(0, t.data(), t.size());
    return t;
}

struct Journal {  // <out>/.import/journal.tsv: "<kind>\t<size>\t<crc32>\t<path>" per finished output
    std::string path;
    std::map<std::string, std::pair<uint64_t, uint32_t>> done;
    FILE* f = nullptr;
    void open(const std::string& p, bool reset) {
        path = p;
        if (!reset) {
            std::ifstream in(p);
            std::string line;
            while (std::getline(in, line)) {
                std::istringstream ls(line);
                std::string kind, size, crc, rel;
                if (std::getline(ls, kind, '\t') && std::getline(ls, size, '\t') && std::getline(ls, crc, '\t') && std::getline(ls, rel))
                    done[rel] = {strtoull(size.c_str(), nullptr, 10), uint32_t(strtoul(crc.c_str(), nullptr, 16))};
            }
        }
        f = fopen(p.c_str(), reset ? "w" : "a");
        if (!f) fail("cannot write %s (%s)", p.c_str(), strerror(errno));
    }
    void add(const char* kind, const std::string& rel, uint64_t size, uint32_t crc) {
        fprintf(f, "%s\t%llu\t%08x\t%s\n", kind, (unsigned long long)size, crc, rel.c_str());
        fflush(f);
        done[rel] = {size, crc};
    }
    ~Journal() {
        if (f) fclose(f);
    }
};

struct RomfsFile {
    std::string path;
    uint64_t off, size;
};

void walk_romfs(const std::vector<uint8_t>& dirs, const std::vector<uint8_t>& files, uint32_t dir, const std::string& prefix,
                std::vector<RomfsFile>& out, std::vector<std::string>& out_dirs, int depth) {
    if (depth > 64) fail("RomFS: directory tree too deep");
    if (size_t(dir) + 0x18 > dirs.size()) fail("RomFS: bad directory entry");
    const uint8_t* d = dirs.data() + dir;
    uint32_t child = rd32(d + 8), file = rd32(d + 12);
    // v3.65 item 1: a cyclic next-pointer chain must fail, not loop forever.
    // (A cycle across directories is still caught by the depth check above.)
    std::set<uint32_t> seen_files, seen_dirs;
    while (file != 0xFFFFFFFF) {
        if (!seen_files.insert(file).second) fail("RomFS: cyclic chain");
        if (size_t(file) + 0x20 > files.size()) fail("RomFS: bad file entry");
        const uint8_t* f = files.data() + file;
        uint32_t nlen = rd32(f + 0x1C);
        if (size_t(file) + 0x20 + nlen > files.size()) fail("RomFS: bad file name");
        std::string name(reinterpret_cast<const char*>(f + 0x20), nlen);
        if (name.empty() || name == "." || name == ".." || name.find('/') != std::string::npos) fail("RomFS: unsafe file name");
        out.push_back({prefix + name, rd64(f + 8), rd64(f + 16)});
        file = rd32(f + 4);
    }
    while (child != 0xFFFFFFFF) {
        if (!seen_dirs.insert(child).second) fail("RomFS: cyclic chain");
        if (size_t(child) + 0x18 > dirs.size()) fail("RomFS: bad directory entry");
        const uint8_t* c = dirs.data() + child;
        uint32_t nlen = rd32(c + 0x14);
        if (size_t(child) + 0x18 + nlen > dirs.size()) fail("RomFS: bad directory name");
        std::string name(reinterpret_cast<const char*>(c + 0x18), nlen);
        if (name.empty() || name == "." || name == ".." || name.find('/') != std::string::npos) fail("RomFS: unsafe folder name");
        out_dirs.push_back(prefix + name);
        walk_romfs(dirs, files, child, prefix + name + "/", out, out_dirs, depth + 1);
        child = rd32(c + 4);
    }
}

struct Run {
    const Options& opt;
    std::chrono::steady_clock::time_point last_report{};
    Progress pr;
    explicit Run(const Options& o) : opt(o) {}
    void log(const char* fmt, ...) {
        if (!opt.on_log) return;
        char buf[1024];
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(buf, sizeof buf, fmt, ap);
        va_end(ap);
        opt.on_log(buf);
    }
    void check_cancel() {
        if (opt.cancel && opt.cancel->load()) throw Cancelled{};
    }
    void report(bool force = false) {
        check_cancel();
        if (!opt.on_progress) return;
        auto now = std::chrono::steady_clock::now();
        if (!force && now - last_report < std::chrono::milliseconds(200)) return;
        last_report = now;
        opt.on_progress(pr);
    }
};

void check_space(const std::string& dir, uint64_t need) {
    struct statvfs vs{};
    if (statvfs(dir.c_str(), &vs) != 0) return;
    uint64_t free_b = uint64_t(vs.f_bavail) * vs.f_frsize;
    uint64_t margin = 64ull << 20;
    if (need > free_b || free_b - need < margin)
        fail("not enough free space: %.2f GB needed, %.2f GB free on the data folder's storage", double(need + margin) / 1e9,
             double(free_b) / 1e9);
}

int verify_outputs(Run& run, const std::string& out, std::string& error) {
    std::ifstream in(out + "/.import/index.tsv");
    if (!in) {
        error = "nothing to verify: no finished import in " + out;
        return 2;
    }
    struct E {
        std::string rel;
        uint64_t size;
        uint32_t crc;
    };
    std::vector<E> list;
    uint64_t total = 0;
    std::string line;
    while (std::getline(in, line)) {
        std::istringstream ls(line);
        std::string kind, size, crc, rel;
        if (std::getline(ls, kind, '\t') && std::getline(ls, size, '\t') && std::getline(ls, crc, '\t') && std::getline(ls, rel)) {
            list.push_back({rel, strtoull(size.c_str(), nullptr, 10), uint32_t(strtoul(crc.c_str(), nullptr, 16))});
            total += list.back().size;
        }
    }
    run.pr = {"verify", 0, total, ""};
    std::vector<uint8_t> buf(kChunk);
    size_t bad = 0;
    std::string first_bad;
    for (const E& e : list) {
        run.pr.item = e.rel;
        run.report();
        std::string p = out + "/" + e.rel;
        int fd = ::open(p.c_str(), O_RDONLY | O_CLOEXEC);
        uint32_t crc = 0;
        uint64_t got = 0;
        if (fd >= 0) {
            ssize_t r;
            while ((r = ::read(fd, buf.data(), buf.size())) > 0) {
                crc = crc32_update(crc, buf.data(), size_t(r));
                got += uint64_t(r);
                run.pr.done += uint64_t(r);
                run.report();
            }
            ::close(fd);
        }
        if (fd < 0 || got != e.size || crc != e.crc) {
            if (!bad++) first_bad = e.rel;
        }
    }
    run.pr.phase = "done";
    run.report(true);
    if (bad) {
        error = std::to_string(bad) + " of " + std::to_string(list.size()) + " files differ from the import (first: " + first_bad +
                "); run the import again to repair them";
        return 3;
    }
    run.log("verify: %zu files, %.2f GB, all match", list.size(), double(total) / 1e9);
    return 0;
}

int import_main(Run& run, const std::vector<InputFile>& inputs, std::string& error) {
    diag_clear();  // v3.65 item 10: never carry stale diagnostics into a new import
    const Options& opt = run.opt;
    if (!crypto_self_test()) fail("internal error: crypto self-test failed");
    if (opt.out_dir.empty()) fail("no output folder");
    mkdirs(opt.out_dir + "/.import");
    if (opt.verify_only) return verify_outputs(run, opt.out_dir, error);

    // inputs
    Keys keys;
    struct Container {
        std::string name;
        Storage* st;
        bool xci;
    };
    std::vector<std::unique_ptr<Storage>> owned_files;
    std::vector<Container> conts;
    std::map<std::string, std::map<int, Storage*>> split;  // stem -> part number -> file
    bool have_prod = false;
    for (const InputFile& in : inputs) {
        std::string n = lower(in.name);
        if (n == "prod.keys" || n == "keys.txt" || n == "keys.dat") {
            FdStorage s(in.fd, in.name);
            keys.load_prod(read_small(s, 1 << 20));
            have_prod = true;
        } else if (n == "title.keys") {
            FdStorage s(in.fd, in.name);
            keys.load_title(read_small(s, 4 << 20));
        } else if (ends_with(n, ".nsp") || ends_with(n, ".xci")) {
            owned_files.push_back(std::make_unique<FdStorage>(in.fd, in.name));
            conts.push_back({in.name, owned_files.back().get(), ends_with(n, ".xci")});
        } else {
            // split XCI part: x.xc0 x.xc1 ... or x.xci.00 x.xci.01 ...
            size_t d = n.size();
            while (d > 0 && isdigit(uint8_t(n[d - 1]))) d--;
            size_t cut = std::string::npos;
            // v3.65 item 12: multi-digit part numbers (.xc10) are parts too;
            // at least one digit is still required (d < n.size()).
            if (d < n.size() && d >= 3 && n.compare(d - 3, 3, ".xc") == 0)
                cut = d - 3;
            else if (d < n.size() && d >= 5 && n.compare(d - 5, 5, ".xci.") == 0)
                cut = d - 5;
            if (cut != std::string::npos) {
                owned_files.push_back(std::make_unique<FdStorage>(in.fd, in.name));
                // v3.65 item 12: group by the LOWERCASE stem, so Game.xc0 +
                // game.xc1 join instead of forming two broken stems.
                split[n.substr(0, cut)][int(strtol(n.c_str() + d, nullptr, 10))] = owned_files.back().get();
            }
        }
    }
    for (auto& [stem, parts] : split) {
        std::vector<Storage*> list;
        if (parts.begin()->first != 0) fail("%s: the first part of the split XCI (.xc0 / .xci.00) is missing", stem.c_str());
        int expect = 0;
        for (auto& [idx, st] : parts) {
            if (idx != expect++) fail("%s: a part of the split XCI is missing (found %zu parts, numbering has a gap)", stem.c_str(), parts.size());
            list.push_back(st);
        }
        owned_files.push_back(std::make_unique<CatStorage>(std::move(list)));
        conts.push_back({stem + ".xci", owned_files.back().get(), true});
        run.log("split XCI %s: %zu parts joined", stem.c_str(), parts.size());
    }
    if (!have_prod) fail("prod.keys not found in the chosen folder");
    if (conts.empty()) fail("no .nsp or .xci file in the chosen folder");
    uint8_t hk[32];
    KeyZeroer hk_zero{hk, sizeof hk};  // v3.65 item 11: zeroed even if open_nca throws below
    if (!keys.header_key(hk)) fail("prod.keys has no header_key");
    run.log("keys: %zu named keys, %zu title keys (values are never shown)", keys.named.size(), keys.title.size());

    // scan the containers: tickets first (any container's ticket can serve any NCA), then the NCAs
    run.pr = {"scan", 0, conts.size(), ""};
    struct Entry {
        Storage* nsp;
        std::string cont;
        std::string name;
        uint64_t off, size;
    };
    std::vector<Entry> entries;
    std::map<std::string, Ticket> tickets;
    for (const Container& c : conts) {
        std::string parts;
        std::vector<ContEntry> files;
        if (c.xci) {
            files = read_xci(c.st, c.name, &parts);
            run.log("%s: gamecard image, partitions %s; %zu files in secure/normal", c.name.c_str(), parts.c_str(), files.size());
        } else {
            files = read_pfs(c.st, 0, false, c.name);
        }
        for (const ContEntry& f : files) {
            entries.push_back({c.st, c.name, f.name, f.off, f.size});
            if (!ends_with(lower(f.name), ".tik") || f.size < 0x2C0) continue;
            uint8_t t[0x2C0];
            c.st->read(f.off, t, sizeof t);
            if (rd32(t) != 0x10004) { secure_zero(t, sizeof t); continue; }  // RSA-2048 SHA-256: the ticket data at 0x140
            Ticket tk;
            std::memcpy(tk.enc_key, t + 0x180, 16);
            tk.type = t[0x281];
            tickets[hex(t + 0x2A0, 16)] = tk;
            secure_zero(t, sizeof t);
        }
        run.pr.done++;
        run.report();
    }
    std::vector<std::unique_ptr<Nca>> ncas;
    for (auto& e : entries) {
        std::string n = lower(e.name);
        if (!ends_with(n, ".nca") && !ends_with(n, ".ncz")) continue;
        if (ends_with(n, ".ncz")) fail("%s: compressed NCZ content is not supported; use an uncompressed NSP/XCI", e.name.c_str());
        auto nca = open_nca(e.nsp, e.off, e.size, e.name, keys, hk, tickets);
        if (nca && nca->content_type == 0) {
            nca->src = e.cont;
            run.log("found program %s in %s: title %s%s%s", e.name.c_str(), e.cont.c_str(), tid_str(nca->title_id).c_str(),
                    nca->key_ok ? "" : " (no key: ", nca->key_ok ? "" : (nca->key_problem + ")").c_str());
            for (int i = 0; i < 4; i++)
                if (nca->sec[i].present)
                    run.log("  section %d: %s, encryption %d%s%s, %.1f MiB", i, nca->sec[i].partition() ? "PFS0" : "RomFS",
                            nca->sec[i].crypt(), nca->sec[i].is_sparse() ? ", sparse" : "", nca->sec[i].is_patch() ? ", patch" : "",
                            double(nca->sec[i].size) / 1048576.0);
            ncas.push_back(std::move(nca));
        }
    }

    // choose the title: the base program and at most one update program
    std::set<uint64_t> titles;
    for (auto& n : ncas) titles.insert(n->title_id & ~0xFFFull);
    uint64_t app = opt.title_id & ~0xFFFull;
    if (!app) {
        if (titles.size() != 1) {
            std::string list;
            for (uint64_t t : titles) list += " " + tid_str(t);
            fail(titles.empty() ? "no game program found in the NSP/XCI files" : "several games in the folder (%s); choose one", list.c_str());
        }
        app = *titles.begin();
    } else if (!titles.count(app)) {
        std::string list;
        for (uint64_t t : titles) list += " " + tid_str(t);
        fail("the folder has no NSP of title %s (found:%s)", tid_str(app).c_str(), list.empty() ? " nothing" : list.c_str());
    }
    Nca *base = nullptr, *patch = nullptr;
    int base_romfs = -1, patch_romfs = -1;
    for (auto& n : ncas) {
        if ((n->title_id & ~0xFFFull) != app) continue;
        int romfs = -1;
        bool is_patch = false;
        for (int i = 0; i < 4; i++)
            if (n->sec[i].present && n->sec[i].partition() == 0) {
                romfs = i;
                is_patch |= n->sec[i].is_patch();
            }
        if (is_patch) {
            if (patch) fail("two updates for the same game in the folder (%s, %s): keep only one update", (patch->src + "/" + patch->name).c_str(), (n->src + "/" + n->name).c_str());
            patch = n.get(), patch_romfs = romfs;
        } else {
            if (base) fail("two base programs for the same game in the folder (%s, %s): keep only one", (base->src + "/" + base->name).c_str(), (n->src + "/" + n->name).c_str());
            base = n.get(), base_romfs = romfs;
        }
    }
    if (!base) fail("the base game of %s is missing: add its NSP or XCI (the update alone has only the changes)", tid_str(app).c_str());
    run.log("title %s: base %s in %s%s, update %s", tid_str(app).c_str(), base->name.c_str(), base->src.c_str(),
            base_romfs >= 0 && base->sec[base_romfs].is_sparse() ? " (sparse)" : "",
            patch ? (patch->name + " in " + patch->src).c_str() : "none");
    if (patch)
        run.log("update program %s (title %s)", patch->name.c_str(), tid_str(patch->title_id).c_str());
    else
        run.log("no update found (a patch NSP/XCI of %s in the folder would be applied): importing the base game as dumped",
                tid_str(app).c_str());

    // source identity: a different pair of NSPs restarts the import from scratch.
    // v3.65 item 13: name+size alone trusts a different NSP with the same name
    // and size; bind the identity to the content (rights id + SHA-256 of the
    // base/patch RomFS fs headers).
    auto fs_hash = [](Nca* n, int romfs) {
        if (!n || romfs < 0 || !n->sec[romfs].present || !n->sec[romfs].fs) return std::string("?");
        uint8_t d[32];
        sha256(n->sec[romfs].fs, 0x200, d);
        return hex(d, sizeof d);
    };
    std::string ident = tid_str(app) + " " + base->src + "/" + base->name + " " + std::to_string(base->file->size) + " " +
                        hex(base->rights, 16) + " " + fs_hash(base, base_romfs) + " " +
                        (patch ? patch->src + "/" + patch->name + " " + std::to_string(patch->file->size) + " " +
                                 hex(patch->rights, 16) + " " + fs_hash(patch, patch_romfs) : std::string("-"));
    std::string root = opt.out_dir;
    std::string old_ident;
    {
        std::ifstream f(root + "/.import/source.txt");
        std::getline(f, old_ident);
    }
    bool reset = old_ident != ident;
    if (reset) {
        unlink((root + "/.import/index.tsv").c_str());
        unlink((root + "/.import/complete").c_str());
        std::ofstream f(root + "/.import/source.txt", std::ios::trunc);
        f << ident << "\n";
    }
    Journal journal;
    journal.open(root + "/.import/journal.tsv", reset);
    // v3.65 item 13: a corrupt file of the right size used to be trusted on
    // resume. Verify the stored CRC by streaming the file on disk before
    // skipping it; a mismatch re-extracts the file. Verified files are
    // remembered for this run, so each file is read at most once here.
    // Cost: a resume re-reads every finished file once (same as verify).
    std::set<std::string> crc_ok;
    auto done_ok = [&](const std::string& rel, uint64_t size) {
        auto it = journal.done.find(rel);
        if (it == journal.done.end() || it->second.first != size || file_size(root + "/" + rel) != size) return false;
        if (crc_ok.count(rel)) return true;
        uint32_t crc = 0;
        int fd = ::open((root + "/" + rel).c_str(), O_RDONLY | O_CLOEXEC);
        if (fd < 0) return false;
        std::vector<uint8_t> vb(kChunk);
        ssize_t r = 0;
        while (true) {
            r = ::read(fd, vb.data(), vb.size());
            if (r < 0 && errno == EINTR) continue;
            if (r <= 0) break;
            crc = crc32_update(crc, vb.data(), size_t(r));
        }
        ::close(fd);
        if (r < 0 || crc != it->second.second) return false;
        crc_ok.insert(rel);
        return true;
    };

    if (!patch && base_romfs >= 0 && base->sec[base_romfs].is_sparse())
        fail("the base game holds only part of the game (the rest comes with its update): add the update NSP or XCI "
             "to the folder");

    // ---- ExeFS: from the update if there is one ----
    Nca* exe_nca = patch ? patch : base;
    int exe_sec = -1;
    for (int i = 0; i < 4; i++)
        if (exe_nca->sec[i].present && exe_nca->sec[i].partition() == 1) {
            exe_sec = i;
            break;
        }
    if (exe_sec < 0) fail("%s has no ExeFS", exe_nca->name.c_str());
    Storage* exe = plain_section(*exe_nca, exe_sec);
    const uint8_t* efs = exe_nca->sec[exe_sec].fs;
    uint32_t pfs_bs = rd32(efs + 0x28);
    uint64_t ht_off = rd64(efs + 0x30), ht_size = rd64(efs + 0x38), pfs_off = rd64(efs + 0x40), pfs_size = rd64(efs + 0x48);
    if (!pfs_bs || ht_size > (64u << 20) || pfs_size > (256ull << 20)) fail("%s: implausible ExeFS layout", exe_nca->name.c_str());
    std::vector<uint8_t> ht(ht_size), pfs(pfs_size);
    exe->read(ht_off, ht.data(), ht.size());
    uint8_t d[32];
    sha256(ht.data(), ht.size(), d);
    if (std::memcmp(d, efs + 0x8, 32) != 0) fail("%s: ExeFS hash table check failed (wrong key?)", exe_nca->name.c_str());
    exe->read(pfs_off, pfs.data(), pfs.size());
    for (uint64_t b = 0; b * pfs_bs < pfs_size; b++) {
        size_t m = size_t(std::min<uint64_t>(pfs_bs, pfs_size - b * pfs_bs));
        sha256(pfs.data() + b * pfs_bs, m, d);
        if ((b + 1) * 32 > ht.size() || std::memcmp(d, ht.data() + b * 32, 32) != 0) fail("%s: ExeFS block %llu fails its check", exe_nca->name.c_str(), (unsigned long long)b);
    }
    if (std::memcmp(pfs.data(), "PFS0", 4) != 0) fail("%s: ExeFS is not a PFS0", exe_nca->name.c_str());
    {
        uint32_t count = rd32(pfs.data() + 4), strsz = rd32(pfs.data() + 8);
        uint64_t data0 = 16 + uint64_t(count) * 0x18 + strsz;
        if (data0 > pfs.size()) fail("ExeFS header truncated");
        mkdirs(root + "/analysis");
        if (opt.keep_exefs) mkdirs(root + "/exefs");
        uint64_t exe_total = 0;
        for (uint32_t i = 0; i < count; i++) exe_total += rd64(pfs.data() + 16 + i * 0x18 + 8);
        run.pr = {"exefs", 0, exe_total, ""};
        bool has_main = false;
        for (uint32_t i = 0; i < count; i++) {
            const uint8_t* e = pfs.data() + 16 + i * 0x18;
            uint64_t off = data0 + rd64(e), size = rd64(e + 8);
            uint32_t so = rd32(e + 16);
            if (off > pfs.size() || size > pfs.size() - off || so >= strsz) fail("ExeFS entry %u out of range", i);
            const char* nm = reinterpret_cast<const char*>(pfs.data() + 16 + count * 0x18 + so);
            std::string name(nm, strnlen(nm, strsz - so));
            if (name.empty() || name.find('/') != std::string::npos || name[0] == '.') fail("ExeFS: unsafe file name");
            run.pr.item = name;
            run.report(true);
            std::vector<uint8_t> blob(pfs.begin() + long(off), pfs.begin() + long(off + size));
            std::string rel;
            std::vector<uint8_t> outb;
            if (size >= 4 && std::memcmp(blob.data(), "NSO0", 4) == 0) {
                if (name == "rtld") {  // the runtime does not load rtld (HLE): keep it out of analysis/
                    run.pr.done += size;
                    continue;
                }
                outb = nso_to_flat(blob, name);
                rel = "analysis/" + name + ".bin";
                if (opt.keep_exefs) {
                    Writer raw(root + "/exefs/" + name);
                    raw.write(blob.data(), blob.size());
                    raw.commit();
                }
                has_main |= name == "main";
            } else {
                outb = std::move(blob);
                rel = "analysis/" + name;
            }
            if (!done_ok(rel, outb.size()) || journal.done[rel].second != crc32_update(0, outb.data(), outb.size())) {
                Writer w(root + "/" + rel);
                w.write(outb.data(), outb.size());
                w.commit();
                journal.add("exefs", rel, outb.size(), w.crc);
            }
            run.log("exefs: %s (%llu bytes)", rel.c_str(), (unsigned long long)outb.size());
            run.pr.done += size;
            run.report();
        }
        if (!has_main) fail("the ExeFS has no main");
    }
    pfs.clear(), pfs.shrink_to_fit();

    // ---- RomFS ----
    if (base_romfs < 0) fail("%s has no RomFS section", base->name.c_str());
    Storage* base_sec = base->sec[base_romfs].is_sparse() ? sparse_section(*base, base_romfs) : plain_section(*base, base_romfs);
    Storage* romfs_sec;
    const uint8_t* romfs_fs;
    std::string romfs_name;
    if (patch) {
        if (patch_romfs < 0) fail("%s has no patch RomFS", patch->name.c_str());
        romfs_sec = patched_section(*patch, patch_romfs, base_sec);
        romfs_fs = patch->sec[patch_romfs].fs;
        romfs_name = patch->name;
    } else {
        if (base->sec[base_romfs].is_sparse()) fail("the base game holds only part of the game; add its update NSP or XCI to the folder");
        romfs_sec = base_sec;
        romfs_fs = base->sec[base_romfs].fs;
        romfs_name = base->name;
    }
    auto rom = open_ivfc(romfs_sec, romfs_fs, romfs_name, run.opt.no_ivfc_verify);
    if (!run.opt.dump_romfs_data.empty()) {
        // Host CLI only (--dump-romfs-data): raw dump of the RomFS data level,
        // no RomFS table parsing. (Until Then: the tables are unreadable, but
        // the data level itself is intact.) Returns here: no extract/index.
        run.log("romfs: dumping raw data level (%.2f GB) to %s", double(rom->size) / 1e9, run.opt.dump_romfs_data.c_str());
        if (rom->ivfc_bad)
            run.log("romfs: %llu IVFC hash mismatches ignored (--no-ivfc-verify)", (unsigned long long)rom->ivfc_bad);
        {
            std::string parent = run.opt.dump_romfs_data;
            size_t slash = parent.find_last_of('/');
            parent = slash == std::string::npos ? "." : (slash == 0 ? "/" : parent.substr(0, slash));
            check_space(parent, rom->size);
        }
        Writer w(run.opt.dump_romfs_data);
        std::vector<uint8_t> buf(kChunk);
        run.pr = {"romfs", 0, rom->size, run.opt.dump_romfs_data};
        run.report(true);
        for (uint64_t pos = 0; pos < rom->size;) {
            size_t m = size_t(std::min<uint64_t>(buf.size(), rom->size - pos));
            rom->read(pos, buf.data(), m);
            w.write(buf.data(), m);
            pos += m;
            run.pr.done += m;
            run.report();
        }
        w.commit();
        if (rom->hash_bad)
            run.log("romfs: %llu data blocks failed their SHA-256 check, ignored (--no-ivfc-verify)",
                    (unsigned long long)rom->hash_bad);
        run.pr.phase = "done";
        run.report(true);
        run.log("romfs data level dumped: %.2f GB to %s", double(rom->size) / 1e9, run.opt.dump_romfs_data.c_str());
        return 0;
    }
    uint8_t rh[0x50];
    rom->read(0, rh, sizeof rh);
    if (rd64(rh) != 0x50) fail("RomFS header not recognised (wrong base/update pair?)");
    uint64_t dir_off = rd64(rh + 0x18), dir_size = rd64(rh + 0x20), file_off = rd64(rh + 0x38), file_size_ = rd64(rh + 0x40),
             data_off = rd64(rh + 0x48);
    if (dir_size > (64u << 20) || file_size_ > (64u << 20)) fail("RomFS tables implausibly large");
    std::vector<uint8_t> dirs(dir_size), files(file_size_);
    rom->read(dir_off, dirs.data(), dirs.size());
    rom->read(file_off, files.data(), files.size());
    std::vector<RomfsFile> list;
    std::vector<std::string> dir_list;
    walk_romfs(dirs, files, 0, "", list, dir_list, 0);
    std::sort(list.begin(), list.end(), [](const RomfsFile& a, const RomfsFile& b) { return a.off < b.off; });
    uint64_t total = 0, remaining = 0;
    for (auto& f : list) {
        if (data_off > rom->size || f.off > rom->size - data_off || f.size > rom->size - data_off - f.off) fail("RomFS file %s lies outside the image", f.path.c_str());
        total += f.size;
        if (!done_ok("extract/romfs/" + f.path, f.size)) remaining += f.size;
    }
    run.log("romfs: %zu files, %zu folders, %.2f GB (%.2f GB still to write)", list.size(), dir_list.size(), double(total) / 1e9,
            double(remaining) / 1e9);
    check_space(root, remaining);
    mkdirs(root + "/extract/romfs");
    for (auto& dname : dir_list) mkdirs(root + "/extract/romfs/" + dname);
    run.pr = {"romfs", 0, total, ""};
    run.report(true);
    std::vector<uint8_t> buf(kChunk);
    for (auto& f : list) {
        std::string rel = "extract/romfs/" + f.path;
        run.pr.item = f.path;
        if (done_ok(rel, f.size)) {
            run.pr.done += f.size;
            run.report();
            continue;
        }
        Writer w(root + "/" + rel);
        for (uint64_t pos = 0; pos < f.size;) {
            size_t m = size_t(std::min<uint64_t>(buf.size(), f.size - pos));
            rom->read(data_off + f.off + pos, buf.data(), m);
            w.write(buf.data(), m);
            pos += m;
            run.pr.done += m;
            run.report();
        }
        w.commit();
        journal.add("romfs", rel, f.size, w.crc);
    }

    // ---- index + completion marker ----
    {
        std::ofstream idx(root + "/.import/index.tsv.part", std::ios::trunc);
        for (auto& [rel, sc] : journal.done) {
            bool keep = rel.rfind("analysis/", 0) == 0;
            idx << (keep ? "exefs" : "romfs") << "\t" << sc.first << "\t" << std::hex;
            char c[16];
            snprintf(c, sizeof c, "%08x", sc.second);
            idx << c << std::dec << "\t" << rel << "\n";
        }
        idx.close();
        if (!idx || rename((root + "/.import/index.tsv.part").c_str(), (root + "/.import/index.tsv").c_str()) != 0)
            fail("cannot write the import index");
        std::ofstream mark(root + "/.import/complete", std::ios::trunc);
        mark << ident << "\n" << list.size() << " romfs files, " << total << " bytes\n";
    }
    run.pr.phase = "done";
    run.report(true);
    run.log("import complete: %zu RomFS files, %.2f GB", list.size(), double(total) / 1e9);
    return 0;
}

}  // namespace

int run_import(const std::vector<InputFile>& inputs, const Options& opt, std::string& error) {
    Run run(opt);
    try {
        return import_main(run, inputs, error);
    } catch (const Cancelled&) {
        error = "cancelled (run the import again to continue where it stopped)";
        return 4;
    } catch (const Fail& e) {
        error = e.what();
        return 1;
    } catch (const std::bad_alloc&) {
        error = "out of memory";
        return 1;
    } catch (const std::exception& e) {
        // v3.65 item 2: length_error / out_of_range (and any other std
        // exception) used to escape and crash the caller.
        error = e.what();
        return 1;
    } catch (...) {
        error = "internal error";
        return 1;
    }
}

// ---- the game read in place (nxgame.h) ----

struct GameImage::Impl {
    std::vector<std::unique_ptr<Storage>> files;
    std::unique_ptr<Nca> base;
    uint64_t title = 0;
    std::map<std::string, std::vector<uint8_t>> exefs;
    // RomFS: section `sec` of `base`, its data level at `level_off` in the section, the file data at `data_off` in it
    int sec = -1;
    uint64_t level_off = 0, level_size = 0, data_off = 0;
    std::map<std::string, Entry> entries;                  // every file and folder (folders: dir = true)
    std::map<std::string, std::vector<std::string>> kids;  // folder -> its children's names
    // v2.50 (ported from the checker importer): the section storage the RomFS is read through (the indirect
    // map for a patch section, plain_section's storage otherwise). Null on the base path, where the old
    // file-based read below applies. Also set on the update path: whether this image came from
    // open_update(), the NCA file name listed, and how many programs with a RomFS section were found.
    Storage* romfs_sec = nullptr;
    bool update = false;
    // v2.54: true when this update image's patch section reads its
    // base segments from a real base section (not FailingStorage).
    bool base_wired = false;
    std::string src_nca;
    uint64_t n_romfs_programs = 0;

    // Bytes of the section's decrypted data at [pos, pos + n): no shared state, so any thread may read.
    void read_section(uint64_t pos, void* dst, size_t n) const {
        if (romfs_sec) {
            romfs_sec->read(pos, dst, n);
            return;
        }
        // v3.65 item 5: the romfs_optional fallback leaves sec == -1; never index sec[] with it.
        if (!base || sec < 0) fail("no RomFS section in this image");
        const Section& s = base->sec[sec];
        // v3.65 item 6: guard the offset addition itself (a wrapped sum would read at the wrong place).
        if (pos > ~0ull - s.off) fail("read_section: offset overflow");
        if (s.crypt() == 1) {
            base->file->read(s.off + pos, dst, n);
            return;
        }
        std::vector<uint8_t> buf;
        ctr_read(base->file.get(), s.off + pos, s.off + pos, base->key, s.upper, dst, n, buf);
    }
};

// v6: diagnostics from the last GameImage::open() attempt (see nximport.h).
std::string last_diagnose() {
    std::lock_guard<std::mutex> lk(g_diag_m);
    return g_diag;
}

// v19: set the folder for the RomFS sample dumps (see nximport.h).
void set_sample_dump_dir(const std::string& dir) {
    std::lock_guard<std::mutex> lk(g_diag_m);
    g_sample_dump_dir = dir;
}

// v20: set the folder for the RomFS carve output (see nximport.h).
void set_carve_out_dir(const std::string& dir) {
    std::lock_guard<std::mutex> lk(g_diag_m);
    g_carve_out_dir = dir;
}

GameImage::GameImage() : impl_(std::make_unique<Impl>()) {}
GameImage::~GameImage() = default;
uint64_t GameImage::title_id() const { return impl_->title; }
bool GameImage::update_base_wired() const { return impl_->base_wired; }
const std::map<std::string, std::vector<uint8_t>>& GameImage::exefs() const { return impl_->exefs; }
size_t GameImage::file_count() const {
    size_t n = 0;
    for (auto& [p, e] : impl_->entries) n += !e.dir;
    return n;
}

const GameImage::Entry* GameImage::find(const std::string& path) const {
    auto it = impl_->entries.find(path);
    return it == impl_->entries.end() ? nullptr : &it->second;
}

std::vector<std::pair<std::string, GameImage::Entry>> GameImage::list(const std::string& dir) const {
    std::vector<std::pair<std::string, Entry>> out;
    auto it = impl_->kids.find(dir);
    if (it == impl_->kids.end()) return out;
    for (const std::string& name : it->second)
        out.push_back({name, impl_->entries.at(dir.empty() ? name : dir + "/" + name)});
    return out;
}

uint64_t GameImage::read(const Entry& file, uint64_t off, void* dst, uint64_t n) const {
    if (file.dir || off >= file.size) return 0;
    n = std::min(n, file.size - off);
    try {
        impl_->read_section(impl_->level_off + impl_->data_off + file.off + off, dst, size_t(n));
        return n;
    } catch (const Fail& e) {
        // v3.65 item 9: log once (a silent zero read used to hide real
        // failures, e.g. a missing base). The return contract is unchanged:
        // failure still reads as 0. The sink is g_diag (no runtime log()
        // is visible from this file); last_diagnose() surfaces it.
        static std::atomic<bool> logged_fail{false};
        if (!logged_fail.exchange(true))
            diag_add(std::string("GameImage::read failed: ") + e.what() + "\n");
        return 0;
    } catch (const std::bad_alloc&) {
        // v3.65 item 2: an allocation failure mid-game used to escape and crash the port.
        static std::atomic<bool> logged_alloc{false};
        if (!logged_alloc.exchange(true))
            diag_add("GameImage::read failed: out of memory\n");
        return 0;
    }
}

std::unique_ptr<GameImage> GameImage::open(const std::vector<InputFile>& inputs, uint64_t title_id, std::string& error, bool romfs_optional) {
    std::unique_ptr<GameImage> g(new GameImage());
    Impl& im = *g->impl_;
    try {
        diag_clear();  // v3.65 item 10: never carry stale diagnostics into a new open
        if (!crypto_self_test()) fail("internal error: crypto self-test failed");
        Keys keys;
        bool have_prod = false;
        struct Cont {
            std::string name;
            Storage* st;
            bool xci;
        };
        std::vector<Cont> conts;
        for (const InputFile& in : inputs) {
            std::string n = lower(in.name);
            if (n == "prod.keys" || n == "keys.txt" || n == "keys.dat") {
                FdStorage s(in.fd, in.name);
                keys.load_prod(read_small(s, 1 << 20));
                have_prod = true;
            } else if (n == "title.keys") {
                FdStorage s(in.fd, in.name);
                keys.load_title(read_small(s, 4 << 20));
            } else if (ends_with(n, ".nsp") || ends_with(n, ".xci")) {
                im.files.push_back(std::make_unique<FdStorage>(in.fd, in.name));
                conts.push_back({in.name, im.files.back().get(), ends_with(n, ".xci")});
            }
        }
        if (!have_prod) fail("prod.keys is missing");
        if (conts.empty()) fail("no .nsp or .xci file");
        uint8_t hk[32];
        KeyZeroer hk_zero{hk, sizeof hk};  // v3.65 item 11: zeroed even if open_nca throws below
        if (!keys.header_key(hk)) fail("prod.keys has no header_key");

        struct Ent {
            Storage* st;
            std::string cont, name;
            uint64_t off, size;
        };
        std::vector<Ent> ents;
        std::map<std::string, Ticket> tickets;
        for (const Cont& c : conts) {
            std::vector<ContEntry> fl = c.xci ? read_xci(c.st, c.name, nullptr) : read_pfs(c.st, 0, false, c.name);
            for (const ContEntry& f : fl) {
                ents.push_back({c.st, c.name, f.name, f.off, f.size});
                if (!ends_with(lower(f.name), ".tik") || f.size < 0x2C0) continue;
                uint8_t t[0x2C0];
                c.st->read(f.off, t, sizeof t);
                if (rd32(t) != 0x10004) { secure_zero(t, sizeof t); continue; }
                Ticket tk;
                std::memcpy(tk.enc_key, t + 0x180, 16);
                tk.type = t[0x281];
                tickets[hex(t + 0x2A0, 16)] = tk;
                secure_zero(t, sizeof t);
            }
        }
        std::vector<std::unique_ptr<Nca>> programs;
        for (const Ent& e : ents) {
            std::string n = lower(e.name);
            if (ends_with(n, ".ncz")) fail("%s: compressed NCZ content is not supported; use an uncompressed NSP/XCI", e.name.c_str());
            if (!ends_with(n, ".nca")) continue;
            auto nca = open_nca(e.st, e.off, e.size, e.name, keys, hk, tickets);
            if (nca && nca->content_type == 0) programs.push_back(std::move(nca));
        }
        uint64_t app = title_id & ~0xFFFull;
        for (auto& n : programs) {
            if (app && (n->title_id & ~0xFFFull) != app) continue;
            bool patch = false, sparse = false;
            for (int i = 0; i < 4; i++)
                if (n->sec[i].present && n->sec[i].partition() == 0) patch |= n->sec[i].is_patch(), sparse |= n->sec[i].is_sparse();
            if (patch) continue;  // an update: the base game only
            if (sparse) fail("%s holds only part of the game (an update-split title): not supported", n->name.c_str());
            if (im.base) fail("several games in the files given (%s, %s)", tid_str(im.base->title_id).c_str(), tid_str(n->title_id).c_str());
            im.base = std::move(n);
        }
        if (!im.base) fail(app ? "the files hold no base game of title %s" : "no base game found", tid_str(app).c_str());
        Nca& b = *im.base;
        if (!b.key_ok) fail("%s: %s", b.name.c_str(), b.key_problem.c_str());
        im.title = b.title_id;

        // v6 diagnostics: the base NCA's sections as the importer sees them
        // (straight from the fs headers — no decryption, no key material).
        // Recorded BEFORE the ExeFS/RomFS checks, so it survives a failure
        // there; the phone extractor shows it with the error.
        for (int i = 0; i < 4; i++) {
            const Section& s = b.sec[i];
            if (!s.present) continue;
            diag_add( "  seksi " + std::to_string(i) + ": " + (s.partition() ? "PFS0(ExeFS)" : "RomFS")
                + " kripto=" + std::to_string((int)s.crypt())
                + " sparse=" + (s.is_sparse() ? "ya" : "tidak")
                + " patch=" + (s.is_patch() ? "ya" : "tidak")
                + " ukuran=" + std::to_string(s.size / (1024 * 1024)) + "MiB"
                + " versi_fs=" + std::to_string((int)(s.fs[0] | (s.fs[1] << 8)))
                + " upper=" + hex(s.upper, 8) + "\n");
            if (s.partition() == 0) {
                // IVFC as the code reads it (iv = fs+0x8) and the Switchbrew
                // layout (level count at iv+0x28) side by side, so a format
                // difference shows up instead of a silent wrong offset.
                const uint8_t* ivf = s.fs + 0x8;
                char mg[5] = {(char)ivf[0], (char)ivf[1], (char)ivf[2], (char)ivf[3], 0};
                uint32_t lv_code = rd32(ivf + 0xC);
                uint32_t lv_sw = rd32(ivf + 0x28);
                diag_add( std::string("    IVFC magic=") + mg + " level(kode)=" + std::to_string(lv_code)
                    + " level(dokumen)=" + std::to_string(lv_sw) + "\n");
                if (lv_code >= 2 && lv_code <= 7) {
                    const uint8_t* lve = ivf + 0x10 + 0x18 * (lv_code - 2);
                    diag_add( "    level data(kode) off=" + std::to_string(rd64(lve))
                        + " ukuran=" + std::to_string(rd64(lve + 8)) + "\n");
                }
            } else {
                diag_add( "    ExeFS blok=" + std::to_string(rd32(s.fs + 0x28))
                    + " tabel-hash=" + std::to_string(rd64(s.fs + 0x38))
                    + " pfs=" + std::to_string(rd64(s.fs + 0x48)) + "\n");
            }
        }

        // ExeFS, checked block by block against its hash table (as the import does)
        int exe_sec = -1;
        for (int i = 0; i < 4 && exe_sec < 0; i++)
            if (b.sec[i].present && b.sec[i].partition() == 1) exe_sec = i;
        if (exe_sec < 0) fail("%s has no ExeFS", b.name.c_str());
        Storage* exe = plain_section(b, exe_sec);
        const uint8_t* efs = b.sec[exe_sec].fs;
        uint32_t pfs_bs = rd32(efs + 0x28);
        uint64_t ht_off = rd64(efs + 0x30), ht_size = rd64(efs + 0x38), pfs_off = rd64(efs + 0x40), pfs_size = rd64(efs + 0x48);
        if (!pfs_bs || ht_size > (64u << 20) || pfs_size > (256ull << 20)) fail("%s: implausible ExeFS layout", b.name.c_str());
        std::vector<uint8_t> ht(ht_size), pfs(pfs_size);
        exe->read(ht_off, ht.data(), ht.size());
        uint8_t d[32];
        sha256(ht.data(), ht.size(), d);
        if (std::memcmp(d, efs + 0x8, 32) != 0) fail("%s: ExeFS hash table check failed (wrong key?)", b.name.c_str());
        exe->read(pfs_off, pfs.data(), pfs.size());
        for (uint64_t k = 0; k * pfs_bs < pfs_size; k++) {
            size_t m = size_t(std::min<uint64_t>(pfs_bs, pfs_size - k * pfs_bs));
            sha256(pfs.data() + k * pfs_bs, m, d);
            if ((k + 1) * 32 > ht.size() || std::memcmp(d, ht.data() + k * 32, 32) != 0)
                fail("%s: ExeFS block %llu fails its check", b.name.c_str(), (unsigned long long)k);
        }
        struct Mem : Storage {
            const std::vector<uint8_t>& v;
            explicit Mem(const std::vector<uint8_t>& x) : v(x) { size = x.size(); }
            void read(uint64_t off, void* dst, size_t n) override {
                if (off > size || n > size - off) fail("ExeFS entry outside its partition");
                std::memcpy(dst, v.data() + off, n);
            }
        } mem(pfs);
        for (const ContEntry& f : read_pfs(&mem, 0, false, "ExeFS")) {
            std::vector<uint8_t>& out = im.exefs[f.name];
            out.resize(size_t(f.size));
            mem.read(f.off, out.data(), out.size());
        }

        // RomFS: the IVFC data level, its header and tables (read once; the files are read on demand)
        for (int i = 0; i < 4 && im.sec < 0; i++)
            if (b.sec[i].present && b.sec[i].partition() == 0) im.sec = i;
        if (im.sec < 0) fail("%s has no RomFS", b.name.c_str());
        if (b.sec[im.sec].crypt() != 1 && b.sec[im.sec].crypt() != 3 && b.sec[im.sec].crypt() != 4)
            fail("%s: RomFS encryption type %d is not handled", b.name.c_str(), b.sec[im.sec].crypt());
        const uint8_t* iv = b.sec[im.sec].fs + 0x8;
        if (rd32(iv) != 0x43465649) fail("%s: RomFS section without an IVFC header", b.name.c_str());
        uint32_t levels = rd32(iv + 0xC);
        if (levels < 2 || levels > 7) fail("%s: IVFC with %u levels", b.name.c_str(), levels);
        const uint8_t* lv = iv + 0x10 + 0x18 * (levels - 2);
        im.level_off = rd64(lv), im.level_size = rd64(lv + 8);
        if (im.level_off > b.sec[im.sec].size || im.level_size > b.sec[im.sec].size - im.level_off) fail("%s: RomFS lies outside its section", b.name.c_str());
        uint8_t rh[0x50];
        im.read_section(im.level_off, rh, sizeof rh);
        uint64_t dir_off = rd64(rh + 0x18), dir_size = rd64(rh + 0x20), file_off = rd64(rh + 0x38), file_size = rd64(rh + 0x40);
        im.data_off = rd64(rh + 0x48);
        if (rd64(rh) != 0x50 || dir_size > (64u << 20) || file_size > (64u << 20) ||
            dir_off > im.level_size || dir_size > im.level_size - dir_off ||
            file_off > im.level_size || file_size > im.level_size - file_off) {
            // v7/v8: dump what the decrypted header actually holds (and the
            // raw encrypted bytes at the same spot), so a wrong counter can
            // be told apart from a plaintext section or a wrong level offset.
            // v8 adds the full 0x50-byte hex of both, so the exact pattern
            // (which bytes are right, which are wrong) is visible.
            diag_add( "    RomFS header(didekripsi): size=" + std::to_string(rd64(rh))
                + " dir_off=" + std::to_string(dir_off) + " dir_size=" + std::to_string(dir_size)
                + " file_off=" + std::to_string(file_off) + " file_size=" + std::to_string(file_size)
                + " data_off=" + std::to_string(im.data_off) + "\n");
            diag_add( "    rh(hex)=" + hex(rh, sizeof rh) + "\n");
            uint8_t raw[0x50];
            b.file->read(b.sec[im.sec].off + im.level_off, raw, sizeof raw);
            diag_add( "    raw(hex)=" + hex(raw, sizeof raw) + "\n");
            // v11: RomFS 0xC6 — dump the full IVFC level table and probe
            // the "masked" table offsets (clear the 0xC6 high byte from
            // the four offset fields). The masked offsets tile with 0
            // gaps (dir hash ends where dir starts, etc.), so they are
            // the prime suspect. If they parse via walk_romfs, use them.
            // This only runs when the standard check already failed, so
            // FSN and other normal games are unaffected.
            bool masked_ok = false;
            // v22: diagnostic generation. Declared HERE (fail-branch
            // scope, before the anonymous block below) so it is visible
            // to the v12-v16 guard inside the block AND to the v18/v19/v20/
            // v21/v22/v23 guards after it. The v12-v16 scans, the v18 scan,
            // the v19 dump, the v20 carve, the v21 dump and the v22 carve
            // already answered their questions and are NOT re-run in v23, so a
            // v23 phone run does NOT read the 2.4 GB level again for
            // them -- it only carves all four formats with the godot-nx
            // parsers (v23 block below).
            // Bump this when a future version adds a new scan/dump.
            constexpr int kDiagGen = 24;
            {
                for (uint32_t l = 0; l < levels; l++) {
                    const uint8_t* le = iv + 0x10 + 0x18 * l;
                    diag_add( "    level[" + std::to_string(l) + "]: off=" + std::to_string(rd64(le))
                        + " size=" + std::to_string(rd64(le + 8))
                        + " bs_log2=" + std::to_string(rd32(le + 16)) + "\n");
                }
                uint64_t m_dir_hash_off = rd64(rh + 0x08) & 0x00FFFFFFULL;
                uint64_t m_dir_off = dir_off & 0x00FFFFFFULL;
                uint64_t m_file_hash_off = rd64(rh + 0x28) & 0x00FFFFFFULL;
                uint64_t m_file_off = file_off & 0x00FFFFFFULL;
                diag_add( "    masked: dir_hash_off=" + std::to_string(m_dir_hash_off)
                    + " dir_off=" + std::to_string(m_dir_off)
                    + " file_hash_off=" + std::to_string(m_file_hash_off)
                    + " file_off=" + std::to_string(m_file_off) + "\n");
                try {
                    if (dir_size > (64u << 20) || file_size > (64u << 20))
                        throw Fail("masked table too large");
                    if (m_dir_off > im.level_size || dir_size > im.level_size - m_dir_off ||
                        m_file_off > im.level_size || file_size > im.level_size - m_file_off)
                        throw Fail("masked offsets outside the data level");
                    uint8_t dh[32];
                    im.read_section(im.level_off + im.data_off, dh, sizeof dh);
                    diag_add( "    data_awal(32B)=" + hex(dh, sizeof dh) + "\n");
                    uint8_t tb[64];
                    im.read_section(im.level_off + m_dir_off, tb, sizeof tb);
                    diag_add( "    dir_tabel(masked,64B)=" + hex(tb, sizeof tb) + "\n");
                    im.read_section(im.level_off + m_file_off, tb, sizeof tb);
                    diag_add( "    file_tabel(masked,64B)=" + hex(tb, sizeof tb) + "\n");
                    std::vector<uint8_t> mdirs(dir_size), mfilet(file_size);
                    im.read_section(im.level_off + m_dir_off, mdirs.data(), mdirs.size());
                    im.read_section(im.level_off + m_file_off, mfilet.data(), mfilet.size());
                    std::vector<RomfsFile> mrf;
                    std::vector<std::string> mrd;
                    walk_romfs(mdirs, mfilet, 0, "", mrf, mrd, 0);
                    for (const RomfsFile& f : mrf)
                        if (im.data_off > im.level_size || f.off > im.level_size - im.data_off ||
                            f.size > im.level_size - im.data_off - f.off)
                            throw Fail("masked file lies outside the data level");
                    diag_add( "    masked PARSE OK: " + std::to_string(mrf.size()) + " file, "
                        + std::to_string(mrd.size()) + " folder\n");
                    for (size_t k = 0; k < mrf.size() && k < 8; k++)
                        diag_add( "      " + mrf[k].path + " off=" + std::to_string(mrf[k].off)
                            + " size=" + std::to_string(mrf[k].size) + "\n");
                    dir_off = m_dir_off;
                    file_off = m_file_off;
                    masked_ok = true;
                } catch (const Fail& e) {
                    diag_add( std::string("    masked parse GAGAL: ") + e.what() + "\n");
                } catch (const std::bad_alloc&) {
                    diag_add( "    masked parse GAGAL: out of memory\n");
                }
                // v12: the masked offsets point into .pck data, not RomFS
                // tables — find the real table location. Only runs when the
                // masked parse failed (Until Then). This only runs when the
                // standard check already failed, so FSN is unaffected.
                if (!masked_ok && kDiagGen < 18) {
                    // (1) candidate data_off = end of the masked file table
                    // (m_file_off + file_size = 24.346.872 for this game).
                    // If the .pck starts here, the first 4 bytes are "GDPC".
                    try {
                        const uint64_t kand = m_file_off + file_size;
                        uint8_t dk[32];
                        im.read_section(im.level_off + kand, dk, sizeof dk);
                        diag_add( "    data_kandidat(32B) off=" + std::to_string(kand) + " GDPC="
                            + (std::memcmp(dk, "GDPC", 4) == 0 ? "ya " : "tidak ") + hex(dk, sizeof dk) + "\n");
                    } catch (const Fail& e) {
                        diag_add( std::string("    data_kandidat GAGAL: ") + e.what() + "\n");
                    } catch (const std::bad_alloc&) {
                        diag_add( "    data_kandidat GAGAL: out of memory\n");
                    }
                    // (2) scan the first 128 MiB of the data level for
                    // "project.pck" (the RomFS file table holds its name).
                    // Up to 5 hits; for each, dump the 32 bytes before it
                    // (RomFS file entry header: parent u32, sibling u32,
                    // data off u64, data size u64, hash u32, name len u32)
                    // and the 16 bytes after the name.
                    std::vector<uint64_t> pck_hits;
                    bool scan_ok = false;
                    try {
                        const char* needle = "project.pck";
                        const size_t nlen = 11;
                        const uint64_t scan_len = 128ULL << 20;
                        const size_t scan_chunk = 1u << 20;
                        std::vector<uint8_t> tail;  // last nlen-1 bytes of the previous chunk
                        for (uint64_t scan_base = 0; scan_base < scan_len && pck_hits.size() < 5; scan_base += scan_chunk) {
                            size_t want = (size_t)std::min<uint64_t>(scan_chunk, scan_len - scan_base);
                            std::vector<uint8_t> cbuf(want);
                            im.read_section(im.level_off + scan_base, cbuf.data(), want);
                            // search window = tail + chunk, so a name split
                            // across a chunk boundary is still found
                            std::vector<uint8_t> win;
                            win.reserve(tail.size() + want);
                            win.insert(win.end(), tail.begin(), tail.end());
                            win.insert(win.end(), cbuf.begin(), cbuf.end());
                            const uint64_t win_base = scan_base - tail.size();
                            size_t p = 0;
                            while (p + nlen <= win.size() && pck_hits.size() < 5) {
                                auto it = std::search(win.begin() + p, win.end(), needle, needle + nlen);
                                if (it == win.end()) break;
                                size_t idx = size_t(it - win.begin());
                                // skip matches fully inside the carried tail —
                                // they were already reported in the last chunk
                                if (idx + nlen > tail.size()) pck_hits.push_back(win_base + idx);
                                p = idx + 1;
                            }
                            size_t keep = std::min<size_t>(nlen - 1, want);
                            tail.assign(cbuf.end() - keep, cbuf.end());
                        }
                        scan_ok = true;
                    } catch (const Fail& e) {
                        diag_add( std::string("    scan project.pck GAGAL: ") + e.what() + "\n");
                    } catch (const std::bad_alloc&) {
                        diag_add( "    scan project.pck GAGAL: out of memory\n");
                    }
                    if (scan_ok) {
                        if (pck_hits.empty()) {
                            diag_add( "    scan project.pck: tidak ketemu di 128MiB pertama\n");
                        } else {
                            std::string line = "    scan project.pck:";
                            for (uint64_t h : pck_hits) line += " " + std::to_string(h);
                            diag_add( line + "\n");
                            try {
                                for (uint64_t h : pck_hits) {
                                    if (h >= 32) {
                                        uint8_t ctx[32];
                                        im.read_section(im.level_off + h - 32, ctx, sizeof ctx);
                                        diag_add( "    konteks[" + std::to_string(h) + "] sebelum(32B)=" + hex(ctx, sizeof ctx) + "\n");
                                        diag_add( "    konteks[" + std::to_string(h) + "] entri: parent=" + std::to_string(rd32(ctx))
                                            + " sibling=" + std::to_string(rd32(ctx + 4))
                                            + " data_off=" + std::to_string(rd64(ctx + 8))
                                            + " data_size=" + std::to_string(rd64(ctx + 16))
                                            + " hash=" + std::to_string(rd32(ctx + 24))
                                            + " namelen=" + std::to_string(rd32(ctx + 28)) + "\n");
                                    }
                                    uint8_t after[16];
                                    im.read_section(im.level_off + h + 11, after, sizeof after);
                                    diag_add( "    konteks[" + std::to_string(h) + "] sesudah(16B)=" + hex(after, sizeof after) + "\n");
                                }
                            } catch (const Fail& e) {
                                diag_add( std::string("    konteks GAGAL: ") + e.what() + "\n");
                            } catch (const std::bad_alloc&) {
                                diag_add( "    konteks GAGAL: out of memory\n");
                            }
                        }
                    }
                    // (3) 64 bytes right after the RomFS header.
                    try {
                        uint8_t sh[64];
                        im.read_section(im.level_off + 0x50, sh, sizeof sh);
                        diag_add( "    setelah_header(64B)=" + hex(sh, sizeof sh) + "\n");
                    } catch (const Fail& e) {
                        diag_add( std::string("    setelah_header GAGAL: ") + e.what() + "\n");
                    } catch (const std::bad_alloc&) {
                        diag_add( "    setelah_header GAGAL: out of memory\n");
                    }
                    // v13: the tables are not in the first 128 MiB, and
                    // data_kandidat is not GDPC — check the tail of the
                    // data level (tables may sit after the file data),
                    // and also try the other pack name ("main.pck").
                    // Only runs when the masked parse failed.
                    auto dump_konteks = [&](const std::vector<uint64_t>& hits, size_t nlen) {
                        try {
                            for (uint64_t h : hits) {
                                if (h >= 32) {
                                    uint8_t ctx[32];
                                    im.read_section(im.level_off + h - 32, ctx, sizeof ctx);
                                    diag_add( "    konteks[" + std::to_string(h) + "] sebelum(32B)=" + hex(ctx, sizeof ctx) + "\n");
                                    diag_add( "    konteks[" + std::to_string(h) + "] entri: parent=" + std::to_string(rd32(ctx))
                                        + " sibling=" + std::to_string(rd32(ctx + 4))
                                        + " data_off=" + std::to_string(rd64(ctx + 8))
                                        + " data_size=" + std::to_string(rd64(ctx + 16))
                                        + " hash=" + std::to_string(rd32(ctx + 24))
                                        + " namelen=" + std::to_string(rd32(ctx + 28)) + "\n");
                                }
                                uint8_t after[16];
                                im.read_section(im.level_off + h + nlen, after, sizeof after);
                                diag_add( "    konteks[" + std::to_string(h) + "] sesudah(16B)=" + hex(after, sizeof after) + "\n");
                            }
                        } catch (const Fail& e) {
                            diag_add( std::string("    konteks GAGAL: ") + e.what() + "\n");
                        } catch (const std::bad_alloc&) {
                            diag_add( "    konteks GAGAL: out of memory\n");
                        }
                    };
                    auto report_hits = [&](const char* label, const char* range_desc,
                                           const std::vector<uint64_t>& hits, size_t nlen) {
                        if (hits.empty()) {
                            diag_add( std::string("    ") + label + ": tidak ketemu " + range_desc + "\n");
                            return;
                        }
                        std::string line = std::string("    ") + label + ":";
                        for (uint64_t h : hits) line += " " + std::to_string(h);
                        diag_add( line + "\n");
                        dump_konteks(hits, nlen);
                    };
                    // (v13-1) front 128 MiB for "main.pck".
                    {
                        std::vector<uint64_t> hits;
                        bool ok = false;
                        try {
                            const char* needle = "main.pck";
                            const size_t nlen = 8;
                            const uint64_t scan_len = 128ULL << 20;
                            const size_t scan_chunk = 1u << 20;
                            std::vector<uint8_t> tail;
                            for (uint64_t scan_base = 0; scan_base < scan_len && hits.size() < 5; scan_base += scan_chunk) {
                                size_t want = (size_t)std::min<uint64_t>(scan_chunk, scan_len - scan_base);
                                std::vector<uint8_t> cbuf(want);
                                im.read_section(im.level_off + scan_base, cbuf.data(), want);
                                std::vector<uint8_t> win;
                                win.reserve(tail.size() + want);
                                win.insert(win.end(), tail.begin(), tail.end());
                                win.insert(win.end(), cbuf.begin(), cbuf.end());
                                const uint64_t win_base = scan_base - tail.size();
                                size_t p = 0;
                                while (p + nlen <= win.size() && hits.size() < 5) {
                                    auto it = std::search(win.begin() + p, win.end(), needle, needle + nlen);
                                    if (it == win.end()) break;
                                    size_t idx = size_t(it - win.begin());
                                    if (idx + nlen > tail.size()) hits.push_back(win_base + idx);
                                    p = idx + 1;
                                }
                                size_t keep = std::min<size_t>(nlen - 1, want);
                                tail.assign(cbuf.end() - keep, cbuf.end());
                            }
                            ok = true;
                        } catch (const Fail& e) {
                            diag_add( std::string("    scan main.pck awal GAGAL: ") + e.what() + "\n");
                        } catch (const std::bad_alloc&) {
                            diag_add( "    scan main.pck awal GAGAL: out of memory\n");
                        }
                        if (ok) report_hits("scan main.pck awal", "di 128MiB pertama", hits, 8);
                    }
                    // (v13-2)+(v13-3) last 512 MiB for both pack names in
                    // one pass (each chunk is read once, both needles are
                    // searched in its window).
                    {
                        std::vector<uint64_t> hits_p, hits_m;
                        bool ok = false;
                        try {
                            const uint64_t tail_base = im.level_size > (512ULL << 20)
                                ? im.level_size - (512ULL << 20) : 0;
                            const uint64_t tail_len = im.level_size - tail_base;
                            const size_t scan_chunk = 1u << 20;
                            const size_t keep_max = 10;  // max(11, 8) - 1
                            std::vector<uint8_t> tail;
                            for (uint64_t scan_base = 0; scan_base < tail_len
                                    && (hits_p.size() < 5 || hits_m.size() < 5); scan_base += scan_chunk) {
                                size_t want = (size_t)std::min<uint64_t>(scan_chunk, tail_len - scan_base);
                                std::vector<uint8_t> cbuf(want);
                                im.read_section(im.level_off + tail_base + scan_base, cbuf.data(), want);
                                std::vector<uint8_t> win;
                                win.reserve(tail.size() + want);
                                win.insert(win.end(), tail.begin(), tail.end());
                                win.insert(win.end(), cbuf.begin(), cbuf.end());
                                const uint64_t win_base = tail_base + scan_base - tail.size();
                                // search "project.pck" (11 bytes)
                                {
                                    const char* needle = "project.pck";
                                    const size_t nlen = 11;
                                    size_t p = 0;
                                    while (p + nlen <= win.size() && hits_p.size() < 5) {
                                        auto it = std::search(win.begin() + p, win.end(), needle, needle + nlen);
                                        if (it == win.end()) break;
                                        size_t idx = size_t(it - win.begin());
                                        if (idx + nlen > tail.size()) hits_p.push_back(win_base + idx);
                                        p = idx + 1;
                                    }
                                }
                                // search "main.pck" (8 bytes)
                                {
                                    const char* needle = "main.pck";
                                    const size_t nlen = 8;
                                    size_t p = 0;
                                    while (p + nlen <= win.size() && hits_m.size() < 5) {
                                        auto it = std::search(win.begin() + p, win.end(), needle, needle + nlen);
                                        if (it == win.end()) break;
                                        size_t idx = size_t(it - win.begin());
                                        if (idx + nlen > tail.size()) hits_m.push_back(win_base + idx);
                                        p = idx + 1;
                                    }
                                }
                                size_t keep = std::min<size_t>(keep_max, want);
                                tail.assign(cbuf.end() - keep, cbuf.end());
                            }
                            ok = true;
                        } catch (const Fail& e) {
                            diag_add( std::string("    scan akhir GAGAL: ") + e.what() + "\n");
                        } catch (const std::bad_alloc&) {
                            diag_add( "    scan akhir GAGAL: out of memory\n");
                        }
                        if (ok) {
                            report_hits("scan project.pck akhir", "di 512MiB terakhir", hits_p, 11);
                            report_hits("scan main.pck akhir", "di 512MiB terakhir", hits_m, 8);
                        }
                    }
                    // (v13-4) last 64 bytes of the data level.
                    try {
                        uint8_t uj[64];
                        im.read_section(im.level_off + im.level_size - 64, uj, sizeof uj);
                        diag_add( "    ujung_level(64B)=" + hex(uj, sizeof uj) + "\n");
                    } catch (const Fail& e) {
                        diag_add( std::string("    ujung_level GAGAL: ") + e.what() + "\n");
                    } catch (const std::bad_alloc&) {
                        diag_add( "    ujung_level GAGAL: out of memory\n");
                    }
                    // (v14) middle region [128MiB, level_size-512MiB) for
                    // both pack names in one pass. This is the only part of
                    // the data level never scanned before: v12/v13 covered
                    // the first 128 MiB and the last 512 MiB (~640 MiB
                    // total), so ~1.65 GiB in the middle remains. Each
                    // chunk is read once and both needles are searched in
                    // its window; a single bad chunk is logged and skipped
                    // instead of aborting the whole scan.
                    {
                        std::vector<uint64_t> hits_p, hits_m;
                        uint64_t chunks_ok = 0, chunks_fail = 0;
                        const uint64_t mid_base = 128ULL << 20;
                        const uint64_t mid_end = im.level_size > (512ULL << 20)
                            ? im.level_size - (512ULL << 20) : mid_base;
                        const uint64_t mid_len = mid_end > mid_base ? mid_end - mid_base : 0;
                        const size_t scan_chunk = 1u << 20;
                        const size_t keep_max = 10;  // max(11, 8) - 1
                        std::vector<uint8_t> tail;
                        for (uint64_t scan_base = 0; scan_base < mid_len
                                && (hits_p.size() < 5 || hits_m.size() < 5); scan_base += scan_chunk) {
                            size_t want = (size_t)std::min<uint64_t>(scan_chunk, mid_len - scan_base);
                            std::vector<uint8_t> cbuf;
                            try {
                                cbuf.assign(want, 0);
                                im.read_section(im.level_off + mid_base + scan_base, cbuf.data(), want);
                            } catch (const Fail& e) {
                                diag_add( std::string("    scan tengah GAGAL (chunk ")
                                    + std::to_string(mid_base + scan_base) + "): " + e.what() + "\n");
                                ++chunks_fail;
                                tail.clear();  // cannot bridge the unread gap
                                continue;
                            } catch (const std::bad_alloc&) {
                                diag_add( std::string("    scan tengah GAGAL (chunk ")
                                    + std::to_string(mid_base + scan_base) + "): out of memory\n");
                                ++chunks_fail;
                                tail.clear();
                                continue;
                            }
                            ++chunks_ok;
                            std::vector<uint8_t> win;
                            win.reserve(tail.size() + want);
                            win.insert(win.end(), tail.begin(), tail.end());
                            win.insert(win.end(), cbuf.begin(), cbuf.end());
                            const uint64_t win_base = mid_base + scan_base - tail.size();
                            // search "project.pck" (11 bytes)
                            {
                                const char* needle = "project.pck";
                                const size_t nlen = 11;
                                size_t p = 0;
                                while (p + nlen <= win.size() && hits_p.size() < 5) {
                                    auto it = std::search(win.begin() + p, win.end(), needle, needle + nlen);
                                    if (it == win.end()) break;
                                    size_t idx = size_t(it - win.begin());
                                    if (idx + nlen > tail.size()) hits_p.push_back(win_base + idx);
                                    p = idx + 1;
                                }
                            }
                            // search "main.pck" (8 bytes)
                            {
                                const char* needle = "main.pck";
                                const size_t nlen = 8;
                                size_t p = 0;
                                while (p + nlen <= win.size() && hits_m.size() < 5) {
                                    auto it = std::search(win.begin() + p, win.end(), needle, needle + nlen);
                                    if (it == win.end()) break;
                                    size_t idx = size_t(it - win.begin());
                                    if (idx + nlen > tail.size()) hits_m.push_back(win_base + idx);
                                    p = idx + 1;
                                }
                            }
                            size_t keep = std::min<size_t>(keep_max, want);
                            tail.assign(cbuf.end() - keep, cbuf.end());
                        }
                        diag_add( "    scan tengah: " + std::to_string(chunks_ok) + " chunk dipindai");
                        if (chunks_fail) diag_add( ", " + std::to_string(chunks_fail) + " chunk gagal");
                        diag_add( "\n");
                        report_hits("scan project.pck tengah", "di wilayah tengah", hits_p, 11);
                        report_hits("scan main.pck tengah", "di wilayah tengah", hits_m, 8);
                    }
                    // (v15) whole-level scan in one pass: is there ANY .pck
                    // file in this RomFS (whatever its name), and where is
                    // the RomFS dir table structurally? v12-v14 scanned the
                    // whole level for "project.pck"/"main.pck" and found
                    // neither anywhere, so the game almost certainly does
                    // not use a .pck by those names — it may use loose
                    // files or a differently-named .pck. Three patterns in
                    // one pass: "GDPC" (Godot .pck magic), ".pck" (any .pck
                    // filename), and the RomFS dir-table root entry
                    // (parent=0, sibling=0xFFFFFFFF). Only runs when the
                    // masked parse failed.
                    {
                        std::vector<uint64_t> hits_gdpc, hits_pck, hits_root;
                        uint64_t chunks_ok = 0, chunks_fail = 0;
                        const uint64_t scan_len = im.level_size;
                        const size_t scan_chunk = 1u << 20;
                        const size_t keep_max = 10;  // max pattern len 8 - 1, rounded up
                        std::vector<uint8_t> tail;
                        for (uint64_t scan_base = 0; scan_base < scan_len
                                && (hits_gdpc.size() < 10 || hits_pck.size() < 10 || hits_root.size() < 10);
                                scan_base += scan_chunk) {
                            size_t want = (size_t)std::min<uint64_t>(scan_chunk, scan_len - scan_base);
                            std::vector<uint8_t> cbuf;
                            try {
                                cbuf.assign(want, 0);
                                im.read_section(im.level_off + scan_base, cbuf.data(), want);
                            } catch (const Fail& e) {
                                diag_add( std::string("    scan v15 GAGAL (chunk ")
                                    + std::to_string(scan_base) + "): " + e.what() + "\n");
                                ++chunks_fail;
                                tail.clear();  // cannot bridge the unread gap
                                continue;
                            } catch (const std::bad_alloc&) {
                                diag_add( std::string("    scan v15 GAGAL (chunk ")
                                    + std::to_string(scan_base) + "): out of memory\n");
                                ++chunks_fail;
                                tail.clear();
                                continue;
                            }
                            ++chunks_ok;
                            std::vector<uint8_t> win;
                            win.reserve(tail.size() + want);
                            win.insert(win.end(), tail.begin(), tail.end());
                            win.insert(win.end(), cbuf.begin(), cbuf.end());
                            const uint64_t win_base = scan_base - tail.size();
                            // search "GDPC" (4 bytes, Godot .pck magic)
                            {
                                const char* needle = "GDPC";
                                const size_t nlen = 4;
                                size_t p = 0;
                                while (p + nlen <= win.size() && hits_gdpc.size() < 10) {
                                    auto it = std::search(win.begin() + p, win.end(), needle, needle + nlen);
                                    if (it == win.end()) break;
                                    size_t idx = size_t(it - win.begin());
                                    if (idx + nlen > tail.size()) hits_gdpc.push_back(win_base + idx);
                                    p = idx + 1;
                                }
                            }
                            // search ".pck" (4 bytes, any .pck filename)
                            {
                                const char* needle = ".pck";
                                const size_t nlen = 4;
                                size_t p = 0;
                                while (p + nlen <= win.size() && hits_pck.size() < 10) {
                                    auto it = std::search(win.begin() + p, win.end(), needle, needle + nlen);
                                    if (it == win.end()) break;
                                    size_t idx = size_t(it - win.begin());
                                    if (idx + nlen > tail.size()) hits_pck.push_back(win_base + idx);
                                    p = idx + 1;
                                }
                            }
                            // search dir-table root: parent=0, sibling=0xFFFFFFFF
                            {
                                const uint8_t needle[8] = {0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF};
                                const size_t nlen = 8;
                                size_t p = 0;
                                while (p + nlen <= win.size() && hits_root.size() < 10) {
                                    auto it = std::search(win.begin() + p, win.end(), needle, needle + nlen);
                                    if (it == win.end()) break;
                                    size_t idx = size_t(it - win.begin());
                                    if (idx + nlen > tail.size()) hits_root.push_back(win_base + idx);
                                    p = idx + 1;
                                }
                            }
                            size_t keep = std::min<size_t>(keep_max, want);
                            tail.assign(cbuf.end() - keep, cbuf.end());
                        }
                        diag_add( "    scan v15: " + std::to_string(chunks_ok) + " chunk dipindai");
                        if (chunks_fail) diag_add( ", " + std::to_string(chunks_fail) + " chunk gagal");
                        diag_add( "\n");
                        // (v15-1) "GDPC" hits: 32B before + 64B after the magic,
                        // so the .pck header fields (version etc.) can be checked.
                        if (hits_gdpc.empty()) {
                            diag_add( "    scan GDPC: tidak ketemu di seluruh level\n");
                        } else {
                            std::string line = "    scan GDPC:";
                            for (uint64_t h : hits_gdpc) line += " " + std::to_string(h);
                            diag_add( line + "\n");
                            try {
                                for (uint64_t h : hits_gdpc) {
                                    if (h >= 32) {
                                        uint8_t ctx[32];
                                        im.read_section(im.level_off + h - 32, ctx, sizeof ctx);
                                        diag_add( "    konteks[" + std::to_string(h) + "] sebelum(32B)=" + hex(ctx, sizeof ctx) + "\n");
                                    }
                                    uint8_t after[64];
                                    im.read_section(im.level_off + h + 4, after, sizeof after);
                                    diag_add( "    konteks[" + std::to_string(h) + "] sesudah(64B)=" + hex(after, sizeof after) + "\n");
                                }
                            } catch (const Fail& e) {
                                diag_add( std::string("    konteks GDPC GAGAL: ") + e.what() + "\n");
                            } catch (const std::bad_alloc&) {
                                diag_add( "    konteks GDPC GAGAL: out of memory\n");
                            }
                        }
                        // (v15-2) ".pck" hits: shared dump (32B before + entry
                        // parse + 16B after the name).
                        report_hits("scan .pck", "di seluruh level", hits_pck, 4);
                        // (v15-3) dir-table root candidates: verify the root
                        // entry fields (name_len at +20 must be 0, child at
                        // +8, file at +12) and dump the 32 bytes.
                        if (hits_root.empty()) {
                            diag_add( "    scan dir_root: tidak ketemu di seluruh level\n");
                        } else {
                            std::string line = "    scan dir_root:";
                            for (uint64_t h : hits_root) line += " " + std::to_string(h);
                            diag_add( line + "\n");
                            try {
                                for (uint64_t h : hits_root) {
                                    uint8_t e32[32];
                                    im.read_section(im.level_off + h, e32, sizeof e32);
                                    diag_add( "    kandidat[" + std::to_string(h) + "] namelen=" + std::to_string(rd32(e32 + 20))
                                        + " child=" + std::to_string(rd32(e32 + 8))
                                        + " file=" + std::to_string(rd32(e32 + 12)) + "\n");
                                    diag_add( "    kandidat[" + std::to_string(h) + "] 32B=" + hex(e32, sizeof e32) + "\n");
                                }
                            } catch (const Fail& e) {
                                diag_add( std::string("    kandidat dir_root GAGAL: ") + e.what() + "\n");
                            } catch (const std::bad_alloc&) {
                                diag_add( "    kandidat dir_root GAGAL: out of memory\n");
                            }
                        }
                    }
                    // (v16) loose files — the game almost certainly does
                    // not use a .pck (no valid GDPC anywhere in the whole
                    // 2.4 GB level, no project.pck/main.pck). Godot 4.3
                    // supports loose files as a fallback, and the data
                    // level is full of loose Godot resources (RSRC,
                    // PackedScene, resource paths). Two untested variants:
                    // (a) the file table holds loose-file names
                    // (*.scn, *.res, *.ctex, *.import, *.gdc,
                    // project.godot); (b) the root dir entry has
                    // sibling=0 instead of 0xFFFFFFFF. One pass over the
                    // whole data level, same chunk/window scheme as v15.
                    // Only runs when the masked parse failed.
                    {
                        std::vector<uint64_t> hits_pg, hits_scn, hits_res, hits_ctex, hits_imp, hits_gdc;
                        std::vector<uint64_t> hits_root0;  // verified candidates only
                        uint64_t chunks_ok = 0, chunks_fail = 0;
                        const uint64_t scan_len = im.level_size;
                        const size_t scan_chunk = 1u << 20;
                        const size_t keep_max = 16;  // longest pattern 13 ("project.godot") - 1, rounded up
                        std::vector<uint8_t> tail;
                        auto search_str = [&](const char* needle, size_t nlen, std::vector<uint64_t>& hits,
                                              uint64_t win_base, const std::vector<uint8_t>& win, size_t tail_size) {
                            size_t p = 0;
                            while (p + nlen <= win.size() && hits.size() < 10) {
                                auto it = std::search(win.begin() + p, win.end(), needle, needle + nlen);
                                if (it == win.end()) break;
                                size_t idx = size_t(it - win.begin());
                                if (idx + nlen > tail_size) hits.push_back(win_base + idx);
                                p = idx + 1;
                            }
                        };
                        for (uint64_t scan_base = 0; scan_base < scan_len
                                && (hits_pg.size() < 10 || hits_scn.size() < 10 || hits_res.size() < 10
                                    || hits_ctex.size() < 10 || hits_imp.size() < 10 || hits_gdc.size() < 10
                                    || hits_root0.size() < 10);
                                scan_base += scan_chunk) {
                            size_t want = (size_t)std::min<uint64_t>(scan_chunk, scan_len - scan_base);
                            std::vector<uint8_t> cbuf;
                            try {
                                cbuf.assign(want, 0);
                                im.read_section(im.level_off + scan_base, cbuf.data(), want);
                            } catch (const Fail& e) {
                                diag_add( std::string("    scan v16 GAGAL (chunk ")
                                    + std::to_string(scan_base) + "): " + e.what() + "\n");
                                ++chunks_fail;
                                tail.clear();  // cannot bridge the unread gap
                                continue;
                            } catch (const std::bad_alloc&) {
                                diag_add( std::string("    scan v16 GAGAL (chunk ")
                                    + std::to_string(scan_base) + "): out of memory\n");
                                ++chunks_fail;
                                tail.clear();
                                continue;
                            }
                            ++chunks_ok;
                            std::vector<uint8_t> win;
                            win.reserve(tail.size() + want);
                            win.insert(win.end(), tail.begin(), tail.end());
                            win.insert(win.end(), cbuf.begin(), cbuf.end());
                            const uint64_t win_base = scan_base - tail.size();
                            search_str("project.godot", 13, hits_pg, win_base, win, tail.size());
                            search_str(".scn", 4, hits_scn, win_base, win, tail.size());
                            search_str(".res", 4, hits_res, win_base, win, tail.size());
                            search_str(".ctex", 5, hits_ctex, win_base, win, tail.size());
                            search_str(".import", 7, hits_imp, win_base, win, tail.size());
                            search_str(".gdc", 4, hits_gdc, win_base, win, tail.size());
                            // dir_root0: parent=0 + sibling=0 (8 zero
                            // bytes). Verified inline: namelen at +20 must
                            // be 0, child at +8 must be 0xFFFFFFFF or a
                            // nonzero offset < level_size (child=0 would
                            // point at the root itself, and is how a pure
                            // zero region looks — it is rejected), file at
                            // +12 must be 0xFFFFFFFF or < level_size
                            // (file=0 is allowed: first file entry). Only
                            // verified candidates are kept, so a zero
                            // region cannot fill the 10 slots.
                            {
                                const uint8_t needle[8] = {0, 0, 0, 0, 0, 0, 0, 0};
                                const size_t nlen = 8;
                                size_t p = 0;
                                while (p + nlen <= win.size() && hits_root0.size() < 10) {
                                    auto it = std::search(win.begin() + p, win.end(), needle, needle + nlen);
                                    if (it == win.end()) break;
                                    size_t idx = size_t(it - win.begin());
                                    if (idx + nlen > tail.size()) {
                                        uint32_t child = 0, file = 0, namelen = 0;
                                        bool have = false;
                                        if (idx + 24 <= win.size()) {
                                            const uint8_t* e = win.data() + idx;
                                            child = rd32(e + 8);
                                            file = rd32(e + 12);
                                            namelen = rd32(e + 20);
                                            have = true;
                                        } else {
                                            try {
                                                uint8_t e32[32];
                                                im.read_section(im.level_off + win_base + idx, e32, sizeof e32);
                                                child = rd32(e32 + 8);
                                                file = rd32(e32 + 12);
                                                namelen = rd32(e32 + 20);
                                                have = true;
                                            } catch (const Fail&) {
                                                have = false;
                                            } catch (const std::bad_alloc&) {
                                                have = false;
                                            }
                                        }
                                        if (have) {
                                            bool child_ok = (child == 0xFFFFFFFFu) || (child > 0 && child < im.level_size);
                                            bool file_ok = (file == 0xFFFFFFFFu) || (file < im.level_size);
                                            if (namelen == 0 && child_ok && file_ok)
                                                hits_root0.push_back(win_base + idx);
                                        }
                                    }
                                    p = idx + 1;
                                }
                            }
                            size_t keep = std::min<size_t>(keep_max, want);
                            tail.assign(cbuf.end() - keep, cbuf.end());
                        }
                        diag_add( "    scan v16: " + std::to_string(chunks_ok) + " chunk dipindai");
                        if (chunks_fail) diag_add( ", " + std::to_string(chunks_fail) + " chunk gagal");
                        diag_add( "\n");
                        report_hits("scan project.godot", "di seluruh level", hits_pg, 13);
                        report_hits("scan .scn", "di seluruh level", hits_scn, 4);
                        report_hits("scan .res", "di seluruh level", hits_res, 4);
                        report_hits("scan .ctex", "di seluruh level", hits_ctex, 5);
                        report_hits("scan .import", "di seluruh level", hits_imp, 7);
                        report_hits("scan .gdc", "di seluruh level", hits_gdc, 4);
                        // (v16-3) dir_root0 verified candidates.
                        if (hits_root0.empty()) {
                            diag_add( "    scan dir_root0: tidak ketemu di seluruh level\n");
                        } else {
                            std::string line = "    scan dir_root0:";
                            for (uint64_t h : hits_root0) line += " " + std::to_string(h);
                            diag_add( line + "\n");
                            try {
                                for (uint64_t h : hits_root0) {
                                    uint8_t e32[32];
                                    im.read_section(im.level_off + h, e32, sizeof e32);
                                    diag_add( "    kandidat[" + std::to_string(h) + "] namelen=" + std::to_string(rd32(e32 + 20))
                                        + " child=" + std::to_string(rd32(e32 + 8))
                                        + " file=" + std::to_string(rd32(e32 + 12)) + "\n");
                                    diag_add( "    kandidat[" + std::to_string(h) + "] 32B=" + hex(e32, sizeof e32) + "\n");
                                }
                            } catch (const Fail& e) {
                                diag_add( std::string("    kandidat dir_root0 GAGAL: ") + e.what() + "\n");
                            } catch (const std::bad_alloc&) {
                                diag_add( "    kandidat dir_root0 GAGAL: out of memory\n");
                            }
                        }
                    }
                }
            }
            // (v18) pivot step 2 — scan the CONTENT of project.godot
            // (not its name; v16 proved the name is nowhere in the level,
            // because a file's content does not contain its own name) plus
            // a census of Godot resource magics. One pass over the whole
            // data level, same chunk/window scheme as v15/v16. The v12-v16
            // scans are NOT re-run (kDiagGen guard above): they already
            // answered their questions (all negative), so a v18 phone run
            // reads the 2.4 GB level once. Only runs when the masked parse
            // failed. Teguh confirmed 26 Nov 07:30: in Nyushu the game
            // reaches the intro + settings, then freezes at start — it
            // never reaches gameplay; focus is fully on carving now.
            // (v19: this block is skipped — kDiagGen guard — its results
            // are already known; see the v19 dump block below.)
            if (!masked_ok && kDiagGen < 19) {
                std::vector<uint64_t> hits_cfgver, hits_app, hits_cfgname, hits_mainscene, hits_autoload;
                uint64_t cnt_gdsc = 0, cnt_rsrc = 0, cnt_rscc = 0, cnt_gst2 = 0, cnt_gstl = 0;
                uint64_t cnt_ogg = 0, cnt_remap = 0, cnt_projbin = 0;
                uint64_t chunks_ok = 0, chunks_fail = 0;
                const uint64_t scan_len = im.level_size;
                const size_t scan_chunk = 1u << 20;
                const size_t keep_max = 16;  // longest pattern 14 ("config_version"/"run/main_scene"/"project.binary") - 1, rounded up
                std::vector<uint8_t> tail;
                auto search_str = [&](const char* needle, size_t nlen, std::vector<uint64_t>& hits,
                                      uint64_t win_base, const std::vector<uint8_t>& win, size_t tail_size) {
                    size_t p = 0;
                    while (p + nlen <= win.size() && hits.size() < 5) {
                        auto it = std::search(win.begin() + p, win.end(), needle, needle + nlen);
                        if (it == win.end()) break;
                        size_t idx = size_t(it - win.begin());
                        if (idx + nlen > tail_size) hits.push_back(win_base + idx);
                        p = idx + 1;
                    }
                };
                auto count_str = [&](const char* needle, size_t nlen, uint64_t& count,
                                     uint64_t win_base, const std::vector<uint8_t>& win, size_t tail_size) {
                    size_t p = 0;
                    while (p + nlen <= win.size()) {
                        auto it = std::search(win.begin() + p, win.end(), needle, needle + nlen);
                        if (it == win.end()) break;
                        size_t idx = size_t(it - win.begin());
                        if (idx + nlen > tail_size) ++count;
                        p = idx + 1;
                    }
                };
                for (uint64_t scan_base = 0; scan_base < scan_len; scan_base += scan_chunk) {
                    size_t want = (size_t)std::min<uint64_t>(scan_chunk, scan_len - scan_base);
                    std::vector<uint8_t> cbuf;
                    try {
                        cbuf.assign(want, 0);
                        im.read_section(im.level_off + scan_base, cbuf.data(), want);
                    } catch (const Fail& e) {
                        diag_add( std::string("    scan v18 GAGAL (chunk ")
                            + std::to_string(scan_base) + "): " + e.what() + "\n");
                        ++chunks_fail;
                        tail.clear();  // cannot bridge the unread gap
                        continue;
                    } catch (const std::bad_alloc&) {
                        diag_add( std::string("    scan v18 GAGAL (chunk ")
                            + std::to_string(scan_base) + "): out of memory\n");
                        ++chunks_fail;
                        tail.clear();
                        continue;
                    }
                    ++chunks_ok;
                    std::vector<uint8_t> win;
                    win.reserve(tail.size() + want);
                    win.insert(win.end(), tail.begin(), tail.end());
                    win.insert(win.end(), cbuf.begin(), cbuf.end());
                    const uint64_t win_base = scan_base - tail.size();
                    search_str("config_version", 14, hits_cfgver, win_base, win, tail.size());
                    search_str("[application]", 13, hits_app, win_base, win, tail.size());
                    search_str("config/name", 11, hits_cfgname, win_base, win, tail.size());
                    search_str("run/main_scene", 14, hits_mainscene, win_base, win, tail.size());
                    search_str("[autoload]", 10, hits_autoload, win_base, win, tail.size());
                    count_str("GDSC", 4, cnt_gdsc, win_base, win, tail.size());
                    count_str("RSRC", 4, cnt_rsrc, win_base, win, tail.size());
                    count_str("RSCC", 4, cnt_rscc, win_base, win, tail.size());
                    count_str("GST2", 4, cnt_gst2, win_base, win, tail.size());
                    count_str("GSTL", 4, cnt_gstl, win_base, win, tail.size());
                    count_str("OggS", 4, cnt_ogg, win_base, win, tail.size());
                    count_str("[remap]", 7, cnt_remap, win_base, win, tail.size());
                    count_str("project.binary", 14, cnt_projbin, win_base, win, tail.size());
                    size_t keep = std::min<size_t>(keep_max, want);
                    tail.assign(cbuf.end() - keep, cbuf.end());
                }
                diag_add( "    scan v18: " + std::to_string(chunks_ok) + " chunk dipindai");
                if (chunks_fail) diag_add( ", " + std::to_string(chunks_fail) + " chunk gagal");
                diag_add( "\n");
                // (v18-1) project.godot content hits: dump ±2 KB around
                // each hit as printable text (bytes outside 0x20-0x7E
                // become '.', newline/tab kept) — this is the
                // project.godot content itself if found (main scene +
                // autoload + settings).
                auto dump_teks = [&](const char* label, const std::vector<uint64_t>& hits, size_t nlen) {
                    if (hits.empty()) {
                        diag_add( std::string("    scan ") + label + ": tidak ketemu di seluruh level\n");
                        return;
                    }
                    std::string line = std::string("    scan ") + label + ":";
                    for (uint64_t h : hits) line += " " + std::to_string(h);
                    diag_add( line + "\n");
                    for (uint64_t h : hits) {
                        try {
                            const uint64_t start = h > 2048 ? h - 2048 : 0;
                            const uint64_t end = std::min<uint64_t>(im.level_size, h + nlen + 2048);
                            const size_t len = (size_t)(end - start);
                            std::vector<uint8_t> buf(len);
                            im.read_section(im.level_off + start, buf.data(), len);
                            std::string teks;
                            teks.reserve(len);
                            for (uint8_t b : buf) {
                                if (b == '\n' || b == '\t') teks.push_back((char)b);
                                else if (b >= 0x20 && b <= 0x7E) teks.push_back((char)b);
                                else teks.push_back('.');
                            }
                            diag_add( "    konteks[" + std::to_string(h) + "] teks(±2KB)=\n" + teks + "\n");
                            diag_add( "    [akhir konteks " + std::to_string(h) + "]\n");
                        } catch (const Fail& e) {
                            diag_add( std::string("    konteks[") + std::to_string(h) + "] GAGAL: " + e.what() + "\n");
                        } catch (const std::bad_alloc&) {
                            diag_add( std::string("    konteks[") + std::to_string(h) + "] GAGAL: out of memory\n");
                        }
                    }
                };
                dump_teks("config_version", hits_cfgver, 14);
                dump_teks("[application]", hits_app, 13);
                dump_teks("config/name", hits_cfgname, 11);
                dump_teks("run/main_scene", hits_mainscene, 14);
                dump_teks("[autoload]", hits_autoload, 10);
                // (v18-2) magic census: counts only, no per-hit dumps,
                // so the log stays small.
                diag_add( "    sensus GDSC: " + std::to_string(cnt_gdsc) + "\n");
                diag_add( "    sensus RSRC: " + std::to_string(cnt_rsrc) + "\n");
                diag_add( "    sensus RSCC: " + std::to_string(cnt_rscc) + "\n");
                diag_add( "    sensus GST2: " + std::to_string(cnt_gst2) + "\n");
                diag_add( "    sensus GSTL: " + std::to_string(cnt_gstl) + "\n");
                diag_add( "    sensus OggS: " + std::to_string(cnt_ogg) + "\n");
                diag_add( "    sensus [remap]: " + std::to_string(cnt_remap) + "\n");
                diag_add( "    sensus project.binary: " + std::to_string(cnt_projbin) + "\n");
            }
            // (v19) pivot step 3 — dump 3 small regions of the data level
            // to FILES (not to the log), so the carver can be developed
            // on the VM with real bytes. Total ~1.2 MB. Only when a dump
            // dir was set (phone extractor JNI sets it to the "main"
            // output folder); the game and the host CLI never set it, so
            // they never dump anything. Only runs when the masked parse
            // failed. No full-level scan here — v19 is fast on the phone.
            // Offsets are relative to level_off (data level start).
            // (v20: this block is skipped -- kDiagGen guard -- its
            // results are already known; see the v20 carve block below.)
            if (!masked_ok && kDiagGen < 20 && !g_sample_dump_dir.empty()) {
                struct Sample {
                    const char* name;
                    uint64_t off;
                    size_t len;
                };
                const Sample samples[] = {
                    // project.binary region (v18 hit at 2131258854):
                    // 32 KB before the hit, 128 KB total — covers
                    // project.binary itself plus nearby .import files.
                    {"sample-project-binary.bin", 2131258854ULL - 32768, 131072},
                    // one whole .ctex file (GST2 at 249221046, v16):
                    // 1 KB before it, 64 KB total.
                    {"sample-ctex.bin", 249221046ULL - 1024, 65536},
                    // start of the data level: RomFS header + start of
                    // the file data.
                    {"sample-level-start.bin", 0, 1048576},
                };
                for (const Sample& s : samples) {
                    try {
                        if (s.off + s.len > im.level_size)
                            throw Fail("sample outside the data level");
                        std::vector<uint8_t> buf(s.len);
                        im.read_section(im.level_off + s.off, buf.data(), buf.size());
                        const std::string path = g_sample_dump_dir + "/" + s.name;
                        FILE* f = std::fopen(path.c_str(), "wb");
                        if (!f) throw Fail(std::string("cannot open ") + path);
                        bool ok = std::fwrite(buf.data(), 1, buf.size(), f) == buf.size();
                        if (std::fflush(f) != 0) ok = false;
                        if (std::fclose(f) != 0) ok = false;
                        if (!ok) throw Fail(std::string("write failed ") + path);
                        diag_add( std::string("    dump v19: ") + s.name + " "
                            + std::to_string(buf.size()) + " byte -> " + path + "\n");
                    } catch (const Fail& e) {
                        diag_add( std::string("    dump v19 GAGAL (") + s.name + "): " + e.what() + "\n");
                    } catch (const std::bad_alloc&) {
                        diag_add( std::string("    dump v19 GAGAL (") + s.name + "): out of memory\n");
                    }
                }
            }
            // (v20) pivot step 5 -- carve GST2 (.ctex) + .import +
            // project.binary from the WHOLE data level. Output goes to
            // ONE tar archive + index/map files, NOT ~150k individual
            // files: that many files through phone FUSE storage would be
            // very slow, and they could never be sent back via chat --
            // a single archive is the only practical way to get the
            // results to the VM. Each carved file stays individually
            // recoverable: the tar entry name carries its level offset,
            // the tar header its length, and the index/map carry
            // offset+length+metadata. Only when a carve dir was set
            // (phone extractor JNI sets it to the "main" output folder);
            // the game and the host CLI never set it. Only runs when
            // the masked parse failed. One pass over the whole data
            // level (2.4 GB), same chunk/tail scheme as v18.
            //   carve-v20.tar   -- ctex/ctex-<off>.bin + import/import-<off>.txt
            //   ctex-index.txt  -- offset, length, width, height, image_format, data_format, mipmaps
            //   import-map.txt  -- offset, MD5(blob), path (escaped), path_clean, [BINER]
            //   project.binary  -- ECFG at level 2131258786, 4284 bytes
            // GSTL is NOT carved (only 55 occurrences in the v18 census,
            // and the one v19 sample did not parse as stock). RSRC/GDSC
            // are NOT carved (no total-length field; boundaries unsolved).
            // NOTE on the .import blob: carver.py took the blob as "until
            // the next '\n[' or 4096 bytes" and the LAST path= in it --
            // but in this level there is almost never a "\n[" between
            // files, so its blob always spanned many files and it
            // reported a LATER file's path (and made adjacent pairs look
            // like "duplicates": 695 [remap] in the sample have 694
            // UNIQUE first-paths, 0 duplicates). parse_import_file
            // (carve_util.h) takes the FIRST path= and stops the file at
            // its last content line, so the MD5 identifies the .import
            // file itself. C++ MD5s will NOT match carver.py's -- that
            // is expected (the C++ ones are correct).
            // (v21: this block is skipped -- kDiagGen guard -- its
            // results are already known; see the v21 dump block below.)
            if (!masked_ok && kDiagGen < 21 && !g_carve_out_dir.empty()) {
                const std::string tar_path = g_carve_out_dir + "/carve-v20.tar";
                const std::string idx_path = g_carve_out_dir + "/ctex-index.txt";
                const std::string map_path = g_carve_out_dir + "/import-map.txt";
                const std::string pb_path = g_carve_out_dir + "/project.binary";
                uint64_t n_gst2_ok = 0, n_gst2_bad = 0, n_imp = 0;
                uint64_t chunks_ok = 0, chunks_fail = 0;
                uint64_t tar_entries = 0;
                bool pb_ok = false;
                bool carve_ok = true;
                std::string carve_err;
                FILE* tar = std::fopen(tar_path.c_str(), "wb");
                FILE* idxf = std::fopen(idx_path.c_str(), "w");
                FILE* mapf = std::fopen(map_path.c_str(), "w");
                if (!tar || !idxf || !mapf) {
                    carve_ok = false;
                    carve_err = "cannot open carve output files";
                    if (tar) std::fclose(tar);
                    if (idxf) std::fclose(idxf);
                    if (mapf) std::fclose(mapf);
                } else {
                    std::fputs("# ctex-index.txt -- v20 carve of Until Then RomFS data level\n"
                               "# offset\tlength\twidth\theight\timage_format\tdata_format\tmipmaps\n", idxf);
                    std::fputs("# import-map.txt -- v20 carve of Until Then RomFS data level\n"
                               "# offset\tmd5(blob)\tpath (\\xNN-escaped)\tpath_clean\t[BINER]\n", mapf);
                    // Reader for gst2_parse_at: level offsets -> read_section.
                    auto reader = [&](uint64_t off, uint8_t* buf, size_t n) -> bool {
                        if (off + n > im.level_size) return false;
                        try {
                            im.read_section(im.level_off + off, buf, n);
                        } catch (const Fail&) {
                            return false;
                        } catch (const std::bad_alloc&) {
                            return false;
                        }
                        return true;
                    };
                    const uint64_t scan_len = im.level_size;
                    const size_t scan_chunk = 1u << 20;
                    const size_t keep_max = 16;
                    std::vector<uint8_t> tail;
                    for (uint64_t scan_base = 0; scan_base < scan_len && carve_ok; scan_base += scan_chunk) {
                        size_t want = (size_t)std::min<uint64_t>(scan_chunk, scan_len - scan_base);
                        std::vector<uint8_t> cbuf;
                        try {
                            cbuf.assign(want, 0);
                            im.read_section(im.level_off + scan_base, cbuf.data(), want);
                        } catch (const Fail& e) {
                            diag_add( std::string("    scan v20 GAGAL (chunk ")
                                + std::to_string(scan_base) + "): " + e.what() + "\n");
                            ++chunks_fail;
                            tail.clear();
                            continue;
                        } catch (const std::bad_alloc&) {
                            diag_add( std::string("    scan v20 GAGAL (chunk ")
                                + std::to_string(scan_base) + "): out of memory\n");
                            ++chunks_fail;
                            tail.clear();
                            continue;
                        }
                        ++chunks_ok;
                        std::vector<uint8_t> win;
                        win.reserve(tail.size() + want);
                        win.insert(win.end(), tail.begin(), tail.end());
                        win.insert(win.end(), cbuf.begin(), cbuf.end());
                        const uint64_t win_base = scan_base - tail.size();
                        const size_t tail_size = tail.size();
                        // --- GST2 ---
                        {
                            const char* needle = "GST2";
                            size_t p = 0;
                            while (p + 4 <= win.size()) {
                                auto it = std::search(win.begin() + p, win.end(), needle, needle + 4);
                                if (it == win.end()) break;
                                size_t idx = size_t(it - win.begin());
                                if (idx + 4 <= tail_size) { p = idx + 1; continue; }
                                uint64_t off = win_base + idx;
                                carve::Gst2Info info;
                                const char* reason = nullptr;
                                if (carve::gst2_parse_at(off, reader, &info, &reason) != 0) {
                                    ++n_gst2_bad;
                                    diag_add( std::string("    GST2 tidak valid [") + std::to_string(off) + "]: " + reason + "\n");
                                    p = idx + 1;
                                    continue;
                                }
                                if (off + info.total_len > im.level_size) {
                                    ++n_gst2_bad;
                                    diag_add( std::string("    GST2 tidak valid [") + std::to_string(off) + "]: melewati akhir level\n");
                                    p = idx + 1;
                                    continue;
                                }
                                try {
                                    std::vector<uint8_t> fbuf((size_t)info.total_len);
                                    im.read_section(im.level_off + off, fbuf.data(), fbuf.size());
                                    std::string name = "ctex/ctex-" + std::to_string(off) + ".bin";
                                    std::string terr;
                                    if (!carve::tar_write_entry(tar, name.c_str(), fbuf.data(), fbuf.size(), &terr))
                                        throw Fail(terr);
                                    ++tar_entries;
                                    ++n_gst2_ok;
                                    std::fprintf(idxf, "%llu\t%llu\t%u\t%u\t%s\t%s\t%u\n",
                                                 (unsigned long long)off,
                                                 (unsigned long long)info.total_len,
                                                 info.img_w, info.img_h,
                                                 carve::image_format_info(info.image_format)->name,
                                                 carve::gst2_data_format_name(info.data_format),
                                                 info.mipmaps);
                                } catch (const Fail& e) {
                                    carve_ok = false;
                                    carve_err = e.what();
                                    break;
                                } catch (const std::bad_alloc&) {
                                    carve_ok = false;
                                    carve_err = "out of memory";
                                    break;
                                }
                                p = idx + 1;
                            }
                        }
                        // --- [remap] ---
                        if (carve_ok) {
                            const char* needle = "[remap]";
                            size_t p = 0;
                            while (p + 7 <= win.size()) {
                                auto it = std::search(win.begin() + p, win.end(), needle, needle + 7);
                                if (it == win.end()) break;
                                size_t idx = size_t(it - win.begin());
                                if (idx + 7 <= tail_size) { p = idx + 1; continue; }
                                uint64_t off = win_base + idx;
                                try {
                                    size_t want_blob = (size_t)std::min<uint64_t>(4103, im.level_size - off);
                                    std::vector<uint8_t> bbuf(want_blob);
                                    im.read_section(im.level_off + off, bbuf.data(), bbuf.size());
                                    carve::ImportInfo ii;
                                    if (!carve::parse_import_file(bbuf.data(), bbuf.size(), &ii) || !ii.has_path) {
                                        p = idx + 7;
                                        continue;
                                    }
                                    std::string name = "import/import-" + std::to_string(off) + ".txt";
                                    std::string terr;
                                    if (!carve::tar_write_entry(tar, name.c_str(), bbuf.data(), ii.file_len, &terr))
                                        throw Fail(terr);
                                    ++tar_entries;
                                    ++n_imp;
                                    std::string md5 = carve::md5_hex(bbuf.data(), ii.file_len);
                                    std::fprintf(mapf, "%llu\t%s\t%s\t%s%s\n",
                                                 (unsigned long long)off,
                                                 md5.c_str(),
                                                 carve::escape_path(ii.path).c_str(),
                                                 ii.path_clean.c_str(),
                                                 ii.has_binary ? "\tBINER" : "");
                                } catch (const Fail& e) {
                                    carve_ok = false;
                                    carve_err = e.what();
                                    break;
                                } catch (const std::bad_alloc&) {
                                    carve_ok = false;
                                    carve_err = "out of memory";
                                    break;
                                }
                                p = idx + 7;
                            }
                        }
                        size_t keep = std::min<size_t>(keep_max, want);
                        tail.assign(cbuf.end() - keep, cbuf.end());
                    }
                    // --- project.binary (fixed location from v18) ---
                    if (carve_ok) {
                        try {
                            const uint64_t pb_off = 2131258786ULL;
                            const size_t pb_len = 4284;
                            if (pb_off + pb_len > im.level_size)
                                throw Fail("project.binary outside the data level");
                            std::vector<uint8_t> pb(pb_len);
                            im.read_section(im.level_off + pb_off, pb.data(), pb.size());
                            if (std::memcmp(pb.data(), "ECFG", 4) != 0)
                                throw Fail("project.binary bukan ECFG");
                            FILE* pf = std::fopen(pb_path.c_str(), "wb");
                            if (!pf) throw Fail(std::string("cannot open ") + pb_path);
                            bool ok = std::fwrite(pb.data(), 1, pb.size(), pf) == pb.size();
                            if (std::fflush(pf) != 0) ok = false;
                            if (std::fclose(pf) != 0) ok = false;
                            if (!ok) throw Fail(std::string("write failed ") + pb_path);
                            pb_ok = true;
                        } catch (const Fail& e) {
                            diag_add( std::string("    carve v20 project.binary GAGAL: ") + e.what() + "\n");
                        } catch (const std::bad_alloc&) {
                            diag_add( "    carve v20 project.binary GAGAL: out of memory\n");
                        }
                    }
                    // finish the tar (two zero blocks) and close everything
                    {
                        std::string terr;
                        if (carve_ok && !carve::tar_finish(tar, &terr)) {
                            carve_ok = false;
                            carve_err = terr;
                        }
                        if (std::fclose(tar) != 0 && carve_ok) { carve_ok = false; carve_err = "gagal tutup tar"; }
                        if (std::fflush(idxf) != 0 && carve_ok) { carve_ok = false; carve_err = "gagal tulis ctex-index"; }
                        if (std::fclose(idxf) != 0 && carve_ok) { carve_ok = false; carve_err = "gagal tutup ctex-index"; }
                        if (std::fflush(mapf) != 0 && carve_ok) { carve_ok = false; carve_err = "gagal tulis import-map"; }
                        if (std::fclose(mapf) != 0 && carve_ok) { carve_ok = false; carve_err = "gagal tutup import-map"; }
                    }
                    diag_add( "    scan v20: " + std::to_string(chunks_ok) + " chunk dipindai");
                    if (chunks_fail) diag_add( ", " + std::to_string(chunks_fail) + " chunk gagal");
                    diag_add( "\n");
                    diag_add( "    carve v20: GST2 " + std::to_string(n_gst2_ok) + " valid, "
                        + std::to_string(n_gst2_bad) + " tidak valid, .import "
                        + std::to_string(n_imp) + " file, project.binary "
                        + (pb_ok ? "ya" : "tidak") + ", " + std::to_string(tar_entries)
                        + " file ditulis ke " + tar_path + "\n");
                    if (!carve_ok)
                        diag_add( "    carve v20 GAGAL: " + carve_err + " (hasil sebagian mungkin sudah tertulis)\n");
                }
            }
            // (v21) pivot step 6 -- dump 2 small regions of the data level
            // to FILES (not to the log), so the godot-nx GST2 header can
            // be reverse-engineered on the VM with real bytes. v20 proved
            // ALL 48,165 GST2 headers fail the stock Godot 4.3 validation
            // (46,773 "dimensi tidak valid", 1,391 "mipmap_limit tidak
            // valid", 1 "version tidak valid") -- the godot-nx GST2 header
            // deviates from stock, like GSTL (v19 sample: layer_count
            // 65538) and RSRC ("SRSRC" + 5 mystery bytes). Total 128 KB.
            // Only when a carve dir was set (phone extractor JNI sets it
            // to the "main" output folder via set_carve_out_dir -- the
            // same folder the v20 tar went to); the game and the host CLI
            // never set it, so they never dump anything. Only runs when
            // the masked parse failed. No full-level scan here -- v21 is
            // fast on the phone. Offsets are relative to level_off
            // (data level start).
            // (v22: this block is skipped -- kDiagGen guard -- its
            // samples are already on the VM and analyzed.)
            if (!masked_ok && kDiagGen < 22 && !g_carve_out_dir.empty()) {
                struct Sample21 {
                    const char* name;
                    uint64_t off;
                    size_t len;
                };
                const Sample21 samples[] = {
                    // First GST2 header (v20 log, first invalid offset
                    // 40738369): 1 KB before it, 64 KB total -- covers
                    // the first GST2 header plus the next few GST2
                    // files around it (40739249, 40743233, 40747201,
                    // 40751184, ...).
                    {"sample-gst2-awal.bin", 40738369ULL - 1024, 65536},
                    // Last GST2 header (v20 log, last invalid offsets
                    // 1671714593 ... 1672140273): 1 KB before the first
                    // of them, 64 KB total -- to compare whether the
                    // header format is the same at the end of the level.
                    {"sample-gst2-akhir.bin", 1671714593ULL - 1024, 65536},
                };
                for (const Sample21& s : samples) {
                    try {
                        if (s.off + s.len > im.level_size)
                            throw Fail("sample outside the data level");
                        std::vector<uint8_t> buf(s.len);
                        im.read_section(im.level_off + s.off, buf.data(), buf.size());
                        const std::string path = g_carve_out_dir + "/" + s.name;
                        FILE* f = std::fopen(path.c_str(), "wb");
                        if (!f) throw Fail(std::string("cannot open ") + path);
                        bool ok = std::fwrite(buf.data(), 1, buf.size(), f) == buf.size();
                        if (std::fflush(f) != 0) ok = false;
                        if (std::fclose(f) != 0) ok = false;
                        if (!ok) throw Fail(std::string("write failed ") + path);
                        diag_add( std::string("    dump v21: ") + s.name + " "
                            + std::to_string(buf.size()) + " byte -> " + path + "\n");
                    } catch (const Fail& e) {
                        diag_add( std::string("    dump v21 GAGAL (") + s.name + "): " + e.what() + "\n");
                    } catch (const std::bad_alloc&) {
                        diag_add( std::string("    dump v21 GAGAL (") + s.name + "): out of memory\n");
                    }
                }
            }
            // (v22) pivot step 8 -- carve GST2 (.ctex) + .import +
            // project.binary from the WHOLE data level, with the
            // godot-nx GST2 parser (gst2_nx.py port in carve_util.h).
            // v20 proved the STOCK Godot 4.3 parser validates 0/48,165
            // GST2 files (46,773 "dimensi tidak valid" from height read
            // as u32 instead of u16, 1,391 "mipmap_limit tidak valid"
            // from a field that is really 0x00FFFFFF/0xFFFFFFFF, 1
            // "version tidak valid"); the v21 samples then showed the
            // godot-nx header is variable-length (first blob-size u32
            // 39..57 bytes after the magic), height is u16@12, and each
            // mipmap level is a separate blob (level 0 always a complete
            // RIFF WebP; later blobs RIFF WebP or raw VP8L). The nx
            // parser cross-validates header width/height against the
            // VP8L dims of blob level 0 (19/20 real headers valid in the
            // v21 samples; the 1 invalid is truncated by the 64 KB
            // sample boundary). Files with an incomplete mipmap chain
            // are STILL carved (level 0 + consecutive blobs found) and
            // marked partial in the index -- level 0 is the main image
            // data, and an incomplete chain is the normal case (only
            // 1/20 complete in the samples). Output goes to ONE tar
            // archive + index/map files, exactly like v20 (see the v20
            // comment for why one archive, not ~150k individual files).
            //   carve-v22.tar   -- ctex/ctex-<off>.bin + import/import-<off>.txt
            //   ctex-index.txt  -- offset, length, width, height, image_format, mipmaps, parsial
            //   import-map.txt  -- offset, MD5(blob), path (escaped), path_clean, [BINER]
            //   project.binary  -- ECFG at level 2131258786, 4284 bytes
            // GSTL is NOT carved (only 55 occurrences in the v18 census,
            // and the one v19 sample did not parse as stock). RSRC/GDSC
            // are NOT carved (no total-length field; boundaries unsolved).
            // Only when a carve dir was set (phone extractor JNI sets it
            // to the "main" output folder); the game and the host CLI
            // never set it. Only runs when the masked parse failed. One
            // pass over the whole data level (2.4 GB), same chunk/tail
            // scheme as v18/v20.
            // (v23: this block is skipped -- kDiagGen guard -- its
            // results are already known.)
            if (!masked_ok && kDiagGen < 23 && !g_carve_out_dir.empty()) {
                const std::string tar_path = g_carve_out_dir + "/carve-v22.tar";
                const std::string idx_path = g_carve_out_dir + "/ctex-index.txt";
                const std::string map_path = g_carve_out_dir + "/import-map.txt";
                const std::string pb_path = g_carve_out_dir + "/project.binary";
                uint64_t n_gst2_ok = 0, n_gst2_bad = 0, n_gst2_partial = 0, n_imp = 0;
                uint64_t chunks_ok = 0, chunks_fail = 0;
                uint64_t tar_entries = 0;
                bool pb_ok = false;
                bool carve_ok = true;
                std::string carve_err;
                FILE* tar = std::fopen(tar_path.c_str(), "wb");
                FILE* idxf = std::fopen(idx_path.c_str(), "w");
                FILE* mapf = std::fopen(map_path.c_str(), "w");
                if (!tar || !idxf || !mapf) {
                    carve_ok = false;
                    carve_err = "cannot open carve output files";
                    if (tar) std::fclose(tar);
                    if (idxf) std::fclose(idxf);
                    if (mapf) std::fclose(mapf);
                } else {
                    std::fputs("# ctex-index.txt -- v22 carve of Until Then RomFS data level\n"
                               "# offset\tlength\twidth\theight\timage_format\tmipmaps\tparsial\n", idxf);
                    std::fputs("# import-map.txt -- v22 carve of Until Then RomFS data level\n"
                               "# offset\tmd5(blob)\tpath (\\xNN-escaped)\tpath_clean\t[BINER]\n", mapf);
                    // Reader for gst2_nx_parse_at: level offsets -> read_section.
                    auto reader = [&](uint64_t off, uint8_t* buf, size_t n) -> bool {
                        if (off + n > im.level_size) return false;
                        try {
                            im.read_section(im.level_off + off, buf, n);
                        } catch (const Fail&) {
                            return false;
                        } catch (const std::bad_alloc&) {
                            return false;
                        }
                        return true;
                    };
                    const uint64_t scan_len = im.level_size;
                    const size_t scan_chunk = 1u << 20;
                    const size_t keep_max = 16;
                    const char* needle_gst2 = "GST2";
                    const char* needle_remap = "[remap]";
                    std::vector<uint8_t> tail;
                    for (uint64_t scan_base = 0; scan_base < scan_len && carve_ok; scan_base += scan_chunk) {
                        size_t want = (size_t)std::min<uint64_t>(scan_chunk, scan_len - scan_base);
                        std::vector<uint8_t> cbuf;
                        try {
                            cbuf.assign(want, 0);
                            im.read_section(im.level_off + scan_base, cbuf.data(), want);
                        } catch (const Fail& e) {
                            diag_add( std::string("    scan v22 GAGAL (chunk ")
                                + std::to_string(scan_base) + "): " + e.what() + "\n");
                            ++chunks_fail;
                            tail.clear();
                            continue;
                        } catch (const std::bad_alloc&) {
                            diag_add( std::string("    scan v22 GAGAL (chunk ")
                                + std::to_string(scan_base) + "): out of memory\n");
                            ++chunks_fail;
                            tail.clear();
                            continue;
                        }
                        ++chunks_ok;
                        std::vector<uint8_t> win;
                        win.reserve(tail.size() + want);
                        win.insert(win.end(), tail.begin(), tail.end());
                        win.insert(win.end(), cbuf.begin(), cbuf.end());
                        const uint64_t win_base = scan_base - tail.size();
                        const size_t tail_size = tail.size();
                        // --- GST2 (godot-nx parser) ---
                        {
                            size_t p = 0;
                            while (p + 4 <= win.size()) {
                                auto it = std::search(win.begin() + p, win.end(), needle_gst2, needle_gst2 + 4);
                                if (it == win.end()) break;
                                size_t idx = size_t(it - win.begin());
                                if (idx + 4 <= tail_size) { p = idx + 1; continue; }
                                uint64_t off = win_base + idx;
                                carve::Gst2NxInfo info;
                                const char* reason = nullptr;
                                if (carve::gst2_nx_parse_at(off, reader, im.level_size, &info, &reason) != 0) {
                                    ++n_gst2_bad;
                                    diag_add( std::string("    GST2 tidak valid [") + std::to_string(off) + "]: " + reason + "\n");
                                    p = idx + 1;
                                    continue;
                                }
                                if (off + info.total_len > im.level_size) {
                                    ++n_gst2_bad;
                                    diag_add( std::string("    GST2 tidak valid [") + std::to_string(off) + "]: melewati akhir level\n");
                                    p = idx + 1;
                                    continue;
                                }
                                try {
                                    std::vector<uint8_t> fbuf((size_t)info.total_len);
                                    im.read_section(im.level_off + off, fbuf.data(), fbuf.size());
                                    std::string name = "ctex/ctex-" + std::to_string(off) + ".bin";
                                    std::string terr;
                                    if (!carve::tar_write_entry(tar, name.c_str(), fbuf.data(), fbuf.size(), &terr))
                                        throw Fail(terr);
                                    ++tar_entries;
                                    ++n_gst2_ok;
                                    if (info.partial) ++n_gst2_partial;
                                    const char* fmt_name = "UNKNOWN";
                                    if (info.image_format >= 0 && info.image_format <= 36) {
                                        const carve::ImageFormatInfo* fi = carve::image_format_info((uint32_t)info.image_format);
                                        if (fi) fmt_name = fi->name;
                                    }
                                    std::fprintf(idxf, "%llu\t%llu\t%u\t%u\t%s\t%d\t%s\n",
                                                 (unsigned long long)off,
                                                 (unsigned long long)info.total_len,
                                                 info.width, info.height,
                                                 fmt_name,
                                                 info.mipmaps,
                                                 info.partial ? "ya" : "tidak");
                                } catch (const Fail& e) {
                                    carve_ok = false;
                                    carve_err = e.what();
                                    break;
                                } catch (const std::bad_alloc&) {
                                    carve_ok = false;
                                    carve_err = "out of memory";
                                    break;
                                }
                                // Skip past the carved file (like the
                                // Python carve_all): its image data may
                                // contain "GST2" byte sequences that are
                                // not file starts.
                                p = std::min(win.size(), idx + (size_t)info.total_len);
                            }
                        }
                        // --- [remap] ---
                        if (carve_ok) {
                            size_t p = 0;
                            while (p + 7 <= win.size()) {
                                auto it = std::search(win.begin() + p, win.end(), needle_remap, needle_remap + 7);
                                if (it == win.end()) break;
                                size_t idx = size_t(it - win.begin());
                                if (idx + 7 <= tail_size) { p = idx + 1; continue; }
                                uint64_t off = win_base + idx;
                                try {
                                    size_t want_blob = (size_t)std::min<uint64_t>(4103, im.level_size - off);
                                    std::vector<uint8_t> bbuf(want_blob);
                                    im.read_section(im.level_off + off, bbuf.data(), bbuf.size());
                                    carve::ImportInfo ii;
                                    if (!carve::parse_import_file(bbuf.data(), bbuf.size(), &ii) || !ii.has_path) {
                                        p = idx + 7;
                                        continue;
                                    }
                                    std::string name = "import/import-" + std::to_string(off) + ".txt";
                                    std::string terr;
                                    if (!carve::tar_write_entry(tar, name.c_str(), bbuf.data(), ii.file_len, &terr))
                                        throw Fail(terr);
                                    ++tar_entries;
                                    ++n_imp;
                                    std::string md5 = carve::md5_hex(bbuf.data(), ii.file_len);
                                    std::fprintf(mapf, "%llu\t%s\t%s\t%s%s\n",
                                                 (unsigned long long)off,
                                                 md5.c_str(),
                                                 carve::escape_path(ii.path).c_str(),
                                                 ii.path_clean.c_str(),
                                                 ii.has_binary ? "\tBINER" : "");
                                } catch (const Fail& e) {
                                    carve_ok = false;
                                    carve_err = e.what();
                                    break;
                                } catch (const std::bad_alloc&) {
                                    carve_ok = false;
                                    carve_err = "out of memory";
                                    break;
                                }
                                p = idx + 7;
                            }
                        }
                        size_t keep = std::min<size_t>(keep_max, want);
                        tail.assign(cbuf.end() - keep, cbuf.end());
                    }
                    // --- project.binary (fixed location from v18) ---
                    if (carve_ok) {
                        try {
                            const uint64_t pb_off = 2131258786ULL;
                            const size_t pb_len = 4284;
                            if (pb_off + pb_len > im.level_size)
                                throw Fail("project.binary outside the data level");
                            std::vector<uint8_t> pb(pb_len);
                            im.read_section(im.level_off + pb_off, pb.data(), pb.size());
                            if (std::memcmp(pb.data(), "ECFG", 4) != 0)
                                throw Fail("project.binary bukan ECFG");
                            FILE* pf = std::fopen(pb_path.c_str(), "wb");
                            if (!pf) throw Fail(std::string("cannot open ") + pb_path);
                            bool ok = std::fwrite(pb.data(), 1, pb.size(), pf) == pb.size();
                            if (std::fflush(pf) != 0) ok = false;
                            if (std::fclose(pf) != 0) ok = false;
                            if (!ok) throw Fail(std::string("write failed ") + pb_path);
                            pb_ok = true;
                        } catch (const Fail& e) {
                            diag_add( std::string("    carve v22 project.binary GAGAL: ") + e.what() + "\n");
                        } catch (const std::bad_alloc&) {
                            diag_add( "    carve v22 project.binary GAGAL: out of memory\n");
                        }
                    }
                    // finish the tar (two zero blocks) and close everything
                    {
                        std::string terr;
                        if (carve_ok && !carve::tar_finish(tar, &terr)) {
                            carve_ok = false;
                            carve_err = terr;
                        }
                        if (std::fclose(tar) != 0 && carve_ok) { carve_ok = false; carve_err = "gagal tutup tar"; }
                        if (std::fflush(idxf) != 0 && carve_ok) { carve_ok = false; carve_err = "gagal tulis ctex-index"; }
                        if (std::fclose(idxf) != 0 && carve_ok) { carve_ok = false; carve_err = "gagal tutup ctex-index"; }
                        if (std::fflush(mapf) != 0 && carve_ok) { carve_ok = false; carve_err = "gagal tulis import-map"; }
                        if (std::fclose(mapf) != 0 && carve_ok) { carve_ok = false; carve_err = "gagal tutup import-map"; }
                    }
                    diag_add( "    scan v22: " + std::to_string(chunks_ok) + " chunk dipindai");
                    if (chunks_fail) diag_add( ", " + std::to_string(chunks_fail) + " chunk gagal");
                    diag_add( "\n");
                    diag_add( "    carve v22: GST2 " + std::to_string(n_gst2_ok) + " valid, "
                        + std::to_string(n_gst2_bad) + " tidak valid, "
                        + std::to_string(n_gst2_partial) + " parsial, .import "
                        + std::to_string(n_imp) + " file, project.binary "
                        + (pb_ok ? "ya" : "tidak") + ", " + std::to_string(tar_entries)
                        + " file ditulis ke " + tar_path + "\n");
                    if (!carve_ok)
                        diag_add( "    carve v22 GAGAL: " + carve_err + " (hasil sebagian mungkin sudah tertulis)\n");
                }
            }
            // (v23) pivot step 8 (full) -- carve ALL FOUR formats +
            // project.binary from the WHOLE data level in ONE pass, so
            // Teguh only has to run the extractor once (v22 is skipped).
            //   GST2 (.ctex)    -- godot-nx parser (v22, gst2_nx_parse_at)
            //   .import          -- v20 parser (parse_import_file)
            //   RSRC (.res/.scn) -- godot-nx parser (NEW, rsrc_nx_parse_at)
            //   GDSC (.gdc)      -- godot-nx parser (NEW, gdsc_nx_parse_at)
            //   project.binary   -- ECFG at fixed offset (v20)
            // GSTL is NOT carved (55 occurrences; the v19 sample did not
            // parse as stock) but its magic still ends a GDSC extent.
            //
            // One unified linear scan over the level (1 MiB chunks, 16-byte
            // tail, same as v20/v22). At each position the earliest magic
            // of any known kind is processed:
            //   GST2 / .import: length known at parse time -> written at
            //     once and the scan JUMPS past the file (skip_until), so
            //     magic bytes inside image/text data are not counted.
            //   RSRC: header validated at once, but the extent is the next
            //     SRSRC -- so the file stays PENDING until the next valid
            //     SRSRC (or the end of the level) resolves it.
            //   GDSC: header validated at once, but the extent is the next
            //     file of ANY known kind (GDSC / [remap] / ECFG / SRSRC /
            //     GST2 / GSTL) -- so it stays PENDING until the next magic
            //     occurrence resolves it.
            //   ECFG / GSTL: not carved, but a raw occurrence still ends
            //     a pending GDSC extent (matches gdsc_nx.py::_all_file_starts).
            // A magic fully inside the 16-byte tail was already processed
            // in the previous chunk and is skipped; a magic straddling the
            // chunk boundary is processed here.
            // RSRC/GDSC extent safety cap: a real file is at most ~97 KB
            // (PackedScene #646 in the level-start sample); if the extent
            // to the next file exceeds 1 MiB (e.g. the last RSRC of a
            // region, whose next SRSRC is far away or never comes), the
            // tar entry is cut at the content end (last nonzero byte + 1)
            // inside the first 1 MiB instead -- otherwise a single entry
            // would swallow gigabytes of other formats' data. A cut is
            // logged in g_diag.
            // (v24: this block is skipped -- kDiagGen guard -- its
            // results are already known.)
            if (!masked_ok && kDiagGen < 24 && !g_carve_out_dir.empty()) {
                const std::string tar_path = g_carve_out_dir + "/carve-v23.tar";
                const std::string idx_path = g_carve_out_dir + "/ctex-index.txt";
                const std::string map_path = g_carve_out_dir + "/import-map.txt";
                const std::string ridx_path = g_carve_out_dir + "/rsrc-index.txt";
                const std::string gidx_path = g_carve_out_dir + "/gdsc-index.txt";
                const std::string pb_path = g_carve_out_dir + "/project.binary";
                uint64_t n_gst2_ok = 0, n_gst2_bad = 0, n_gst2_partial = 0;
                uint64_t n_rsrc_ok = 0, n_rsrc_bad = 0;
                uint64_t n_gdsc_ok = 0, n_gdsc_bad = 0;
                uint64_t n_imp = 0;
                uint64_t chunks_ok = 0, chunks_fail = 0;
                uint64_t tar_entries = 0;
                bool pb_ok = false;
                bool carve_ok = true;
                std::string carve_err;
                FILE* tar = std::fopen(tar_path.c_str(), "wb");
                FILE* idxf = std::fopen(idx_path.c_str(), "w");
                FILE* mapf = std::fopen(map_path.c_str(), "w");
                FILE* ridxf = std::fopen(ridx_path.c_str(), "w");
                FILE* gidxf = std::fopen(gidx_path.c_str(), "w");
                if (!tar || !idxf || !mapf || !ridxf || !gidxf) {
                    carve_ok = false;
                    carve_err = "cannot open carve output files";
                    if (tar) std::fclose(tar);
                    if (idxf) std::fclose(idxf);
                    if (mapf) std::fclose(mapf);
                    if (ridxf) std::fclose(ridxf);
                    if (gidxf) std::fclose(gidxf);
                } else {
                    std::fputs("# ctex-index.txt -- v23 carve of Until Then RomFS data level\n"
                               "# offset\tlength\twidth\theight\timage_format\tmipmaps\tparsial\n", idxf);
                    std::fputs("# import-map.txt -- v23 carve of Until Then RomFS data level\n"
                               "# offset\tmd5(blob)\tpath (\\xNN-escaped)\tpath_clean\t[BINER]\n", mapf);
                    std::fputs("# rsrc-index.txt -- v23 carve of Until Then RomFS data level\n"
                               "# offset\tlength\ttype\thas_footer\n", ridxf);
                    std::fputs("# gdsc-index.txt -- v23 carve of Until Then RomFS data level\n"
                               "# offset\tlength\tversion\tfirst_identifier\n", gidxf);
                    // Reader for the parsers: level offsets -> read_section.
                    auto reader = [&](uint64_t off, uint8_t* buf, size_t n) -> bool {
                        if (off + n > im.level_size) return false;
                        try {
                            im.read_section(im.level_off + off, buf, n);
                        } catch (const Fail&) {
                            return false;
                        } catch (const std::bad_alloc&) {
                            return false;
                        }
                        return true;
                    };
                    // Max RSRC/GDSC extent written to the tar without a
                    // content-end cut (see the block comment above).
                    const uint64_t kRsrcGdscCap = 1u << 20;
                    // Pending RSRC/GDSC (header validated, extent unknown).
                    bool has_p_rsrc = false;
                    uint64_t p_rsrc_off = 0;
                    std::string p_rsrc_type;
                    bool has_p_gdsc = false;
                    uint64_t p_gdsc_off = 0;
                    uint32_t p_gdsc_ver = 0;
                    std::string p_gdsc_ident;
                    bool p_gdsc_has_ident = false;
                    // Level offset before which no candidate is processed
                    // (inside a carved GST2/.import file, incl. across
                    // chunk boundaries).
                    uint64_t skip_until = 0;

                    // Last-nonzero-byte + 1 inside [data, data+len).
                    auto content_end_of = [](const uint8_t* data, size_t len) -> size_t {
                        size_t e = len;
                        while (e > 0 && data[e - 1] == 0) e--;
                        return e;
                    };
                    // Last standalone "RSRC" (not preceded by 'S') inside
                    // [data, data+len); SIZE_MAX when absent.
                    auto last_rsrc_footer = [](const uint8_t* data, size_t len) -> size_t {
                        size_t found = SIZE_MAX;
                        for (size_t i = 0; i + 4 <= len; i++) {
                            if (std::memcmp(data + i, "RSRC", 4) == 0 &&
                                (i == 0 || data[i - 1] != 'S'))
                                found = i;
                        }
                        return found;
                    };

                    // Write a pending RSRC whose extent ends at next_off
                    // (the next valid SRSRC, or the end of the level).
                    // Returns false on a fatal error (carve_err set).
                    auto flush_rsrc = [&](uint64_t next_off) -> bool {
                        if (!has_p_rsrc) return true;
                        uint64_t off = p_rsrc_off;
                        std::string type = p_rsrc_type;
                        has_p_rsrc = false;
                        uint64_t extent = (next_off > off) ? (next_off - off) : 0;
                        if (extent == 0) return true;
                        uint64_t read_len = std::min<uint64_t>(extent, kRsrcGdscCap);
                        std::vector<uint8_t> fbuf;
                        try {
                            fbuf.assign((size_t)read_len, 0);
                            im.read_section(im.level_off + off, fbuf.data(), fbuf.size());
                        } catch (const Fail& e) {
                            carve_err = e.what();
                            return false;
                        } catch (const std::bad_alloc&) {
                            carve_err = "out of memory";
                            return false;
                        }
                        size_t cend = content_end_of(fbuf.data(), fbuf.size());
                        uint64_t write_len = extent;
                        if (extent > kRsrcGdscCap) {
                            if (cend < kRsrcGdscCap) {
                                write_len = cend;
                            } else {
                                write_len = kRsrcGdscCap;
                                diag_add( "    RSRC dipotong 1 MiB [" + std::to_string(off) +
                                    "]: extent " + std::to_string(extent) + "\n");
                            }
                        }
                        if (write_len == 0) return true;
                        bool has_footer = (last_rsrc_footer(fbuf.data(), (size_t)write_len) != SIZE_MAX);
                        try {
                            std::string name = "rsrc/rsrc-" + std::to_string(off) + ".bin";
                            std::string terr;
                            if (!carve::tar_write_entry(tar, name.c_str(), fbuf.data(), write_len, &terr))
                                throw Fail(terr);
                            ++tar_entries;
                            ++n_rsrc_ok;
                            std::fprintf(ridxf, "%llu\t%llu\t%s\t%s\n",
                                         (unsigned long long)off,
                                         (unsigned long long)write_len,
                                         type.c_str(),
                                         has_footer ? "ya" : "tidak");
                        } catch (const Fail& e) {
                            carve_err = e.what();
                            return false;
                        } catch (const std::bad_alloc&) {
                            carve_err = "out of memory";
                            return false;
                        }
                        return true;
                    };

                    // Write a pending GDSC whose extent ends at next_off
                    // (the next file of any known kind, or the end of the level).
                    auto flush_gdsc = [&](uint64_t next_off) -> bool {
                        if (!has_p_gdsc) return true;
                        uint64_t off = p_gdsc_off;
                        uint32_t ver = p_gdsc_ver;
                        std::string ident = p_gdsc_ident;
                        bool has_ident = p_gdsc_has_ident;
                        has_p_gdsc = false;
                        uint64_t extent = (next_off > off) ? (next_off - off) : 0;
                        if (extent == 0) return true;
                        uint64_t read_len = std::min<uint64_t>(extent, kRsrcGdscCap);
                        std::vector<uint8_t> fbuf;
                        try {
                            fbuf.assign((size_t)read_len, 0);
                            im.read_section(im.level_off + off, fbuf.data(), fbuf.size());
                        } catch (const Fail& e) {
                            carve_err = e.what();
                            return false;
                        } catch (const std::bad_alloc&) {
                            carve_err = "out of memory";
                            return false;
                        }
                        size_t cend = content_end_of(fbuf.data(), fbuf.size());
                        uint64_t write_len = extent;
                        if (extent > kRsrcGdscCap) {
                            if (cend < kRsrcGdscCap) {
                                write_len = cend;
                            } else {
                                write_len = kRsrcGdscCap;
                                diag_add( "    GDSC dipotong 1 MiB [" + std::to_string(off) +
                                    "]: extent " + std::to_string(extent) + "\n");
                            }
                        }
                        if (write_len == 0) return true;
                        try {
                            std::string name = "gdsc/gdsc-" + std::to_string(off) + ".bin";
                            std::string terr;
                            if (!carve::tar_write_entry(tar, name.c_str(), fbuf.data(), write_len, &terr))
                                throw Fail(terr);
                            ++tar_entries;
                            ++n_gdsc_ok;
                            std::fprintf(gidxf, "%llu\t%llu\t%u\t%s\n",
                                         (unsigned long long)off,
                                         (unsigned long long)write_len,
                                         ver,
                                         has_ident ? ident.c_str() : "-");
                        } catch (const Fail& e) {
                            carve_err = e.what();
                            return false;
                        } catch (const std::bad_alloc&) {
                            carve_err = "out of memory";
                            return false;
                        }
                        return true;
                    };

                    const uint64_t scan_len = im.level_size;
                    const size_t scan_chunk = 1u << 20;
                    const size_t keep_max = 16;
                    std::vector<uint8_t> tail;
                    for (uint64_t scan_base = 0; scan_base < scan_len && carve_ok; scan_base += scan_chunk) {
                        size_t want = (size_t)std::min<uint64_t>(scan_chunk, scan_len - scan_base);
                        std::vector<uint8_t> cbuf;
                        try {
                            cbuf.assign(want, 0);
                            im.read_section(im.level_off + scan_base, cbuf.data(), want);
                        } catch (const Fail& e) {
                            diag_add( std::string("    scan v23 GAGAL (chunk ")
                                + std::to_string(scan_base) + "): " + e.what() + "\n");
                            ++chunks_fail;
                            tail.clear();
                            continue;
                        } catch (const std::bad_alloc&) {
                            diag_add( std::string("    scan v23 GAGAL (chunk ")
                                + std::to_string(scan_base) + "): out of memory\n");
                            ++chunks_fail;
                            tail.clear();
                            continue;
                        }
                        ++chunks_ok;
                        std::vector<uint8_t> win;
                        win.reserve(tail.size() + want);
                        win.insert(win.end(), tail.begin(), tail.end());
                        win.insert(win.end(), cbuf.begin(), cbuf.end());
                        const uint64_t win_base = scan_base - tail.size();
                        const size_t tail_size = tail.size();
                        // Start past any carved file that extends into this window.
                        size_t p = 0;
                        if (skip_until > win_base) {
                            uint64_t skip_rel = skip_until - win_base;
                            p = (skip_rel >= win.size()) ? win.size() : (size_t)skip_rel;
                        }
                        while (p + 4 <= win.size() && carve_ok) {
                            // --- which magic (if any) starts at p? ---
                            int kind = 0;  // 1=GST2 2=[remap] 3=SRSRC 4=GDSC 5=ECFG 6=GSTL
                            size_t mlen = 0;
                            uint8_t c0 = win[p];
                            if (c0 == 'G' && p + 4 <= win.size()) {
                                if (std::memcmp(&win[p], "GST2", 4) == 0) { kind = 1; mlen = 4; }
                                else if (std::memcmp(&win[p], "GDSC", 4) == 0) { kind = 4; mlen = 4; }
                                else if (std::memcmp(&win[p], "GSTL", 4) == 0) { kind = 6; mlen = 4; }
                            } else if (c0 == '[' && p + 7 <= win.size() &&
                                       std::memcmp(&win[p], "[remap]", 7) == 0) {
                                kind = 2; mlen = 7;
                            } else if (c0 == 'S' && p + 5 <= win.size() &&
                                       std::memcmp(&win[p], "SRSRC", 5) == 0) {
                                kind = 3; mlen = 5;
                            } else if (c0 == 'E' && p + 4 <= win.size() &&
                                       std::memcmp(&win[p], "ECFG", 4) == 0) {
                                kind = 5; mlen = 4;
                            }
                            if (kind == 0) { p++; continue; }
                            uint64_t off = win_base + p;
                            // A magic fully inside the tail was already
                            // processed in the previous chunk.
                            if (p + mlen <= tail_size) { p++; continue; }
                            if (kind == 1) {  // GST2
                                carve::Gst2NxInfo info;
                                const char* reason = nullptr;
                                if (carve::gst2_nx_parse_at(off, reader, im.level_size, &info, &reason) != 0) {
                                    ++n_gst2_bad;
                                    diag_add( std::string("    GST2 tidak valid [") + std::to_string(off) + "]: " + reason + "\n");
                                    p++;
                                    continue;
                                }
                                if (off + info.total_len > im.level_size) {
                                    ++n_gst2_bad;
                                    diag_add( std::string("    GST2 tidak valid [") + std::to_string(off) + "]: melewati akhir level\n");
                                    p++;
                                    continue;
                                }
                                // This GST2 start ends a pending GDSC.
                                if (!flush_gdsc(off)) { carve_ok = false; break; }
                                try {
                                    std::vector<uint8_t> fbuf((size_t)info.total_len);
                                    im.read_section(im.level_off + off, fbuf.data(), fbuf.size());
                                    std::string name = "ctex/ctex-" + std::to_string(off) + ".bin";
                                    std::string terr;
                                    if (!carve::tar_write_entry(tar, name.c_str(), fbuf.data(), fbuf.size(), &terr))
                                        throw Fail(terr);
                                    ++tar_entries;
                                    ++n_gst2_ok;
                                    if (info.partial) ++n_gst2_partial;
                                    const char* fmt_name = "UNKNOWN";
                                    if (info.image_format >= 0 && info.image_format <= 36) {
                                        const carve::ImageFormatInfo* fi = carve::image_format_info((uint32_t)info.image_format);
                                        if (fi) fmt_name = fi->name;
                                    }
                                    std::fprintf(idxf, "%llu\t%llu\t%u\t%u\t%s\t%d\t%s\n",
                                                 (unsigned long long)off,
                                                 (unsigned long long)info.total_len,
                                                 info.width, info.height,
                                                 fmt_name,
                                                 info.mipmaps,
                                                 info.partial ? "ya" : "tidak");
                                } catch (const Fail& e) {
                                    carve_ok = false;
                                    carve_err = e.what();
                                    break;
                                } catch (const std::bad_alloc&) {
                                    carve_ok = false;
                                    carve_err = "out of memory";
                                    break;
                                }
                                skip_until = off + info.total_len;
                                p = (skip_until <= win_base + win.size())
                                    ? (size_t)(skip_until - win_base) : win.size();
                            } else if (kind == 2) {  // [remap]
                                size_t want_blob = (size_t)std::min<uint64_t>(4103, im.level_size - off);
                                std::vector<uint8_t> bbuf;
                                carve::ImportInfo ii;
                                bool got = false;
                                try {
                                    bbuf.assign(want_blob, 0);
                                    im.read_section(im.level_off + off, bbuf.data(), bbuf.size());
                                    got = carve::parse_import_file(bbuf.data(), bbuf.size(), &ii) && ii.has_path;
                                } catch (const Fail& e) {
                                    carve_ok = false;
                                    carve_err = e.what();
                                    break;
                                } catch (const std::bad_alloc&) {
                                    carve_ok = false;
                                    carve_err = "out of memory";
                                    break;
                                }
                                if (!got) { p += 7; continue; }
                                // This .import start ends a pending GDSC.
                                if (!flush_gdsc(off)) { carve_ok = false; break; }
                                try {
                                    std::string name = "import/import-" + std::to_string(off) + ".txt";
                                    std::string terr;
                                    if (!carve::tar_write_entry(tar, name.c_str(), bbuf.data(), ii.file_len, &terr))
                                        throw Fail(terr);
                                    ++tar_entries;
                                    ++n_imp;
                                    std::string md5 = carve::md5_hex(bbuf.data(), ii.file_len);
                                    std::fprintf(mapf, "%llu\t%s\t%s\t%s%s\n",
                                                 (unsigned long long)off,
                                                 md5.c_str(),
                                                 carve::escape_path(ii.path).c_str(),
                                                 ii.path_clean.c_str(),
                                                 ii.has_binary ? "\tBINER" : "");
                                } catch (const Fail& e) {
                                    carve_ok = false;
                                    carve_err = e.what();
                                    break;
                                } catch (const std::bad_alloc&) {
                                    carve_ok = false;
                                    carve_err = "out of memory";
                                    break;
                                }
                                skip_until = off + ii.file_len;
                                p = (skip_until <= win_base + win.size())
                                    ? (size_t)(skip_until - win_base) : win.size();
                            } else if (kind == 3) {  // SRSRC
                                carve::RsrcNxInfo info;
                                const char* reason = nullptr;
                                if (carve::rsrc_nx_parse_at(off, reader, im.level_size, &info, &reason) != 0) {
                                    ++n_rsrc_bad;
                                    diag_add( std::string("    SRSRC tidak valid [") + std::to_string(off) + "]: " + reason + "\n");
                                    p++;
                                    continue;
                                }
                                // This SRSRC start ends a pending GDSC and
                                // the previous pending RSRC.
                                if (!flush_gdsc(off)) { carve_ok = false; break; }
                                if (!flush_rsrc(off)) { carve_ok = false; break; }
                                p_rsrc_off = off;
                                p_rsrc_type = info.type_name;
                                has_p_rsrc = true;
                                p++;
                            } else if (kind == 4) {  // GDSC
                                carve::GdscNxInfo info;
                                const char* reason = nullptr;
                                if (carve::gdsc_nx_parse_at(off, reader, im.level_size, &info, &reason) != 0) {
                                    ++n_gdsc_bad;
                                    diag_add( std::string("    GDSC tidak valid [") + std::to_string(off) + "]: " + reason + "\n");
                                    p++;
                                    continue;
                                }
                                // This GDSC start ends the previous pending GDSC.
                                if (!flush_gdsc(off)) { carve_ok = false; break; }
                                p_gdsc_off = off;
                                p_gdsc_ver = info.version;
                                p_gdsc_ident = info.first_identifier;
                                p_gdsc_has_ident = info.has_identifier;
                                has_p_gdsc = true;
                                p++;
                            } else {  // ECFG / GSTL: ends a pending GDSC, not carved.
                                if (!flush_gdsc(off)) { carve_ok = false; break; }
                                p += mlen;
                            }
                        }
                        size_t keep = std::min<size_t>(keep_max, want);
                        tail.assign(cbuf.end() - keep, cbuf.end());
                    }
                    // Flush the last pending RSRC/GDSC (extent = end of level).
                    if (carve_ok) {
                        if (!flush_rsrc(im.level_size)) carve_ok = false;
                        if (!flush_gdsc(im.level_size)) carve_ok = false;
                    }
                    // --- project.binary (fixed location from v18) ---
                    if (carve_ok) {
                        try {
                            const uint64_t pb_off = 2131258786ULL;
                            const size_t pb_len = 4284;
                            if (pb_off + pb_len > im.level_size)
                                throw Fail("project.binary outside the data level");
                            std::vector<uint8_t> pb(pb_len);
                            im.read_section(im.level_off + pb_off, pb.data(), pb.size());
                            if (std::memcmp(pb.data(), "ECFG", 4) != 0)
                                throw Fail("project.binary bukan ECFG");
                            FILE* pf = std::fopen(pb_path.c_str(), "wb");
                            if (!pf) throw Fail(std::string("cannot open ") + pb_path);
                            bool ok = std::fwrite(pb.data(), 1, pb.size(), pf) == pb.size();
                            if (std::fflush(pf) != 0) ok = false;
                            if (std::fclose(pf) != 0) ok = false;
                            if (!ok) throw Fail(std::string("write failed ") + pb_path);
                            pb_ok = true;
                        } catch (const Fail& e) {
                            diag_add( std::string("    carve v23 project.binary GAGAL: ") + e.what() + "\n");
                        } catch (const std::bad_alloc&) {
                            diag_add( "    carve v23 project.binary GAGAL: out of memory\n");
                        }
                    }
                    // finish the tar (two zero blocks) and close everything
                    {
                        std::string terr;
                        if (carve_ok && !carve::tar_finish(tar, &terr)) {
                            carve_ok = false;
                            carve_err = terr;
                        }
                        if (std::fclose(tar) != 0 && carve_ok) { carve_ok = false; carve_err = "gagal tutup tar"; }
                        if (std::fflush(idxf) != 0 && carve_ok) { carve_ok = false; carve_err = "gagal tulis ctex-index"; }
                        if (std::fclose(idxf) != 0 && carve_ok) { carve_ok = false; carve_err = "gagal tutup ctex-index"; }
                        if (std::fflush(mapf) != 0 && carve_ok) { carve_ok = false; carve_err = "gagal tulis import-map"; }
                        if (std::fclose(mapf) != 0 && carve_ok) { carve_ok = false; carve_err = "gagal tutup import-map"; }
                        if (std::fflush(ridxf) != 0 && carve_ok) { carve_ok = false; carve_err = "gagal tulis rsrc-index"; }
                        if (std::fclose(ridxf) != 0 && carve_ok) { carve_ok = false; carve_err = "gagal tutup rsrc-index"; }
                        if (std::fflush(gidxf) != 0 && carve_ok) { carve_ok = false; carve_err = "gagal tulis gdsc-index"; }
                        if (std::fclose(gidxf) != 0 && carve_ok) { carve_ok = false; carve_err = "gagal tutup gdsc-index"; }
                    }
                    diag_add( "    scan v23: " + std::to_string(chunks_ok) + " chunk dipindai");
                    if (chunks_fail) diag_add( ", " + std::to_string(chunks_fail) + " chunk gagal");
                    diag_add( "\n");
                    diag_add( "    carve v23: GST2 " + std::to_string(n_gst2_ok) + " valid, "
                        + std::to_string(n_gst2_bad) + " tidak valid, "
                        + std::to_string(n_gst2_partial) + " parsial, RSRC "
                        + std::to_string(n_rsrc_ok) + " valid, "
                        + std::to_string(n_rsrc_bad) + " tidak valid, GDSC "
                        + std::to_string(n_gdsc_ok) + " valid, "
                        + std::to_string(n_gdsc_bad) + " tidak valid, .import "
                        + std::to_string(n_imp) + " file, project.binary "
                        + (pb_ok ? "ya" : "tidak") + ", " + std::to_string(tar_entries)
                        + " file ditulis ke " + tar_path + "\n");
                    if (!carve_ok)
                        diag_add( "    carve v23 GAGAL: " + carve_err + " (hasil sebagian mungkin sudah tertulis)\n");
                }
            }
            // (v24) carve with the v23 bug fixed (see
            // until-then-survey/v23-bug-investigation.md §8):
            //   * GST2 no longer jumps past total_len (the mipmap
            //     chain-walk could swallow the next file's blob and
            //     skip_until then jumped over .import/GDSC regions);
            //     the scan advances 4 bytes past the magic instead.
            //   * the mipmap chain-walk only tries the next level
            //     (carve_util.h) and the next-blob window is 32 B.
            //   * .import skips only to the end of the path= line.
            //   * RSRC/GDSC tar entries are trimmed to content_end.
            //   * [remap] magics seen are counted even when the parse
            //     fails, and oversized GST2 total_len values are logged.
            // Same one-pass scan over the whole data level as v23,
            // same outputs (carve-v24.tar + the four indexes).
            // (v25: this block is skipped -- kDiagGen guard -- its
            // results are already known.)
            if (!masked_ok && kDiagGen < 25 && !g_carve_out_dir.empty()) {
                const std::string tar_path = g_carve_out_dir + "/carve-v24.tar";
                const std::string idx_path = g_carve_out_dir + "/ctex-index.txt";
                const std::string map_path = g_carve_out_dir + "/import-map.txt";
                const std::string ridx_path = g_carve_out_dir + "/rsrc-index.txt";
                const std::string gidx_path = g_carve_out_dir + "/gdsc-index.txt";
                const std::string pb_path = g_carve_out_dir + "/project.binary";
                uint64_t n_gst2_ok = 0, n_gst2_bad = 0, n_gst2_partial = 0;
                uint64_t n_gst2_big = 0, n_remap_seen = 0;  // v24 diagnostics (§8.4)
                uint64_t n_rsrc_ok = 0, n_rsrc_bad = 0;
                uint64_t n_gdsc_ok = 0, n_gdsc_bad = 0;
                uint64_t n_imp = 0;
                uint64_t chunks_ok = 0, chunks_fail = 0;
                uint64_t tar_entries = 0;
                bool pb_ok = false;
                bool carve_ok = true;
                std::string carve_err;
                FILE* tar = std::fopen(tar_path.c_str(), "wb");
                FILE* idxf = std::fopen(idx_path.c_str(), "w");
                FILE* mapf = std::fopen(map_path.c_str(), "w");
                FILE* ridxf = std::fopen(ridx_path.c_str(), "w");
                FILE* gidxf = std::fopen(gidx_path.c_str(), "w");
                if (!tar || !idxf || !mapf || !ridxf || !gidxf) {
                    carve_ok = false;
                    carve_err = "cannot open carve output files";
                    if (tar) std::fclose(tar);
                    if (idxf) std::fclose(idxf);
                    if (mapf) std::fclose(mapf);
                    if (ridxf) std::fclose(ridxf);
                    if (gidxf) std::fclose(gidxf);
                } else {
                    std::fputs("# ctex-index.txt -- v24 carve of Until Then RomFS data level\n"
                               "# offset\tlength\twidth\theight\timage_format\tmipmaps\tparsial\n", idxf);
                    std::fputs("# import-map.txt -- v24 carve of Until Then RomFS data level\n"
                               "# offset\tmd5(blob)\tpath (\\xNN-escaped)\tpath_clean\t[BINER]\n", mapf);
                    std::fputs("# rsrc-index.txt -- v24 carve of Until Then RomFS data level\n"
                               "# offset\tlength\ttype\thas_footer\n", ridxf);
                    std::fputs("# gdsc-index.txt -- v24 carve of Until Then RomFS data level\n"
                               "# offset\tlength\tversion\tfirst_identifier\n", gidxf);
                    // Reader for the parsers: level offsets -> read_section.
                    auto reader = [&](uint64_t off, uint8_t* buf, size_t n) -> bool {
                        if (off + n > im.level_size) return false;
                        try {
                            im.read_section(im.level_off + off, buf, n);
                        } catch (const Fail&) {
                            return false;
                        } catch (const std::bad_alloc&) {
                            return false;
                        }
                        return true;
                    };
                    // Max RSRC/GDSC extent written to the tar without a
                    // content-end cut (see the block comment above).
                    const uint64_t kRsrcGdscCap = 1u << 20;
                    // Pending RSRC/GDSC (header validated, extent unknown).
                    bool has_p_rsrc = false;
                    uint64_t p_rsrc_off = 0;
                    std::string p_rsrc_type;
                    bool has_p_gdsc = false;
                    uint64_t p_gdsc_off = 0;
                    uint32_t p_gdsc_ver = 0;
                    std::string p_gdsc_ident;
                    bool p_gdsc_has_ident = false;
                    // Level offset before which no candidate is processed
                    // (inside a carved GST2/.import file, incl. across
                    // chunk boundaries).
                    uint64_t skip_until = 0;

                    // Last-nonzero-byte + 1 inside [data, data+len).
                    auto content_end_of = [](const uint8_t* data, size_t len) -> size_t {
                        size_t e = len;
                        while (e > 0 && data[e - 1] == 0) e--;
                        return e;
                    };
                    // Last standalone "RSRC" (not preceded by 'S') inside
                    // [data, data+len); SIZE_MAX when absent.
                    auto last_rsrc_footer = [](const uint8_t* data, size_t len) -> size_t {
                        size_t found = SIZE_MAX;
                        for (size_t i = 0; i + 4 <= len; i++) {
                            if (std::memcmp(data + i, "RSRC", 4) == 0 &&
                                (i == 0 || data[i - 1] != 'S'))
                                found = i;
                        }
                        return found;
                    };

                    // Write a pending RSRC whose extent ends at next_off
                    // (the next valid SRSRC, or the end of the level).
                    // Returns false on a fatal error (carve_err set).
                    auto flush_rsrc = [&](uint64_t next_off) -> bool {
                        if (!has_p_rsrc) return true;
                        uint64_t off = p_rsrc_off;
                        std::string type = p_rsrc_type;
                        has_p_rsrc = false;
                        uint64_t extent = (next_off > off) ? (next_off - off) : 0;
                        if (extent == 0) return true;
                        uint64_t read_len = std::min<uint64_t>(extent, kRsrcGdscCap);
                        std::vector<uint8_t> fbuf;
                        try {
                            fbuf.assign((size_t)read_len, 0);
                            im.read_section(im.level_off + off, fbuf.data(), fbuf.size());
                        } catch (const Fail& e) {
                            carve_err = e.what();
                            return false;
                        } catch (const std::bad_alloc&) {
                            carve_err = "out of memory";
                            return false;
                        }
                        size_t cend = content_end_of(fbuf.data(), fbuf.size());
                        uint64_t write_len = extent;
                        if (extent > kRsrcGdscCap) {
                            if (cend < kRsrcGdscCap) {
                                write_len = cend;
                            } else {
                                write_len = kRsrcGdscCap;
                                diag_add( "    RSRC dipotong 1 MiB [" + std::to_string(off) +
                                    "]: extent " + std::to_string(extent) + "\n");
                            }
                        } else if (cend > 0) {
                            // v24: pangkas entri ke content_end (byte
                            // non-nol terakhir + 1) agar tidak memuat
                            // gap/data file lain di antara dua file
                            // sejenis (untuk rebuild RomFS).
                            write_len = cend;
                        }
                        if (write_len == 0) return true;
                        bool has_footer = (last_rsrc_footer(fbuf.data(), (size_t)write_len) != SIZE_MAX);
                        try {
                            std::string name = "rsrc/rsrc-" + std::to_string(off) + ".bin";
                            std::string terr;
                            if (!carve::tar_write_entry(tar, name.c_str(), fbuf.data(), write_len, &terr))
                                throw Fail(terr);
                            ++tar_entries;
                            ++n_rsrc_ok;
                            std::fprintf(ridxf, "%llu\t%llu\t%s\t%s\n",
                                         (unsigned long long)off,
                                         (unsigned long long)write_len,
                                         type.c_str(),
                                         has_footer ? "ya" : "tidak");
                        } catch (const Fail& e) {
                            carve_err = e.what();
                            return false;
                        } catch (const std::bad_alloc&) {
                            carve_err = "out of memory";
                            return false;
                        }
                        return true;
                    };

                    // Write a pending GDSC whose extent ends at next_off
                    // (the next file of any known kind, or the end of the level).
                    auto flush_gdsc = [&](uint64_t next_off) -> bool {
                        if (!has_p_gdsc) return true;
                        uint64_t off = p_gdsc_off;
                        uint32_t ver = p_gdsc_ver;
                        std::string ident = p_gdsc_ident;
                        bool has_ident = p_gdsc_has_ident;
                        has_p_gdsc = false;
                        uint64_t extent = (next_off > off) ? (next_off - off) : 0;
                        if (extent == 0) return true;
                        uint64_t read_len = std::min<uint64_t>(extent, kRsrcGdscCap);
                        std::vector<uint8_t> fbuf;
                        try {
                            fbuf.assign((size_t)read_len, 0);
                            im.read_section(im.level_off + off, fbuf.data(), fbuf.size());
                        } catch (const Fail& e) {
                            carve_err = e.what();
                            return false;
                        } catch (const std::bad_alloc&) {
                            carve_err = "out of memory";
                            return false;
                        }
                        size_t cend = content_end_of(fbuf.data(), fbuf.size());
                        uint64_t write_len = extent;
                        if (extent > kRsrcGdscCap) {
                            if (cend < kRsrcGdscCap) {
                                write_len = cend;
                            } else {
                                write_len = kRsrcGdscCap;
                                diag_add( "    GDSC dipotong 1 MiB [" + std::to_string(off) +
                                    "]: extent " + std::to_string(extent) + "\n");
                            }
                        } else if (cend > 0) {
                            // v24: pangkas entri ke content_end (byte
                            // non-nol terakhir + 1) agar tidak memuat
                            // gap/data file lain di antara dua file
                            // sejenis (untuk rebuild RomFS).
                            write_len = cend;
                        }
                        if (write_len == 0) return true;
                        try {
                            std::string name = "gdsc/gdsc-" + std::to_string(off) + ".bin";
                            std::string terr;
                            if (!carve::tar_write_entry(tar, name.c_str(), fbuf.data(), write_len, &terr))
                                throw Fail(terr);
                            ++tar_entries;
                            ++n_gdsc_ok;
                            std::fprintf(gidxf, "%llu\t%llu\t%u\t%s\n",
                                         (unsigned long long)off,
                                         (unsigned long long)write_len,
                                         ver,
                                         has_ident ? ident.c_str() : "-");
                        } catch (const Fail& e) {
                            carve_err = e.what();
                            return false;
                        } catch (const std::bad_alloc&) {
                            carve_err = "out of memory";
                            return false;
                        }
                        return true;
                    };

                    const uint64_t scan_len = im.level_size;
                    const size_t scan_chunk = 1u << 20;
                    const size_t keep_max = 16;
                    std::vector<uint8_t> tail;
                    for (uint64_t scan_base = 0; scan_base < scan_len && carve_ok; scan_base += scan_chunk) {
                        size_t want = (size_t)std::min<uint64_t>(scan_chunk, scan_len - scan_base);
                        std::vector<uint8_t> cbuf;
                        try {
                            cbuf.assign(want, 0);
                            im.read_section(im.level_off + scan_base, cbuf.data(), want);
                        } catch (const Fail& e) {
                            diag_add( std::string("    scan v24 GAGAL (chunk ")
                                + std::to_string(scan_base) + "): " + e.what() + "\n");
                            ++chunks_fail;
                            tail.clear();
                            continue;
                        } catch (const std::bad_alloc&) {
                            diag_add( std::string("    scan v24 GAGAL (chunk ")
                                + std::to_string(scan_base) + "): out of memory\n");
                            ++chunks_fail;
                            tail.clear();
                            continue;
                        }
                        ++chunks_ok;
                        std::vector<uint8_t> win;
                        win.reserve(tail.size() + want);
                        win.insert(win.end(), tail.begin(), tail.end());
                        win.insert(win.end(), cbuf.begin(), cbuf.end());
                        const uint64_t win_base = scan_base - tail.size();
                        const size_t tail_size = tail.size();
                        // Start past any carved file that extends into this window.
                        size_t p = 0;
                        if (skip_until > win_base) {
                            uint64_t skip_rel = skip_until - win_base;
                            p = (skip_rel >= win.size()) ? win.size() : (size_t)skip_rel;
                        }
                        while (p + 4 <= win.size() && carve_ok) {
                            // --- which magic (if any) starts at p? ---
                            int kind = 0;  // 1=GST2 2=[remap] 3=SRSRC 4=GDSC 5=ECFG 6=GSTL
                            size_t mlen = 0;
                            uint8_t c0 = win[p];
                            if (c0 == 'G' && p + 4 <= win.size()) {
                                if (std::memcmp(&win[p], "GST2", 4) == 0) { kind = 1; mlen = 4; }
                                else if (std::memcmp(&win[p], "GDSC", 4) == 0) { kind = 4; mlen = 4; }
                                else if (std::memcmp(&win[p], "GSTL", 4) == 0) { kind = 6; mlen = 4; }
                            } else if (c0 == '[' && p + 7 <= win.size() &&
                                       std::memcmp(&win[p], "[remap]", 7) == 0) {
                                kind = 2; mlen = 7;
                            } else if (c0 == 'S' && p + 5 <= win.size() &&
                                       std::memcmp(&win[p], "SRSRC", 5) == 0) {
                                kind = 3; mlen = 5;
                            } else if (c0 == 'E' && p + 4 <= win.size() &&
                                       std::memcmp(&win[p], "ECFG", 4) == 0) {
                                kind = 5; mlen = 4;
                            }
                            if (kind == 0) { p++; continue; }
                            uint64_t off = win_base + p;
                            // A magic fully inside the tail was already
                            // processed in the previous chunk.
                            if (p + mlen <= tail_size) { p++; continue; }
                            if (kind == 1) {  // GST2
                                carve::Gst2NxInfo info;
                                const char* reason = nullptr;
                                if (carve::gst2_nx_parse_at(off, reader, im.level_size, &info, &reason) != 0) {
                                    ++n_gst2_bad;
                                    diag_add( std::string("    GST2 tidak valid [") + std::to_string(off) + "]: " + reason + "\n");
                                    p++;
                                    continue;
                                }
                                if (off + info.total_len > im.level_size) {
                                    ++n_gst2_bad;
                                    diag_add( std::string("    GST2 tidak valid [") + std::to_string(off) + "]: melewati akhir level\n");
                                    p++;
                                    continue;
                                }
                                // This GST2 start ends a pending GDSC.
                                if (!flush_gdsc(off)) { carve_ok = false; break; }
                                try {
                                    std::vector<uint8_t> fbuf((size_t)info.total_len);
                                    im.read_section(im.level_off + off, fbuf.data(), fbuf.size());
                                    std::string name = "ctex/ctex-" + std::to_string(off) + ".bin";
                                    std::string terr;
                                    if (!carve::tar_write_entry(tar, name.c_str(), fbuf.data(), fbuf.size(), &terr))
                                        throw Fail(terr);
                                    ++tar_entries;
                                    ++n_gst2_ok;
                                    if (info.partial) ++n_gst2_partial;
                                    const char* fmt_name = "UNKNOWN";
                                    if (info.image_format >= 0 && info.image_format <= 36) {
                                        const carve::ImageFormatInfo* fi = carve::image_format_info((uint32_t)info.image_format);
                                        if (fi) fmt_name = fi->name;
                                    }
                                    std::fprintf(idxf, "%llu\t%llu\t%u\t%u\t%s\t%d\t%s\n",
                                                 (unsigned long long)off,
                                                 (unsigned long long)info.total_len,
                                                 info.width, info.height,
                                                 fmt_name,
                                                 info.mipmaps,
                                                 info.partial ? "ya" : "tidak");
                                } catch (const Fail& e) {
                                    carve_ok = false;
                                    carve_err = e.what();
                                    break;
                                } catch (const std::bad_alloc&) {
                                    carve_ok = false;
                                    carve_err = "out of memory";
                                    break;
                                }
                                // v24: JANGAN meloncat sejauh total_len (laporan
                                // bug §8.1). total_len berasal dari chain-walk
                                // mipmap yang bisa menelan blob file berikut
                                // (tanpa cek kepemilikan), sehingga skip_until
                                // meloncat melewati .import/GDSC. v20 (tanpa
                                // lompat GST2) menemukan semua .import;
                                // byte-per-byte sudah terbukti benar.
                                // total_len tetap dicatat dan dilog bila
                                // > 1 MiB, tapi tidak dipakai untuk meloncat.
                                if (info.total_len > (1u << 20)) {
                                    ++n_gst2_big;
                                    diag_add( std::string("    GST2 besar [") + std::to_string(off) + "]: total_len " + std::to_string(info.total_len) + "\n");
                                }
                                p += 4;  // lewati magic "GST2" saja; jangan sentuh skip_until
                            } else if (kind == 2) {  // [remap]
                                ++n_remap_seen;  // v24: hitung [remap] yang DILIHAT, terlepas dari hasil parse
                                size_t want_blob = (size_t)std::min<uint64_t>(4103, im.level_size - off);
                                std::vector<uint8_t> bbuf;
                                carve::ImportInfo ii;
                                bool got = false;
                                try {
                                    bbuf.assign(want_blob, 0);
                                    im.read_section(im.level_off + off, bbuf.data(), bbuf.size());
                                    got = carve::parse_import_file(bbuf.data(), bbuf.size(), &ii) && ii.has_path;
                                } catch (const Fail& e) {
                                    carve_ok = false;
                                    carve_err = e.what();
                                    break;
                                } catch (const std::bad_alloc&) {
                                    carve_ok = false;
                                    carve_err = "out of memory";
                                    break;
                                }
                                if (!got) { p += 7; continue; }
                                // This .import start ends a pending GDSC.
                                if (!flush_gdsc(off)) { carve_ok = false; break; }
                                try {
                                    std::string name = "import/import-" + std::to_string(off) + ".txt";
                                    std::string terr;
                                    if (!carve::tar_write_entry(tar, name.c_str(), bbuf.data(), ii.file_len, &terr))
                                        throw Fail(terr);
                                    ++tar_entries;
                                    ++n_imp;
                                    std::string md5 = carve::md5_hex(bbuf.data(), ii.file_len);
                                    std::fprintf(mapf, "%llu\t%s\t%s\t%s%s\n",
                                                 (unsigned long long)off,
                                                 md5.c_str(),
                                                 carve::escape_path(ii.path).c_str(),
                                                 ii.path_clean.c_str(),
                                                 ii.has_binary ? "\tBINER" : "");
                                } catch (const Fail& e) {
                                    carve_ok = false;
                                    carve_err = e.what();
                                    break;
                                } catch (const std::bad_alloc&) {
                                    carve_ok = false;
                                    carve_err = "out of memory";
                                    break;
                                }
                                // v24: batasi lompatan ke ujung baris path=
                                // (ImportInfo::path_line_end). file_len hasil
                                // parse baris-baris berikutnya bisa korup
                                // (kasus @51068: file_len=351 menelan [remap]
                                // @51244); bagian biner yang berisiko ada di
                                // nilai path itu sendiri, yang sudah dilewati.
                                // Sisa baris .import (uid=...) dipindai
                                // byte-per-byte -- ASCII, tanpa magic.
                                skip_until = off + ii.path_line_end;
                                p = (skip_until <= win_base + win.size())
                                    ? (size_t)(skip_until - win_base) : win.size();
                            } else if (kind == 3) {  // SRSRC
                                carve::RsrcNxInfo info;
                                const char* reason = nullptr;
                                if (carve::rsrc_nx_parse_at(off, reader, im.level_size, &info, &reason) != 0) {
                                    ++n_rsrc_bad;
                                    diag_add( std::string("    SRSRC tidak valid [") + std::to_string(off) + "]: " + reason + "\n");
                                    p++;
                                    continue;
                                }
                                // This SRSRC start ends a pending GDSC and
                                // the previous pending RSRC.
                                if (!flush_gdsc(off)) { carve_ok = false; break; }
                                if (!flush_rsrc(off)) { carve_ok = false; break; }
                                p_rsrc_off = off;
                                p_rsrc_type = info.type_name;
                                has_p_rsrc = true;
                                p++;
                            } else if (kind == 4) {  // GDSC
                                carve::GdscNxInfo info;
                                const char* reason = nullptr;
                                if (carve::gdsc_nx_parse_at(off, reader, im.level_size, &info, &reason) != 0) {
                                    ++n_gdsc_bad;
                                    diag_add( std::string("    GDSC tidak valid [") + std::to_string(off) + "]: " + reason + "\n");
                                    p++;
                                    continue;
                                }
                                // This GDSC start ends the previous pending GDSC.
                                if (!flush_gdsc(off)) { carve_ok = false; break; }
                                p_gdsc_off = off;
                                p_gdsc_ver = info.version;
                                p_gdsc_ident = info.first_identifier;
                                p_gdsc_has_ident = info.has_identifier;
                                has_p_gdsc = true;
                                p++;
                            } else {  // ECFG / GSTL: ends a pending GDSC, not carved.
                                if (!flush_gdsc(off)) { carve_ok = false; break; }
                                p += mlen;
                            }
                        }
                        size_t keep = std::min<size_t>(keep_max, want);
                        tail.assign(cbuf.end() - keep, cbuf.end());
                    }
                    // Flush the last pending RSRC/GDSC (extent = end of level).
                    if (carve_ok) {
                        if (!flush_rsrc(im.level_size)) carve_ok = false;
                        if (!flush_gdsc(im.level_size)) carve_ok = false;
                    }
                    // --- project.binary (fixed location from v18) ---
                    if (carve_ok) {
                        try {
                            const uint64_t pb_off = 2131258786ULL;
                            const size_t pb_len = 4284;
                            if (pb_off + pb_len > im.level_size)
                                throw Fail("project.binary outside the data level");
                            std::vector<uint8_t> pb(pb_len);
                            im.read_section(im.level_off + pb_off, pb.data(), pb.size());
                            if (std::memcmp(pb.data(), "ECFG", 4) != 0)
                                throw Fail("project.binary bukan ECFG");
                            FILE* pf = std::fopen(pb_path.c_str(), "wb");
                            if (!pf) throw Fail(std::string("cannot open ") + pb_path);
                            bool ok = std::fwrite(pb.data(), 1, pb.size(), pf) == pb.size();
                            if (std::fflush(pf) != 0) ok = false;
                            if (std::fclose(pf) != 0) ok = false;
                            if (!ok) throw Fail(std::string("write failed ") + pb_path);
                            pb_ok = true;
                        } catch (const Fail& e) {
                            diag_add( std::string("    carve v24 project.binary GAGAL: ") + e.what() + "\n");
                        } catch (const std::bad_alloc&) {
                            diag_add( "    carve v24 project.binary GAGAL: out of memory\n");
                        }
                    }
                    // finish the tar (two zero blocks) and close everything
                    {
                        std::string terr;
                        if (carve_ok && !carve::tar_finish(tar, &terr)) {
                            carve_ok = false;
                            carve_err = terr;
                        }
                        if (std::fclose(tar) != 0 && carve_ok) { carve_ok = false; carve_err = "gagal tutup tar"; }
                        if (std::fflush(idxf) != 0 && carve_ok) { carve_ok = false; carve_err = "gagal tulis ctex-index"; }
                        if (std::fclose(idxf) != 0 && carve_ok) { carve_ok = false; carve_err = "gagal tutup ctex-index"; }
                        if (std::fflush(mapf) != 0 && carve_ok) { carve_ok = false; carve_err = "gagal tulis import-map"; }
                        if (std::fclose(mapf) != 0 && carve_ok) { carve_ok = false; carve_err = "gagal tutup import-map"; }
                        if (std::fflush(ridxf) != 0 && carve_ok) { carve_ok = false; carve_err = "gagal tulis rsrc-index"; }
                        if (std::fclose(ridxf) != 0 && carve_ok) { carve_ok = false; carve_err = "gagal tutup rsrc-index"; }
                        if (std::fflush(gidxf) != 0 && carve_ok) { carve_ok = false; carve_err = "gagal tulis gdsc-index"; }
                        if (std::fclose(gidxf) != 0 && carve_ok) { carve_ok = false; carve_err = "gagal tutup gdsc-index"; }
                    }
                    diag_add( "    scan v24: " + std::to_string(chunks_ok) + " chunk dipindai");
                    if (chunks_fail) diag_add( ", " + std::to_string(chunks_fail) + " chunk gagal");
                    diag_add( "\n");
                    diag_add( "    carve v24: GST2 " + std::to_string(n_gst2_ok) + " valid, "
                        + std::to_string(n_gst2_bad) + " tidak valid, "
                        + std::to_string(n_gst2_partial) + " parsial, GST2 besar "
                        + std::to_string(n_gst2_big) + ", RSRC "
                        + std::to_string(n_rsrc_ok) + " valid, "
                        + std::to_string(n_rsrc_bad) + " tidak valid, GDSC "
                        + std::to_string(n_gdsc_ok) + " valid, "
                        + std::to_string(n_gdsc_bad) + " tidak valid, .import "
                        + std::to_string(n_imp) + " file, [remap] "
                        + std::to_string(n_remap_seen) + " dilihat, project.binary "
                        + (pb_ok ? "ya" : "tidak") + ", " + std::to_string(tar_entries)
                        + " file ditulis ke " + tar_path + "\n");
                    if (!carve_ok)
                        diag_add( "    carve v24 GAGAL: " + carve_err + " (hasil sebagian mungkin sudah tertulis)\n");
                }
            }
            if (!masked_ok) {                if (romfs_optional) {
                    // v10: the caller only needs the ExeFS (the phone extractor).
                    // The RomFS header does not parse (Until Then: its offset
                    // fields carry a spurious 0xC6 high byte), but the ExeFS
                    // already validated, so return the image with an empty
                    // RomFS instead of failing. The game itself keeps RomFS
                    // mandatory (romfs_optional=false) — it cannot run without it.
                    diag_add( "    RomFS header tidak valid — dilewati (ExeFS tetap dipakai).\n");
                    im.sec = -1;
                    return g;
                }
                fail("%s: the RomFS header does not decrypt (wrong title key?)", b.name.c_str());
            }
            diag_add( "    masked DIPAKAI (RomFS dibaca dengan offset bertopeng).\n");
        }
        std::vector<uint8_t> dirs(dir_size), filet(file_size);
        im.read_section(im.level_off + dir_off, dirs.data(), dirs.size());
        im.read_section(im.level_off + file_off, filet.data(), filet.size());
        std::vector<RomfsFile> rf;
        std::vector<std::string> rd;
        walk_romfs(dirs, filet, 0, "", rf, rd, 0);
        auto parent_of = [](const std::string& p) {
            size_t s = p.rfind('/');
            return s == std::string::npos ? std::string() : p.substr(0, s);
        };
        auto name_of = [](const std::string& p) {
            size_t s = p.rfind('/');
            return s == std::string::npos ? p : p.substr(s + 1);
        };
        im.entries[""] = Entry{0, 0, true};
        for (const std::string& dpath : rd) {
            im.entries[dpath] = Entry{0, 0, true};
            im.kids[parent_of(dpath)].push_back(name_of(dpath));
        }
        for (const RomfsFile& f : rf) {
            if (im.data_off > im.level_size || f.off > im.level_size - im.data_off || f.size > im.level_size - im.data_off - f.off) fail("RomFS: %s lies outside the image", f.path.c_str());
            im.entries[f.path] = Entry{f.off, f.size, false};
            im.kids[parent_of(f.path)].push_back(name_of(f.path));
        }
        return g;
    } catch (const Fail& e) {
        error = e.what();
    } catch (const std::bad_alloc&) {
        error = "out of memory";
    }
    return nullptr;
}

// v3.09: the base game's control icon (icon.jpg from the Control NCA), for the Launcher header.
// Reuses this file's own machinery (PFS0 + NCA open + CTR section read) — no new crypto, no Java
// AES. The NSP is read in place through the same fds GameImage::open uses; nothing is extracted
// except the icon bytes. Never throws: any failure (no control NCA, no key, no icon.jpg, a file
// that is not a JPEG) returns empty and the Launcher simply shows no icon.
std::vector<uint8_t> control_icon(const std::vector<InputFile>& inputs) {
    try {
        diag_clear();  // v3.65 item 10: never carry stale diagnostics into a new call
        if (!crypto_self_test()) return {};
        Keys keys;
        bool have_prod = false;
        struct Cont {
            std::string name;
            Storage* st;
            bool xci;
        };
        std::vector<std::unique_ptr<Storage>> files;
        std::vector<Cont> conts;
        for (const InputFile& in : inputs) {
            std::string n = lower(in.name);
            if (n == "prod.keys" || n == "keys.txt" || n == "keys.dat") {
                FdStorage s(in.fd, in.name);
                keys.load_prod(read_small(s, 1 << 20));
                have_prod = true;
            } else if (n == "title.keys") {
                FdStorage s(in.fd, in.name);
                keys.load_title(read_small(s, 4 << 20));
            } else if (ends_with(n, ".nsp") || ends_with(n, ".xci")) {
                files.push_back(std::make_unique<FdStorage>(in.fd, in.name));
                conts.push_back({in.name, files.back().get(), ends_with(n, ".xci")});
            }
        }
        if (!have_prod || conts.empty()) return {};
        uint8_t hk[32];
        KeyZeroer hk_zero{hk, sizeof hk};  // v3.65 item 11: zeroed even if open_nca throws below
        if (!keys.header_key(hk)) return {};
        // Tickets: a control NCA with rights needs its title key, same as the program does.
        std::map<std::string, Ticket> tickets;
        struct Ent {
            Storage* st;
            std::string cont, name;
            uint64_t off, size;
        };
        std::vector<Ent> ents;
        for (const Cont& c : conts) {
            std::vector<ContEntry> fl = c.xci ? read_xci(c.st, c.name, nullptr) : read_pfs(c.st, 0, false, c.name);
            for (const ContEntry& f : fl) {
                ents.push_back({c.st, c.name, f.name, f.off, f.size});
                if (!ends_with(lower(f.name), ".tik") || f.size < 0x2C0) continue;
                uint8_t t[0x2C0];
                c.st->read(f.off, t, sizeof t);
                if (rd32(t) != 0x10004) { secure_zero(t, sizeof t); continue; }
                Ticket tk;
                std::memcpy(tk.enc_key, t + 0x180, 16);
                tk.type = t[0x281];
                tickets[hex(t + 0x2A0, 16)] = tk;
                secure_zero(t, sizeof t);
            }
        }
        // The Control NCA (content_type 1): one of its sections is a PFS0 holding control.nacp
        // and icon.jpg. The program NCA (type 0) is skipped — the icon never lives there.
        std::unique_ptr<Nca> ctrl;
        for (const Ent& e : ents) {
            std::string n = lower(e.name);
            if (!ends_with(n, ".nca")) continue;
            auto nca = open_nca(e.st, e.off, e.size, e.name, keys, hk, tickets);
            if (nca && nca->content_type == 1 && nca->key_ok) { ctrl = std::move(nca); break; }
        }
        if (!ctrl) return {};
        for (int i = 0; i < 4; i++) {
            Section& s = ctrl->sec[i];
            // v3.65 item 12: only the PFS0 section (partition 1) can hold the
            // icon; partition 0 is RomFS and anything else is not an icon store.
            if (!s.present || s.partition() != 1) continue;
            // v3.65 item 12: one bad section must not abort the whole icon search.
            try {
                Storage* sec = plain_section(*ctrl, i);
                std::vector<ContEntry> files_in = read_pfs(sec, 0, false, "control");
                for (const ContEntry& f : files_in) {
                    if (lower(f.name) != "icon.jpg") continue;
                    if (f.size == 0 || f.size > (4u << 20)) continue;  // a 256x256 icon is tens of KB
                    std::vector<uint8_t> icon(size_t(f.size));
                    sec->read(f.off, icon.data(), icon.size());
                    // A JPEG starts with FF D8 FF; refuse anything else (a wrong file is not an icon).
                    if (icon.size() < 3 || icon[0] != 0xFF || icon[1] != 0xD8 || icon[2] != 0xFF) continue;
                    return icon;
                }
            } catch (const Fail&) {
                continue;
            }
        }
        return {};
    } catch (const Fail&) {
        return {};
    } catch (const std::exception&) {
        return {};
    }
}

std::unique_ptr<GameImage> GameImage::open_update(const std::vector<InputFile>& inputs, std::string& error, const GameImage* base_image) {
    std::unique_ptr<GameImage> g(new GameImage());
    Impl& im = *g->impl_;
    try {
        diag_clear();  // v3.65 item 10: never carry stale diagnostics into a new open
        if (!crypto_self_test()) fail("internal error: crypto self-test failed");
        Keys keys;
        bool have_prod = false;
        struct Cont {
            std::string name;
            Storage* st;
            bool xci;
        };
        std::vector<Cont> conts;
        for (const InputFile& in : inputs) {
            std::string n = lower(in.name);
            if (n == "prod.keys" || n == "keys.txt" || n == "keys.dat") {
                FdStorage s(in.fd, in.name);
                keys.load_prod(read_small(s, 1 << 20));
                have_prod = true;
            } else if (n == "title.keys") {
                FdStorage s(in.fd, in.name);
                keys.load_title(read_small(s, 4 << 20));
            } else if (ends_with(n, ".nsp") || ends_with(n, ".xci")) {
                im.files.push_back(std::make_unique<FdStorage>(in.fd, in.name));
                conts.push_back({in.name, im.files.back().get(), ends_with(n, ".xci")});
            }
        }
        if (!have_prod) fail("prod.keys is missing");
        if (conts.empty()) fail("no .nsp or .xci file");
        uint8_t hk[32];
        KeyZeroer hk_zero{hk, sizeof hk};  // v3.65 item 11: zeroed even if open_nca throws below
        if (!keys.header_key(hk)) fail("prod.keys has no header_key");

        struct Ent {
            Storage* st;
            std::string cont, name;
            uint64_t off, size;
        };
        std::vector<Ent> ents;
        std::map<std::string, Ticket> tickets;
        for (const Cont& c : conts) {
            std::vector<ContEntry> fl = c.xci ? read_xci(c.st, c.name, nullptr) : read_pfs(c.st, 0, false, c.name);
            for (const ContEntry& f : fl) {
                ents.push_back({c.st, c.name, f.name, f.off, f.size});
                if (!ends_with(lower(f.name), ".tik") || f.size < 0x2C0) continue;
                uint8_t t[0x2C0];
                c.st->read(f.off, t, sizeof t);
                if (rd32(t) != 0x10004) { secure_zero(t, sizeof t); continue; }
                Ticket tk;
                std::memcpy(tk.enc_key, t + 0x180, 16);
                tk.type = t[0x281];
                tickets[hex(t + 0x2A0, 16)] = tk;
                secure_zero(t, sizeof t);
            }
        }
        std::vector<std::unique_ptr<Nca>> programs;
        for (const Ent& e : ents) {
            std::string n = lower(e.name);
            if (ends_with(n, ".ncz")) fail("%s: compressed NCZ content is not supported; use an uncompressed NSP/XCI", e.name.c_str());
            if (!ends_with(n, ".nca")) continue;
            auto nca = open_nca(e.st, e.off, e.size, e.name, keys, hk, tickets);
            if (nca && nca->content_type == 0) programs.push_back(std::move(nca));
        }

        struct Cand {
            size_t prog;
            int sec;
            uint64_t size;
        };
        std::vector<Cand> cands;
        for (size_t p = 0; p < programs.size(); p++)
            for (int i = 0; i < 4; i++)
                if (programs[p]->sec[i].present && programs[p]->sec[i].partition() == 0)
                    cands.push_back({p, i, programs[p]->sec[i].size});
        if (cands.empty()) fail("no program with a RomFS section found in this NSP/XCI");
        // v3.65 item 8: never wire another game's update onto this base.
        // The update's title must match the base's, ignoring the low 12
        // bits (the patch title is the base title + 0x800). No silent
        // fallback to unfiltered candidates when nothing matches.
        if (base_image) {
            uint64_t want = base_image->title_id() & ~0xFFFull;
            std::vector<Cand> kept;
            for (const Cand& c : cands)
                if ((programs[c.prog]->title_id & ~0xFFFull) == want) kept.push_back(c);
            if (kept.empty())
                fail("update title %s does not match the base game title %s (wrong update NSP?)",
                     tid_str(programs[cands[0].prog]->title_id).c_str(), tid_str(base_image->title_id()).c_str());
            cands.swap(kept);
        }
        std::vector<bool> seen(programs.size(), false);
        for (const Cand& c : cands) seen[c.prog] = true;
        uint64_t n_progs = 0;
        for (bool s : seen) n_progs += s ? 1 : 0;
        // v3.65 item 8: among the survivors prefer a patch section; only
        // when there is no patch fall back to the largest RomFS (old behaviour).
        const Cand* best = nullptr;
        for (const Cand& c : cands)
            if (programs[c.prog]->sec[c.sec].is_patch() && (!best || c.size > best->size)) best = &c;
        if (!best) {
            best = &cands[0];
            for (const Cand& c : cands)
                if (c.size > best->size) best = &c;
        }
        im.base = std::move(programs[best->prog]);
        Nca& b = *im.base;
        if (!b.key_ok) fail("%s: %s", b.name.c_str(), b.key_problem.c_str());
        im.title = b.title_id;
        im.update = true;
        im.src_nca = b.name;
        im.n_romfs_programs = n_progs;
        im.sec = best->sec;

        Storage* romfs = nullptr;
        if (b.sec[im.sec].is_patch()) {
            // v2.54: the patch section's indirect table routes some
            // segments to the BASE section (proven by the v2.52 hole
            // map: one 379,408-byte base segment inside patch00m).
            // v2.53 wired base_image->impl_->romfs_sec, but that
            // field is NULL on the base path (base images use the
            // old file-based read in read_section) — so the wiring
            // silently never engaged. Build the base section
            // storage from the base image's NCA instead, the same
            // construction the base+patch helper uses. The result
            // is owned by the base Nca (process lifetime), so the
            // raw pointer stays valid for this image. Without a
            // usable base, keep FailingStorage (loud failure, old
            // behavior).
            Storage* patch_base = nullptr;
            if (base_image && base_image->impl_ && base_image->impl_->base &&
                base_image->impl_->sec >= 0) {
                Nca& bn = *base_image->impl_->base;
                int bsec = base_image->impl_->sec;
                // Nca::sec is a fixed Section[4] array (no .size()).
                if (bsec >= 0 && bsec < 4)
                    patch_base = bn.sec[bsec].is_sparse() ? sparse_section(bn, bsec)
                                                           : plain_section(bn, bsec);
            }
            if (patch_base) {
                im.base_wired = true;
                romfs = patched_section(b, im.sec, patch_base);
            } else {
                auto fb = std::make_unique<FailingStorage>();
                Storage* fb_ptr = fb.get();
                im.files.push_back(std::move(fb));  // lives as long as the image
                romfs = patched_section(b, im.sec, fb_ptr);
            }
        } else if (b.sec[im.sec].is_sparse()) {
            fail("%s holds only part of the game (an update-split title): not supported", b.name.c_str());
        } else {
            romfs = plain_section(b, im.sec);
        }
        im.romfs_sec = romfs;

        // RomFS: the IVFC data level, its header and tables (same checks as open()).
        // NOTE: bounds are checked against the section storage's size, which is the VIRTUAL size for a patch
        // section (not the physical NCA section size) — the fs header's level offsets are virtual coordinates.
        if (b.sec[im.sec].crypt() != 1 && b.sec[im.sec].crypt() != 3 && b.sec[im.sec].crypt() != 4)
            fail("%s: RomFS encryption type %d is not handled", b.name.c_str(), b.sec[im.sec].crypt());
        const uint8_t* iv = b.sec[im.sec].fs + 0x8;
        if (rd32(iv) != 0x43465649) fail("%s: RomFS section without an IVFC header", b.name.c_str());
        uint32_t levels = rd32(iv + 0xC);
        if (levels < 2 || levels > 7) fail("%s: IVFC with %u levels", b.name.c_str(), levels);
        const uint8_t* lv = iv + 0x10 + 0x18 * (levels - 2);
        im.level_off = rd64(lv), im.level_size = rd64(lv + 8);
        if (im.level_off > romfs->size || im.level_size > romfs->size - im.level_off) fail("%s: RomFS lies outside its section", b.name.c_str());
        uint8_t rh[0x50];
        im.read_section(im.level_off, rh, sizeof rh);
        uint64_t dir_off = rd64(rh + 0x18), dir_size = rd64(rh + 0x20), file_off = rd64(rh + 0x38), file_size = rd64(rh + 0x40);
        im.data_off = rd64(rh + 0x48);
        if (rd64(rh) != 0x50 || dir_size > (64u << 20) || file_size > (64u << 20) ||
            dir_off > im.level_size || dir_size > im.level_size - dir_off ||
            file_off > im.level_size || file_size > im.level_size - file_off)
            fail("%s: the RomFS header does not decrypt (wrong title key?)", b.name.c_str());
        std::vector<uint8_t> dirs(dir_size), filet(file_size);
        im.read_section(im.level_off + dir_off, dirs.data(), dirs.size());
        im.read_section(im.level_off + file_off, filet.data(), filet.size());
        std::vector<RomfsFile> rf;
        std::vector<std::string> rd;
        walk_romfs(dirs, filet, 0, "", rf, rd, 0);
        auto parent_of = [](const std::string& p) {
            size_t s = p.rfind('/');
            return s == std::string::npos ? std::string() : p.substr(0, s);
        };
        auto name_of = [](const std::string& p) {
            size_t s = p.rfind('/');
            return s == std::string::npos ? p : p.substr(s + 1);
        };
        im.entries[""] = Entry{0, 0, true};
        for (const std::string& dpath : rd) {
            im.entries[dpath] = Entry{0, 0, true};
            im.kids[parent_of(dpath)].push_back(name_of(dpath));
        }
        for (const RomfsFile& f : rf) {
            if (im.data_off > im.level_size || f.off > im.level_size - im.data_off || f.size > im.level_size - im.data_off - f.off) fail("RomFS: %s lies outside the image", f.path.c_str());
            im.entries[f.path] = Entry{f.off, f.size, false};
            im.kids[parent_of(f.path)].push_back(name_of(f.path));
        }
        return g;
    } catch (const Fail& e) {
        error = e.what();
    } catch (const std::bad_alloc&) {
        error = "out of memory";
    }
    return nullptr;
}

bool nso_to_flat_image(const std::vector<uint8_t>& nso, std::vector<uint8_t>& out, std::string& error) {
    try {
        out = nso_to_flat(nso, "NSO");
        return true;
    } catch (const Fail& e) {
        error = e.what();
    } catch (const std::bad_alloc&) {
        error = "out of memory";
    }
    return false;
}

}  // namespace nxi
