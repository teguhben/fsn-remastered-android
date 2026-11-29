// HIPC message parsing / building, sessions, domains and the service manager (sm:).
#include "ipc.h"

#include <algorithm>
#include <cstdint>
#include <mutex>
#include <unordered_map>

namespace nx {

namespace {

struct DomainState {
    std::map<uint32_t, std::shared_ptr<Service>> objects;
    uint32_t next_object = 1;
};

struct KSession : KObject {
    std::shared_ptr<Service> svc;
    bool domain = false;
    std::shared_ptr<DomainState> dom = std::make_shared<DomainState>();  // shared by clones of a domain session
};

std::unordered_map<std::string, ServiceFactory>& factories() {
    static std::unordered_map<std::string, ServiceFactory> f;
    return f;
}

std::recursive_mutex g_ipc;

constexpr uint32_t kSFCI = 0x49434653;  // 'SFCI'
constexpr uint32_t kSFCO = 0x4F434653;  // 'SFCO'

}  // namespace

void register_service(const std::string& name, ServiceFactory f) { factories()[name] = std::move(f); }

std::shared_ptr<Service> make_service(const std::string& name) {
    auto it = factories().find(name);
    if (it != factories().end()) return it->second();
    log("ipc: no implementation for service '%s', using a stub", name.c_str());
    return std::make_shared<Service>(name);
}

uint32_t Service::handle(IpcCtx& ctx) {
    auto it = cmds.find(ctx.cmd);
    if (it != cmds.end()) return it->second(ctx);
    log("ipc: %s cmd %u not implemented (stub ok)", name.c_str(), ctx.cmd);
    return 0;
}

// ---- sm: ------------------------------------------------------------------------------------------------------

namespace {

struct SmService : Service {
    SmService() : Service("sm:") {
        cmds[0] = [](IpcCtx&) { return 0u; };  // RegisterClient / Initialize
        cmds[1] = [](IpcCtx& c) {               // GetService(name)
            char name[9] = {};
            std::memcpy(name, c.in, std::min<size_t>(8, c.in_size));
            log("sm: GetService(%s)", name);
            c.push_object(make_service(name));
            return 0u;
        };
    }
};

}  // namespace

uint32_t ipc_connect(const char* port, uint64_t* out_handle) {
    std::string p = port;
    log("ConnectToNamedPort(%s)", p.c_str());
    auto s = std::make_shared<KSession>();
    s->svc = p == "sm:" ? std::make_shared<SmService>() : make_service(p);
    *out_handle = handle_add(s);
    return 0;
}

// ---- messages -------------------------------------------------------------------------------------------------

static uint32_t new_session_handle(std::shared_ptr<Service> svc) {
    auto s = std::make_shared<KSession>();
    s->svc = std::move(svc);
    return handle_add(s);
}

uint32_t ipc_request(CPU& c, uint32_t handle, uint64_t buf, uint64_t size) {
    std::lock_guard lk(g_ipc);
    auto sess = std::dynamic_pointer_cast<KSession>(handle_get(handle));
    if (!sess) {
        log("ipc: request on invalid handle %x", handle);
        return 0xE401;
    }

    // No dedicated IPC-size result exists in this runtime; use its generic failure result.
    constexpr uint32_t kIpcInvalidMessage = 0xF001;
    auto fits = [&](uint64_t off, uint64_t len) { return off <= size && len <= size - off; };
    auto fits_words = [&](uint64_t word, uint64_t count) {
        uint64_t total = size / sizeof(uint32_t);
        return word <= total && count <= total - word;
    };
    auto checked_add = [](uint64_t a, uint64_t b, uint64_t& out) {
        if (b > UINT64_MAX - a) return false;
        out = a + b;
        return true;
    };
    if (size > UINT64_MAX - buf || !fits_words(0, 2)) return kIpcInvalidMessage;

    auto* bytes = reinterpret_cast<uint8_t*>(buf);
    auto* w = reinterpret_cast<uint32_t*>(buf);
    IpcCtx ctx;
    ctx.cpu = &c;
    ctx.type = w[0] & 0xFFFF;
    uint32_t nx_ = (w[0] >> 16) & 0xF, na = (w[0] >> 20) & 0xF, nb = (w[0] >> 24) & 0xF,
             nw = (w[0] >> 28) & 0xF;
    uint32_t ndata = w[1] & 0x3FF;
    uint32_t cflags = (w[1] >> 10) & 0xF;
    bool special = w[1] >> 31;
    size_t p = 2;
    if (special) {
        if (!fits_words(p, 1)) return kIpcInvalidMessage;
        uint32_t sh = w[p++];
        bool pid = sh & 1;
        uint32_t ncopy = (sh >> 1) & 0xF, nmove = (sh >> 5) & 0xF;
        if (pid) {
            if (!fits_words(p, 2)) return kIpcInvalidMessage;
            ctx.pid = w[p] | (uint64_t(w[p + 1]) << 32);
            p += 2;
        }
        for (uint32_t i = 0; i < ncopy; i++) {
            if (!fits_words(p, 1)) return kIpcInvalidMessage;
            ctx.in_copy.push_back(w[p++]);
        }
        for (uint32_t i = 0; i < nmove; i++) {
            if (!fits_words(p, 1)) return kIpcInvalidMessage;
            ctx.in_move.push_back(w[p++]);
        }
    }
    for (uint32_t i = 0; i < nx_; i++) {
        if (!fits_words(p, 2)) return kIpcInvalidMessage;
        uint32_t d0 = w[p], d1 = w[p + 1];
        uint64_t addr = d1 | (uint64_t((d0 >> 12) & 0xF) << 32) | (uint64_t((d0 >> 6) & 0x7) << 36);
        ctx.x.push_back({addr, d0 >> 16});
        p += 2;
    }
    auto abw = [&](std::vector<Buffer>& v, uint32_t n) {
        for (uint32_t i = 0; i < n; i++) {
            if (!fits_words(p, 3)) return false;
            uint32_t size_lo = w[p], addr_lo = w[p + 1], d2 = w[p + 2];
            uint64_t addr = addr_lo | (uint64_t((d2 >> 28) & 0xF) << 32) | (uint64_t((d2 >> 2) & 0x7) << 36);
            uint64_t bsize = size_lo | (uint64_t((d2 >> 24) & 0xF) << 32);
            v.push_back({addr, bsize});
            p += 3;
        }
        return true;
    };
    if (!abw(ctx.a, na) || !abw(ctx.b, nb)) return kIpcInvalidMessage;
    std::vector<Buffer> wbufs;
    if (!abw(wbufs, nw)) return kIpcInvalidMessage;
    const size_t data_start = p;
    if (!fits_words(data_start, ndata)) return kIpcInvalidMessage;
    const uint64_t data_begin = uint64_t(data_start) * sizeof(uint32_t);
    const uint64_t data_end = data_begin + uint64_t(ndata) * sizeof(uint32_t);

    // C descriptors (receive list) follow exactly ndata raw-data words.
    if (cflags >= 2) {
        uint64_t q = uint64_t(data_start) + ndata;
        uint32_t nc = cflags == 2 ? 1 : cflags - 2;
        for (uint32_t i = 0; i < nc; i++, q += 2) {
            if (!fits_words(q, 2)) return kIpcInvalidMessage;
            uint64_t addr = w[q] | (uint64_t(w[q + 1] & 0xFFFF) << 32);
            ctx.c.push_back({addr, w[q + 1] >> 16});
        }
    }

    if (ctx.type == 2 || ctx.type == 15) {  // Close (CMIF / TIPC)
        handle_close(handle);
        return 0;
    }
    if (ctx.type >= 16) {
        // TIPC raw data starts directly after descriptors; all ndata words were range-checked above.
        ctx.cmd = ctx.type - 16;
        ctx.in = bytes + data_begin;
        ctx.in_size = uint64_t(ndata) * sizeof(uint32_t);
        if (g_trace) log("ipc: tipc %s cmd %u", sess->svc->name.c_str(), ctx.cmd);
        uint32_t rc = sess->svc->handle(ctx);

        uint64_t move_count = ctx.out_move.size();
        if (!checked_add(move_count, ctx.out_objects.size(), move_count) || ctx.out_copy.size() > 15 ||
            move_count > 15)
            return kIpcInvalidMessage;
        bool has_special = !ctx.out_copy.empty() || move_count != 0;
        uint64_t q = 8;
        if (has_special) {
            if (!checked_add(q, 4 + 4 * (uint64_t(ctx.out_copy.size()) + move_count), q)) return kIpcInvalidMessage;
        }
        uint64_t out_bytes = ctx.out.size(), out_padded;
        if (!checked_add(out_bytes, (4 - out_bytes % 4) % 4, out_padded)) return kIpcInvalidMessage;
        uint64_t response_end;
        if (!checked_add(q, 4, response_end) || !checked_add(response_end, out_padded, response_end) ||
            !fits(0, 8) || !fits(0, response_end) || 1 + out_padded / 4 > UINT32_MAX)
            return kIpcInvalidMessage;

        for (auto& o : ctx.out_objects) ctx.out_move.push_back(new_session_handle(o));
        std::memset(bytes, 0, std::min<uint64_t>(size, 0x100));
        auto write_word = [&](uint64_t off, uint32_t value) {
            if (!fits(off, 4)) return false;
            std::memcpy(bytes + off, &value, 4);
            return true;
        };
        if (has_special) {
            uint32_t sh = (uint32_t(ctx.out_copy.size()) << 1) | (uint32_t(ctx.out_move.size()) << 5);
            if (!write_word(8, sh)) return kIpcInvalidMessage;
            uint64_t off = 12;
            for (uint32_t h : ctx.out_copy) {
                if (!write_word(off, h)) return kIpcInvalidMessage;
                off += 4;
            }
            for (uint32_t h : ctx.out_move) {
                if (!write_word(off, h)) return kIpcInvalidMessage;
                off += 4;
            }
        }
        if (!write_word(q, rc) || (out_bytes && !fits(q + 4, out_bytes))) return kIpcInvalidMessage;
        if (out_bytes) std::memcpy(bytes + q + 4, ctx.out.data(), out_bytes);
        uint32_t nwords = uint32_t(1 + out_padded / 4);
        if (!write_word(0, ctx.type) || !write_word(4, nwords | (has_special ? 0x80000000u : 0)))
            return kIpcInvalidMessage;
        return 0;
    }

    // Standard CMIF/domain raw header is aligned to 16 bytes from the absolute message address.
    uint64_t raw_addr;
    if (!checked_add(buf, data_begin, raw_addr) || !checked_add(raw_addr, 15, raw_addr)) return kIpcInvalidMessage;
    raw_addr &= ~uint64_t(15);
    if (raw_addr < buf) return kIpcInvalidMessage;
    uint64_t raw_off = raw_addr - buf;
    if (!fits(raw_off, 0) || raw_off > data_end) return kIpcInvalidMessage;
    uint64_t raw = raw_addr;
    if (g_trace)
        log("ipc: request type %u on %s (handle %x, domain %d, raw word %08x)", ctx.type, sess->svc->name.c_str(),
            handle, int(sess->domain),
            (raw_off <= data_end && data_end - raw_off >= 4 && fits(raw_off, 4)) ? ld<uint32_t>(raw) : 0u);
    std::shared_ptr<Service> target = sess->svc;
    uint32_t domain_cmd = 0, domain_obj = 0;
    if (sess->domain && (ctx.type == 4 || ctx.type == 6)) {
        if (raw_off > data_end || data_end - raw_off < 16 || !fits(raw_off, 16)) return kIpcInvalidMessage;
        domain_cmd = ld<uint8_t>(raw);
        uint32_t nobj = ld<uint8_t>(raw + 1);
        uint32_t dsize = ld<uint16_t>(raw + 2);
        domain_obj = ld<uint32_t>(raw + 4);
        uint64_t obj_off;
        if (!checked_add(raw_off, 16, obj_off) || !checked_add(obj_off, dsize, obj_off) || obj_off > data_end)
            return kIpcInvalidMessage;
        for (uint32_t i = 0; i < nobj; i++) {
            uint64_t id_off;
            if (!checked_add(obj_off, uint64_t(i) * 4, id_off) || !fits(id_off, 4) || id_off > data_end ||
                data_end - id_off < 4)
                return kIpcInvalidMessage;
            ctx.in_objects.push_back(ld<uint32_t>(buf + id_off));
        }
        raw += 16;
        raw_off += 16;
        if (domain_cmd == 2) {  // close object
            sess->dom->objects.erase(domain_obj);
            goto respond_empty;
        }
        auto it = sess->dom->objects.find(domain_obj);
        if (it == sess->dom->objects.end()) {
            log("ipc: %s domain object %u not found", sess->svc->name.c_str(), domain_obj);
            return 0xF601;
        }
        target = it->second;
    }
    {
        if (raw_off > data_end || data_end - raw_off < 16 || !fits(raw_off, 16)) return kIpcInvalidMessage;
        uint32_t magic = ld<uint32_t>(raw);
        ctx.cmd = ld<uint32_t>(raw + 8);
        uint64_t args_off = raw_off + 16;
        ctx.in = bytes + args_off;
        uint64_t declared_in = uint64_t(ndata) * sizeof(uint32_t) > 32 ? uint64_t(ndata) * 4 - 32 : 0;
        ctx.in_size = std::min<uint64_t>(declared_in, data_end - args_off);
        if (magic != kSFCI) {
            log("ipc: %s bad magic %08x (data_start %zu, ndata %u)", target->name.c_str(), magic, data_start, ndata);
            for (int k = 0; k < 16; k++)
                if (fits_words(k, 1)) log("   w[%d] = %08x", k, w[k]);
        }
    }
    uint32_t rc;
    if (ctx.type == 5 || ctx.type == 7) {  // control
        switch (ctx.cmd) {
            case 0:  // ConvertCurrentObjectToDomain -> object id
                sess->domain = true;
                sess->dom->objects[sess->dom->next_object] = sess->svc;
                ctx.push<uint32_t>(sess->dom->next_object++);
                rc = 0;
                break;
            case 1:  // CopyFromCurrentDomain
                rc = 0;
                break;
            case 2:  // CloneCurrentObject
            case 4: {  // CloneCurrentObjectEx: the clone is the same session (and domain) under a new handle
                auto clone = std::make_shared<KSession>(*sess);
                ctx.out_move.push_back(handle_add(clone));
                rc = 0;
                break;
            }
            case 3:  // QueryPointerBufferSize
                ctx.push<uint16_t>(0x8000);
                rc = 0;
                break;
            default:
                log("ipc: control cmd %u", ctx.cmd);
                rc = 0;
        }
    } else {
        if (g_trace) log("ipc: %s cmd %u", target->name.c_str(), ctx.cmd);
        if (sess->domain) {
            for (uint32_t id : ctx.in_objects) {
                auto it = sess->dom->objects.find(id);
                ctx.in_services.push_back(it == sess->dom->objects.end() ? nullptr : it->second);
            }
        } else {
            for (uint32_t h : ctx.in_move) {
                auto k = std::dynamic_pointer_cast<KSession>(handle_get(h));
                ctx.in_services.push_back(k ? k->svc : nullptr);
            }
        }
        rc = target->handle(ctx);
    }

    {
        // Interfaces returned: domain objects, or new sessions moved to the client.
        uint64_t move_count = ctx.out_move.size();
        if (!sess->domain && !checked_add(move_count, ctx.out_objects.size(), move_count)) return kIpcInvalidMessage;
        if (ctx.out_copy.size() > 15 || move_count > 15 ||
            (sess->domain && ctx.out_objects.size() > UINT32_MAX))
            return kIpcInvalidMessage;
        bool has_special = !ctx.out_copy.empty() || move_count != 0;
        uint64_t q = 8;
        if (has_special) {
            if (!checked_add(q, 4 + 4 * (uint64_t(ctx.out_copy.size()) + move_count), q)) return kIpcInvalidMessage;
        }
        uint64_t dstart = q;
        uint64_t align_base, align_plus;
        if (!checked_add(buf, dstart, align_base) || !checked_add(align_base, 15, align_plus)) return kIpcInvalidMessage;
        uint64_t rawo = ((align_plus & ~uint64_t(15)) - buf);
        uint64_t cursor;
        if (!checked_add(rawo, (sess->domain && (ctx.type == 4 || ctx.type == 6)) ? 16 : 0, cursor))
            return kIpcInvalidMessage;
        uint64_t sfco_off = cursor;
        if (!checked_add(cursor, 16, cursor)) return kIpcInvalidMessage;
        uint64_t out_bytes = ctx.out.size(), padded_out;
        if (!checked_add(out_bytes, (4 - out_bytes % 4) % 4, padded_out) || !checked_add(cursor, padded_out, cursor))
            return kIpcInvalidMessage;
        if (sess->domain && (ctx.type == 4 || ctx.type == 6)) {
            if (ctx.out_objects.size() > UINT64_MAX / 4) return kIpcInvalidMessage;
            uint64_t ids_bytes = uint64_t(ctx.out_objects.size()) * 4;
            if (!checked_add(cursor, ids_bytes, cursor)) return kIpcInvalidMessage;
        }
        if (!fits(0, 8) || !fits(cursor, 0) || cursor > size || !fits(rawo, 16) || !fits(sfco_off, 16))
            return kIpcInvalidMessage;
        uint64_t words64 = (cursor - dstart) / 4 + 4;
        if (words64 > UINT32_MAX) return kIpcInvalidMessage;

        std::vector<uint32_t> out_obj_ids;
        for (auto& o : ctx.out_objects) {
            if (sess->domain) {
                uint32_t id = sess->dom->next_object++;
                sess->dom->objects[id] = o;
                out_obj_ids.push_back(id);
            } else {
                ctx.out_move.push_back(new_session_handle(o));
            }
        }
        std::memset(bytes, 0, std::min<uint64_t>(size, 0x100));
        auto write_word = [&](uint64_t off, uint32_t value) {
            if (!fits(off, 4)) return false;
            std::memcpy(bytes + off, &value, 4);
            return true;
        };
        if (has_special) {
            uint32_t sh = (uint32_t(ctx.out_copy.size()) << 1) | (uint32_t(ctx.out_move.size()) << 5);
            if (!write_word(8, sh)) return kIpcInvalidMessage;
            uint64_t off = 12;
            for (uint32_t h : ctx.out_copy) {
                if (!write_word(off, h)) return kIpcInvalidMessage;
                off += 4;
            }
            for (uint32_t h : ctx.out_move) {
                if (!write_word(off, h)) return kIpcInvalidMessage;
                off += 4;
            }
        }
        if (sess->domain && (ctx.type == 4 || ctx.type == 6) && !write_word(rawo, uint32_t(out_obj_ids.size())))
            return kIpcInvalidMessage;
        uint32_t sfco = kSFCO, zero = 0;
        if (!write_word(sfco_off, sfco) || !write_word(sfco_off + 4, zero) || !write_word(sfco_off + 8, rc) ||
            !write_word(sfco_off + 12, zero) || (out_bytes && !fits(sfco_off + 16, out_bytes)))
            return kIpcInvalidMessage;
        if (out_bytes) std::memcpy(bytes + sfco_off + 16, ctx.out.data(), out_bytes);
        uint64_t ids_off = sfco_off + 16 + padded_out;
        for (uint32_t id : out_obj_ids) {
            if (!write_word(ids_off, id)) return kIpcInvalidMessage;
            ids_off += 4;
        }
        if (!write_word(0, 0) || !write_word(4, uint32_t(words64) | (has_special ? 0x80000000u : 0)))
            return kIpcInvalidMessage;
        return 0;
    }

respond_empty:
    if (!fits(0, 32)) return kIpcInvalidMessage;
    std::memset(bytes, 0, std::min<uint64_t>(size, 0x100));
    uint32_t nwords = 8;
    std::memcpy(bytes + 4, &nwords, 4);
    return 0;
}


// ---- shared memory --------------------------------------------------------------------------------------------

std::shared_ptr<KSharedMemory> make_shared_memory(const std::string& name, uint64_t size) {
    auto s = std::make_shared<KSharedMemory>();
    s->name = name;
    s->size = size;
    s->host = kernel_alloc(size);
    return s;
}

uint32_t map_shared_memory(KSharedMemory& s, uint64_t addr, uint64_t size) {
    // The guest picks `addr`; we cannot alias pages cheaply, so the service keeps writing to s.host and the
    // guest reads at addr. Record the mapping: services update both through shm_sync().
    commit(addr, size);
    vm_set(addr, size, 0x06 /* shared */, 3);
    std::memcpy(reinterpret_cast<void*>(addr), reinterpret_cast<void*>(s.host), std::min(size, s.size));
    s.host = addr;  // from now on the service writes straight to the guest's view
    return 0;
}

}  // namespace nx
