#include "game_image.h"
#include "platform.h"  // v3.09: plat::data_root() for the Launcher icon (icon.jpg)

#include <fcntl.h>
#if defined(_WIN32)
#include <io.h>
#else
#include <unistd.h>
#endif

#include <cerrno>   // v3.65 item 14: errno for strict fd parsing
#include <climits>  // v3.65 item 14: INT_MAX for strict fd parsing
#include <cstdio>  // v3.09: fopen/fwrite for icon.jpg
#include <cstdlib>
#include <memory>
#include <mutex>
#include <vector>

#include <nx/runtime.h>

namespace nx {

namespace {

std::unique_ptr<nxi::GameImage> g_image;
std::once_flag g_once;

int open_read(const char* path) {
#if defined(_WIN32)
    return _open(path, _O_RDONLY | _O_BINARY | _O_NOINHERIT);
#else
    return ::open(path, O_RDONLY | O_CLOEXEC);
#endif
}

void close_fd(int fd) {
#if defined(_WIN32)
    _close(fd);
#else
    ::close(fd);
#endif
}

// v3.65 item 14: parse a launcher-provided fd strictly — strtol, whole
// string consumed, errno clear, value > 0 (fd 0 is stdin and must never
// be used as a game file).
bool parse_fd(const char* s, int& out) {
    if (!s || !*s) return false;
    errno = 0;
    char* end = nullptr;
    long v = std::strtol(s, &end, 10);
    if (errno != 0 || !end || *end != '\0' || v <= 0 || v > INT_MAX) return false;
    out = int(v);
    return true;
}

std::string base_name(const std::string& p) {
    size_t s = p.find_last_of("/\\");
    return s == std::string::npos ? p : p.substr(s + 1);
}

void open_image() {
    const char* fd = std::getenv("NX_GAME_FD");
    const char* path = std::getenv("NX_GAME_NSP");
    if (!(fd && *fd) && !(path && *path)) return;
    std::vector<nxi::InputFile> in;
    std::string shown;
    if (fd && *fd) {
        const char* name = std::getenv("NX_GAME_NAME");
        shown = name && *name ? name : "game.nsp";
        int fdn;
        if (!parse_fd(fd, fdn)) fatal("game: NX_GAME_FD is not a valid file descriptor: %s", fd);
        in.push_back({shown, fdn});
    } else {
        shown = base_name(path);
        int f = open_read(path);
        if (f < 0) fatal("game: cannot open %s", path);
        in.push_back({shown, f});
    }
    std::vector<int> keys;  // read while opening, then closed
    const char* k = std::getenv("NX_KEYS");
    if (!k || !*k) fatal("game: NX_KEYS (the prod.keys file) is not set");
    if ((keys.emplace_back(open_read(k))) < 0) fatal("game: cannot open the keys file");
    in.push_back({"prod.keys", keys.back()});
    if (const char* t = std::getenv("NX_TITLE_KEYS"); t && *t) {
        int f = open_read(t);
        if (f >= 0) keys.push_back(f), in.push_back({"title.keys", f});
    }
    std::string err;
    g_image = nxi::GameImage::open(in, 0, err);
    // v3.09: the Launcher's icon — icon.jpg from the base game's Control NCA, written to the
    // shared data folder (icon.jpg) so the Launcher can show it in its header. The NSP is read
    // in place through the same fds; the keys are still open here (closed below). Never fatal:
    // no icon (or a write failure) just means the Launcher shows no icon.
    if (g_image) {
        // v3.63 item 7 (Boot 3): skip the Control-NCA parse + icon.jpg
        // rewrite when a usable icon.jpg already exists.
        // v3.65 item 13: "usable" means size > 0, < 2 MiB, and a JPEG
        // header (FF D8 FF); a truncated or non-JPEG file is re-extracted
        // instead of being trusted forever.
        std::string icon_path = plat::data_root() + "/icon.jpg";
        bool icon_usable = false;
        if (FILE* ef = std::fopen(icon_path.c_str(), "rb")) {
            uint8_t magic[3] = {};
            size_t m = std::fread(magic, 1, sizeof magic, ef);
            std::fseek(ef, 0, SEEK_END);
            long isz = std::ftell(ef);
            std::fclose(ef);
            icon_usable = m == sizeof magic && isz > 0 && isz < (2L << 20) &&
                          magic[0] == 0xFF && magic[1] == 0xD8 && magic[2] == 0xFF;
        }
        if (icon_usable) {
            log("game: control icon: icon.jpg already present, skipped");
        } else {
            std::vector<uint8_t> icon = nxi::control_icon(in);
            if (!icon.empty()) {
                // v3.65 item 13: write to a temp file and rename, so a short
                // write never leaves a truncated icon.jpg behind.
                std::string tmp_path = icon_path + ".tmp";
                FILE* f = std::fopen(tmp_path.c_str(), "wb");
                if (f) {
                    size_t w = std::fwrite(icon.data(), 1, icon.size(), f);
                    int closed = std::fclose(f);
                    if (w == icon.size() && closed == 0 && std::rename(tmp_path.c_str(), icon_path.c_str()) == 0)
                        log("game: control icon %zu bytes -> icon.jpg", icon.size());
                    else {
                        std::remove(tmp_path.c_str());
                        log("game: control icon write short (%zu of %zu bytes)", w, icon.size());
                    }
                } else {
                    log("game: control icon: cannot write icon.jpg");
                }
            } else {
                log("game: control icon: none found in the base game (Launcher shows no icon)");
            }
        }
    }
    for (int f : keys) close_fd(f);
    if (!g_image) fatal("game: %s could not be read: %s", shown.c_str(), err.c_str());
    log("game: %s read in place (title %016llx): %zu RomFS files, ExeFS %zu files", shown.c_str(),
        (unsigned long long)g_image->title_id(), g_image->file_count(), g_image->exefs().size());
}

}  // namespace

const nxi::GameImage* game_image() {
    std::call_once(g_once, open_image);
    return g_image.get();
}

// v2.49 DUAL-MOUNT: parallel open for the update NSP. Same keys as
// base (update NSPs decrypt with the same prod.keys — proven by the
// v11 checker run). Never fatal: a missing/unreadable update just
// means base-only serving, logged clearly.
namespace {
std::unique_ptr<nxi::GameImage> g_update_image;
std::once_flag g_update_once;

void open_update_image() {
    const char* fd = std::getenv("NX_UPDATE_FD");
    if (!fd || !*fd) return;
    const char* name = std::getenv("NX_UPDATE_NAME");
    std::string shown = name && *name ? name : "update.nsp";
    std::vector<nxi::InputFile> in;
    int fdn;
    if (!parse_fd(fd, fdn)) {
        log("game: update image skipped (NX_UPDATE_FD is not a valid file descriptor)");
        return;
    }
    in.push_back({shown, fdn});
    const char* k = std::getenv("NX_KEYS");
    if (!k || !*k) {
        log("game: update image skipped (no NX_KEYS)");
        return;
    }
    std::vector<int> keys;
    if ((keys.emplace_back(open_read(k))) < 0) {
        log("game: update image skipped (keys unreadable)");
        return;
    }
    in.push_back({"prod.keys", keys.back()});
    if (const char* t = std::getenv("NX_TITLE_KEYS"); t && *t) {
        int f = open_read(t);
        if (f >= 0) keys.push_back(f), in.push_back({"title.keys", f});
    }
    std::string err;
    // v2.50: update-only NSPs have no ExeFS main, so GameImage::open()
    // rejects them ("no base game found"); open_update() is the
    // correct entry point (ported from the checker importer).
    // v2.53: pass the base image so the update's patch section can
    // read its base segments from the real base section (the v2.52
    // hole proved patch00m contains one). Evaluating the argument
    // opens the base first (call_once), so base-first order holds.
    auto img = nxi::GameImage::open_update(in, err, game_image());
    for (int f : keys) close_fd(f);
    if (!img) {
        log("game: update %s could not be read: %s; continuing base-only", shown.c_str(), err.c_str());
        return;
    }
    log("game: update %s read in place: %zu RomFS files", shown.c_str(), img->file_count());
    // v2.54: prove the base wiring in the log itself (the v2.53 run
    // was ambiguous because the wiring silently never engaged).
    log("game: update base wiring: %s", img->update_base_wired() ? "on" : "off (FailingStorage)");
    g_update_image = std::move(img);
}
}  // namespace

const nxi::GameImage* update_image() {
    std::call_once(g_update_once, open_update_image);
    return g_update_image.get();
}

std::string game_image_path(const std::string& path) {
    std::string out, part;
    auto flush = [&] {
        if (!part.empty() && part != ".") out += (out.empty() ? "" : "/") + part;
        part.clear();
    };
    for (char ch : path) {
        if (ch == '/' || ch == '\\') flush();
        else part += ch;
    }
    flush();
    return out;
}

}  // namespace nx
