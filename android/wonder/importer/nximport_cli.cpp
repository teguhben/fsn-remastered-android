// PC test harness of the on-device importer: the same code the APK runs, fed with files from the command line.
//   nximport --out <data folder> [--title 010015100B514000] [--verify] [--exefs] [--no-ivfc-verify] [--dump-romfs-data <file>] <prod.keys> [title.keys] <x.nsp|x.xci> ...
//   nximport --carve-out <dir> [--title <id>] <prod.keys> [title.keys] <x.nsp|x.xci> ...
//     --carve-out runs GameImage::open (romfs_optional) with the carve folder set, so the v24 carve block
//     inside open() dumps the RomFS data level carve (carve-v24.tar + indexes) without a full import.
//     Host only; the APK never calls this path.
// Prints progress and log lines (never key values).
#include <fcntl.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <string>
#include <vector>

#include "nxgame.h"
#include "nximport.h"

int main(int argc, char** argv) {
    nxi::Options opt;
    std::string carve_out;
    std::vector<nxi::InputFile> inputs;
    for (int i = 1; i < argc; i++) {
        std::string a = argv[i];
        if (a == "--out" && i + 1 < argc) {
            opt.out_dir = argv[++i];
        } else if (a == "--carve-out" && i + 1 < argc) {
            carve_out = argv[++i];
        } else if (a == "--title" && i + 1 < argc) {
            opt.title_id = strtoull(argv[++i], nullptr, 16);
        } else if (a == "--exefs") {
            opt.keep_exefs = true;
        } else if (a == "--verify") {
            opt.verify_only = true;
        } else if (a == "--no-ivfc-verify") {
            opt.no_ivfc_verify = true;
        } else if (a == "--dump-romfs-data" && i + 1 < argc) {
            opt.dump_romfs_data = argv[++i];
            opt.no_ivfc_verify = true;  // a raw dump is only useful with the bypass
        } else {
            int fd = open(argv[i], O_RDONLY | O_CLOEXEC);
            if (fd < 0) {
                fprintf(stderr, "cannot open %s\n", argv[i]);
                return 2;
            }
            const char* slash = strrchr(argv[i], '/');
            inputs.push_back({slash ? slash + 1 : argv[i], fd});
        }
    }
    if (opt.out_dir.empty() && carve_out.empty()) {
        fprintf(stderr, "usage: nximport --out <dir> [--title <id>] [--verify] [--exefs] [--no-ivfc-verify] "
                        "[--dump-romfs-data <file>] <prod.keys> [title.keys] <nsp|xci>...\n"
                        "       nximport --carve-out <dir> [--title <id>] <prod.keys> [title.keys] <nsp|xci>...\n");
        return 2;
    }
    if (!carve_out.empty()) {
        // Host-only carve run: GameImage::open with the carve folder set.
        // The v24 carve block inside open() writes carve-v24.tar + the
        // four indexes, then open() returns the image with an empty
        // RomFS (romfs_optional=true) because Until Then's RomFS header
        // does not parse. No full import is done.
        std::error_code ec;
        std::filesystem::create_directories(carve_out, ec);
        if (ec) {
            fprintf(stderr, "cannot create %s\n", carve_out.c_str());
            return 2;
        }
        nxi::set_carve_out_dir(carve_out);
        auto t0 = std::chrono::steady_clock::now();
        std::string err;
        auto g = nxi::GameImage::open(inputs, opt.title_id, err, true);
        double s = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
        std::string diag = nxi::last_diagnose();
        if (!diag.empty()) fprintf(stderr, "%s\n", diag.c_str());
        if (!g) {
            fprintf(stderr, "carve FAILED after %.1f s: %s\n", s, err.c_str());
            for (auto& in : inputs) close(in.fd);
            return 1;
        }
        fprintf(stderr, "carve OK after %.1f s (title %016llx)\n", s,
                (unsigned long long)g->title_id());
        for (auto& in : inputs) close(in.fd);
        return 0;
    }
    auto t0 = std::chrono::steady_clock::now();
    std::string last_phase;
    opt.on_progress = [&](const nxi::Progress& p) {
        double s = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
        if (p.phase != last_phase) fprintf(stderr, "\n"), last_phase = p.phase;
        fprintf(stderr, "\r[%7.1fs] %-6s %6.2f%% %10.1f MB  %-60.60s", s, p.phase.c_str(),
                p.total ? 100.0 * double(p.done) / double(p.total) : 100.0, double(p.done) / 1e6, p.item.c_str());
    };
    opt.on_log = [](const std::string& s) { fprintf(stderr, "\n%s", s.c_str()); };
    std::string err;
    int rc = nxi::run_import(inputs, opt, err);
    double s = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    fprintf(stderr, "\n%s after %.1f s%s%s\n", rc ? "FAILED" : "OK", s, rc ? ": " : "", err.c_str());
    for (auto& in : inputs) close(in.fd);
    return rc;
}
