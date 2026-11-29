// On-device importer: the player's own keys + NSPs / XCIs (gamecard images) -> the data folder the runtime loads
//   <out>/analysis/<module>.bin   flat text|ro|data images of the ExeFS NSOs (tools/nso2bin.py's format)
//   <out>/analysis/main.npdm
//   <out>/extract/romfs/...       the RomFS, with the update's patch (BKTR) applied over the base (sparse or not)
//   <out>/.import/                progress journal (resume), the CRC index of every output file
// Everything streams (no temporary copy of a section), every RomFS block is checked against the NCA's IVFC SHA-256
// tree and every NSO segment against its hash, so a wrong key or a damaged dump stops with an error instead of
// writing garbage. Key values never reach a log line or an error message (only key names).
#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace nxi {

struct InputFile {
    std::string name;  // file name (no folder): *.nsp, *.xci (or split parts .xc0 .xc1 / .xci.00 .xci.01), prod.keys, title.keys
    int fd = -1;       // readable with pread (a regular file or a SAF document descriptor); the importer does not close it
};

struct Progress {
    std::string phase;  // "scan", "exefs", "romfs", "verify", "done"
    uint64_t done = 0, total = 0;
    std::string item;   // file being written
};

struct Options {
    std::string out_dir;
    uint64_t title_id = 0;  // the application (base) title; 0: the only one found
    bool verify_only = false;  // re-read the outputs and compare with the CRC index
    bool keep_exefs = false;   // also write the raw NSOs to <out>/exefs/ (the input of python -m recomp)
    // Host CLI only (never set by the APK): ignore IVFC SHA-256 mismatches
    // instead of failing. Default off: normal behaviour is unchanged.
    bool no_ivfc_verify = false;
    // Host CLI only (never set by the APK): when non-empty, write the raw
    // RomFS data level to this path and stop (no RomFS table parsing).
    // Implies no_ivfc_verify. Empty by default: no dump.
    std::string dump_romfs_data;
    std::atomic<bool>* cancel = nullptr;
    std::function<void(const Progress&)> on_progress;  // throttled by the caller if needed
    std::function<void(const std::string&)> on_log;
};

// 0 on success; else the error message is in `error` (no key material in it).
int run_import(const std::vector<InputFile>& inputs, const Options& opt, std::string& error);

// v6: diagnostics from the last GameImage::open() attempt — which key source
// was used for each program NCA and what the picked base NCA's sections look
// like (partition / crypto type / sparse / patch / sizes, plus the RomFS IVFC
// fields as the importer reads them). Never key material, only ids and types.
// Empty when no open was attempted. The phone extractor appends it to its
// error so the cause of a failed open can be read off the screen.
std::string last_diagnose();

// v19: folder where the RomFS sample dumps go (phone extractor only).
// Empty by default: no dumps at all. The extractor JNI sets it to the
// "main" output folder before GameImage::open; the game and the host CLI
// never set it, so their behaviour is unchanged. Only consulted in the
// RomFS-check failure branch (Until Then), never for a healthy RomFS.
void set_sample_dump_dir(const std::string& dir);

// v20: folder where the RomFS carve output goes (phone extractor only).
// Empty by default: no carving at all. The extractor JNI sets it to the
// "main" output folder before GameImage::open; the game and the host CLI
// never set it, so their behaviour is unchanged. Only consulted in the
// RomFS-check failure branch (Until Then), never for a healthy RomFS.
void set_carve_out_dir(const std::string& dir);

}  // namespace nxi
