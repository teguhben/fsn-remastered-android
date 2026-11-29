// Native code execution: see nce.h.
#include "nce.h"

#include <cstdio>
#include <dlfcn.h>
#include <sys/mman.h>
#include <ucontext.h>
#include <unistd.h>

#include <atomic>
#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <map>
#include <mutex>

#include "platform.h"

#if !defined(__aarch64__)
#error "NX_NCE runs the game's AArch64 code natively: AArch64 hosts only"
#endif

namespace nx {
void hle_invoke(CPU& c, size_t index);  // loader.cpp: the HLE function of thunk `index`
}

namespace nx::nce {

namespace {

// The thread's block. TPIDR_EL0 points at `slots` while guest code runs; the fields the stubs use sit at fixed
// offsets from there (the asm below has them as TP_*).
struct Block {
    uint64_t below[2];   // host tp-16, tp-8: bionic's TLS slots -2 and -1
    uint64_t slots[32];  // host tp+0..: slots 0..8 copied, the rest zero
    uint64_t magic;      // tp+0x100
    uint64_t host_tp;    // tp+0x108  the host's TPIDR_EL0
    uint64_t guest_tpidr;
    uint64_t guest_tpidrro;
    CPU* ctx;            // tp+0x120  the guest registers while the runtime runs
    uint64_t host_sp;    // tp+0x128  host stack for the runtime's code (the frame of the latest nce_enter)
    uint64_t host_x18;
    uint64_t target;     // tp+0x138  where nce_enter starts
    uint64_t x16, x17;   // tp+0x140  an svc's x16/x17, for its resume stub
    uint64_t dispatch;   // tp+0x150  nce_dispatch
    uint64_t host_fpcr;
    // v0.96 resume slot (ONE-SHOT, written ONLY from ordinary host C++
    // in nce_resume_set(), read ONLY by the register-relative code in
    // nce_common below — NEVER an absolute host address, NEVER a
    // PC-relative literal, so copy_common()'s memcpy is safe):
    uint64_t resume_valid;   // tp+0x160: 0 = normal resume, !=0 = one-shot
    uint64_t resume_target;  // tp+0x168: guest resume target (12d634)
    // v1.17 one-shot jump slot (SAME pattern as the v0.96 resume
    // slot: written ONLY from ordinary host C++ in nce_jump_set(),
    // read ONLY by register-relative code in nce_common below —
    // NEVER an absolute host address, NEVER a PC-relative literal,
    // so copy_common()'s memcpy is safe):
    uint64_t jump_valid;     // tp+0x170: 0 = normal, !=0 = one-shot jump
    uint64_t jump_target;    // tp+0x178: host frame TP_HOST_SP must stick at
};
#define NCE_TP(f) (offsetof(Block, f) - offsetof(Block, slots))
static_assert(NCE_TP(magic) == 0x100 && NCE_TP(host_tp) == 0x108 && NCE_TP(guest_tpidr) == 0x110 &&
              NCE_TP(guest_tpidrro) == 0x118 && NCE_TP(ctx) == 0x120 && NCE_TP(host_sp) == 0x128 &&
              NCE_TP(host_x18) == 0x130 && NCE_TP(target) == 0x138 && NCE_TP(x16) == 0x140 &&
              NCE_TP(x17) == 0x148 && NCE_TP(dispatch) == 0x150 && NCE_TP(host_fpcr) == 0x158 &&
              NCE_TP(resume_valid) == 0x160 && NCE_TP(resume_target) == 0x168 &&
              NCE_TP(jump_valid) == 0x170 && NCE_TP(jump_target) == 0x178);
static_assert(offsetof(CPU, x) == 0 && offsetof(CPU, v) == 256 && offsetof(CPU, nf) == 768 &&
              offsetof(CPU, zf) == 769 && offsetof(CPU, cf) == 770 && offsetof(CPU, vf) == 771 &&
              offsetof(CPU, fpcr) == 776 && offsetof(CPU, fpsr) == 784 && offsetof(CPU, tpidr) == 792 &&
              offsetof(CPU, tpidrro) == 800);

constexpr uint64_t kMagic = 0x314B4C425F45434Eull;  // "NCE_BLK1"
constexpr uint64_t kThunkExtra = 0x10000;  // after the thunk stubs: their copy of the common code
constexpr uint64_t kRegionSize = 0x40000;  // stubs next to each module

}  // namespace

}  // namespace nx::nce

// ---- the transitions ------------------------------------------------------------------------------------------
// nce_region_start..nce_region_end is copied next to every module and after the thunk stubs (a B reaches +-128 MiB):
//   nce_common  every stub branches here with [sp] = the guest's x16, x17 (pushed), w16 = what to run (bit 31: svc
//               site index, bit 30: hook index, else thunk index) and x17 = the svc's resume stub. Saves the guest
//               registers into the thread's CPU, runs nce_dispatch on the host stack and returns into the guest: an
//               HLE function or hook returns to the x30 it was called with, an svc resumes at its stub (which reloads
//               x16/x17 from the block and branches back after the svc).
//   nce_return  the x30 of every guest call made by nce_enter: saves the guest registers and returns from nce_enter.
// nce_enter(tp) itself is ordinary host code: it saves the host's callee-saved registers on the host stack, makes
// that frame the host stack for nested runtime calls and starts the guest at TP_TARGET with the CPU's registers.
// Register use on the host side: x19 = block (tp), x20 = CPU, x21 = code, x22 = resume stub, x23 = the guest's x30
// on entry, x24 = the host stack (all callee-saved in the host ABI, so they survive nce_dispatch, even across a
// host fiber switch).
__asm__(R"(
.text
.equ TP_HOST_TP, 0x108
.equ TP_GUEST_TPIDR, 0x110
.equ TP_GUEST_TPIDRRO, 0x118
.equ TP_CTX, 0x120
.equ TP_HOST_SP, 0x128
.equ TP_HOST_X18, 0x130
.equ TP_TARGET, 0x138
.equ TP_X16, 0x140
.equ TP_DISPATCH, 0x150
.equ TP_HOST_FPCR, 0x158
.equ TP_RESUME_VALID, 0x160
.equ TP_RESUME_TARGET, 0x168
.equ TP_JUMP_VALID, 0x170
.equ TP_JUMP_TARGET, 0x178

// Guest x2..x15 and x18..x30 into the CPU at \b.
.macro NCE_SAVE_GPRS b
    stp x2, x3, [\b, #16]
    stp x4, x5, [\b, #32]
    stp x6, x7, [\b, #48]
    stp x8, x9, [\b, #64]
    stp x10, x11, [\b, #80]
    stp x12, x13, [\b, #96]
    stp x14, x15, [\b, #112]
    stp x18, x19, [\b, #144]
    stp x20, x21, [\b, #160]
    stp x22, x23, [\b, #176]
    stp x24, x25, [\b, #192]
    stp x26, x27, [\b, #208]
    stp x28, x29, [\b, #224]
    str x30, [\b, #240]
.endm

// x19 = block, x20 = CPU: the guest's vector registers, flags, FPCR/FPSR and TLS registers into the CPU, then the
// host's FPCR, TPIDR_EL0 and x18.
.macro NCE_SAVE_REST
    add x2, x20, #256
    stp q0, q1, [x2, #0]
    stp q2, q3, [x2, #32]
    stp q4, q5, [x2, #64]
    stp q6, q7, [x2, #96]
    stp q8, q9, [x2, #128]
    stp q10, q11, [x2, #160]
    stp q12, q13, [x2, #192]
    stp q14, q15, [x2, #224]
    stp q16, q17, [x2, #256]
    stp q18, q19, [x2, #288]
    stp q20, q21, [x2, #320]
    stp q22, q23, [x2, #352]
    stp q24, q25, [x2, #384]
    stp q26, q27, [x2, #416]
    stp q28, q29, [x2, #448]
    stp q30, q31, [x2, #480]
    mrs x3, nzcv
    ubfx w4, w3, #31, #1
    strb w4, [x20, #768]
    ubfx w4, w3, #30, #1
    strb w4, [x20, #769]
    ubfx w4, w3, #29, #1
    strb w4, [x20, #770]
    ubfx w4, w3, #28, #1
    strb w4, [x20, #771]
    mrs x4, fpsr
    str x4, [x20, #784]
    mrs x3, fpcr
    str x3, [x20, #776]
    ldr x4, [x19, #TP_GUEST_TPIDR]
    str x4, [x20, #792]
    ldr x4, [x19, #TP_GUEST_TPIDRRO]
    str x4, [x20, #800]
    ldr x4, [x19, #TP_HOST_FPCR]
    cmp x3, x4
    b.eq 1f
    msr fpcr, x4
1:
    ldr x4, [x19, #TP_HOST_TP]
    msr tpidr_el0, x4
    ldr x18, [x19, #TP_HOST_X18]
.endm

// x19 = block, x20 = CPU: back to the guest's TLS registers, FPCR/FPSR, flags, vector registers and stack.
.macro NCE_LOAD_REST
    ldr x3, [x20, #792]
    str x3, [x19, #TP_GUEST_TPIDR]
    ldr x3, [x20, #800]
    str x3, [x19, #TP_GUEST_TPIDRRO]
    mrs x3, fpcr
    ldr x4, [x20, #776]
    cmp x3, x4
    b.eq 1f
    msr fpcr, x4
1:
    ldr x4, [x20, #784]
    msr fpsr, x4
    ldrb w3, [x20, #768]
    ldrb w4, [x20, #769]
    orr w3, w4, w3, lsl #1
    ldrb w4, [x20, #770]
    orr w3, w4, w3, lsl #1
    ldrb w4, [x20, #771]
    orr w3, w4, w3, lsl #1
    lsl w3, w3, #28
    msr nzcv, x3
    add x2, x20, #256
    ldp q0, q1, [x2, #0]
    ldp q2, q3, [x2, #32]
    ldp q4, q5, [x2, #64]
    ldp q6, q7, [x2, #96]
    ldp q8, q9, [x2, #128]
    ldp q10, q11, [x2, #160]
    ldp q12, q13, [x2, #192]
    ldp q14, q15, [x2, #224]
    ldp q16, q17, [x2, #256]
    ldp q18, q19, [x2, #288]
    ldp q20, q21, [x2, #320]
    ldp q22, q23, [x2, #352]
    ldp q24, q25, [x2, #384]
    ldp q26, q27, [x2, #416]
    ldp q28, q29, [x2, #448]
    ldp q30, q31, [x2, #480]
    msr tpidr_el0, x19
    ldr x2, [x20, #248]
    mov sp, x2
.endm

// The guest's general registers from the CPU at x20 (x20 itself last); x16/x17 only with \with16.
.macro NCE_LOAD_GPRS with16
    ldp x0, x1, [x20, #0]
    ldp x2, x3, [x20, #16]
    ldp x4, x5, [x20, #32]
    ldp x6, x7, [x20, #48]
    ldp x8, x9, [x20, #64]
    ldp x10, x11, [x20, #80]
    ldp x12, x13, [x20, #96]
    ldp x14, x15, [x20, #112]
.if \with16
    ldp x16, x17, [x20, #128]
.endif
    ldr x18, [x20, #144]
    ldp x21, x22, [x20, #168]
    ldp x23, x24, [x20, #184]
    ldp x25, x26, [x20, #200]
    ldp x27, x28, [x20, #216]
    ldp x29, x30, [x20, #232]
    ldp x19, x20, [x20, #152]
.endm

.p2align 4
.globl nce_region_start
.hidden nce_region_start
nce_region_start:

.globl nce_common
.hidden nce_common
nce_common:
    stp x0, x1, [sp, #-16]!
    mrs x0, tpidr_el0
    ldr x1, [x0, #TP_CTX]
    NCE_SAVE_GPRS x1
    ldp x2, x3, [sp], #16
    stp x2, x3, [x1, #0]
    ldp x2, x3, [sp], #16
    stp x2, x3, [x1, #128]
    mov x2, sp
    str x2, [x1, #248]
    mov x19, x0
    mov x20, x1
    mov w21, w16
    mov x22, x17
    ldr x23, [x20, #240]
    NCE_SAVE_REST
    ldr x24, [x19, #TP_HOST_SP]
    mov sp, x24
    mov x0, x19
    mov w1, w21
    ldr x9, [x19, #TP_DISPATCH]
    blr x9
    // v0.65b: v0.65 resume marker DISABLED TOTALLY (not gated to
    // post-init). Deciding experiment: v0.65 retest crashed identically
    // to v0.64-era early crash, so the marker call on every nce_common
    // return is suspected (timing/interleaving shift) even though its
    // logic looked safe. Removing the call restores nce_common to its
    // exact v0.60-v0.64 shape: dispatch return falls straight through
    // to the original str/LOAD/ret sequence below, with no extra host
    // call, no extra stack push/pop, no register save/restore.
    // v1.17 one-shot jump slot: do NOT skip the store-back with a
    // branch — instead replace x24's value conditionally (csel,
    // exactly the v0.96 resume-slot pattern: register-relative
    // loads from the tp block only, NO BL, NO branch, NO ADRP /
    // literal, so memcpy copying cannot mis-relocate anything).
    // Flag OFF: csel keeps x24, so the store below writes the
    // identical value as before (normal behavior bit-identical).
    // Flag ON: x24 becomes the jump target, so the SAME store
    // writes the jump target into TP_HOST_SP, and the slot is
    // cleared unconditionally — one dispatch only, never stale.
    // x2/x3 are dead here (NCE_LOAD_GPRS below reloads them from
    // the CPU, per the v0.96 comment); x24 itself is never
    // damaged, only the value it carries into the store.
    ldr x2, [x19, #TP_JUMP_VALID]
    ldr x3, [x19, #TP_JUMP_TARGET]
    cmp x2, xzr
    csel x24, x3, x24, ne
    str xzr, [x19, #TP_JUMP_VALID]
    str xzr, [x19, #TP_JUMP_TARGET]
    str x24, [x19, #TP_HOST_SP]
    NCE_LOAD_REST
    tbnz w21, #31, 2f
    // v0.96 one-shot resume slot (normal path only, NOT the svc path
    // above): register-relative loads from the tp block only, NO BL,
    // NO branch, NO ADRP/literal, so memcpy copying of this region
    // cannot mis-relocate anything (v0.80 lesson). x2/x3 are dead
    // here (NCE_LOAD_GPRS below reloads them from the CPU). The slot
    // is cleared unconditionally, so a set slot applies to exactly
    // one resume; a stale slot can never steer a later resume.
    ldr x2, [x19, #TP_RESUME_VALID]
    ldr x3, [x19, #TP_RESUME_TARGET]
    cmp x2, xzr
    csel x23, x3, x23, ne
    str xzr, [x19, #TP_RESUME_VALID]
    str xzr, [x19, #TP_RESUME_TARGET]
    str x23, [x20, #240]
    NCE_LOAD_GPRS 1
    ret
2:
    ldp x2, x3, [x20, #128]
    stp x2, x3, [x19, #TP_X16]
    mov x17, x22
    NCE_LOAD_GPRS 0
    br x17

.p2align 4
.globl nce_return
.hidden nce_return
nce_return:
    stp x0, x1, [sp, #-16]!
    mrs x0, tpidr_el0
    ldr x1, [x0, #TP_CTX]
    NCE_SAVE_GPRS x1
    stp x16, x17, [x1, #128]
    ldp x2, x3, [sp], #16
    stp x2, x3, [x1, #0]
    mov x2, sp
    str x2, [x1, #248]
    mov x19, x0
    mov x20, x1
    NCE_SAVE_REST
    ldr x2, [x19, #TP_HOST_SP]
    mov sp, x2
    // v0.81: the v0.80 sampler call lived HERE and is REMOVED.
    // It was a `bl nce_host_cont_sample` inside nce_return, which
    // is inside nce_region_start..nce_region_end and therefore
    // copied verbatim by Region::copy_common() (memcpy, no
    // relocation). AArch64 BL is PC-relative, so in every copy
    // the displacement still pointed at the ORIGINAL sampler
    // address relative to the copy: decoded target 0x4400100554,
    // exactly the v0.80 fault PC (SIGILL, init crash, log
    // nx_2_niq8.log). NO new C call may be added to this copied
    // assembly without explicit relocation handling. The v0.81
    // observation point moved to plain C++ enter() below, which
    // is ordinary host code outside the copied region.
    ldr x3, [sp, #0xa0]
    str x3, [x19, #TP_HOST_SP]
    ldp x19, x20, [sp, #0x00]
    ldp x21, x22, [sp, #0x10]
    ldp x23, x24, [sp, #0x20]
    ldp x25, x26, [sp, #0x30]
    ldp x27, x28, [sp, #0x40]
    ldp x29, x30, [sp, #0x50]
    ldp d8, d9, [sp, #0x60]
    ldp d10, d11, [sp, #0x70]
    ldp d12, d13, [sp, #0x80]
    ldp d14, d15, [sp, #0x90]
    add sp, sp, #0xb0
    ret

.p2align 4
.globl nce_region_end
.hidden nce_region_end
nce_region_end:

.p2align 4
.globl nce_enter
.hidden nce_enter
nce_enter:
    hint #34
    sub sp, sp, #0xb0
    stp x19, x20, [sp, #0x00]
    stp x21, x22, [sp, #0x10]
    stp x23, x24, [sp, #0x20]
    stp x25, x26, [sp, #0x30]
    stp x27, x28, [sp, #0x40]
    stp x29, x30, [sp, #0x50]
    stp d8, d9, [sp, #0x60]
    stp d10, d11, [sp, #0x70]
    stp d12, d13, [sp, #0x80]
    stp d14, d15, [sp, #0x90]
    ldr x2, [x0, #TP_HOST_SP]
    str x2, [sp, #0xa0]
    mov x2, sp
    str x2, [x0, #TP_HOST_SP]
    mrs x2, tpidr_el0
    str x2, [x0, #TP_HOST_TP]
    str x18, [x0, #TP_HOST_X18]
    mrs x2, fpcr
    str x2, [x0, #TP_HOST_FPCR]
    mov x19, x0
    ldr x20, [x19, #TP_CTX]
    NCE_LOAD_REST
    ldr x16, [x19, #TP_TARGET]
    ldr x17, [x20, #136]
    NCE_LOAD_GPRS 0
    br x16
)");

extern "C" {
extern const uint8_t nce_region_start[], nce_common[], nce_return[], nce_region_end[];
void nce_enter(uint64_t tp);
void nce_dispatch(uint64_t tp, uint32_t code);
}




namespace nx::nce {

namespace {

uint64_t page_size() {
    static const uint64_t p = uint64_t(sysconf(_SC_PAGESIZE));
    return p;
}

uint64_t tp_of(Block* b) { return reinterpret_cast<uint64_t>(&b->slots[0]); }
Block* block_of(uint64_t tp) { return reinterpret_cast<Block*>(tp - offsetof(Block, slots)); }

uint64_t host_tp() {
    uint64_t tp;
    __asm__ volatile("mrs %0, tpidr_el0" : "=r"(tp));
    return tp;
}

// The host thread's TLS slots into the block (from host code only: TPIDR_EL0 is the host's).
void refresh(Block* b) {
    const uint64_t tp = host_tp();
    std::memcpy(b->below, reinterpret_cast<const void*>(tp - 16), sizeof b->below);
    std::memcpy(b->slots, reinterpret_cast<const void*>(tp), 9 * sizeof(uint64_t));
}

thread_local Block* t_block = nullptr;

Block* block() {
    if (Block* b = t_block) return b;
    auto* b = static_cast<Block*>(std::aligned_alloc(64, (sizeof(Block) + 63) & ~size_t(63)));
    std::memset(b, 0, sizeof *b);
    b->magic = kMagic;
    b->dispatch = reinterpret_cast<uint64_t>(&nce_dispatch);
    t_block = b;
    return b;
}

// v0.96 one-shot resume slot accessors (ordinary host C++, OUTSIDE
// the copied region, so no relocation concern). The asm in
// nce_common reads and unconditionally clears the slot after every
// normal-path dispatch; these accessors are how a game hook arms it
// and how post-resume dispatch logging proves it was consumed.
extern "C" void nce_resume_set(uint64_t target) {
    if (Block* b = t_block) {
        b->resume_target = target;
        b->resume_valid = 1;
    }
}
extern "C" uint64_t nce_resume_valid_get() { return t_block ? t_block->resume_valid : 0; }
// v1.17 one-shot jump slot accessors (ordinary host C++, OUTSIDE
// the copied region, same contract as nce_resume_set: the asm in
// nce_common reads and unconditionally clears the slot after every
// normal-path dispatch; nce_jump_clear() is also called at every
// epiret pass start so a stale flag can never survive into a
// later dispatch even if a pass ends abnormally).
extern "C" void nce_jump_set(uint64_t target) {
    if (Block* b = t_block) {
        b->jump_target = target;
        b->jump_valid = 1;
    }
}
extern "C" void nce_jump_clear() {
    if (Block* b = t_block) {
        b->jump_valid = 0;
        b->jump_target = 0;
    }
}
extern "C" uint64_t nce_resume_target_get() { return t_block ? t_block->resume_target : 0; }
// v1.05: read-only accessor for the outstanding nce_enter frame (TP_HOST_SP).
// Ordinary host C++, OUTSIDE the copied region: no asm change, no BL in any
// copied code. The game hook reads this value and walks the frame chain
// itself, with the same guards as the v1.01 D-RETURN snapshot.
extern "C" uint64_t nce_host_sp_get() { return t_block ? t_block->host_sp : 0; }
// Armed flag: set by the arming hook alongside nce_resume_set, read
// by nce_dispatch to log the first hook dispatches after the resume
// attempt. It is NOT the slot itself and never steers a resume.
static bool g_v096_post_resume_armed = false;
extern "C" void nce_resume_arm_post_log() { g_v096_post_resume_armed = true; }

// ---- encodings ----

uint32_t b_to(uint64_t from, uint64_t to) {
    const int64_t d = int64_t(to - from);
    if ((d & 3) || d < -(int64_t(1) << 27) || d >= (int64_t(1) << 27))
        fatal("nce: branch from %llx to %llx out of range", (unsigned long long)from, (unsigned long long)to);
    return 0x14000000u | (uint32_t(d >> 2) & 0x3FFFFFFu);
}

uint32_t adr_to(uint64_t from, uint64_t to, uint32_t rd) {
    const int64_t d = int64_t(to - from);
    if (d < -(int64_t(1) << 20) || d >= (int64_t(1) << 20)) fatal("nce: adr out of range");
    return 0x10000000u | (uint32_t(d & 3) << 29) | ((uint32_t(d >> 2) & 0x7FFFFu) << 5) | rd;
}

uint32_t ldr_literal(uint64_t from, uint64_t to, uint32_t rt) {
    const int64_t d = int64_t(to - from);
    if ((d & 3) || d < -(int64_t(1) << 20) || d >= (int64_t(1) << 20)) fatal("nce: literal out of range");
    return 0x58000000u | ((uint32_t(d >> 2) & 0x7FFFFu) << 5) | rt;
}

constexpr uint32_t kPushX16X17 = 0xA9BF47F0;  // stp x16, x17, [sp, #-16]!
constexpr uint32_t kNop = 0xD503201F;
uint32_t movz_w16(uint32_t imm) { return 0x52800000u | (imm & 0xFFFF) << 5 | 16; }
uint32_t movk_w16_hi(uint32_t imm) { return 0x72A00000u | (imm & 0xFFFF) << 5 | 16; }
uint32_t mrs_tpidr(uint32_t rt) { return 0xD53BD040u | rt; }        // mrs xT, tpidr_el0
uint32_t mrs_cntvct(uint32_t rt) { return 0xD53BE040u | rt; }       // mrs xT, cntvct_el0
uint32_t ldr_off(uint32_t rt, uint32_t rn, uint32_t off) { return 0xF9400000u | (off / 8) << 10 | rn << 5 | rt; }
uint32_t str_off(uint32_t rt, uint32_t rn, uint32_t off) { return 0xF9000000u | (off / 8) << 10 | rn << 5 | rt; }

// Instructions whose meaning depends on where they are: not movable to a hook's trampoline as they are.
bool pc_relative(uint32_t w) {
    return (w & 0x1F000000u) == 0x10000000u     // adr, adrp
           || (w & 0x7C000000u) == 0x14000000u  // b, bl
           || (w & 0xFF000010u) == 0x54000000u  // b.cond
           || (w & 0x7E000000u) == 0x34000000u  // cbz, cbnz
           || (w & 0x7E000000u) == 0x36000000u  // tbz, tbnz
           || (w & 0x3B000000u) == 0x18000000u; // ldr (literal), prfm (literal)
}

// ---- code regions ----

struct Region {
    uint64_t base = 0, cur = 0, end = 0;
    uint64_t common = 0, ret = 0;  // this region's copy of nce_common / nce_return

    uint64_t emit(uint32_t w) {
        if (cur + 4 > end) fatal("nce: stub region at %llx is full", (unsigned long long)base);
        st<uint32_t>(cur, w);
        cur += 4;
        return cur - 4;
    }
    uint64_t emit64(uint64_t v) {
        while (cur & 7) emit(kNop);
        const uint64_t a = cur;
        emit(uint32_t(v));
        emit(uint32_t(v >> 32));
        return a;
    }
    void copy_common() {
        const size_t n = size_t(nce_region_end - nce_region_start);
        if (cur + n > end) fatal("nce: stub region too small");
        std::memcpy(reinterpret_cast<void*>(cur), nce_region_start, n);
        common = cur + uint64_t(nce_common - nce_region_start);
        ret = cur + uint64_t(nce_return - nce_region_start);
        cur += (n + 15) & ~size_t(15);
    }
};

std::map<uint64_t, Region> g_regions;  // by module base
std::mutex g_regions_lock;
uint64_t g_return = 0;  // nce_return (the thunk region's copy)

struct SvcSite {
    uint32_t imm;
    uint64_t pc;
};
std::vector<SvcSite> g_svc_sites;  // every module's, made before any guest code runs

constexpr uint32_t kMaxHooks = 4096;
HleFn g_hooks[kMaxHooks];
std::atomic<uint32_t> g_hook_count{0};
// v0.82: hook-site address recorded at install time (ordinary host
// C++ array, never copied by copy_common()). nce_dispatch can
// therefore report the VALIDATED site address for each hook call,
// instead of inferring a caller from guest LR (LR at a hook site
// is the enclosing function's return address, NOT the site).
uint64_t g_v082_hook_site[kMaxHooks] = {};

// The counter: guest ticks = (CNTVCT * mul) >> 32, minus an offset that lines them up with plat::monotonic_ns().
uint64_t g_tick_mul = uint64_t(1) << 32, g_tick_off = 0;

uint64_t cntvct() {
    uint64_t v;
    __asm__ volatile("mrs %0, cntvct_el0" : "=r"(v));
    return v;
}

uint64_t scaled(uint64_t raw) { return uint64_t((unsigned __int128)raw * g_tick_mul >> 32); }

void clear_cache(uint64_t a, uint64_t size) {
    __builtin___clear_cache(reinterpret_cast<char*>(a), reinterpret_cast<char*>(a + size));
}

// Page-aligned protection change of [a, a + size).
bool protect(uint64_t a, uint64_t size, int prot) {
    const uint64_t ps = page_size(), lo = a & ~(ps - 1), hi = (a + size + ps - 1) & ~(ps - 1);
    return mprotect(reinterpret_cast<void*>(lo), hi - lo, prot) == 0;
}

// Write code that may be running on other threads: read-write-execute while writing where the system allows it,
// else briefly read-write.
void write_code(uint64_t a, const void* src, size_t size) {
    const bool rwx = protect(a, size, PROT_READ | PROT_WRITE | PROT_EXEC);
    if (!rwx) protect(a, size, PROT_READ | PROT_WRITE);
    std::memcpy(reinterpret_cast<void*>(a), src, size);
    protect(a, size, PROT_READ | PROT_EXEC);
    clear_cache(a, size);
}

// The stub for one svc site: push x16/x17, the site's index, its resume stub, into nce_common; the resume stub reloads
// x16/x17 from the block and returns after the svc.
uint64_t svc_stub(Region& r, uint32_t index, uint64_t site) {
    const uint64_t start = r.emit(kPushX16X17);
    r.emit(movz_w16(index));
    r.emit(movk_w16_hi(0x8000));
    const uint64_t adr = r.cur;
    r.emit(0);
    r.emit(b_to(r.cur, r.common));
    const uint64_t resume = r.cur;
    st<uint32_t>(adr, adr_to(adr, resume, 17));
    r.emit(mrs_tpidr(17));
    r.emit(0xA9544630);  // ldp x16, x17, [x17, #TP_X16]
    r.emit(b_to(r.cur, site + 4));
    return start;
}

// mrs xN, CNTPCT_EL0 (or CNTVCT_EL0): the virtual counter at 19.2 MHz, as tick().
uint64_t counter_stub(Region& r, uint32_t n, uint64_t site) {
    const uint32_t a = n == 0 ? 1 : 0, b = n == 2 ? 1 : (n == 1 || a == 1 ? 2 : 1);
    const uint64_t start = r.emit(0xA9BF03E0u | b << 10 | a);  // stp xA, xB, [sp, #-16]!
    r.emit(mrs_cntvct(a));
    const uint64_t ldr_mul = r.emit(0);
    r.emit(0x9B007C00u | b << 16 | a << 5 | n);  // mul xN, xA, xB
    r.emit(0x9BC07C00u | b << 16 | a << 5 | a);  // umulh xA, xA, xB
    r.emit(0x93C08000u | n << 16 | a << 5 | n);  // extr xN, xA, xN, #32
    const uint64_t ldr_sub = r.emit(0);
    r.emit(0xCB000000u | b << 16 | n << 5 | n);  // sub xN, xN, xB
    r.emit(0xA8C103E0u | b << 10 | a);           // ldp xA, xB, [sp], #16
    r.emit(b_to(r.cur, site + 4));
    const uint64_t mul = r.emit64(g_tick_mul), off = r.emit64(g_tick_off);
    st<uint32_t>(ldr_mul, ldr_literal(ldr_mul, mul, b));
    st<uint32_t>(ldr_sub, ldr_literal(ldr_sub, off, b));
    return start;
}

}  // namespace

// v0.65b: v0.65 resume marker helper REMOVED ENTIRELY (function and
// its log string deleted, not just gated), so no marker string can
// remain in the binary. If v0.65b passes init to onDraw again, the
// marker is proven the cause; a replacement marker must then run
// only after init completes (or only in the epilogue-B hook), never
// on the nce_common init path. If v0.65b still crashes early and
// identically, the cause is another v0.65 change, not the marker.


// ---- v0.81 enter observer (diagnostic only) ----
// v0.80 FAILED and is fully removed: its `bl nce_host_cont_sample`
// inside nce_return (copied verbatim by Region::copy_common(),
// memcpy, no relocation) decoded in every copy to 0x4400100554,
// exactly the v0.80 fault PC (SIGILL at init, log nx_2_niq8.log).
// No C call may ever be added back to nce_return/nce_common
// (the nce_region_start..nce_region_end block) without explicit
// relocation handling. The v0.80 sampler functions are deleted
// below; only this comment and the nce_return note remain.
// v0.81 observation point: nx::nce::enter() in this file —
// ordinary C++ host code, AFTER nce_region_end in the asm block
// (nce_enter itself is declared after nce_region_end), NEVER
// copied by copy_common(), so a plain log() call here is safe:
// the compiler's own BL stays inside libfsn.so and is never
// relocated by memcpy. enter() is the single funnel for every
// guest call made from host code: call() (loader.cpp) ->
// enter(c, target) -> nce_enter(tp) -> guest runs -> guest ret
// to the thunk -> copied nce_return -> back to call().
// What enter() CAN observe (before nce_enter runs):
//   target        = guest address about to be entered (describe()
//                   names it when known; hook trampoline stubs
//                   describe as their region address).
//   guest_lr_before = c.x[30] as passed in — the guest return
//                   value the host caller set up, NOT a host PC.
//   expected_host_return = __builtin_return_address(0), the host
//                   address enter() itself will return to (inside
//                   call()), i.e. the address the nce_enter frame
//                   saves at +0x50/+0x58 and nce_return SHOULD ret
//                   to on a normal unwind. LABELLED EXPECTED, not
//                   actual: the actual post-thunk transfer is
//                   exactly what v0.80 failed to observe, and this
//                   point cannot see it — it only sees the frame
//                   being created, before the thunk runs.
// What enter() CANNOT observe: the actual target nce_return
// rets to after the thunk, or whether a given unwind lands
// somewhere else. A sampled enter line therefore proves a new
// guest call was STARTED with a given target/expected return;
// it does NOT prove the stuck loop's continuation.
// Relevance to the open_l loop: epiret_hook (the open_l
// epilogue hook) calls call(c, orig) for every sampled epilog
// pass, and call() funnels through enter() — so IF the stuck
// loop still passes through hook originals, sampled enter lines
// during the stuck phase (gated on, see below) will show the
// same target/expected-return signature advancing with the
// epilog-x30 loop counter. If enter lines stay SILENT while
// epilog-x30 advances past loop 1000, the stuck iterations do
// NOT go through enter() at all (they stay inside the
// guest/thunk/return path), and that silence is the finding:
// the next observation point must then be a non-copied host
// point on the return side that is NOT nce_return — e.g. the
// hook dispatch path in nce_dispatch, or a per-module region
// copy with an explicitly relocated absolute transfer —
// decided from the v0.81 log, not guessed now.
// Gating: activated only by game.cpp's epiret_hook at epilog
// loop >= 1000 (stuck phase, long after init); before that
// enter() does one atomic load and no I/O. Sampling once
// active: first hit, every 1000th hit, or signature change
// (target|expected_host_return|guest_lr_before, max 32).
// READ-ONLY: the observer only reads c.x[30], the target
// argument and its own return address; it writes nothing to
// guest state, TP_HOST_SP, or any return address, and the
// guest call itself (c.x[30] = g_return, nce_enter, restore)
// is byte-identical to v0.79.
std::atomic<bool> g_v081_active{false};
std::atomic<uint64_t> g_v081_loop{0};

extern "C" void nce_enter_obs_set(uint64_t loop) {
    g_v081_loop.store(loop);
    g_v081_active.store(true);
}


void init() {
    uint64_t freq;
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(freq));
    if (!freq) freq = 19200000;
    g_tick_mul = uint64_t(((unsigned __int128)19200000 << 32) / freq);
    g_tick_off = scaled(cntvct()) - plat::monotonic_ns() * 192 / 10000;

    // The thunks: kThunkBase + 16 * i runs HLE function i; the common code right after them.
    if (!commit(kThunkBase, kThunkSize + kThunkExtra))
        fatal("nce: the HLE range %llx is not available on this device", (unsigned long long)kThunkBase);
    Region r;
    r.base = r.cur = kThunkBase + kThunkSize;
    r.end = r.base + kThunkExtra;
    r.copy_common();
    g_return = r.ret;
    for (uint64_t i = 0; i < kThunkSize / 16; i++) {
        const uint64_t a = kThunkBase + i * 16;
        st<uint32_t>(a, kPushX16X17);
        st<uint32_t>(a + 4, movz_w16(uint32_t(i)));
        st<uint32_t>(a + 8, b_to(a + 8, r.common));
        st<uint32_t>(a + 12, 0xD4200000);  // brk #0
    }
    if (!protect(kThunkBase, kThunkSize + kThunkExtra, PROT_READ | PROT_EXEC))
        fatal("nce: this system does not let the app run code it loaded (mprotect PROT_EXEC failed)");
    clear_cache(kThunkBase, kThunkSize + kThunkExtra);
    log("nce: native execution, counter %llu Hz (x%.6f to the Switch's 19.2 MHz), page size %llu",
        (unsigned long long)freq, double(g_tick_mul) / double(uint64_t(1) << 32), (unsigned long long)page_size());
}

void prepare_module(const LoadedModule& m) {
    const ModuleInfo* mi = m.info;
    Region r;
    r.base = r.cur = m.base + ((m.size + 0xFFFF) & ~uint64_t(0xFFFF));
    r.end = r.base + kRegionSize;
    if (!commit(r.base, kRegionSize)) fatal("nce: no room for %s's stubs at %llx", mi->name, (unsigned long long)r.base);
    r.copy_common();

    const uint64_t text = m.base + mi->text, text_end = text + mi->text_size;
    size_t svcs = 0, tls = 0, counters = 0, others = 0;
    for (uint64_t pc = text; pc < text_end; pc += 4) {
        const uint32_t w = ld<uint32_t>(pc);
        uint64_t stub = 0;
        if ((w & 0xFFE0001Fu) == 0xD4000001u) {  // svc #imm
            if (g_svc_sites.size() >= 0x10000) fatal("nce: too many svc sites");
            g_svc_sites.push_back({(w >> 5) & 0xFFFF, pc});
            stub = svc_stub(r, uint32_t(g_svc_sites.size() - 1), pc);
            svcs++;
        } else if ((w & 0xFFD00000u) == 0xD5100000u) {  // mrs / msr (register)
            const bool read = w & (1u << 21);
            const uint32_t sysreg = ((w >> 5) & 0x7FFF) | 0x8000, n = w & 31;
            if (n == 31 && read && (sysreg == 0xDE82 || sysreg == 0xDE83 || sysreg == 0xDF01 || sysreg == 0xDF02)) {
                st<uint32_t>(pc, kNop);  // a read into xzr
                continue;
            }
            if (read && (sysreg == 0xDE83 || sysreg == 0xDE82)) {  // TPIDRRO_EL0 / TPIDR_EL0
                stub = r.emit(mrs_tpidr(n));
                r.emit(ldr_off(n, n, sysreg == 0xDE83 ? 0x118 : 0x110));
                r.emit(b_to(r.cur, pc + 4));
                tls++;
            } else if (!read && sysreg == 0xDE82) {  // msr TPIDR_EL0, xN
                const uint32_t s = n == 0 ? 1 : 0;
                stub = r.emit(0xF81F0FE0u | s);  // str xS, [sp, #-16]!
                r.emit(mrs_tpidr(s));
                r.emit(str_off(n, s, 0x110));
                r.emit(0xF84107E0u | s);  // ldr xS, [sp], #16
                r.emit(b_to(r.cur, pc + 4));
                tls++;
            } else if (read && (sysreg == 0xDF01 || sysreg == 0xDF02)) {  // CNTPCT_EL0 / CNTVCT_EL0
                stub = counter_stub(r, n, pc);
                counters++;
            } else if (read && sysreg == 0xDF00) {  // CNTFRQ_EL0
                stub = r.cur;
                const uint64_t ldr = r.emit(0);
                r.emit(b_to(r.cur, pc + 4));
                st<uint32_t>(ldr, ldr_literal(ldr, r.emit64(19200000), n));
                counters++;
            } else if (sysreg != 0xDA20 && sysreg != 0xDA21 && sysreg != 0xDA10 && sysreg != 0xD801 &&
                       sysreg != 0xD807) {  // FPCR, FPSR, NZCV, CTR_EL0, DCZID_EL0 run as they are
                if (others++ < 16)
                    log("nce: %s %#x at %s left as is", read ? "mrs" : "msr", sysreg, describe(pc).c_str());
            }
        }
        if (stub) st<uint32_t>(pc, b_to(pc, stub));
    }
    if (!protect(text, mi->text_size, PROT_READ | PROT_EXEC) || !protect(r.base, kRegionSize, PROT_READ | PROT_EXEC))
        fatal("nce: this system does not let the app run code it loaded (mprotect PROT_EXEC failed)");
    clear_cache(text, mi->text_size);
    clear_cache(r.base, r.cur - r.base);
    log("nce: %s ready: %zu svc, %zu TLS and %zu counter sites patched, stubs %llu bytes", mi->name, svcs, tls,
        counters, (unsigned long long)(r.cur - r.base));
    std::lock_guard lk(g_regions_lock);
    g_regions[m.base] = r;
}

void enter(CPU& c, uint64_t target) {
    Block* b = block();
    CPU* prev = b->ctx;
    b->ctx = &c;
    const uint64_t lr = c.x[30];
    // v0.81 observer (plain C++ host code, outside the copied
    // region — see the v0.81 block above). expected_ret is the
    // host address enter() returns to (inside call()); it is the
    // EXPECTED return saved in the nce_enter frame, NOT the
    // actual post-thunk transfer (v0.80's unobserved question).
    bool obs_log = false;
    uint64_t obs_n = 0;
    uint64_t obs_ret = 0;
    if (g_v081_active.load()) {
        static uint64_t s_n = 0;
        static std::string s_seen[32];
        static int s_seen_n = 0;
        ++s_n;
        obs_n = s_n;
        obs_ret = uint64_t(__builtin_return_address(0));
        char sigbuf[512];
        std::snprintf(sigbuf, sizeof sigbuf, "%llx|%llx|%llx", (unsigned long long)target,
                      (unsigned long long)obs_ret, (unsigned long long)lr);
        const std::string sig = sigbuf;
        bool seen = false;
        for (int i = 0; i < s_seen_n; i++)
            if (s_seen[i] == sig) {
                seen = true;
                break;
            }
        if (s_n == 1 || (s_n % 1000 == 0) || !seen) {
            if (!seen && s_seen_n < 32) s_seen[s_seen_n++] = sig;
            obs_log = true;
            log("fsn: v0.81 enter-observe #%llu BEFORE (nx::nce::enter, ordinary host code, NOT copied): loop=%llu target=%s guest_lr_before=%s expected_host_return=%llx (EXPECTED return saved in the enter frame, NOT the actual post-thunk transfer — v0.80's question remains unobserved by this point)",
                (unsigned long long)s_n, (unsigned long long)g_v081_loop.load(), describe(target).c_str(),
                describe(lr).c_str(), (unsigned long long)obs_ret);
        }
    }
    // v1.00 THUNK-BREAK (ordinary host C++, OUTSIDE the copied region):
    // enter() is the ONLY host point that can prove nce_return ran:
    // nce_return's ret lands in enter() right after nce_enter() below.
    // If this BEFORE line appears but no AFTER line follows it for the
    // same target, the break is inside nce_return or its host ret —
    // NOT in a later caller hook (those never run if enter never
    // returns). Gated on the post-resume armed flag (set at the v0.96
    // HOLD arming, before any resumed code runs) and capped at 20, so
    // init traffic is never logged. g_return is logged once so the
    // thunk identity (saved30=4400100280 in v0.98/v0.99 runs) can be
    // compared against the HLE nce_return copy, not assumed.
    if (g_v096_post_resume_armed) {
        static int s_v100_enter_n = 0;
        if (s_v100_enter_n < 20) {
            ++s_v100_enter_n;
            log("fsn: v1.00 THUNK-STEP E-BEFORE #%d (enter() BEFORE nested guest call, post-resume armed): target=%s guest_lr_before=%s g_return=%llx host_sp_block=%llx (g_return is the HLE nce_return copy; if it equals the saved30 thunk from PROOF3+4, the ret 12d654 jumps to this nce_return; if it differs, the thunk is a module-region copy and that difference must be reported)",
                s_v100_enter_n, describe(target).c_str(), describe(lr).c_str(),
                (unsigned long long)g_return, (unsigned long long)b->host_sp);
        }
    }
    c.x[30] = g_return;
    b->target = target;
    refresh(b);
    nce_enter(tp_of(b));
    if (obs_log) {
        log("fsn: v0.81 enter-observe #%llu AFTER (enter returned normally): loop=%llu target=%s guest_lr_after=%s expected_host_return=%llx (enter completed; a missing AFTER after a BEFORE would mean the guest call did not return through nce_return)",
            (unsigned long long)obs_n, (unsigned long long)g_v081_loop.load(), describe(target).c_str(),
            describe(c.x[30]).c_str(), (unsigned long long)obs_ret);
    }
    // v1.00 THUNK-STEP E-AFTER: this line fires ONLY if nce_return
    // unwound enter() normally. Its absence after an E-BEFORE line
    // for the same target is itself the finding: the nested guest
    // call never returned through nce_return (ret went elsewhere,
    // nce_return's host ret went elsewhere, or the process ended
    // without unwinding). It is NOT gated on the v0.81 signature
    // sampler, so it cannot be throttled away like the obs lines.
    if (g_v096_post_resume_armed) {
        static int s_v100_enter_ret_n = 0;
        if (s_v100_enter_ret_n < 20) {
            ++s_v100_enter_ret_n;
            log("fsn: v1.00 THUNK-STEP E-AFTER #%d (enter() RETURNED, nce_return unwound): target=%s guest_lr_after=%s restored_lr=%s (E-AFTER proves step (a): nce_return ran and its host ret landed in enter(); the next step to check is the entry handler resuming after call(orig) — see THUNK-STEP B in game.cpp)",
                s_v100_enter_ret_n, describe(target).c_str(), describe(c.x[30]).c_str(),
                describe(lr).c_str());
        }
    }
    c.x[30] = lr;
    b->ctx = prev;
}

uint64_t hook(uint64_t addr, HleFn fn) {
    std::lock_guard lk(g_regions_lock);
    const LoadedModule* m = module_at(addr);
    auto it = m ? g_regions.find(m->base) : g_regions.end();
    if (it == g_regions.end() || addr - (m->base + m->info->text) >= m->info->text_size) {
        log("nce: hook at %llx: not in a module's code", (unsigned long long)addr);
        return 0;
    }
    const uint32_t first = ld<uint32_t>(addr);
    if (pc_relative(first)) {
        log("nce: hook at %s: its first instruction %08x depends on its address", describe(addr).c_str(), first);
        return 0;
    }
    const uint32_t index = g_hook_count.load();
    if (index >= kMaxHooks) return 0;
    g_hooks[index] = fn;
    g_v082_hook_site[index] = addr;
    g_hook_count.store(index + 1);

    Region& r = it->second;
    const uint64_t from = r.cur;
    if (!protect(r.base, kRegionSize, PROT_READ | PROT_WRITE | PROT_EXEC)) protect(r.base, kRegionSize, PROT_READ | PROT_WRITE);
    const uint64_t original = r.emit(first);
    r.emit(b_to(r.cur, addr + 4));
    const uint64_t stub = r.emit(kPushX16X17);
    r.emit(movz_w16(index));
    r.emit(movk_w16_hi(0x4000));
    r.emit(b_to(r.cur, r.common));
    protect(r.base, kRegionSize, PROT_READ | PROT_EXEC);
    clear_cache(from, r.cur - from);
    const uint32_t branch = b_to(addr, stub);
    write_code(addr, &branch, 4);
    return original;
}

uint64_t tick() { return scaled(cntvct()) - g_tick_off; }

bool guest_fault_context(void* ucontext, CPU& c, uint64_t& pc) {
    const auto* uc = static_cast<const ucontext_t*>(ucontext);
    pc = uc->uc_mcontext.pc;
    bool guest = module_at(pc) != nullptr || pc - kThunkBase < kThunkSize + kThunkExtra;
    for (auto& [base, r] : g_regions) guest = guest || (pc >= r.base && pc < r.end);
    if (!guest) return false;
    for (int k = 0; k < 31; k++) c.x[k] = uc->uc_mcontext.regs[k];
    c.x[31] = uc->uc_mcontext.sp;
    return true;
}

}  // namespace nx::nce

// Every stub ends up here, on the host stack with the host's TLS: an svc, a hook or an HLE function on the thread's
// guest registers.
extern "C" void nce_dispatch(uint64_t tp, uint32_t code) {
    using namespace nx;
    using namespace nx::nce;
    Block* b = block_of(tp);
    CPU& c = *b->ctx;
    // ---- v0.96 post-resume dispatch logging (diagnostic + guard) ----
    // Runs BEFORE the handler, on hook-kind dispatches only, while
    // the post-resume armed flag is set by the arming hook. The
    // arming dispatch itself is NOT counted: the flag is set inside
    // that dispatch's handler, after this block has already run.
    // The first dispatch AFTER the resume attempt therefore proves
    // whether the asm consumed the slot: slot_valid_now MUST be 0
    // (nce_common clears the slot unconditionally on the arming
    // dispatch's return). If it is still 1, the slot is stale and
    // continuing with it would be unsafe, so halt host-side.
    if ((code & 0x40000000u) && g_v096_post_resume_armed) {
        static int s_post_n = 0;
        const uint32_t idx = code & 0xFFFF;
        const uint64_t site = (idx < kMaxHooks) ? g_v082_hook_site[idx] : 0;
        const uint64_t valid_now = nce_resume_valid_get();
        const uint64_t target_now = nce_resume_target_get();
        ++s_post_n;
        log("fsn: v0.99 post-resume dispatch #%d (PROOF 1, INFERENCE NOT DIRECT MEASUREMENT): site=%s entry_x30=%s guest_sp_stub_entry=%llx host_sp=%llx slot_valid_now=%llu slot_target_now=%s (slot_valid_now MUST be 0: asm cleared the one-shot slot on the arming dispatch return; 1 means a stale slot and is a deviation. LIMIT, READ HONESTLY: asm cannot log, so actual nce_common ret PC is NOT directly measured here; entry_x30 is guest x30 saved at THIS stub entry and site is the stub the guest next reached — if site is a 12d634/12d654/caller hook, that hook line itself is the direct execution proof, this dispatch line is only corroboration; if site is epiret 12c17c again, the guest re-entered the epilogue, which does NOT by itself prove the ret target was 12c304; if NO further dispatch line follows PROOF3+4, the guest reached no further hook at all)",
            s_post_n, describe(site).c_str(), describe(c.x[30]).c_str(),
            (unsigned long long)c.x[31], (unsigned long long)b->host_sp,
            (unsigned long long)valid_now, describe(target_now).c_str());
        if (valid_now != 0) fatal("fsn: v0.96 post-resume deviation: resume slot still valid after asm should have cleared it");
        // v0.99: cap raised 3 -> 30. In v0.98 only TWO hook dispatches ever
        // followed the resume (12d634, 12d654), then silence: the guest
        // never reached another hook. A cap of 3 therefore cannot tell
        // "guest went silent" from "guest dispatched later, unlogged".
        // With 30, ANY later hook dispatch (caller sites 126004/126008/
        // 12600c/1261fc, PackFile, a re-entered epiret, anything) is
        // logged with its site; continued silence past PROOF3+4 is
        // then itself the finding (guest stopped between the thunk
        // ret and the caller, or left hooked code entirely), not a
        // logging gap. Ordinary C++ only; no asm change.
        if (s_post_n >= 30) g_v096_post_resume_armed = false;
    }
    // ---- v0.82 dispatch-observe (diagnostic only, passive) ----
    // nce_dispatch is ordinary host C++ (defined here, outside the
    // nce_region_start..nce_region_end asm block), NEVER copied
    // by copy_common(), so a plain log() call here is safe: the
    // compiler's BL stays inside libfsn.so and is never relocated
    // by memcpy. This is NOT the v0.80 failure mode (a BL inside
    // copied nce_return). No guard, thunk, return address, or
    // transfer behaviour is changed: the observer only reads
    // code, the recorded site, the handler pointer, guest x30
    // and the host SP, then falls through to the normal call.
    // Relevance (proven from source, not from the name):
    // a guest hook site is patched to branch to a stub, the stub
    // branches to copied nce_common, and nce_common calls this
    // function via register-indirect `blr x9` (TP_DISPATCH) with
    // code = index|0x40000000 for hooks. Every guest hook-site
    // execution therefore passes through here, including the
    // open_l epilogue hooks: epiret_hook runs ONLY via this
    // path, and its loop counter (g_v081_loop, set at epilog
    // loop >= 1000) advancing is itself proof this path fires
    // each stuck iteration. Gating reuses that same stuck-phase
    // activation, so no logging runs during init.
    // What is logged for hook-kind dispatches: hit #, epilog
    // loop correlation, hook index, VALIDATED site address
    // (recorded in hook() at install time — NOT inferred from
    // LR), handler function pointer, guest x30 at site entry
    // (the enclosing function's return address, NOT the site
    // caller — never equated to the caller), and host SP.
    // The actual post-thunk transfer target is still NOT
    // observed here (v0.80's question stays open); this point
    // answers only the narrower question: is the stuck loop
    // driven through the same hook dispatch site every time
    // (Hypothesis A) or through changing sites/handlers
    // (Hypothesis B). Svc/HLE dispatches are not logged (they
    // are not the epilog driver path); only hook dispatches.
    if ((code & 0x40000000u) && g_v081_active.load()) {
        static uint64_t s_n = 0;
        static std::string s_seen[32];
        static int s_seen_n = 0;
        static bool s_act = false;
        const uint32_t idx = code & 0xFFFF;
        const uint64_t site = (idx < kMaxHooks) ? g_v082_hook_site[idx] : 0;
        const uint64_t handler = (idx < kMaxHooks) ? uint64_t(g_hooks[idx]) : 0;
        ++s_n;
        char sigbuf[512];
        std::snprintf(sigbuf, sizeof sigbuf, "%llx|%llx|%llx", (unsigned long long)site,
                      (unsigned long long)handler, (unsigned long long)c.x[30]);
        const std::string sig = sigbuf;
        bool seen = false;
        for (int i = 0; i < s_seen_n; i++)
            if (s_seen[i] == sig) {
                seen = true;
                break;
            }
        if (s_n == 1 || (s_n % 1000 == 0) || !seen) {
            if (!seen && s_seen_n < 32) s_seen[s_seen_n++] = sig;
            if (!s_act) {
                s_act = true;
                log("fsn: v0.82 dispatch-observe active: sampled hook-dispatch lines in nce_dispatch (ordinary host C++, NOT copied, NOT relocated by memcpy — v0.80's BL in copied nce_return stays DELETED); logs validated site (recorded at hook install) + handler + guest x30 at site (NOT the site caller) + host SP + epilog loop; activated only at epilog loop >= 1000 (v0.81 flag); guard, thunk, return path, HOOK-FREE tail, v0.29 gate bypass, byte260, trampoline UNCHANGED; black screen still expected (EGL/GL gl_noop stubs)");
            }
            uint64_t host_sp = 0;
            __asm__ volatile("mov %0, sp" : "=r"(host_sp));
            log("fsn: v0.82 dispatch-observe #%llu (nce_dispatch, hook kind, BEFORE handler): epilog_loop=%llu hook_idx=%u site=%s handler=%llx guest_lr_at_site=%s host_sp=%llx (site = address recorded at hook() install, VALIDATED site identity — NOT inferred from LR; guest_lr_at_site is the enclosing function's return address at site entry, NOT the site caller; actual post-thunk transfer target NOT observed here)",
                (unsigned long long)s_n, (unsigned long long)g_v081_loop.load(), (unsigned)idx,
                describe(site).c_str(), (unsigned long long)handler, describe(c.x[30]).c_str(),
                (unsigned long long)host_sp);
        }
    }
    // ---- v0.84 nce-resume (diagnostic only, passive) ----
    // QUESTION: where does nce_common resume AFTER a hook handler
    // returns, and is that resume address stable across the
    // open_l stuck loop? Verified from the nce_common asm above
    // (copied region — read at v0.84; v0.96 adds the one-shot
    // resume slot there, see the v0.96 block above):
    //   * at stub entry, nce_common loads x23 = CPU.x30 BEFORE
    //     NCE_SAVE_GPRS overwrites ctx+240 with the stub-entry
    //     x30. So x23 = the PRE-stub-entry x30.
    //   * after this dispatch returns, nce_common does
    //     `str x23, [x20, #240]` then NCE_LOAD_GPRS loads x30
    //     from ctx+240 (= x23) and `ret` jumps to x23.
    //   * therefore the resume after THIS dispatch = x23 =
    //     pre-entry x30, which is NOT c.x[30] at dispatch time
    //     (already overwritten by SAVE) and NOT the handler's
    //     return value (handlers return void / set CPU regs).
    //     c.x[30] here is labelled stub_entry_x30 ONLY.
    // HOW THE RESUME IS OBSERVED WITHOUT TOUCHING THE COPIED
    // ASM: the CPU struct (b->ctx) is written ONLY at stub
    // entries (SAVE) and nce_return entries (SAVE); native guest
    // execution does not write it. So the resume used after
    // dispatch N is still in effect when stub entry N+1 runs,
    // and guest x30 at stub entry N+1 EQUALS that resume
    // address UNLESS guest executed a bl (or similar x30
    // write) between resume and stub N+1. Hence: the NEXT
    // dispatch sample's stub_entry_x30 IS the after-resume
    // verification of THIS dispatch's resume. If
    // stub_entry_x30 is stable across samples, resume is that
    // stable value; if it CHANGES, the inference breaks and
    // the change itself is reported (never papered over).
    // This block runs in nce_dispatch — ordinary host C++,
    // defined outside nce_region_start..nce_region_end, NEVER
    // copied by copy_common() — so a plain log() call here is
    // safe (same safety proof as v0.82, NOT the v0.80 mode).
    // READ-ONLY: only reads code, site, handler, c.x[30],
    // host SP, and its own statics; changes no guard, thunk,
    // return address, restored register, or transfer.
    if ((code & 0x40000000u) && g_v081_active.load()) {
        static uint64_t s_n = 0;
        static std::string s_seen[32];
        static int s_seen_n = 0;
        static bool s_act = false;
        static uint64_t s_prev_entry_x30 = 0;
        static bool s_have_prev = false;
        const uint32_t idx = code & 0xFFFF;
        const uint64_t site = (idx < kMaxHooks) ? g_v082_hook_site[idx] : 0;
        const uint64_t handler = (idx < kMaxHooks) ? uint64_t(g_hooks[idx]) : 0;
        const uint64_t entry_x30 = c.x[30];
        ++s_n;
        char sigbuf[512];
        std::snprintf(sigbuf, sizeof sigbuf, "%llx|%llx|%llx", (unsigned long long)site,
                      (unsigned long long)handler, (unsigned long long)entry_x30);
        const std::string sig = sigbuf;
        bool seen = false;
        for (int i = 0; i < s_seen_n; i++)
            if (s_seen[i] == sig) {
                seen = true;
                break;
            }
        if (s_n == 1 || (s_n % 1000 == 0) || !seen) {
            if (!seen && s_seen_n < 32) s_seen[s_seen_n++] = sig;
            if (!s_act) {
                s_act = true;
                log("fsn: v0.84 nce-resume active: sampled hook-dispatch lines in nce_dispatch (ordinary host C++, NOT copied — see nce.cpp v0.84 block); resume after a handler = nce_common x23 = PRE-stub-entry x30 (NOT c.x[30] at dispatch, NOT handler return); observed as stub_entry_x30 of the NEXT dispatch (after-resume verification; valid unless guest bl changed x30 in between — a change breaks the inference and is reported); activated only at epilog loop >= 1000; guard, thunk, return path, v0.29 gate bypass, byte260, trampoline, all v0.76-v0.83 lines UNCHANGED; black screen still expected (EGL/GL gl_noop stubs)");
            }
            uint64_t host_sp = 0;
            __asm__ volatile("mov %0, sp" : "=r"(host_sp));
            log("fsn: v0.84 nce-resume #%llu (nce_dispatch, hook kind, BEFORE handler): epilog_loop=%llu hook_idx=%u site=%s handler=%llx stub_entry_x30=%s prev_stub_entry_x30=%s resume_match=%s host_sp=%llx (stub_entry_x30 = guest x30 just saved by NCE_SAVE_GPRS at THIS stub entry, NOT the resume; resume after THIS dispatch = nce_common x23 = pre-entry x30, verified by the NEXT sample's stub_entry_x30; resume_match=same means this sample's entry x30 equals the immediately previous hook dispatch's entry x30, i.e. the previous resume is confirmed at this value (signature-change logging also fires on any new value between samples); first sample has no previous, so its resume is UNKNOWN, not assumed)",
                (unsigned long long)s_n, (unsigned long long)g_v081_loop.load(), (unsigned)idx,
                describe(site).c_str(), (unsigned long long)handler, describe(entry_x30).c_str(),
                s_have_prev ? describe(s_prev_entry_x30).c_str() : "none",
                s_have_prev ? (entry_x30 == s_prev_entry_x30 ? "same" : "CHANGED") : "first-unknown",
                (unsigned long long)host_sp);
        }
        s_prev_entry_x30 = entry_x30;
        s_have_prev = true;
    }
    if (code & 0x80000000u) {
        const SvcSite& s = g_svc_sites[code & 0xFFFF];
        svc(c, s.imm, s.pc);
    } else if (code & 0x40000000u) {
        g_hooks[code & 0xFFFF](c);
    } else {
        hle_invoke(c, code);
    }
    // v1.00 THUNK-STEP D-RETURN: fires when a hook handler returns to
    // nce_dispatch, BEFORE refresh() and before nce_common resumes.
    // For the 12d654 PROOF hook this line proves the PROOF handler
    // itself returned (so a missing enter AFTER after this line puts
    // the break strictly between the orig-stub ret and enter's
    // return, i.e. inside nce_return/host-ret). For the isExistFile
    // entry hook this line proves the entry handler returned (so it
    // is the dispatch-level twin of THUNK-STEP B). Capped at 30 to
    // match the v0.99 post-resume dispatch cap.
    if ((code & 0x40000000u) && g_v096_post_resume_armed) {
        static int s_v100_disp_ret_n = 0;
        if (s_v100_disp_ret_n < 30) {
            ++s_v100_disp_ret_n;
            const uint32_t didx = code & 0xFFFF;
            const uint64_t dsite = (didx < kMaxHooks) ? g_v082_hook_site[didx] : 0;
            log("fsn: v1.00 THUNK-STEP D-RETURN #%d (handler returned to nce_dispatch): site=%s x30=%s x31_sp=%llx w0=%llx (handler returned normally; nce_common will now resume to pre-stub x30 unless the one-shot slot steers it — for the entry hook that resume target is the caller, for a PROOF hook it is the orig stub)",
                s_v100_disp_ret_n, describe(dsite).c_str(), describe(c.x[30]).c_str(),
                (unsigned long long)c.x[31], (unsigned long long)c.x[0]);
        }
    }
    // v1.01 NCE-RETURN-FRAME snapshot (ordinary host C++, OUTSIDE the
    // copied region; READ-ONLY, no guest/host state changed). Fires
    // at the same armed D-RETURN point, i.e. AFTER the handler
    // returned but BEFORE nce_common reads the one-shot slot and
    // resumes. That ordering is the whole point: at this instant
    // the slot has NOT been consumed yet, so b->resume_valid/target
    // show exactly what nce_common is ABOUT to resume to, and
    // b->host_sp (TP_HOST_SP) shows exactly which nce_enter frame
    // nce_return will unwind IF the orig stub's ret reaches the
    // thunk. For the 12d654 PROOF handler in v0.98-v1.02 the slot
    // target was that hook's orig stub ([ret][b 12d658]) — NOT
    // the thunk itself: nce_common resumed to the orig stub,
    // whose ret self-looped (v1.02 finding). In v1.03 the 12d654
    // handler deliberately sets NO slot, so slot_valid=0 here
    // for site 12d654 is EXPECTED: nce_common resumes to
    // pre-stub x30 = the thunk itself, which is exactly the
    // ret's own target. A slot target that is not the orig
    // stub, or slot_valid=0 at any OTHER site, means the
    // resume itself was never armed correctly — a transfer
    // failure proven BEFORE the thunk, not inferred from
    // later silence. The frame walk reads ONLY the outstanding
    // nce_enter frames: frame+0x50/+0x58 = saved x29/x30 (x30 is
    // where nce_return will ret), frame+0xa0 = previous
    // TP_HOST_SP (the next older outstanding enter). Chain
    // levels ascend (older frames sit higher). Every dereference
    // is guarded (8-aligned, above the current host sp, within
    // 1 MB of it); a failed guard logs plausible=0 / valid=0 and
    // reads NOTHING at that address, so a corrupt TP_HOST_SP can
    // never crash this snapshot — its corruption IS the finding.
    // LIMIT, STATED EXPLICITLY (user's 30 Oct warning): this
    // snapshot predicts the unwind target; it does NOT observe
    // nce_return executing (copied asm cannot log) and it does
    // NOT observe nce_common's actual ret PC (asm cannot log).
    // If the predicted target is a valid enter() return and
    // E-AFTER still never fires, the break is between the orig
    // stub's ret and enter()'s return — but that conclusion rests
    // on this prediction PLUS the audited absence below, never on
    // silence alone: E-AFTER is gated only on the armed flag
    // (cleared only at 30 post-resume dispatches; v1.00 used 2)
    // with a 20-cap no post-resume enter return can exhaust, and
    // THUNK-STEP B is gated only on the attempted flag (never
    // cleared), so neither can be silently throttled away in
    // this run; the memory thread logged twice (~30 s apart)
    // AFTER v1.00's D-RETURN #3 with no crash report, so the
    // v1.00 silence is also not a crash, not a process exit, and
    // not an instantly closed run — the process lived on while
    // the guest produced no further hook dispatch. What silence
    // still CANNOT prove: a guest path that branches off the
    // hooked fall-through (e.g. off 125ffc without reaching the
    // 126000 hook) would leave no caller-chain hit even if the
    // caller was reached — caller absence proves only that the
    // hooked fall-through path was not taken.
    if ((code & 0x40000000u) && g_v096_post_resume_armed) {
        static int s_v101_frame_n = 0;
        if (s_v101_frame_n < 5) {
            ++s_v101_frame_n;
            const uint32_t didx = code & 0xFFFF;
            const uint64_t dsite = (didx < kMaxHooks) ? g_v082_hook_site[didx] : 0;
            uint64_t cur_sp = 0;
            __asm__ volatile("mov %0, sp" : "=r"(cur_sp));
            const uint64_t hsp = b->host_sp;
            const bool hsp_ok = hsp != 0 && (hsp & 7) == 0 && hsp >= cur_sp && (hsp - cur_sp) < 0x100000;
            uint64_t f_x29 = 0, f_ret = 0, f_prev = 0;
            if (hsp_ok) {
                f_x29 = *reinterpret_cast<const uint64_t*>(hsp + 0x50);
                f_ret = *reinterpret_cast<const uint64_t*>(hsp + 0x58);
                f_prev = *reinterpret_cast<const uint64_t*>(hsp + 0xa0);
            }
            uint64_t c1 = 0, c1_ret = 0, c1_prev = 0;
            bool c1_ok = false;
            if (hsp_ok && f_prev != 0 && (f_prev & 7) == 0 && f_prev > hsp && (f_prev - hsp) < 0x100000) {
                c1 = f_prev;
                c1_ok = true;
                c1_ret = *reinterpret_cast<const uint64_t*>(c1 + 0x58);
                c1_prev = *reinterpret_cast<const uint64_t*>(c1 + 0xa0);
            }
            uint64_t c2 = 0, c2_ret = 0;
            bool c2_ok = false;
            if (c1_ok && c1_prev != 0 && (c1_prev & 7) == 0 && c1_prev > c1 && (c1_prev - c1) < 0x100000) {
                c2 = c1_prev;
                c2_ok = true;
                c2_ret = *reinterpret_cast<const uint64_t*>(c2 + 0x58);
            }
            log("fsn: v1.01 NCE-RETURN-FRAME #%d (D-RETURN snapshot, BEFORE nce_common resumes): site=%s slot_valid=%llu slot_target=%s host_sp(TP_HOST_SP)=%llx cur_host_sp=%llx host_sp_plausible=%d frame_x29=%llx frame_host_ret=%llx frame_prev=%llx chain1=%llx chain1_valid=%d chain1_ret=%llx chain1_prev=%llx chain2=%llx chain2_valid=%d chain2_ret=%llx g_return=%llx thunk_cx30=%s g_return_eq_thunk=%d (READ: slot_target is what nce_common resumes to next — for 12d654 it MUST be the PROOF orig stub, not the thunk; frame_host_ret is where nce_return will ret if TP_HOST_SP is this frame; chain levels are outstanding nce_enter frames, newest first — the newest SHOULD be the v0.29 gate enter (12c0fc), whose unwind lands in sdcheck_hook, NOT in the isExistFile entry handler; if frame_host_ret is not a libfsn.so host address, the unwind target is corrupt and that is proven HERE, not by later silence. v1.03 NOTE: for site 12d654 slot_valid=0 is now EXPECTED — the handler deliberately sets NO slot, so nce_common resumes to pre-stub x30 (thunk_cx30 above), which is exactly the ret target; slot_valid=0 at 12d654 is NOT a transfer failure in v1.03)",
                s_v101_frame_n, describe(dsite).c_str(),
                (unsigned long long)b->resume_valid, describe(b->resume_target).c_str(),
                (unsigned long long)hsp, (unsigned long long)cur_sp, hsp_ok ? 1 : 0,
                (unsigned long long)f_x29, (unsigned long long)f_ret, (unsigned long long)f_prev,
                (unsigned long long)c1, c1_ok ? 1 : 0, (unsigned long long)c1_ret, (unsigned long long)c1_prev,
                (unsigned long long)c2, c2_ok ? 1 : 0, (unsigned long long)c2_ret,
                (unsigned long long)g_return, describe(c.x[30]).c_str(),
                (g_return == c.x[30]) ? 1 : 0);
        }
    }
    refresh(b);
}
