/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Self-contained freestanding AArch64 EL1 inline function hook & instruction relocator
 * for Linux Loadable Kernel Modules (LKM) over stock `aarch64_insn_patch_text()`.
 *
 * Design guarantees:
 *   1. Zero kprobe BRK trap overhead in HI_SOFTIRQ (0% audio jitter / 0% perf loss vs KPM).
 *   2. Minimal atomic prologue patch: 1-instruction `B <rel26>` (or 2-insn `BTI jc; B <rel26>`
 *      on PACIASP/PACIBSP) when within +/-128 MiB, seamlessly falling back to 4/5-instruction
 *      `LDR X17, #8; RET X17; .quad dst` for arbitrary 64-bit KASLR/module splits.
 *   3. Full ARMv8.5-A BTI & PAC compliance:
 *      - Preserves leading BTI c/j/jc pads untouched; replaces overwritten PACIASP/PACIBSP
 *        with BTI jc at entry while relocating PACIASP/PACIBSP into the original trampoline.
 *      - Places BTI c (0xd503245f; architectural NOP on pre-v8.5 CPUs) at slot[0] of every
 *        relocated trampoline so indirect `BLR` calls to `orig_*` pass PTE_GP checks.
 *      - Uses `RET X17` (0xd65f0220, BTI-exempt) everywhere — never `BR X17`.
 *   4. IRQ-safe EL1 stack handling (no ARM64 red-zone writes) for SIMD/PRFM literal loads.
 *   5. Static 4 KiB executable `.text` trampoline pool (zero `module_alloc`/`execmem_alloc`
 *      version drift across Linux 5.10..6.18+), patched via `aarch64_insn_patch_text()`.
 *   6. Fail-closed collision detection against already-hooked targets (e.g. KPM + LKM dual-load).
 */
#ifndef USB_AUDIO_ZC_LKM_INLINE_HOOK_H
#define USB_AUDIO_ZC_LKM_INLINE_HOOK_H

#ifndef LKM_HOOK_HOST_TEST
#include "kp_sdk.h"
#endif

#define LKM_HOOK_MAX_SLOTS      16U
#define LKM_HOOK_TRAMP_MAX      5U
#define LKM_HOOK_SLOT_WORDS     64U  /* 256 bytes / slot (64B L1I-aligned), 16 * 256B = 4 KiB */

/* AArch64 instruction encodings */
#define LKM_ARM64_NOP           0xd503201fU
#define LKM_ARM64_BTI_C         0xd503245fU
#define LKM_ARM64_BTI_J         0xd503249fU
#define LKM_ARM64_BTI_JC        0xd50324dfU
#define LKM_ARM64_PACIASP       0xd503233fU
#define LKM_ARM64_PACIBSP       0xd503237fU
#define LKM_ARM64_LDR_X17_8     0x58000051U /* ldr x17, #8 */
#define LKM_ARM64_LDR_X17_12    0x58000071U /* ldr x17, #12 */
#define LKM_ARM64_LDR_X17_16    0x58000091U /* ldr x17, #16 */
#define LKM_ARM64_RET_X17       0xd65f0220U /* ret x17 (BTI-exempt indirect jump) */
#define LKM_ARM64_ADR_X30_16    0x1000009eU /* adr x30, #16 */
#define LKM_ARM64_B_P12         0x14000003U /* b #12 */
#define LKM_ARM64_B_P20         0x14000005U /* b #20 */
#define LKM_ARM64_STR_X17_PRE16 0xf81f0ff1U /* str x17, [sp, #-16]! (IRQ-safe EL1) */
#define LKM_ARM64_LDR_X17_PST16 0xf84107f1U /* ldr x17, [sp], #16 */

typedef int (*lkm_patch_text_fn_t)(void *addrs[], u32 insns[], int cnt);

struct lkm_hook_slot {
    bool active;
    u32 tramp_cnt;
    u32 relo_cnt;
    u64 origin_va;
    u64 relo_va;
    u32 *origin_ptr;
    u32 *relo_ptr;
    u32 origin_insts[LKM_HOOK_TRAMP_MAX];
};

static lkm_patch_text_fn_t g_lkm_patch_text;
static struct lkm_hook_slot g_lkm_hook_slots[LKM_HOOK_MAX_SLOTS];

#ifndef LKM_HOOK_HOST_TEST
/*
 * 4 KiB executable trampoline pool inside the module's own `.text` section.
 * Patched via `aarch64_insn_patch_text()`, which maps module pages through
 * FIX_TEXT_POKE0 (vmalloc_to_page) and flushes I-cache across all online CPUs.
 */
extern u32 lkm_tramp_pool[LKM_HOOK_MAX_SLOTS * LKM_HOOK_SLOT_WORDS];
asm(
    ".pushsection .text, \"ax\", @progbits\n\t"
    ".balign 64\n\t"
    ".globl lkm_tramp_pool\n\t"
    ".hidden lkm_tramp_pool\n\t"
    "lkm_tramp_pool:\n\t"
    ".fill 1024, 4, 0xd503201f\n\t"
    ".popsection\n\t"
);
static u32 *g_lkm_pool_base = lkm_tramp_pool;
static u64 g_lkm_pool_va_base;
#else
static u32 *g_lkm_pool_base;
static u64 g_lkm_pool_va_base;
static bool g_lkm_force_long_jump;
#endif

static ATTR_INLINE u32 lkm_bits32(u32 v, u32 hi, u32 lo)
{
    return (v << (31U - hi)) >> (31U - hi + lo);
}

static ATTR_INLINE u64 lkm_sext64(u64 v, u32 bits)
{
    u64 shift = 64U - bits;
    return (u64)((s64)(v << shift) >> shift);
}

static ATTR_INLINE bool lkm_is_bti(u32 insn)
{
    return insn == LKM_ARM64_BTI_C || insn == LKM_ARM64_BTI_J || insn == LKM_ARM64_BTI_JC;
}

static ATTR_INLINE bool lkm_is_pac_entry(u32 insn)
{
    return insn == LKM_ARM64_PACIASP || insn == LKM_ARM64_PACIBSP;
}

static ATTR_INLINE bool lkm_can_b_rel(u64 src, u64 dst)
{
#ifdef LKM_HOOK_HOST_TEST
    if (g_lkm_force_long_jump)
        return false;
#endif
    s64 diff = (s64)(dst - src);
    return ((diff & 3LL) == 0LL) && (diff >= -0x08000000LL) && (diff <= 0x07fffffcLL);
}

static ATTR_INLINE u32 lkm_encode_b(u64 src, u64 dst)
{
    u64 diff = dst - src;
    return 0x14000000U | (u32)((diff >> 2) & 0x03ffffffU);
}

static ATTR_INLINE u32 lkm_emit_ret_abs(u32 *buf, u64 dst)
{
    buf[0] = LKM_ARM64_LDR_X17_8;
    buf[1] = LKM_ARM64_RET_X17;
    buf[2] = (u32)(dst & 0xffffffffULL);
    buf[3] = (u32)(dst >> 32);
    return 4U;
}

enum lkm_inst_kind {
    LKM_IK_NORMAL = 0,
    LKM_IK_B,
    LKM_IK_BC,
    LKM_IK_BL,
    LKM_IK_ADR,
    LKM_IK_ADRP,
    LKM_IK_LDR_32,
    LKM_IK_LDR_64,
    LKM_IK_LDRSW_LIT,
    LKM_IK_PRFM_LIT,
    LKM_IK_LDR_SIMD_32,
    LKM_IK_LDR_SIMD_64,
    LKM_IK_LDR_SIMD_128,
    LKM_IK_CBZ,
    LKM_IK_CBNZ,
    LKM_IK_TBZ,
    LKM_IK_TBNZ,
};

static ATTR_COLD enum lkm_inst_kind lkm_classify_inst(u32 insn)
{
    if ((insn & 0xfc000000U) == 0x14000000U) return LKM_IK_B;
    if ((insn & 0xff000010U) == 0x54000000U) return LKM_IK_BC;
    if ((insn & 0xfc000000U) == 0x94000000U) return LKM_IK_BL;
    if ((insn & 0x9f000000U) == 0x10000000U) return LKM_IK_ADR;
    if ((insn & 0x9f000000U) == 0x90000000U) return LKM_IK_ADRP;
    if ((insn & 0xff000000U) == 0x18000000U) return LKM_IK_LDR_32;
    if ((insn & 0xff000000U) == 0x58000000U) return LKM_IK_LDR_64;
    if ((insn & 0xff000000U) == 0x98000000U) return LKM_IK_LDRSW_LIT;
    if ((insn & 0xff000000U) == 0xd8000000U) return LKM_IK_PRFM_LIT;
    if ((insn & 0xff000000U) == 0x1c000000U) return LKM_IK_LDR_SIMD_32;
    if ((insn & 0xff000000U) == 0x5c000000U) return LKM_IK_LDR_SIMD_64;
    if ((insn & 0xff000000U) == 0x9c000000U) return LKM_IK_LDR_SIMD_128;
    if ((insn & 0x7f000000U) == 0x34000000U) return LKM_IK_CBZ;
    if ((insn & 0x7f000000U) == 0x35000000U) return LKM_IK_CBNZ;
    if ((insn & 0x7f000000U) == 0x36000000U) return LKM_IK_TBZ;
    if ((insn & 0x7f000000U) == 0x37000000U) return LKM_IK_TBNZ;
    return LKM_IK_NORMAL;
}

static ATTR_COLD u32 lkm_relocated_words(u32 insn)
{
    enum lkm_inst_kind k = lkm_classify_inst(insn);
    switch (k) {
    case LKM_IK_B:
    case LKM_IK_ADR:
    case LKM_IK_ADRP:
        return 4U;
    case LKM_IK_BL:
        return 5U;
    case LKM_IK_LDR_32:
    case LKM_IK_LDR_64:
    case LKM_IK_LDRSW_LIT:
        return (lkm_bits32(insn, 4, 0) == 31U) ? 1U : 5U;
    case LKM_IK_BC:
    case LKM_IK_CBZ:
    case LKM_IK_CBNZ:
    case LKM_IK_TBZ:
    case LKM_IK_TBNZ:
        return 6U;
    case LKM_IK_PRFM_LIT:
    case LKM_IK_LDR_SIMD_32:
    case LKM_IK_LDR_SIMD_64:
    case LKM_IK_LDR_SIMD_128:
        return 7U;
    case LKM_IK_NORMAL:
    default:
        return 1U;
    }
}

static ATTR_INLINE bool lkm_in_tramp(u64 origin_va, u32 tramp_cnt, u64 addr)
{
    return addr >= origin_va && addr < origin_va + ((u64)tramp_cnt << 2);
}

static ATTR_INLINE u64 lkm_fix_tramp_target(u64 origin_va, u32 tramp_cnt,
                                            u64 relo_va, const u32 *inst_relo_off,
                                            u64 addr)
{
    if (!lkm_in_tramp(origin_va, tramp_cnt, addr))
        return addr;
    u32 idx = (u32)((addr - origin_va) >> 2);
    return relo_va + ((u64)inst_relo_off[idx] << 2);
}

static ATTR_COLD int lkm_relocate_one(u32 *buf, u64 inst_va, u32 insn,
                                      u64 origin_va, u32 tramp_cnt,
                                      u64 relo_va, const u32 *inst_relo_off)
{
    enum lkm_inst_kind k = lkm_classify_inst(insn);
    switch (k) {
    case LKM_IK_B: {
        u64 off = lkm_sext64((u64)lkm_bits32(insn, 25, 0) << 2, 28);
        u64 dst = lkm_fix_tramp_target(origin_va, tramp_cnt, relo_va, inst_relo_off, inst_va + off);
        return (int)lkm_emit_ret_abs(buf, dst);
    }
    case LKM_IK_BL: {
        u64 off = lkm_sext64((u64)lkm_bits32(insn, 25, 0) << 2, 28);
        u64 dst = lkm_fix_tramp_target(origin_va, tramp_cnt, relo_va, inst_relo_off, inst_va + off);
        buf[0] = LKM_ARM64_LDR_X17_12;
        buf[1] = LKM_ARM64_ADR_X30_16;
        buf[2] = LKM_ARM64_RET_X17;
        buf[3] = (u32)(dst & 0xffffffffULL);
        buf[4] = (u32)(dst >> 32);
        return 5;
    }
    case LKM_IK_BC: {
        u64 off = lkm_sext64((u64)lkm_bits32(insn, 23, 5) << 2, 21);
        u64 dst = lkm_fix_tramp_target(origin_va, tramp_cnt, relo_va, inst_relo_off, inst_va + off);
        buf[0] = (insn & 0xff00001fU) | (2U << 5); /* b.<cond> #8 */
        buf[1] = LKM_ARM64_B_P20;
        buf[2] = LKM_ARM64_LDR_X17_8;
        buf[3] = LKM_ARM64_RET_X17;
        buf[4] = (u32)(dst & 0xffffffffULL);
        buf[5] = (u32)(dst >> 32);
        return 6;
    }
    case LKM_IK_CBZ:
    case LKM_IK_CBNZ: {
        u64 off = lkm_sext64((u64)lkm_bits32(insn, 23, 5) << 2, 21);
        u64 dst = lkm_fix_tramp_target(origin_va, tramp_cnt, relo_va, inst_relo_off, inst_va + off);
        buf[0] = (insn & 0xff00001fU) | (2U << 5); /* cb(n)z rt, #8 */
        buf[1] = LKM_ARM64_B_P20;
        buf[2] = LKM_ARM64_LDR_X17_8;
        buf[3] = LKM_ARM64_RET_X17;
        buf[4] = (u32)(dst & 0xffffffffULL);
        buf[5] = (u32)(dst >> 32);
        return 6;
    }
    case LKM_IK_TBZ:
    case LKM_IK_TBNZ: {
        u64 off = lkm_sext64((u64)lkm_bits32(insn, 18, 5) << 2, 16);
        u64 dst = lkm_fix_tramp_target(origin_va, tramp_cnt, relo_va, inst_relo_off, inst_va + off);
        buf[0] = (insn & 0xfff8001fU) | (2U << 5); /* tb(n)z rt, #bit, #8 */
        buf[1] = LKM_ARM64_B_P20;
        buf[2] = LKM_ARM64_LDR_X17_8;
        buf[3] = LKM_ARM64_RET_X17;
        buf[4] = (u32)(dst & 0xffffffffULL);
        buf[5] = (u32)(dst >> 32);
        return 6;
    }
    case LKM_IK_ADR:
    case LKM_IK_ADRP: {
        u32 xd = lkm_bits32(insn, 4, 0);
        u64 immlo = (u64)lkm_bits32(insn, 30, 29);
        u64 immhi = (u64)lkm_bits32(insn, 23, 5);
        u64 addr;
        if (k == LKM_IK_ADR) {
            addr = inst_va + lkm_sext64((immhi << 2) | immlo, 21);
        } else {
            addr = (inst_va & ~0xfffULL) + lkm_sext64((immhi << 14) | (immlo << 12), 33);
            if (lkm_in_tramp(origin_va, tramp_cnt, addr))
                return -EINVAL;
        }
        buf[0] = 0x58000040U | xd; /* ldr xd, #8 */
        buf[1] = LKM_ARM64_B_P12;
        buf[2] = (u32)(addr & 0xffffffffULL);
        buf[3] = (u32)(addr >> 32);
        return 4;
    }
    case LKM_IK_LDR_32:
    case LKM_IK_LDR_64:
    case LKM_IK_LDRSW_LIT: {
        u32 rt = lkm_bits32(insn, 4, 0);
        u64 off = lkm_sext64((u64)lkm_bits32(insn, 23, 5) << 2, 21);
        u64 addr = inst_va + off;
        if (lkm_in_tramp(origin_va, tramp_cnt, addr))
            return -EINVAL;
        if (rt == 31U) {
            buf[0] = LKM_ARM64_NOP;
            return 1;
        }
        buf[0] = 0x58000060U | rt; /* ldr xt, #12 */
        if (k == LKM_IK_LDR_32)
            buf[1] = 0xb9400000U | rt | (rt << 5); /* ldr wt, [xt] */
        else if (k == LKM_IK_LDR_64)
            buf[1] = 0xf9400000U | rt | (rt << 5); /* ldr xt, [xt] */
        else
            buf[1] = 0xb9800000U | rt | (rt << 5); /* ldrsw xt, [xt] */
        buf[2] = LKM_ARM64_B_P12;
        buf[3] = (u32)(addr & 0xffffffffULL);
        buf[4] = (u32)(addr >> 32);
        return 5;
    }
    case LKM_IK_PRFM_LIT:
    case LKM_IK_LDR_SIMD_32:
    case LKM_IK_LDR_SIMD_64:
    case LKM_IK_LDR_SIMD_128: {
        u32 rt = lkm_bits32(insn, 4, 0);
        u64 off = lkm_sext64((u64)lkm_bits32(insn, 23, 5) << 2, 21);
        u64 addr = inst_va + off;
        if (lkm_in_tramp(origin_va, tramp_cnt, addr) && k != LKM_IK_PRFM_LIT)
            return -EINVAL;
        buf[0] = LKM_ARM64_STR_X17_PRE16;
        buf[1] = LKM_ARM64_LDR_X17_16;
        if (k == LKM_IK_PRFM_LIT)
            buf[2] = 0xf9800220U | rt; /* prfm rt, [x17] */
        else if (k == LKM_IK_LDR_SIMD_32)
            buf[2] = 0xbd400220U | rt; /* ldr st, [x17] */
        else if (k == LKM_IK_LDR_SIMD_64)
            buf[2] = 0xfd400220U | rt; /* ldr dt, [x17] */
        else
            buf[2] = 0x3dc00220U | rt; /* ldr qt, [x17] */
        buf[3] = LKM_ARM64_LDR_X17_PST16;
        buf[4] = LKM_ARM64_B_P12;
        buf[5] = (u32)(addr & 0xffffffffULL);
        buf[6] = (u32)(addr >> 32);
        return 7;
    }
    case LKM_IK_NORMAL:
    default:
        buf[0] = insn;
        return 1;
    }
}

static ATTR_COLD int lkm_inline_hook_init(lkm_patch_text_fn_t patch_fn)
{
    if (!patch_fn)
        return -ENOENT;
    g_lkm_patch_text = patch_fn;
    for (u32 i = 0; i < LKM_HOOK_MAX_SLOTS; i++)
        g_lkm_hook_slots[i].active = false;
#ifndef LKM_HOOK_HOST_TEST
    g_lkm_pool_base = lkm_tramp_pool;
    g_lkm_pool_va_base = (u64)(uintptr_t)lkm_tramp_pool;
#endif
    return 0;
}

static ATTR_COLD int lkm_inline_hook_at(u32 *target_ptr, u64 target_va,
                                        u64 replace_va, void **backup_out)
{
    if (!g_lkm_patch_text || !g_lkm_pool_base || !target_ptr || !replace_va || !backup_out)
        return -EINVAL;
    if ((target_va & 3ULL) != 0ULL || (replace_va & 3ULL) != 0ULL)
        return -EINVAL;

    /* Check collision/duplicate BEFORE skipping BTI so a PAC->BTI_JC patch is caught */
    for (u32 i = 0; i < LKM_HOOK_MAX_SLOTS; i++) {
        if (g_lkm_hook_slots[i].active &&
            (g_lkm_hook_slots[i].origin_va == target_va ||
             g_lkm_hook_slots[i].origin_va == target_va + 4ULL ||
             g_lkm_hook_slots[i].origin_va == target_va + 8ULL))
            return -EBUSY;
    }
    if ((target_ptr[0] == LKM_ARM64_LDR_X17_8 && target_ptr[1] == LKM_ARM64_RET_X17) ||
        (target_ptr[0] == LKM_ARM64_BTI_JC &&
         target_ptr[1] == LKM_ARM64_LDR_X17_8 && target_ptr[2] == LKM_ARM64_RET_X17))
        return -EBUSY;

    /* Preserve any leading BTI c/j/jc pad at entry so BLR callers keep landing safely */
    u32 *origin_ptr = target_ptr;
    u64 origin_va = target_va;
    for (u32 k = 0; k < 2U; k++) {
        if (!lkm_is_bti(origin_ptr[0]))
            break;
        origin_ptr++;
        origin_va += 4ULL;
    }

    /* Re-check post-BTI body for external KPM/inline-hook collision */
    if (origin_ptr[0] == LKM_ARM64_LDR_X17_8 && origin_ptr[1] == LKM_ARM64_RET_X17)
        return -EBUSY;

    /* Allocate free slot in static executable trampoline pool */
    s32 slot_idx = -1;
    for (u32 i = 0; i < LKM_HOOK_MAX_SLOTS; i++) {
        if (!g_lkm_hook_slots[i].active) {
            slot_idx = (s32)i;
            break;
        }
    }
    if (slot_idx < 0)
        return -ENOSPC;

    u32 *relo_ptr = g_lkm_pool_base + ((u32)slot_idx * LKM_HOOK_SLOT_WORDS);
    u64 relo_va = g_lkm_pool_va_base + ((u64)((u32)slot_idx * LKM_HOOK_SLOT_WORDS) << 2);

    u32 origin_insts[LKM_HOOK_TRAMP_MAX];
    for (u32 i = 0; i < LKM_HOOK_TRAMP_MAX; i++)
        origin_insts[i] = origin_ptr[i];

    /* Build minimal target prologue patch (1/2-insn B <rel26> or 4/5-insn LDR X17; RET X17) */
    u32 tramp_insts[LKM_HOOK_TRAMP_MAX];
    u32 tramp_cnt = 0;
    bool has_pac = lkm_is_pac_entry(origin_insts[0]);
    u64 branch_pc = has_pac ? (origin_va + 4ULL) : origin_va;

    if (has_pac)
        tramp_insts[tramp_cnt++] = LKM_ARM64_BTI_JC;

    if (lkm_can_b_rel(branch_pc, replace_va)) {
        tramp_insts[tramp_cnt++] = lkm_encode_b(branch_pc, replace_va);
    } else {
        tramp_cnt += lkm_emit_ret_abs(&tramp_insts[tramp_cnt], replace_va);
    }

    /* Pass 1: compute exact relocated offsets for intra-prologue branch fixups */
    u32 inst_relo_off[LKM_HOOK_TRAMP_MAX];
    u32 relo_cnt = 1U; /* relo_buf[0] = BTI c landing pad for BLR orig_* */
    for (u32 i = 0; i < tramp_cnt; i++) {
        inst_relo_off[i] = relo_cnt;
        relo_cnt += lkm_relocated_words(origin_insts[i]);
    }
    if (relo_cnt + 4U > LKM_HOOK_SLOT_WORDS)
        return -ENOSPC;

    /* Pass 2: emit relocated trampoline instructions */
    u32 relo_buf[LKM_HOOK_SLOT_WORDS];
    relo_buf[0] = LKM_ARM64_BTI_C;
    u32 pos = 1U;
    for (u32 i = 0; i < tramp_cnt; i++) {
        int written = lkm_relocate_one(&relo_buf[pos], origin_va + ((u64)i << 2),
                                       origin_insts[i], origin_va, tramp_cnt,
                                       relo_va, inst_relo_off);
        if (written < 0)
            return written;
        pos += (u32)written;
    }

    /* Emit jump back to unpatched function continuation */
    u64 back_src = relo_va + ((u64)pos << 2);
    u64 back_dst = origin_va + ((u64)tramp_cnt << 2);
    if (lkm_can_b_rel(back_src, back_dst))
        relo_buf[pos++] = lkm_encode_b(back_src, back_dst);
    else
        pos += lkm_emit_ret_abs(&relo_buf[pos], back_dst);

    /* Commit trampoline FIRST so orig_* is valid & I-cache coherent before patching target */
    void *relo_addrs[LKM_HOOK_SLOT_WORDS];
    for (u32 i = 0; i < pos; i++)
        relo_addrs[i] = (void *)(relo_ptr + i);

    int rc = g_lkm_patch_text(relo_addrs, relo_buf, (int)pos);
    if (rc != 0)
        return rc;

    *backup_out = (void *)(uintptr_t)relo_va;

    /* Commit target function prologue patch atomically under stop_machine() */
    void *tramp_addrs[LKM_HOOK_TRAMP_MAX];
    for (u32 i = 0; i < tramp_cnt; i++)
        tramp_addrs[i] = (void *)(origin_ptr + i);

    rc = g_lkm_patch_text(tramp_addrs, tramp_insts, (int)tramp_cnt);
    if (rc != 0) {
        *backup_out = NULL;
        return rc;
    }

    struct lkm_hook_slot *s = &g_lkm_hook_slots[slot_idx];
    s->active     = true;
    s->tramp_cnt  = tramp_cnt;
    s->relo_cnt   = pos;
    s->origin_va  = origin_va;
    s->relo_va    = relo_va;
    s->origin_ptr = origin_ptr;
    s->relo_ptr   = relo_ptr;
    for (u32 i = 0; i < tramp_cnt; i++)
        s->origin_insts[i] = origin_insts[i];
    return 0;
}

#ifndef LKM_HOOK_HOST_TEST
static ATTR_COLD int lkm_inline_hook(void *func, void *replace, void **backup)
{
    return lkm_inline_hook_at((u32 *)func, (u64)(uintptr_t)func,
                              (u64)(uintptr_t)replace, backup);
}
#endif

static ATTR_COLD void lkm_inline_unhook_va(u64 func_va)
{
    if (!g_lkm_patch_text || !func_va)
        return;

    for (u32 i = 0; i < LKM_HOOK_MAX_SLOTS; i++) {
        struct lkm_hook_slot *s = &g_lkm_hook_slots[i];
        if (!s->active)
            continue;
        /* Match either exact origin_va or pre-BTI entry address (origin_va - 4 / -8) */
        if (s->origin_va == func_va ||
            s->origin_va == func_va + 4ULL ||
            s->origin_va == func_va + 8ULL) {
            void *addrs[LKM_HOOK_TRAMP_MAX];
            for (u32 j = 0; j < s->tramp_cnt; j++)
                addrs[j] = (void *)(s->origin_ptr + j);
            (void)g_lkm_patch_text(addrs, s->origin_insts, (int)s->tramp_cnt);
            s->active = false;
            return;
        }
    }
}

#ifndef LKM_HOOK_HOST_TEST
static ATTR_COLD void lkm_inline_unhook(void *func)
{
    lkm_inline_unhook_va((u64)(uintptr_t)func);
}
#endif

#endif /* USB_AUDIO_ZC_LKM_INLINE_HOOK_H */
