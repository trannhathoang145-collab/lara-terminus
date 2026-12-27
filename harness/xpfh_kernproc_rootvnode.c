//
//  xpfh_kernproc_rootvnode.c
//  lara XPF harness
//
//  kernproc / rootvnode symbol finders, ported 1:1 from the vendored
//  libxpf.dylib (the same XPF fork lara ships in lara/lib) by reading its
//  local symbol table and disassembly on the arm64 slice:
//
//    _xpf_find_kernproc  @ 0x97a8   (assert strings/lines 1276/1284/1292)
//    _xpf_find_rootvnode @ 0x9cf0   (assert strings/lines 1342/1350/1358/1366)
//
//  The dylib is the only component that resolved these two symbols correctly
//  on the iPhone18,2 / 24B156 kernelcache (device log: allproc 0x47f0940,
//  kernproc 0xf04fa8, rootvnode 0x4803820, rootvnode read verified OK).
//  This file reproduces the same finders against the FilzaJailed27 XPF source
//  tree (ChOma headers byte-identical to the dylib's) so the CI harness can
//  independently resolve and cross-check all five values offline.
//
//  XPF is MIT licensed (opa334 / Lars Fröder); ChOma is LGPL-3.0.
//

#include "xpf.h"

// ---- ported from libxpf.dylib `_xpf_find_kernproc` ----
//
//  1) find the XNU assert string "p != kernproc" in the kernel string section
//  2) first ADRP+ADD reference to that string (xrefAddr = the ADD)
//  3) the conditional branch that jumps into the assert-failure block lands
//     on the ADRP (xrefAddr - 4); find that branch (beqAddr)
//  4) kernproc is loaded right before the branch:
//         adrp xN, kernproc@PAGE     (beqAddr - 0xC)
//         ldr  xN, [xN, kernproc@OFF](beqAddr - 0x8)
//         cmp ... / b.eq ...
//
static uint64_t xpfh_find_kernproc(void)
{
    PFStringMetric *stringMetric = pfmetric_string_init("p != kernproc");
    __block uint64_t stringAddr = 0;
    pfmetric_run(gXPF.kernelStringSection, stringMetric, ^(uint64_t vmaddr, bool *stop) {
        stringAddr = vmaddr;
        *stop = true;
    });
    pfmetric_free(stringMetric);
    XPF_ASSERT(stringAddr);

    PFXrefMetric *xrefMetric = pfmetric_xref_init(stringAddr, XREF_TYPE_MASK_REFERENCE);
    __block uint64_t xrefAddr = 0;
    pfmetric_run(gXPF.kernelTextSection, xrefMetric, ^(uint64_t vmaddr, bool *stop) {
        xrefAddr = vmaddr;
        *stop = true;
    });
    pfmetric_free(xrefMetric);
    XPF_ASSERT(xrefAddr);

    PFXrefMetric *beqMetric = pfmetric_xref_init(xrefAddr - 4, XREF_TYPE_MASK_JUMP);
    __block uint64_t beqAddr = 0;
    pfmetric_run(gXPF.kernelTextSection, beqMetric, ^(uint64_t vmaddr, bool *stop) {
        beqAddr = vmaddr;
        *stop = true;
    });
    pfmetric_free(beqMetric);
    XPF_ASSERT(beqAddr);

    uint64_t adrpTarget = 0;
    arm64_dec_adr_p(pfsec_read32(gXPF.kernelTextSection, beqAddr - 0xC), beqAddr - 0xC, &adrpTarget, NULL, NULL);
    uint64_t ldrImm = 0;
    arm64_dec_ldr_imm(pfsec_read32(gXPF.kernelTextSection, beqAddr - 8), NULL, NULL, &ldrImm, NULL, NULL);
    return adrpTarget + ldrImm;
}

// ---- ported from libxpf.dylib `_xpf_find_rootvnode` ----
//
//  1) find the vnode usecount panic string
//     "(3) Unexpected pre-decrement value (%d) of usecount for rootvnode %p @%s:%d"
//  2) first ADRP+ADD reference to it (xrefAddr = the ADD)
//  3) nested conditional branches: the b.lt that lands 0x18 before xrefAddr,
//     then the b.eq that lands 0x10 before that branch
//  4) rootvnode is loaded right before the final branch (adrp@-0xC, ldr@-0x8)
//
static uint64_t xpfh_find_rootvnode(void)
{
    PFStringMetric *stringMetric =
        pfmetric_string_init("(3) Unexpected pre-decrement value (%d) of usecount for rootvnode %p @%s:%d");
    __block uint64_t stringAddr = 0;
    pfmetric_run(gXPF.kernelStringSection, stringMetric, ^(uint64_t vmaddr, bool *stop) {
        stringAddr = vmaddr;
        *stop = true;
    });
    pfmetric_free(stringMetric);
    XPF_ASSERT(stringAddr);

    PFXrefMetric *xrefMetric = pfmetric_xref_init(stringAddr, XREF_TYPE_MASK_REFERENCE);
    __block uint64_t xrefAddr = 0;
    pfmetric_run(gXPF.kernelTextSection, xrefMetric, ^(uint64_t vmaddr, bool *stop) {
        xrefAddr = vmaddr;
        *stop = true;
    });
    pfmetric_free(xrefMetric);
    XPF_ASSERT(xrefAddr);

    PFXrefMetric *bLtMetric = pfmetric_xref_init(xrefAddr - 0x18, XREF_TYPE_MASK_JUMP);
    __block uint64_t bLtXrefAddr = 0;
    pfmetric_run(gXPF.kernelTextSection, bLtMetric, ^(uint64_t vmaddr, bool *stop) {
        bLtXrefAddr = vmaddr;
        *stop = true;
    });
    pfmetric_free(bLtMetric);
    XPF_ASSERT(bLtXrefAddr);

    PFXrefMetric *bEqMetric = pfmetric_xref_init(bLtXrefAddr - 0x10, XREF_TYPE_MASK_JUMP);
    __block uint64_t bEqXrefAddr = 0;
    pfmetric_run(gXPF.kernelTextSection, bEqMetric, ^(uint64_t vmaddr, bool *stop) {
        bEqXrefAddr = vmaddr;
        *stop = true;
    });
    pfmetric_free(bEqMetric);
    XPF_ASSERT(bEqXrefAddr);

    uint64_t adrpTarget = 0;
    arm64_dec_adr_p(pfsec_read32(gXPF.kernelTextSection, bEqXrefAddr - 0xC), bEqXrefAddr - 0xC, &adrpTarget, NULL, NULL);
    uint64_t ldrImm = 0;
    arm64_dec_ldr_imm(pfsec_read32(gXPF.kernelTextSection, bEqXrefAddr - 8), NULL, NULL, &ldrImm, NULL, NULL);
    return adrpTarget + ldrImm;
}

void xpfh_register_kernproc_rootvnode(void)
{
    xpf_item_register("kernelSymbol.kernproc", xpfh_find_kernproc, NULL);
    xpf_item_register("kernelSymbol.rootvnode", xpfh_find_rootvnode, NULL);
}
