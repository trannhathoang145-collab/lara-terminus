//
//  main.c — lara XPF symbol-resolution harness
//
//  Resolves the kernel symbols/struct sizes lara's Terminus path depends on
//  from an exact-build kernelcache, using the FilzaJailed27 XPF source tree
//  (proven on-device on iOS 27.2.1) plus the kernproc/rootvnode finders
//  ported from lara's vendored libxpf.dylib (xpfh_kernproc_rootvnode.c).
//
//  Cross-check targets come from the real device log captured after the
//  kernelcache import on the target iPhone18,2 / iOS 27.2.1 (24B156):
//      kernbase   0xfffffe0007004000
//      allproc    0x47f0940  (kernbase-relative)
//      kernproc   0xf04fa8   (kernbase-relative)
//      rootvnode  0x4803820  (kernbase-relative, on-device read verified OK)
//      T1SZ_BOOT  0x11       (XPF metric anomaly; app overrides to 0x19)
//
//  The old vendored libxpf.dylib failed on this kernelcache:
//      'Set "translation" failed on "kernelSymbol.cpu_ttep"'
//      xpf_item_resolve("kernelStruct.proc.struct_size") == 0
//

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "xpf.h"

// kernproc/rootvnode finders ported from the vendored libxpf.dylib
extern void xpfh_register_kernproc_rootvnode(void);

// Values observed on the real device (see header comment).
static const uint64_t kExpectedAllprocOff  = 0x47f0940ULL;
static const uint64_t kExpectedKernprocOff = 0xf04fa8ULL;
static const uint64_t kExpectedRootvnodeOff = 0x4803820ULL;

// xpf_gett1szboot (inline helper from lara/headers/xpf.h; not present in the
// FilzaJailed27 xpf.h) — counts the set MSBs of the kernelConstant.pointer_mask.
static uint64_t xpf_gett1szboot(void)
{
    uint64_t pointer_mask = xpf_item_resolve("kernelConstant.pointer_mask");
    uint64_t T1SZ_BOOT = 0;
    for (uint64_t i = 64; i > 0; i--) {
        if (pointer_mask & (1ULL << (i - 1))) {
            T1SZ_BOOT++;
        }
    }
    return T1SZ_BOOT;
}

static int report(const char *name, uint64_t value, uint64_t expected, int hasExpected)
{
    uint64_t kernbase = gXPF.kernelBase;
    uint64_t off = value - kernbase;
    printf("%-12s vm=0x%-12llx off=0x%-10llx", name, value, off);
    if (hasExpected) {
        printf(" expected=0x%-10llx %s", expected, off == expected ? "MATCH" : "MISMATCH");
    }
    printf("\n");
    return hasExpected && off != expected;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: %s <kernelcache>\n", argv[0]);
        return 1;
    }
    const char *kc = argv[1];

    if (xpf_start_with_kernel_path(kc) != 0) {
        printf("XPF_START_FAIL: %s\n", xpf_get_error() ?: "unknown");
        return 2;
    }

    printf("kernel:      %s\n", gXPF.kernelVersionString);
    printf("darwin:      %s\n", gXPF.darwinVersion);
    printf("xnuBuild:    %s\n", gXPF.xnuBuild);
    printf("kernbase:    0x%llx\n", gXPF.kernelBase);
    printf("kernentry:   0x%llx\n", gXPF.kernelEntry);
    printf("isSPTM:      %d\n", gXPF.isSPTMDevice ? 1 : 0);
    printf("isFileset:   %d\n", gXPF.kernelIsFileset ? 1 : 0);
    printf("isArm64e:    %d\n", gXPF.kernelIsArm64e ? 1 : 0);

    // Register the two ported finders, then prove the full offset dictionary
    // builds — this is what failed on-device with the old dylib:
    //   'Set "translation" failed on "kernelSymbol.cpu_ttep"'
    xpfh_register_kernproc_rootvnode();

    const char *sets[] = { "base", "translation", "struct", NULL };
    xpc_object_t dict = xpf_construct_offset_dictionary(sets);
    printf("dict(base+translation+struct): %s", dict ? "OK" : "FAIL");
    if (!dict) printf(" (%s)", xpf_get_error() ?: "unknown");
    printf("\n");
    if (dict) {
        xpc_release(dict);
    }

    uint64_t allproc  = xpf_item_resolve("kernelSymbol.allproc");
    uint64_t kernproc = xpf_item_resolve("kernelSymbol.kernproc");
    uint64_t rootvnode = xpf_item_resolve("kernelSymbol.rootvnode");
    uint64_t cpu_ttep = xpf_item_resolve("kernelSymbol.cpu_ttep");
    uint64_t procsize = xpf_item_resolve("kernelStruct.proc.struct_size");
    uint64_t t1sz = xpf_gett1szboot();

    printf("\n");
    int bad = 0;
    bad += report("allproc",  allproc,   kExpectedAllprocOff, 1);
    bad += report("kernproc", kernproc, kExpectedKernprocOff, 1);
    bad += report("rootvnode", rootvnode, kExpectedRootvnodeOff, 1);
    bad += report("cpu_ttep", cpu_ttep, 0, 0);
    printf("%-12s value=0x%-12llx sanity[0x800..0x4000]: %s\n",
           "procsize", procsize,
           (procsize >= 0x800 && procsize <= 0x4000) ? "SANE" : "INSANE");
    printf("%-12s value=0x%-12llx (device log showed 0x11; app overrides to 0x19)\n",
           "t1szboot", t1sz);

    // Guard-relevant sanity (mirrors lara/kexploit/offset_guard.h):
    int cpuTtepOffSane = (cpu_ttep != 0 && (cpu_ttep - gXPF.kernelBase) < 0x6000000);
    printf("cpu_ttep offset sane: %s\n", cpuTtepOffSane ? "YES" : "NO");
    int procsizeSane = (procsize >= 0x800 && procsize <= 0x4000);

    printf("\nHARNESS_RESULT");
    printf(" procsize=0x%llx", procsize);
    printf(" cpu_ttep_off=0x%llx", cpu_ttep ? cpu_ttep - gXPF.kernelBase : 0);
    printf(" allproc_off=0x%llx", allproc ? allproc - gXPF.kernelBase : 0);
    printf(" kernproc_off=0x%llx", kernproc ? kernproc - gXPF.kernelBase : 0);
    printf(" rootvnode_off=0x%llx", rootvnode ? rootvnode - gXPF.kernelBase : 0);
    printf(" t1sz=0x%llx", t1sz);
    printf(" kernbase=0x%llx", gXPF.kernelBase);
    printf(" symbol_match=%s", bad == 0 ? "ALL_MATCH" : "MISMATCH");
    printf(" sanity=%s\n", (procsizeSane && cpuTtepOffSane) ? "PASS" : "FAIL");

    xpf_stop();
    return 0;
}
