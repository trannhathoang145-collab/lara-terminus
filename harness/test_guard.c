//
//  test_guard.c — CI unit test for lara/kexploit/offset_guard.h with mock data
//
//  Compiles the exact same rules the app uses at the Apply/RemoteCall entry
//  points and feeds it simulated device states:
//    * the exact post-round-2 resolved state (allow)
//    * the broken on-device state observed before the fix (procsize == 0 -> block)
//    * dict-style failure states (cpu_ttep == 0, missing rootvnode, insane
//      procsize, zero symbol offsets, t1sz == 0 -> block)
//
//  Exit code 0 = GUARD_TEST_PASS, 1 = GUARD_TEST_FAIL.
//

#include "../lara/kexploit/offset_guard.h"
#include <stdio.h>
#include <string.h>

static int failures = 0;

static void check(const char *name, bool got, bool want, const char *wantReason, const char *gotReason)
{
    bool pass = (got == want) && (!wantReason || (gotReason && strcmp(gotReason, wantReason) == 0));
    printf("%-58s %s\n", name, pass ? "PASS" : "FAIL");
    if (!pass) failures++;
}

int main(void)
{
    lara_kernoffsets_t ok = {
        // the exact on-device values for iPhone18,2 / 24B156 after the
        // round-2 fix (XPF + harness-verified 24B156 fallbacks applied)
        .allproc_off   = 0x47f0940,
        .kernproc_off  = 0xf04fa8,
        .rootvnode_off = 0x4803820,
        .procsize      = 0x768,
        .cpu_ttep_off  = 0x1234,   // placeholder, real value comes from the harness
        .t1sz_boot     = 0x19,
    };

    // 1. Everything resolved -> allow.
    check("all-resolved -> allow", lara_kernoffsets_apply_ready(&ok, NULL), true, NULL, NULL);

    // 2. procsize == 0 (the exact broken state observed on device) -> block.
    lara_kernoffsets_t t = ok; t.procsize = 0;
    const char *r = NULL;
    check("procsize==0 (device log state) -> block", lara_kernoffsets_apply_ready(&t, &r), false, "procsize", r);

    // 3. cpu_ttep unresolved (XPF dict "translation" failure) -> block.
    t = ok; r = NULL;
    t.cpu_ttep_off = 0;
    check("cpu_ttep==0 (translation-set failure) -> block", lara_kernoffsets_apply_ready(&t, &r), false, "cpu_ttep", r);

    // 4. rootvnode missing -> block.
    t = ok; r = NULL;
    t.rootvnode_off = 0;
    check("rootvnode==0 -> block", lara_kernoffsets_apply_ready(&t, &r), false, "rootvnode", r);

    // 5. allproc missing -> block.
    t = ok; r = NULL;
    t.allproc_off = 0;
    check("allproc==0 -> block", lara_kernoffsets_apply_ready(&t, &r), false, "allproc", r);

    // 6. kernproc missing -> block.
    t = ok; r = NULL;
    t.kernproc_off = 0;
    check("kernproc==0 -> block", lara_kernoffsets_apply_ready(&t, &r), false, "kernproc", r);

    // 7. procsize out of the sanity window -> block.
    t = ok; r = NULL;
    t.procsize = 0x50000;
    check("procsize=0x50000 (insane) -> block", lara_kernoffsets_apply_ready(&t, &r), false, "procsize", r);

    // 8. procsize just inside the sanity window -> allow.
    t = ok; t.procsize = 0x800;
    check("procsize=0x800 (lower bound) -> allow", lara_kernoffsets_apply_ready(&t, NULL), true, NULL, NULL);
    t = ok; t.procsize = 0x4000;
    check("procsize=0x4000 (upper bound) -> allow", lara_kernoffsets_apply_ready(&t, NULL), true, NULL, NULL);
    t = ok; t.procsize = 0x7ff;
    r = NULL;
    check("procsize=0x7ff (below window) -> block", lara_kernoffsets_apply_ready(&t, &r), false, "procsize", r);

    // 9. symbol offset beyond the kernel image -> block.
    t = ok; r = NULL;
    t.allproc_off = 0x6000000;
    check("allproc=0x6000000 (outside image) -> block", lara_kernoffsets_apply_ready(&t, &r), false, "allproc", r);

    // 10. t1sz_boot == 0 (stale/absent) -> block.
    t = ok; r = NULL;
    t.t1sz_boot = 0;
    check("t1sz_boot==0 -> block", lara_kernoffsets_apply_ready(&t, &r), false, "t1sz_boot", r);

    // 11. everything zero (fresh install, kernelcache not imported) -> block.
    lara_kernoffsets_t zero = {0};
    r = NULL;
    check("all-zero (fresh install) -> block", lara_kernoffsets_apply_ready(&zero, &r), false, "allproc", r);

    printf("%s\n", failures == 0 ? "GUARD_TEST_PASS" : "GUARD_TEST_FAIL");
    return failures == 0 ? 0 : 1;
}
