#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#define NOB_IMPLEMENTATION
#include "vendor/nob.h"

int main(int argc, char **argv)
{
    Nob_Cmd cmd = {0};
    const char *cc = getenv("CC");
    const char *task = argc > 1 ? argv[1] : "test";
    bool sanitize = strcmp(task, "sanitize") == 0;
    bool test = strcmp(task, "test") == 0 || sanitize;
    bool parity = strcmp(task, "parity-probe") == 0;
    if (argc > 2 || (!test && !parity && strcmp(task, "build") != 0)) {
        nob_log(NOB_ERROR, "usage: %s [build|test|sanitize|parity-probe]", argv[0]);
        return 2;
    }
    if (!nob_mkdir_if_not_exists("build")) return 1;
    const char *sources[] = {
        "src/wire.c", "src/commitment.c", "src/difficulty.c", "vendor/blake3/blake3.c",
        "vendor/blake3/blake3_dispatch.c", "vendor/blake3/blake3_portable.c"
    };
    const char *objects[] = {
        "build/wire.o", "build/commitment.o", "build/difficulty.o", "build/blake3.o",
        "build/blake3_dispatch.o", "build/blake3_portable.o"
    };
    for (size_t i = 0; i < sizeof sources / sizeof sources[0]; ++i) {
        nob_cmd_append(&cmd, cc && *cc ? cc : "cc", "-std=c99", "-Wall", "-Wextra",
                       "-Werror", "-O2", "-Isrc", "-Ivendor/blake3");
        if (i < 3) nob_cmd_append(&cmd, "-pedantic");
        else nob_cmd_append(&cmd, "-DBLAKE3_NO_SSE2", "-DBLAKE3_NO_SSE41",
                            "-DBLAKE3_NO_AVX2", "-DBLAKE3_NO_AVX512", "-DBLAKE3_USE_NEON=0");
        if (sanitize)
            nob_cmd_append(&cmd, "-O1", "-g", "-fsanitize=address,undefined",
                           "-fno-omit-frame-pointer");
        nob_cmd_append(&cmd, "-c", sources[i], "-o", objects[i]);
        if (!nob_cmd_run(&cmd)) return 1;
    }
    nob_cmd_append(&cmd, "ar", "rcs", "build/libscruple.a");
    for (size_t i = 0; i < sizeof objects / sizeof objects[0]; ++i)
        nob_cmd_append(&cmd, objects[i]);
    if (!nob_cmd_run(&cmd)) return 1;
    if (!test && !parity) return 0;
    nob_cmd_append(&cmd, cc && *cc ? cc : "cc", "-std=c99", "-pedantic",
                   "-Wall", "-Wextra", "-Werror", "-Isrc");
    if (sanitize) nob_cmd_append(&cmd, "-fsanitize=address,undefined");
    nob_cmd_append(&cmd, parity ? "tests/parity/probe.c" : "tests/wire.c",
                   "build/libscruple.a", "-o", parity ? "build/parity-probe" : "build/wire-test");
    if (!nob_cmd_run(&cmd)) return 1;
    if (parity) return 0;
    nob_cmd_append(&cmd, "build/wire-test");
    return nob_cmd_run(&cmd) ? 0 : 1;
}
