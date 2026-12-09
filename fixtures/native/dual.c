#include <dlfcn.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

typedef int (*curve)(int);

struct dual_sample {
    uint32_t magic;
    uint16_t abi;
    uint16_t size;
    uint32_t generation;
    int32_t ambient;
    int32_t inlet;
    int32_t output;
    uint32_t flags;
    uint32_t reserved;
    curve selected;
};

_Static_assert(sizeof(struct dual_sample) == 40, "dual frame width");
_Static_assert(offsetof(struct dual_sample, selected) == 32, "dual pointer offset");
volatile struct dual_sample live_state = { .magic = 0x544e4556, .abi = 1, .size = 40 };

/* Published by libduo.so as two names over one machine-code entry. */
extern int legacy_profile(int inlet);
extern int modern_profile(int inlet);

static curve legacy_entry;
static curve modern_entry;

/*
 * Each interface is exercised through a real, no-inline PLT call so the
 * ld.so audit module records the published name on every call.  The frame's
 * function pointer is populated once from dlsym during startup (a BIND event
 * that precedes every checkpoint and therefore never enters the per-phase
 * call evidence), which keeps the controller's relocation table free of
 * GLOB_DAT entries and leaves both names in the lazily-bound, audit-visible
 * .plt.  Both names resolve to the same machine address: the entry-channel
 * evidence alone cannot adjudicate which interface was used.
 */
__attribute__((noinline)) static int call_legacy(int inlet) {
    live_state.selected = legacy_entry;
    return legacy_profile(inlet);
}

__attribute__((noinline)) static int call_modern(int inlet) {
    live_state.selected = modern_entry;
    return modern_profile(inlet);
}

static void observe(unsigned generation, int ambient, int inlet, unsigned flags,
                    int (*runner)(int)) {
    live_state.generation = generation;
    live_state.ambient = ambient;
    live_state.inlet = inlet;
    live_state.output = runner(inlet);
    live_state.flags = flags;
}

static int hold(unsigned phase) {
    char line[32];
    return printf("HOLD %u\n", phase) > 0 && fflush(stdout) == 0 &&
        fgets(line, sizeof(line), stdin) && strcmp(line, "continue\n") == 0;
}

int main(int argc, char **argv) {
    if (argc != 2) return 64;
    const char *mode = argv[1];
    if (strcmp(mode, "legacy") != 0 && strcmp(mode, "modern") != 0 &&
        strcmp(mode, "switch") != 0) {
        return 68;
    }

    void *duo = dlopen("./libduo.so", RTLD_NOW | RTLD_LOCAL);
    if (!duo) return 65;
    legacy_entry = (curve)dlsym(duo, "legacy_profile");
    modern_entry = (curve)dlsym(duo, "modern_profile");
    if (!legacy_entry || !modern_entry) return 66;

    /* The switch bench opens on the old interface and then formally adopts
       the new interface at the settled operating point. */
    int (*opening)(int) = strcmp(mode, "modern") == 0 ? call_modern : call_legacy;
    int (*settled)(int) = strcmp(mode, "legacy") == 0 ? call_legacy : call_modern;

    observe(1, 215, 220, 1, opening);
    if (!hold(1)) return 67;
    observe(2, 215, 225, 0, settled);
    if (!hold(2)) return 69;
    dlclose(duo);
    return 0;
}
