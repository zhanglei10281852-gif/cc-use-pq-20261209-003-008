/*
 * User-space audit module for the compatibility bench.
 *
 * It uses the glibc ld.so auditing interface (no root, no kernel tracing
 * facility required) to record two kinds of runtime evidence:
 *
 *   BIND <symbol>  - a PLT slot is bound to a dynamic symbol name (once per
 *                    named entry, proving which published names are in use)
 *   CALL <symbol>  - an actual PLT call crosses with that symbol name (one
 *                    record per physical call, in program order)
 *
 * For the dual-interface bench the two published names alias one machine
 * code address, so only these name-bearing records can adjudicate which
 * interface was actually invoked.  The log path comes from the environment
 * and only async-signal-safe operations are used from the audit callbacks.
 */
#define _GNU_SOURCE
#include <link.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <fcntl.h>

static int logfd = -1;

static void emit(const char *kind, const char *name) {
    if (logfd < 0) {
        const char *path = getenv("DUAL_AUDIT_LOG");
        if (!path) return;
        logfd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0600);
        if (logfd < 0) return;
    }
    char buf[256];
    int n = 0;
    n += (int)strlen(strcpy(buf + n, kind));
    n += (int)strlen(strcpy(buf + n, " "));
    n += (int)strlen(strcpy(buf + n, name ? name : "?"));
    buf[n++] = '\n';
    if (write(logfd, buf, (size_t)n) < 0) {
        /* Auditing must never disturb the traced controller. */
    }
}

unsigned int la_version(unsigned int version) {
    (void)version;
    return LAV_CURRENT;
}

unsigned int la_objopen(struct link_map *map, Lmid_t lmid, uintptr_t *cookie) {
    (void)map;
    (void)lmid;
    *cookie = 1;
    return LA_FLG_BINDTO | LA_FLG_BINDFROM;
}

uintptr_t la_symbind64(Elf64_Sym *sym, unsigned int ndx, uintptr_t *refcook,
                       uintptr_t *defcook, unsigned int *flags, const char *symname) {
    (void)ndx;
    (void)refcook;
    (void)defcook;
    (void)flags;
    emit("BIND", symname);
    return sym->st_value;
}

Elf64_Addr la_x86_64_gnu_pltenter(Elf64_Sym *sym, unsigned int ndx, uintptr_t *refcook,
                                  uintptr_t *defcook, La_x86_64_regs *regs,
                                  unsigned int *flags, const char *symname,
                                  long int *framesizep) {
    (void)ndx;
    (void)refcook;
    (void)defcook;
    (void)regs;
    (void)flags;
    (void)framesizep;
    emit("CALL", symname);
    /* Returning the target address preserves the original call. */
    return sym->st_value;
}
