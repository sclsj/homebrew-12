/* Exact private Apple arm64 libedit probe. The Python supervisor makes all policy decisions. */
#include <dlfcn.h>
#include <histedit.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach/machine.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define MAX_IMAGES 1024u
#define MAX_PATH_BYTES 4096u
#define MAX_COMMAND_BYTES (1024u * 1024u)
static _Atomic unsigned adds, removes;
static const struct mach_header *initial_headers[MAX_IMAGES];
static char initial_paths[MAX_IMAGES][MAX_PATH_BYTES];

static void add(const struct mach_header *m, intptr_t s) { (void)m; (void)s; (void)atomic_fetch_add(&adds, 1); }
static void remove_image(const struct mach_header *m, intptr_t s) { (void)m; (void)s; (void)atomic_fetch_add(&removes, 1); }

static int uuid(const struct mach_header *base, uint8_t out[16]) {
    if (!base || base->magic != MH_MAGIC_64 || base->cputype != CPU_TYPE_ARM64 || base->filetype != MH_DYLIB)
        return 0;
    const struct mach_header_64 *h = (const struct mach_header_64 *)base;
    if (h->sizeofcmds > MAX_COMMAND_BYTES || !h->ncmds || h->ncmds > h->sizeofcmds / sizeof(struct load_command))
        return 0;
    const uint8_t *start = (const uint8_t *)(h + 1);
    size_t offset = 0;
    unsigned count = 0;
    for (uint32_t i = 0; i < h->ncmds; i++) {
        struct load_command c;
        if (h->sizeofcmds - offset < sizeof(c)) return 0;
        memcpy(&c, start + offset, sizeof(c));
        if (c.cmdsize < sizeof(c) || (c.cmdsize & 7u) || c.cmdsize > h->sizeofcmds - offset) return 0;
        if (c.cmd == LC_UUID) {
            if (++count != 1 || c.cmdsize != sizeof(struct uuid_command)) return 0;
            memcpy(out, start + offset + sizeof(c), 16);
        }
        offset += c.cmdsize;
    }
    return count == 1 && offset == h->sizeofcmds;
}

static void hex(const void *memory, size_t n) {
    const uint8_t *p = memory;
    for (size_t i = 0; i < n; i++) printf("%02x", (unsigned)p[i]);
}
static int good_path(const char *s) {
    return s && s[0] == '/' && strnlen(s, MAX_PATH_BYTES) < MAX_PATH_BYTES;
}

int main(void) {
    /* Fixed, single-thread caller. Refuse image changes rather than depending
       on an iteration of a concurrently mutating dyld image array. */
    _dyld_register_func_for_remove_image(remove_image);
    _dyld_register_func_for_add_image(add);
    uint32_t n = _dyld_image_count();
    if (!n || n > MAX_IMAGES || atomic_load(&adds) != n || atomic_load(&removes)) return 71;
    for (uint32_t i = 0; i < n; i++) {
        const char *p = _dyld_get_image_name(i);
        initial_headers[i] = _dyld_get_image_header(i);
        if (!initial_headers[i] || !good_path(p)) return 72;
        memcpy(initial_paths[i], p, strlen(p) + 1);
    }
    Dl_info info = {0};
    void *address = (void *)(uintptr_t)&el_init;
#if defined(__has_feature)
# if __has_feature(ptrauth_calls)
#  error "The witness must be compiled as plain arm64, not an authenticated ABI."
# endif
#endif
    if (!dladdr(address, &info) || !info.dli_fbase || !good_path(info.dli_fname)) return 73;
    uint8_t before_bound_uuid[16], after_bound_uuid[16];
    if (!uuid(info.dli_fbase, before_bound_uuid)) return 73;
    unsigned binds = 0;
    for (uint32_t i = 0; i < n; i++) binds += initial_headers[i] == (const struct mach_header *)info.dli_fbase;
    if (binds != 1) return 74;

    /* Do not dlopen, look up, or otherwise inject the system curses candidate. */
    EditLine *el = el_init("libedit-exact-loaded-image-witness", stdin, stdout, stderr);
    if (!el) return 75;
    el_end(el);
    Dl_info final = {0};
    if (!dladdr(address, &final) || final.dli_fbase != info.dli_fbase || !good_path(final.dli_fname) ||
        strcmp(info.dli_fname, final.dli_fname) || !uuid(final.dli_fbase, after_bound_uuid) ||
        memcmp(before_bound_uuid, after_bound_uuid, sizeof(before_bound_uuid))) return 76;
    if (_dyld_image_count() != n || atomic_load(&adds) != n || atomic_load(&removes)) return 77;
    for (uint32_t i = 0; i < n; i++) {
        const char *p = _dyld_get_image_name(i);
        if (!good_path(p) || _dyld_get_image_header(i) != initial_headers[i] || strcmp(p, initial_paths[i]))
            return 78;
    }

    /* The line protocol stays on an anonymous private pipe. No raw pointers. */
    printf("LIBEDIT-WITNESS-1\nA\t"); hex(final.dli_fname, strlen(final.dli_fname)); putchar('\n');
    for (uint32_t i = 0; i < n; i++) {
        uint8_t u[16];
        printf("I\t%u\t", initial_headers[i] == (const struct mach_header *)final.dli_fbase);
        if (uuid(initial_headers[i], u)) hex(u, sizeof(u)); else putchar('-');
        putchar('\t'); hex(initial_paths[i], strlen(initial_paths[i])); putchar('\n');
    }
    if (_dyld_image_count() != n || atomic_load(&adds) != n || atomic_load(&removes)) return 79;
    return fflush(stdout) || ferror(stdout) ? 80 : 0;
}
