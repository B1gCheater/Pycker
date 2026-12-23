/* pack.c - pack container parser (memory import format + optional zstd). */
#include "pack.h"
#include <windows.h>
#include <zstd.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char g_last_error[512];

static void pack_err(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(g_last_error, sizeof(g_last_error), fmt, ap);
    va_end(ap);
    g_last_error[sizeof(g_last_error) - 1] = 0;
    fprintf(stderr, "%s\n", g_last_error);
}

const char *pack_last_error(void) {
    return g_last_error;
}

typedef struct {
    uint32_t kind;
    uint32_t flags;
    uint32_t name_len;
    uint32_t reserved;
    uint64_t size;
    char *name;
    const uint8_t *data;
} Entry;

static Entry *g_entries;
static uint32_t g_count;

static uint32_t rd32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint64_t rd64(const uint8_t *p) {
    return (uint64_t)rd32(p) | ((uint64_t)rd32(p + 4) << 32);
}

static int name_eq_ci(const Entry *e, const char *s) {
    size_t n = strlen(s);
    if (n != e->name_len) return 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char a = (unsigned char)e->name[i];
        unsigned char b = (unsigned char)s[i];
        if (a >= 'A' && a <= 'Z') a += 32;
        if (b >= 'A' && b <= 'Z') b += 32;
        if (a != b) return 0;
    }
    return 1;
}

int pack_open(const uint8_t *base, size_t len) {
    if (!base || len < 32) {
        pack_err("pycker: inner container too short");
        return -1;
    }
    if (rd32(base) != PACK_MAGIC) {
        pack_err("pycker: bad inner magic (expected PYCK)");
        return -1;
    }
    if (rd32(base + 4) != PACK_VERSION) {
        pack_err("pycker: unsupported inner version %u", rd32(base + 4));
        return -1;
    }
    uint32_t count = rd32(base + 12);
    if (count == 0 || count > 4096) {
        pack_err("pycker: bad entry count %u", count);
        return -1;
    }

    Entry *ents = (Entry *)calloc(count, sizeof(Entry));
    if (!ents) {
        pack_err("pycker: out of memory for %u entries", count);
        return -1;
    }

    size_t off = 32;
    for (uint32_t i = 0; i < count; i++) {
        if (off + 24 > len) goto bad;
        Entry *e = &ents[i];
        e->kind = rd32(base + off);
        e->flags = rd32(base + off + 4);
        e->name_len = rd32(base + off + 8);
        e->reserved = rd32(base + off + 12);
        e->size = rd64(base + off + 16);
        off += 24;
        if (e->name_len == 0 || e->name_len > 255 || off + e->name_len > len) goto bad;
        e->name = (char *)malloc(e->name_len + 1);
        if (!e->name) goto bad;
        memcpy(e->name, base + off, e->name_len);
        e->name[e->name_len] = '\0';
        off += e->name_len;
        if (e->size > len - off) goto bad;
        e->data = base + off;
        off += (size_t)e->size;
    }
    g_entries = ents;
    g_count = count;
    return 0;
bad:
    pack_err("pycker: malformed inner container (entry %u)", (unsigned)0);
    for (uint32_t i = 0; i < count; i++) free(ents[i].name);
    free(ents);
    return -1;
}

uint32_t pack_count(void) { return g_count; }
const PackEntry *pack_entry(uint32_t i) {
    return (i < g_count) ? (const PackEntry *)&g_entries[i] : NULL;
}

/* ---- outer container -------------------------------------------------- */

#define OUTER_HEADER_SIZE 48

static uint8_t *g_decompressed;

int pack_load(const uint8_t *section, size_t len) {
    if (!section || len < 8) {
        pack_err("pycker: pack payload too short");
        return -1;
    }

    /* legacy / --no-compress: inner pack directly in the .pyck section */
    if (memcmp(section, "PYCK", 4) == 0) {
        return pack_open(section, len);
    }

    if (memcmp(section, "PZCK", 4) != 0) {
        pack_err("pycker: bad pack magic");
        return -1;
    }
    if (len < OUTER_HEADER_SIZE) {
        pack_err("pycker: truncated pack header");
        return -1;
    }
    uint32_t version = rd32(section + 4);
    uint32_t codec = rd32(section + 8);
    uint32_t flags = rd32(section + 12);
    uint64_t raw_size = rd64(section + 16);
    uint64_t comp_size = rd64(section + 24);
    (void)flags;
    if (version != 2) {
        pack_err("pycker: unsupported pack version %u", version);
        return -1;
    }
    const uint8_t *payload = section + OUTER_HEADER_SIZE;
    if (comp_size > len - OUTER_HEADER_SIZE || raw_size == 0 || raw_size > (1ull << 32)) {
        pack_err("pycker: corrupt pack header (raw=%llu comp=%llu)",
                 (unsigned long long)raw_size, (unsigned long long)comp_size);
        return -1;
    }

    if (codec == 0) {
        return pack_open(payload, (size_t)raw_size);
    }
    if (codec == 1) {
        uint8_t *dst = (uint8_t *)VirtualAlloc(NULL, (SIZE_T)raw_size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (!dst) {
            pack_err("pycker: cannot allocate %llu bytes for pack", (unsigned long long)raw_size);
            return -1;
        }
        size_t r = ZSTD_decompress(dst, (size_t)raw_size, payload, (size_t)comp_size);
        if (ZSTD_isError(r)) {
            pack_err("pycker: zstd decompress failed: %s", ZSTD_getErrorName(r));
            VirtualFree(dst, 0, MEM_RELEASE);
            return -1;
        }
        if (r != (size_t)raw_size) {
            pack_err("pycker: zstd size mismatch (%zu != %llu)", r, (unsigned long long)raw_size);
            VirtualFree(dst, 0, MEM_RELEASE);
            return -1;
        }
        g_decompressed = dst;
        if (pack_open(dst, (size_t)raw_size) != 0) return -1;
        /* pack entries point into dst, which lives for the process lifetime;
           nothing writes to it after this point, so make it read-only. */
        DWORD old_prot;
        VirtualProtect(dst, (SIZE_T)raw_size, PAGE_READONLY, &old_prot);
        return 0;
    }
    pack_err("pycker: unsupported pack codec %u", codec);
    return -1;
}

const PackEntry *pack_find_name(const char *name) {
    for (uint32_t i = 0; i < g_count; i++) {
        if (name_eq_ci(&g_entries[i], name)) return (const PackEntry *)&g_entries[i];
    }
    return NULL;
}

static const PackEntry *find_mod_kind(const char *modname, uint32_t kind, int *is_pkg) {
    char path[300];
    size_t n = strlen(modname);
    if (n == 0 || n > 200) return NULL;
    for (size_t i = 0; i <= n; i++) path[i] = (modname[i] == '.') ? '/' : modname[i];

    char cand[320];
    /* package: a/b/__init__.pyc */
    memcpy(cand, path, n);
    memcpy(cand + n, "/__init__.pyc", 14);
    for (uint32_t i = 0; i < g_count; i++) {
        if (g_entries[i].kind == kind && name_eq_ci(&g_entries[i], cand)) {
            if (is_pkg) *is_pkg = 1;
            return (const PackEntry *)&g_entries[i];
        }
    }
    /* plain module: a/b.pyc */
    memcpy(cand, path, n);
    memcpy(cand + n, ".pyc", 5);
    for (uint32_t i = 0; i < g_count; i++) {
        if (g_entries[i].kind == kind && name_eq_ci(&g_entries[i], cand)) {
            if (is_pkg) *is_pkg = 0;
            return (const PackEntry *)&g_entries[i];
        }
    }
    return NULL;
}

const PackEntry *pack_find_mod(const char *modname, int *is_pkg) {
    return find_mod_kind(modname, PACK_KIND_PYC, is_pkg);
}

const PackEntry *pack_find_app_mod(const char *modname, int *is_pkg) {
    return find_mod_kind(modname, PACK_KIND_APP_MOD, is_pkg);
}

const PackEntry *pack_find_pyd(const char *modname) {
    const char *dot = strrchr(modname, '.');
    const char *shortname = dot ? dot + 1 : modname;
    char cand[200];
    size_t n = strlen(shortname);
    if (n == 0 || n > 180) return NULL;
    memcpy(cand, shortname, n);
    memcpy(cand + n, ".pyd", 5);
    for (uint32_t i = 0; i < g_count; i++) {
        if (g_entries[i].kind == PACK_KIND_PYD && name_eq_ci(&g_entries[i], cand)) {
            return (const PackEntry *)&g_entries[i];
        }
    }
    return NULL;
}

const PackEntry *pack_find_app(void) {
    for (uint32_t i = 0; i < g_count; i++) {
        if (g_entries[i].kind == PACK_KIND_APP) return (const PackEntry *)&g_entries[i];
    }
    return NULL;
}
