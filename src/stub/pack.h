/* pack.h - read-only access to the pack embedded in the stub's .pyck section. */
#ifndef PYCKER_PACK_H
#define PYCKER_PACK_H

#include <stdint.h>
#include <stddef.h>

#define PACK_MAGIC   0x4B435950u   /* "PYCK", little endian */
#define PACK_VERSION 1u

enum {
    PACK_KIND_CORE   = 1,  /* runtime DLL loaded at startup (python314 + vcruntime) */
    PACK_KIND_NATIVE = 2,  /* native dependency DLL, loaded on demand */
    PACK_KIND_PYD    = 3,  /* extension module, loaded on demand */
    PACK_KIND_PYC    = 4,  /* stdlib .pyc module */
    PACK_KIND_APP    = 5,  /* entry script (UTF-8 source) */
    PACK_KIND_APP_MOD = 6, /* local application .pyc module */
};

#define PACK_ENTRY_IS_PKG 1u

typedef struct {
    uint32_t kind;
    uint32_t flags;
    uint32_t name_len;
    uint32_t reserved;
    uint64_t size;
    char *name;              /* NUL-terminated copy, as stored in the pack */
    const uint8_t *data;
} PackEntry;

/* Load a pack section: either a legacy raw pack ("PYCK" v1) or the outer
   container ("PZCK" v2: 48-byte header + codec payload, codec 0=raw,
   1=zstd). Decompressed data is kept alive for the process lifetime. */
int pack_load(const uint8_t *section, size_t len);

/* Parse an inner, uncompressed pack blob. Returns 0 on success, -1 on error. */
int pack_open(const uint8_t *base, size_t len);

/* Human readable description of the last pack error (never NULL). */
const char *pack_last_error(void);

uint32_t pack_count(void);
const PackEntry *pack_entry(uint32_t i);

/* Case-insensitive lookup by exact entry name (DLL / PYD / APP). */
const PackEntry *pack_find_name(const char *name);

/* Look up a stdlib module ("json", "encodings.aliases"). */
const PackEntry *pack_find_mod(const char *modname, int *is_pkg);

/* Look up a local application module ("pkg.mod"); searched before stdlib. */
const PackEntry *pack_find_app_mod(const char *modname, int *is_pkg);

/* Look up an extension module ("_socket" -> "_socket.pyd"). */
const PackEntry *pack_find_pyd(const char *modname);

/* First entry of a kind (used to find the entry script). */
const PackEntry *pack_find_app(void);

#endif /* PYCKER_PACK_H */
