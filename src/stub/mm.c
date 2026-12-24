/* mm.c - minimal x64 PE manual mapper for the embedded CPython runtime.
 *
 * Handles: section mapping, base relocations, imports (recursive for embedded
 * modules), export lookup (with forwarders), static TLS (index + per-thread
 * block + TLS callbacks), LoadConfig fixups (security cookie + CFG pointers),
 * x64 exception tables, DllMain, and thread-create interception so new threads
 * get their static TLS block.
 */
#include "mm.h"
#include "stub.h"

#include <tlhelp32.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>

#define MAX_MODULES 160
#define MAX_TLS_MODS 32

typedef struct {
    char name[64];              /* lowercase base name, e.g. "python314.dll" */
    void *base;
    size_t size;
    int manual;
    int ready;
    HMODULE hmod;

    /* static TLS (only for manual modules) */
    int has_tls;
    DWORD tls_index;
    const uint8_t *tls_raw;
    size_t tls_raw_size;
    size_t tls_zero;
    uint64_t *tls_callbacks;    /* absolute pointers inside mapped image */
} Mod;

static Mod g_mods[MAX_MODULES];
static int g_nmods;
static int g_disk_mode;
static PackBlobFn g_blob_provider;

/* CFG trampolines */
static void *g_guard_check;
static void *g_guard_dispatch;

/* Real thread APIs for the interception wrappers. */
typedef HANDLE (WINAPI *CreateThread_fn)(LPSECURITY_ATTRIBUTES, SIZE_T, LPTHREAD_START_ROUTINE, LPVOID, DWORD, LPDWORD);
typedef uintptr_t (__cdecl *beginthreadex_fn)(void *, unsigned, unsigned (__stdcall *)(void *), void *, unsigned, unsigned *);
static CreateThread_fn g_real_CreateThread;
static beginthreadex_fn g_real_beginthreadex;

/* ---- small helpers ---------------------------------------------------- */

static int g_verbose;
static void mm_log(const char *fmt, ...) {
    if (!g_verbose) return;
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
}

static void base_name_lower(const char *path, char *out, size_t cap) {
    const char *s = path;
    for (const char *p = path; *p; p++) {
        if (*p == '\\' || *p == '/') s = p + 1;
    }
    size_t i = 0;
    for (; s[i] && i + 1 < cap; i++) {
        char c = s[i];
        if (c >= 'A' && c <= 'Z') c += 32;
        out[i] = c;
    }
    out[i] = 0;
    /* strip trailing ".dll" is NOT done: import names include .dll */
}

static Mod *find_mod(const char *lname) {
    for (int i = 0; i < g_nmods; i++) {
        if (strcmp(g_mods[i].name, lname) == 0) return &g_mods[i];
    }
    return NULL;
}

static Mod *find_mod_by_base(void *base) {
    for (int i = 0; i < g_nmods; i++) {
        if (g_mods[i].base == base) return &g_mods[i];
    }
    return NULL;
}

static void *rva_to_ptr(void *base, uint32_t rva) {
    return (uint8_t *)base + rva;
}

static size_t align_up(size_t v, size_t a) { return (v + a - 1) & ~(a - 1); }

/* ---- export table ----------------------------------------------------- */

static void *resolve_forwarder(void *base, const char *fwd, int depth);

static void *export_lookup(void *base, const char *name, int depth) {
    if (depth > 8) return NULL;
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return NULL;
    IMAGE_NT_HEADERS64 *nt = (IMAGE_NT_HEADERS64 *)((uint8_t *)base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return NULL;

    IMAGE_DATA_DIRECTORY *dir = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (dir->VirtualAddress == 0 || dir->Size == 0) return NULL;
    IMAGE_EXPORT_DIRECTORY *exp = (IMAGE_EXPORT_DIRECTORY *)rva_to_ptr(base, dir->VirtualAddress);
    uint32_t *names = (uint32_t *)rva_to_ptr(base, exp->AddressOfNames);
    uint16_t *ords = (uint16_t *)rva_to_ptr(base, exp->AddressOfNameOrdinals);
    uint32_t *funcs = (uint32_t *)rva_to_ptr(base, exp->AddressOfFunctions);

    for (DWORD i = 0; i < exp->NumberOfNames; i++) {
        const char *n = (const char *)rva_to_ptr(base, names[i]);
        if (strcmp(n, name) == 0) {
            uint32_t frva = funcs[ords[i]];
            if (frva == 0) return NULL;
            if (frva >= dir->VirtualAddress && frva < dir->VirtualAddress + dir->Size) {
                return resolve_forwarder(base, (const char *)rva_to_ptr(base, frva), depth + 1);
            }
            return rva_to_ptr(base, frva);
        }
    }
    return NULL;
}

static void *export_lookup_ordinal(void *base, WORD ordinal, int depth) {
    if (depth > 8) return NULL;
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return NULL;
    IMAGE_NT_HEADERS64 *nt = (IMAGE_NT_HEADERS64 *)((uint8_t *)base + dos->e_lfanew);
    IMAGE_DATA_DIRECTORY *dir = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (dir->VirtualAddress == 0 || dir->Size == 0) return NULL;
    IMAGE_EXPORT_DIRECTORY *exp = (IMAGE_EXPORT_DIRECTORY *)rva_to_ptr(base, dir->VirtualAddress);
    if (ordinal < exp->Base) return NULL;
    DWORD idx = (DWORD)ordinal - exp->Base;
    if (idx >= exp->NumberOfFunctions) return NULL;
    uint32_t *funcs = (uint32_t *)rva_to_ptr(base, exp->AddressOfFunctions);
    uint32_t frva = funcs[idx];
    if (frva == 0) return NULL;
    if (frva >= dir->VirtualAddress && frva < dir->VirtualAddress + dir->Size) {
        return resolve_forwarder(base, (const char *)rva_to_ptr(base, frva), depth + 1);
    }
    return rva_to_ptr(base, frva);
}

static void *resolve_forwarder(void *base, const char *fwd, int depth) {
    (void)base;
    const char *dot = strchr(fwd, '.');
    if (!dot) return NULL;
    char dll[128];
    size_t n = (size_t)(dot - fwd);
    if (n > 100) return NULL;
    memcpy(dll, fwd, n);
    dll[n] = 0;
    /* forwarder module names usually omit ".dll" */
    if (!strchr(dll, '.')) strcat(dll, ".dll");
    void *target = mm_get_or_load(dll);
    if (!target) return NULL;
    Mod *tm = find_mod_by_base(target);
    if (tm && tm->manual) return export_lookup(target, dot + 1, depth);
    return (void *)GetProcAddress((HMODULE)target, dot + 1);
}

void *mm_get_export(void *base, const char *name) {
    Mod *m = find_mod_by_base(base);
    if (m && m->manual) return export_lookup(base, name, 0);
    return (void *)GetProcAddress((HMODULE)base, name);
}

static void *get_export_ordinal(void *base, WORD ordinal) {
    Mod *m = find_mod_by_base(base);
    if (m && m->manual) return export_lookup_ordinal(base, ordinal, 0);
    return (void *)GetProcAddress((HMODULE)base, (LPCSTR)(uintptr_t)ordinal);
}

int mm_is_manual(void *base) {
    Mod *m = find_mod_by_base(base);
    return m ? m->manual : 0;
}

/* ---- system / embedded module resolution ------------------------------ */

static void *system_load(const char *name) {
    wchar_t wname[128];
    int i = 0;
    for (; name[i] && i < 120; i++) wname[i] = (wchar_t)(unsigned char)name[i];
    wname[i] = 0;
    HMODULE h = LoadLibraryExW(wname, NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    return (void *)h;
}

static Mod *add_simple_mod(const char *lname, void *base) {
    if (g_nmods >= MAX_MODULES) return NULL;
    Mod *m = &g_mods[g_nmods++];
    memset(m, 0, sizeof(*m));
    strncpy(m->name, lname, sizeof(m->name) - 1);
    m->base = base;
    m->hmod = (HMODULE)base;
    m->manual = 0;
    m->ready = 1;
    return m;
}

static void *disk_load_embedded(const char *lname) {
    /* dev mode: load the real DLL/PYD from <exe_dir>\pyembed\<name> */
    wchar_t dir[MAX_PATH];
    if (!get_exe_dir_w(dir, MAX_PATH)) return NULL;
    wchar_t full[MAX_PATH + 160];
    _snwprintf(full, MAX_PATH + 160, L"%ls\\pyembed\\%hs", dir, lname);
    full[MAX_PATH + 159] = 0;
    DWORD attr = GetFileAttributesW(full);
    if (attr == INVALID_FILE_ATTRIBUTES) return NULL;
    HMODULE h = LoadLibraryExW(full, NULL, LOAD_WITH_ALTERED_SEARCH_PATH);
    mm_log("[mm] disk-loaded %ls -> %p\n", full, (void *)h);
    return (void *)h;
}

void *mm_get_or_load(const char *name) {
    char lname[64];
    base_name_lower(name, lname, sizeof(lname));
    Mod *m = find_mod(lname);
    if (m) {
        if (!m->ready) {
            fprintf(stderr, "pycker: circular/unready module dependency: %s\n", lname);
            return NULL;
        }
        return m->base;
    }

    /* embedded first (also in disk mode: use the on-disk copy next to the exe) */
    size_t blob_size = 0;
    const uint8_t *blob = g_blob_provider ? g_blob_provider(lname, &blob_size) : NULL;

    if (g_disk_mode && blob) {
        void *h = disk_load_embedded(lname);
        if (h) { add_simple_mod(lname, h); return h; }
        fprintf(stderr, "pycker: dev mode: %s not found under <exe_dir>\\pyembed, falling back to pack\n", lname);
    }
    if (blob) {
        return mm_load_blob(lname, blob, blob_size);
    }
    void *h = system_load(lname);
    if (!h) {
        fprintf(stderr, "pycker: cannot resolve module %s (err %lu)\n", lname, GetLastError());
        return NULL;
    }
    add_simple_mod(lname, h);
    mm_log("[mm] system-loaded %s -> %p\n", lname, h);
    return h;
}

/* ---- thread interception ---------------------------------------------- */

typedef struct {
    void *fn;     /* LPTHREAD_START_ROUTINE or beginthreadex start address */
    void *arg;
    int kind;     /* 0 = CreateThread, 1 = _beginthreadex */
    void *old_tls_vec;
} ThrCtx;

static DWORD WINAPI thr_trampoline_ct(LPVOID p) {
    ThrCtx *ctx = (ThrCtx *)p;
    ctx->old_tls_vec = mm_thread_attach();
    DWORD rc = ((LPTHREAD_START_ROUTINE)ctx->fn)(ctx->arg);
    mm_thread_detach(ctx->old_tls_vec);
    free(ctx);
    return rc;
}

static unsigned __stdcall thr_trampoline_bt(void *p) {
    ThrCtx *ctx = (ThrCtx *)p;
    ctx->old_tls_vec = mm_thread_attach();
    unsigned rc = ((unsigned (__stdcall *)(void *))ctx->fn)(ctx->arg);
    mm_thread_detach(ctx->old_tls_vec);
    free(ctx);
    return rc;
}

static HANDLE WINAPI wrap_CreateThread(LPSECURITY_ATTRIBUTES sa, SIZE_T stack, LPTHREAD_START_ROUTINE fn,
                                       LPVOID arg, DWORD flags, LPDWORD tid) {
    if (!g_real_CreateThread) return NULL;
    ThrCtx *ctx = (ThrCtx *)malloc(sizeof(ThrCtx));
    if (!ctx) return NULL;
    ctx->fn = (void *)fn;
    ctx->arg = arg;
    ctx->kind = 0;
    HANDLE h = g_real_CreateThread(sa, stack, thr_trampoline_ct, ctx, flags, tid);
    if (!h) free(ctx);
    return h;
}

static uintptr_t __cdecl wrap_beginthreadex(void *sa, unsigned stack, unsigned (__stdcall *fn)(void *),
                                            void *arg, unsigned flags, unsigned *tid) {
    if (!g_real_beginthreadex) return 0;
    ThrCtx *ctx = (ThrCtx *)malloc(sizeof(ThrCtx));
    if (!ctx) return 0;
    ctx->fn = (void *)fn;
    ctx->arg = arg;
    ctx->kind = 1;
    uintptr_t h = g_real_beginthreadex(sa, stack, thr_trampoline_bt, ctx, flags, tid);
    if (!h) free(ctx);
    return h;
}

/* ---- import interception / loader emulation --------------------------- */
/*
 * Manually mapped modules are invisible to the Windows loader. Code that
 * introspects modules (OpenSSL locating its own config/providers, CPython's
 * dynload, ...) calls these kernel32 APIs and would otherwise fail. We route
 * the imports of in-memory modules through small wrappers that emulate the
 * loader's answers for our modules and fall back to the real API otherwise.
 */
typedef BOOL (WINAPI *pGetModuleHandleExW)(DWORD, LPCWSTR, HMODULE *);
typedef BOOL (WINAPI *pGetModuleHandleExA)(DWORD, LPCSTR, HMODULE *);
typedef DWORD (WINAPI *pGetModuleFileNameW)(HMODULE, LPWSTR, DWORD);

static pGetModuleHandleExW g_real_GetModuleHandleExW;
static pGetModuleHandleExA g_real_GetModuleHandleExA;

static void *manual_base_by_name(const char *name) {
    char lname[64];
    base_name_lower(name, lname, sizeof(lname));
    Mod *m = find_mod(lname);
    if (m && m->manual && m->ready) return m->base;
    return NULL;
}

static void *manual_base_by_addr(const void *addr) {
    for (int i = 0; i < g_nmods; i++) {
        Mod *m = &g_mods[i];
        if (!m->manual) continue;
        uint8_t *b = (uint8_t *)m->base;
        if ((const uint8_t *)addr >= b && (const uint8_t *)addr < b + m->size) return m->base;
    }
    return NULL;
}

static const char *manual_name_from_base(void *base) {
    Mod *m = find_mod_by_base(base);
    if (m && m->manual) return m->name;
    return NULL;
}

/* Look up a module the pack knows about (by base name), mapping it if needed. */
static void *embedded_load_by_any_name(const char *name) {
    if (!name || !g_blob_provider) return NULL;
    char lname[64];
    base_name_lower(name, lname, sizeof(lname));
    size_t sz = 0;
    if (!g_blob_provider(lname, &sz)) return NULL;
    if (!g_disk_mode) return mm_get_or_load(lname);
    return NULL;
}

static void *embedded_load_by_any_name_w(LPCWSTR name) {
    if (!name) return NULL;
    char ansi[260];
    int n = WideCharToMultiByte(CP_ACP, 0, name, -1, ansi, sizeof(ansi), NULL, NULL);
    if (n <= 0) return NULL;
    return embedded_load_by_any_name(ansi);
}

static BOOL WINAPI w_GetModuleHandleExW(DWORD flags, LPCWSTR name, HMODULE *out) {
    pGetModuleHandleExW real = g_real_GetModuleHandleExW;
    BOOL ok = real(flags, name, out);
    if (!ok) {
        void *manual = NULL;
        if ((flags & 4 /* GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS */) && name)
            manual = manual_base_by_addr((const void *)name);
        else if (name) {
            char ansi[260];
            if (WideCharToMultiByte(CP_ACP, 0, name, -1, ansi, sizeof(ansi), NULL, NULL) > 0)
                manual = manual_base_by_name(ansi);
        }
        if (manual) {
            if (out) *out = (HMODULE)manual;
            if (g_verbose) mm_log("[imp] GetModuleHandleExW(flags=%lx) -> emulated %p\n", (unsigned long)flags, manual);
            return TRUE;
        }
    }
    return ok;
}

static BOOL WINAPI w_GetModuleHandleExA(DWORD flags, LPCSTR name, HMODULE *out) {
    pGetModuleHandleExA real = g_real_GetModuleHandleExA;
    BOOL ok = real(flags, name, out);
    if (!ok) {
        void *manual = NULL;
        if ((flags & 4) && name)
            manual = manual_base_by_addr((const void *)name);
        else if (name)
            manual = manual_base_by_name(name);
        if (manual) {
            if (out) *out = (HMODULE)manual;
            return TRUE;
        }
    }
    return ok;
}

static HMODULE WINAPI w_GetModuleHandleW(LPCWSTR name) {
    HMODULE h = GetModuleHandleW(name);
    if (!h && name) {
        char ansi[260];
        if (WideCharToMultiByte(CP_ACP, 0, name, -1, ansi, sizeof(ansi), NULL, NULL) > 0)
            h = (HMODULE)manual_base_by_name(ansi);
    }
    return h;
}

static HMODULE WINAPI w_GetModuleHandleA(LPCSTR name) {
    HMODULE h = GetModuleHandleA(name);
    if (!h && name) h = (HMODULE)manual_base_by_name(name);
    return h;
}

static DWORD WINAPI w_GetModuleFileNameW(HMODULE h, LPWSTR buf, DWORD size) {
    DWORD r = GetModuleFileNameW(h, buf, size);
    if (r == 0) {
        const char *mn = h ? manual_name_from_base((void *)h) : NULL;
        if (mn) {
            wchar_t dir[MAX_PATH], full[MAX_PATH + 160];
            size_t len;
            get_exe_dir_w(dir, MAX_PATH);
            _snwprintf(full, MAX_PATH + 160, L"%ls\\%hs", dir, mn);
            full[MAX_PATH + 159] = 0;
            len = wcslen(full);
            if (len >= size) {
                if (size) { wcsncpy(buf, full, size); }
                SetLastError(ERROR_INSUFFICIENT_BUFFER);
                return size;
            }
            wcscpy(buf, full);
            SetLastError(0);
            return (DWORD)len;
        }
    }
    return r;
}

static DWORD WINAPI w_GetModuleFileNameA(HMODULE h, LPSTR buf, DWORD size) {
    DWORD r = GetModuleFileNameA(h, buf, size);
    if (r == 0) {
        const char *mn = h ? manual_name_from_base((void *)h) : NULL;
        if (mn) {
            char dir[MAX_PATH], full[MAX_PATH + 160];
            size_t len;
            wchar_t wdir[MAX_PATH];
            get_exe_dir_w(wdir, MAX_PATH);
            WideCharToMultiByte(CP_ACP, 0, wdir, -1, dir, MAX_PATH, NULL, NULL);
            _snprintf(full, sizeof(full), "%s\\%s", dir, mn);
            full[sizeof(full) - 1] = 0;
            len = strlen(full);
            if (len >= size) {
                if (size) { strncpy(buf, full, size); }
                SetLastError(ERROR_INSUFFICIENT_BUFFER);
                return size;
            }
            strcpy(buf, full);
            SetLastError(0);
            return (DWORD)len;
        }
    }
    return r;
}

static HMODULE WINAPI w_LoadLibraryW(LPCWSTR name) {
    void *emb = embedded_load_by_any_name_w(name);
    if (emb) return (HMODULE)emb;
    return LoadLibraryW(name);
}

static HMODULE WINAPI w_LoadLibraryA(LPCSTR name) {
    void *emb = embedded_load_by_any_name(name);
    if (emb) return (HMODULE)emb;
    return LoadLibraryA(name);
}

static HMODULE WINAPI w_LoadLibraryExW(LPCWSTR name, HANDLE file, DWORD flags) {
    void *emb = embedded_load_by_any_name_w(name);
    if (emb) return (HMODULE)emb;
    return LoadLibraryExW(name, file, flags);
}

static void *fixup_import_func(void *imp_base, const char *func, void *resolved) {
    (void)imp_base;
    /* Intercept thread creation APIs requested by in-memory modules. */
    if (strcmp(func, "CreateThread") == 0) {
        g_real_CreateThread = (CreateThread_fn)resolved;
        return (void *)&wrap_CreateThread;
    }
    if (strcmp(func, "_beginthreadex") == 0) {
        g_real_beginthreadex = (beginthreadex_fn)resolved;
        return (void *)&wrap_beginthreadex;
    }
    /* Loader-emulation for module introspection APIs. */
    if (strcmp(func, "GetModuleHandleExW") == 0) { g_real_GetModuleHandleExW = (pGetModuleHandleExW)resolved; return (void *)&w_GetModuleHandleExW; }
    if (strcmp(func, "GetModuleHandleExA") == 0) { g_real_GetModuleHandleExA = (pGetModuleHandleExA)resolved; return (void *)&w_GetModuleHandleExA; }
    if (strcmp(func, "GetModuleHandleW") == 0) return (void *)&w_GetModuleHandleW;
    if (strcmp(func, "GetModuleHandleA") == 0) return (void *)&w_GetModuleHandleA;
    if (strcmp(func, "GetModuleFileNameW") == 0) return (void *)&w_GetModuleFileNameW;
    if (strcmp(func, "GetModuleFileNameA") == 0) return (void *)&w_GetModuleFileNameA;
    if (strcmp(func, "LoadLibraryW") == 0) return (void *)&w_LoadLibraryW;
    if (strcmp(func, "LoadLibraryA") == 0) return (void *)&w_LoadLibraryA;
    if (strcmp(func, "LoadLibraryExW") == 0) return (void *)&w_LoadLibraryExW;
    return resolved;
}

/* ---- TLS helpers ------------------------------------------------------ */

/* ---------------------------------------------------------------------
 * Static TLS for manually mapped modules.
 *
 * MSVC __declspec(thread) code reads TEB->ThreadLocalStoragePointer[gs:0x58]
 * indexed by the module's _tls_index. That vector belongs to the loader
 * (Win32 TlsAlloc/TlsSetValue use a different mechanism: TEB->TlsSlots).
 * We therefore:
 *   - replace the current thread's vector with our own larger one, copying
 *     the loader's existing entries (indices 0..loader_count-1);
 *   - place manually mapped modules' slots at high indices (MM_TLS_BASE+),
 *     leaving room for the loader to grow;
 *   - build a TLS block per thread from the module's raw template and run
 *     the module's TLS callbacks on thread attach/detach.
 * --------------------------------------------------------------------- */
#define MM_TLS_BASE 32
#define MM_TLS_CAP  64
#define MAX_OUR_VECS 128

static int g_loader_tls_count = -1;
static int g_manual_tls_used;
static int g_tls_integrated;   /* 1 once manual TLS entries live in ntdll's list */
static void *g_our_vecs[MAX_OUR_VECS];
static int g_n_our_vecs;
static void *g_start_tls_old;
static DWORD g_start_tls_tid;
static int g_start_tls_hijacked;

static void *read_tls_vector(void) {
    unsigned long long v;
    __asm__("movq %%gs:0x58, %0" : "=r"(v));
    return (void *)(uintptr_t)v;
}
static void write_tls_vector(void *p) {
    __asm__ volatile("movq %0, %%gs:0x58" :: "r"((unsigned long long)(uintptr_t)p) : "memory");
}

static int is_our_vec(void *p) {
    for (int i = 0; i < g_n_our_vecs; i++) if (g_our_vecs[i] == p) return 1;
    return 0;
}

/* Count loaded modules that have a TLS directory (= loader TLS vector length). */
static int count_loader_tls_entries(void) {
    int count = 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, GetCurrentProcessId());
    if (snap == INVALID_HANDLE_VALUE) return -1;
    MODULEENTRY32W me;
    me.dwSize = sizeof(me);
    if (Module32FirstW(snap, &me)) {
        do {
            uint8_t *base = (uint8_t *)me.modBaseAddr;
            IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)base;
            if (dos->e_magic != IMAGE_DOS_SIGNATURE) continue;
            IMAGE_NT_HEADERS64 *nt = (IMAGE_NT_HEADERS64 *)(base + dos->e_lfanew);
            if (nt->Signature != IMAGE_NT_SIGNATURE) continue;
            if (nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].Size != 0) count++;
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return count;
}

/* Make sure this thread has our extended TLS vector. Returns the previous
   vector pointer (to be restored on thread exit) or NULL if already ours. */
static void *tls_hijack_current_thread(void) {
    void **cur = (void **)read_tls_vector();
    if (cur && is_our_vec((void *)cur)) return NULL;
    if (g_loader_tls_count < 0) g_loader_tls_count = count_loader_tls_entries();
    int copy_n = g_loader_tls_count;
    if (copy_n < 0) copy_n = 0;
    if (copy_n > MM_TLS_BASE) copy_n = MM_TLS_BASE;
    /* HeapAlloc(process heap) keeps the block consistent with the loader's
       expectation for TLS vectors; we restore the loader's vector before the
       thread exits so ntdll never has to free ours. */
    void **vec = (void **)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, MM_TLS_CAP * sizeof(void *));
    if (!vec) return NULL;
    if (cur) for (int i = 0; i < copy_n; i++) vec[i] = cur[i];
    if (g_n_our_vecs < MAX_OUR_VECS) g_our_vecs[g_n_our_vecs++] = vec;
    write_tls_vector(vec);
    if (!g_start_tls_hijacked) {
        g_start_tls_hijacked = 1;
        g_start_tls_old = (void *)cur;
        g_start_tls_tid = GetCurrentThreadId();
    }
    if (g_verbose) {
        uint32_t hdr = 0;
        if (cur && (uintptr_t)cur > 0x10000) hdr = *(uint32_t *)((uint8_t *)cur - 0x10);
        mm_log("[mm] TLS vector hijacked on thread: old=%p (cap=%u) new=%p (copied %d loader entries)\n",
               (void *)cur, hdr, (void *)vec, copy_n);
    }
    return (void *)cur;
}

static void tls_prepare_thread(Mod *m, void *old_vec) {
    (void)old_vec;
    if (!m->has_tls) return;
    void **vec = (void **)read_tls_vector();
    if (!vec) return;
    size_t total = m->tls_raw_size + m->tls_zero;
    if (total == 0) total = 1;
    uint8_t *blk = (uint8_t *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, total);
    if (!blk) return;
    if (m->tls_raw_size) memcpy(blk, m->tls_raw, m->tls_raw_size);
    vec[m->tls_index] = blk;
    if (g_verbose) mm_log("[mm] tls block for %s: idx=%lu block=%p\n", m->name, (unsigned long)m->tls_index, (void *)blk);
}

/* Called at the start of a thread we own (intercepted CreateThread /
   _beginthreadex). Returns the thread's previous TLS vector pointer. */
void *mm_thread_attach(void) {
    void *old_vec = NULL;
    if (!g_tls_integrated) {
        /* Legacy path: ntdll does not know our manual modules, so swap in an
           extended TLS vector and build their blocks for this thread. */
        old_vec = tls_hijack_current_thread();
        for (int i = 0; i < g_nmods; i++) {
            Mod *m = &g_mods[i];
            if (m->manual && m->ready && m->has_tls) tls_prepare_thread(m, old_vec);
        }
    }
    /* With loader TLS integration ntdll already allocated the manual modules'
       blocks for this thread when it started; only the callbacks are ours. */
    for (int i = 0; i < g_nmods; i++) {
        Mod *m = &g_mods[i];
        if (!(m->manual && m->ready && m->tls_callbacks)) continue;
        for (uint64_t *cb = m->tls_callbacks; *cb; cb++) {
            typedef void (NTAPI *TlsCb)(void *, DWORD, void *);
            ((TlsCb)(uintptr_t)*cb)(m->base, DLL_THREAD_ATTACH, NULL);
        }
    }
    return old_vec;
}

/* Restore the loader's TLS vector on the thread that first hijacked it.
   The extended vector is only needed while the embedded runtime is alive; once
   the entry thread is about to return, ntdll's LdrShutdownThread must see the
   loader's own vector again or it corrupts the heap (0xC0000374). */
void mm_restore_start_tls(void) {
    if (!g_start_tls_hijacked || g_start_tls_tid != GetCurrentThreadId()) return;
    write_tls_vector(g_start_tls_old);
    g_start_tls_hijacked = 0;
    g_start_tls_old = NULL;
}

/* Called before the thread returns to the OS. Runs TLS detach callbacks while
   our vector is still active, then gives the loader back its own vector so
   ntdll's LdrShutdownThread frees the blocks it allocated. */
void mm_thread_detach(void *old_vec) {
    for (int i = 0; i < g_nmods; i++) {
        Mod *m = &g_mods[i];
        if (!(m->manual && m->ready && m->tls_callbacks)) continue;
        for (uint64_t *cb = m->tls_callbacks; *cb; cb++) {
            typedef void (NTAPI *TlsCb)(void *, DWORD, void *);
            ((TlsCb)(uintptr_t)*cb)(m->base, DLL_THREAD_DETACH, NULL);
        }
    }
    if (old_vec) write_tls_vector(old_vec);
}

/* ---- loader TLS integration ------------------------------------------- */

/* ntdll's loader keeps a list of every module with static TLS (LdrpTlsList)
   and rebuilds per-thread TLS vectors from that list whenever a new TLS DLL
   is loaded (LdrpHandleTlsData / LdrpAllocateTls). A vector we install for a
   manually mapped module is therefore discarded the moment any static-TLS
   DLL is loaded (msctf.dll on the first window, for example).
 
   To make manual modules real citizens, their TLS entries are appended to the
   loader's own list with an index allocated from its bitmap. The loader then
   allocates their blocks for every new thread and preserves them across
   vector rebuilds. For the current thread we build a loader-format vector and
   block ourselves (allocation from LdrpTlsHeap with the loader's headers), so
   ntdll can free them at thread exit like its own.
 
   The list, bitmap and heap handle are not exported; they are located by
   scanning ntdll's writable data and validating every candidate against the
   TLS directories of loaded modules. If anything does not match (unknown
   Windows build / unexpected layout) we keep the legacy extended-vector
   approach unchanged. */

#define TLS_ENTRY_SIZE        0x48
#define TLS_ENTRY_MAX         32
#define TLS_MODS_MAX          512

typedef struct {
    uint64_t start, end, aoi, chars;
    uint32_t idx;
} TlsMod;

typedef void *(__stdcall *RtlAllocateHeap_fn)(void *, ULONG, SIZE_T);
typedef BOOL (WINAPI *HeapValidate_fn)(HANDLE, DWORD, LPCVOID);

static int tls_int_state;            /* 0 = not probed, 1 = usable, -1 = legacy */
static void *tls_list_head;          /* sentinel of ntdll's TLS module list */
static void *tls_bitmap_slot;        /* address holding pointer to index bitmap */
static uint32_t *tls_capacity;       /* number of vector slots the loader uses */
static void *tls_heap;               /* LdrpTlsHeap handle */
static RtlAllocateHeap_fn tls_rtl_alloc;
static HeapValidate_fn tls_heap_valid;
static uint8_t tls_entries[TLS_ENTRY_MAX][TLS_ENTRY_SIZE] __attribute__((aligned(8)));
static int tls_n_entries;

static int range_accessible(uintptr_t addr, size_t size, int write) {
    uintptr_t p = addr, end = addr + size;
    if (end < addr) return 0;
    while (p < end) {
        MEMORY_BASIC_INFORMATION mbi;
        if (VirtualQuery((LPCVOID)p, &mbi, sizeof(mbi)) == 0) return 0;
        if (mbi.State != MEM_COMMIT || (mbi.Protect & PAGE_GUARD) || mbi.Protect == PAGE_NOACCESS) return 0;
        if (write) {
            DWORD prot = mbi.Protect & 0xFF;
            if (prot != PAGE_READWRITE && prot != PAGE_WRITECOPY &&
                prot != PAGE_EXECUTE_READWRITE && prot != PAGE_EXECUTE_WRITECOPY) return 0;
        }
        uintptr_t next = (uintptr_t)mbi.BaseAddress + mbi.RegionSize;
        if (next <= p) return 0;
        p = next;
    }
    return 1;
}

static int snapshot_tls_modules(TlsMod *mods, int cap) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, GetCurrentProcessId());
    if (snap == INVALID_HANDLE_VALUE) return -1;
    int n = 0;
    MODULEENTRY32W me;
    me.dwSize = sizeof(me);
    if (Module32FirstW(snap, &me)) {
        do {
            uint8_t *b = (uint8_t *)me.modBaseAddr;
            if (!range_accessible((uintptr_t)b, 0x100, 0)) continue;
            IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)b;
            if (dos->e_magic != IMAGE_DOS_SIGNATURE) continue;
            if (!range_accessible((uintptr_t)b + dos->e_lfanew, sizeof(IMAGE_NT_HEADERS64), 0)) continue;
            IMAGE_NT_HEADERS64 *nt = (IMAGE_NT_HEADERS64 *)(b + dos->e_lfanew);
            if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != 0x20B) continue;
            IMAGE_DATA_DIRECTORY *td = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS];
            if (!td->VirtualAddress || !td->Size) continue;
            if (!range_accessible((uintptr_t)b + td->VirtualAddress, sizeof(IMAGE_TLS_DIRECTORY64), 0)) continue;
            IMAGE_TLS_DIRECTORY64 *t = (IMAGE_TLS_DIRECTORY64 *)(b + td->VirtualAddress);
            if (!t->AddressOfIndex || !range_accessible((uintptr_t)t->AddressOfIndex, 4, 0)) continue;
            if (n >= cap) break;
            mods[n].start = t->StartAddressOfRawData;
            mods[n].end = t->EndAddressOfRawData;
            mods[n].aoi = t->AddressOfIndex;
            mods[n].chars = t->Characteristics;
            mods[n].idx = *(DWORD *)(uintptr_t)t->AddressOfIndex;
            n++;
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return n;
}

/* Find LdrpTlsList: the only writable-data circular list whose nodes all carry
   the exact TLS directory values of the loaded modules (and nothing else). */
static void *find_tls_list_head(uint8_t *ntdll, const TlsMod *mods, int nmods, int *out_count) {
    if (nmods <= 0 || nmods > TLS_MODS_MAX) return NULL;
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)ntdll;
    IMAGE_NT_HEADERS64 *nt = (IMAGE_NT_HEADERS64 *)(ntdll + dos->e_lfanew);
    IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);
    void *found = NULL;
    int found_count = 0;
    for (WORD si = 0; si < nt->FileHeader.NumberOfSections; si++, sec++) {
        if (!(sec->Characteristics & IMAGE_SCN_MEM_WRITE)) continue;
        uint64_t start = (uintptr_t)ntdll + sec->VirtualAddress;
        uint64_t vsz = sec->Misc.VirtualSize ? sec->Misc.VirtualSize : sec->SizeOfRawData;
        if (vsz < 8) continue;
        if (!range_accessible((uintptr_t)start, (size_t)vsz, 0)) continue;
        for (uint64_t off = 0; off + 8 <= vsz; off += 8) {
            uint64_t head = start + off;
            uint64_t cur = *(uint64_t *)(uintptr_t)head;
            if (cur < 0x10000 || cur > 0x7FFFFFFFFFFFULL || (cur & 7)) continue;
            int used[TLS_MODS_MAX];
            memset(used, 0, sizeof(int) * (size_t)nmods);
            int count = 0, ok = 1;
            while (cur != head) {
                if (count >= nmods || cur < 0x10000 || cur > 0x7FFFFFFFFFFFULL || (cur & 7)) { ok = 0; break; }
                if (!range_accessible((uintptr_t)cur, TLS_ENTRY_SIZE, 0)) { ok = 0; break; }
                uint64_t s = *(uint64_t *)(uintptr_t)(cur + 0x10);
                uint64_t e = *(uint64_t *)(uintptr_t)(cur + 0x18);
                uint64_t a = *(uint64_t *)(uintptr_t)(cur + 0x20);
                uint64_t ch = *(uint64_t *)(uintptr_t)(cur + 0x30) >> 32;
                uint64_t ix = *(uint64_t *)(uintptr_t)(cur + 0x40) & 0xFFFFFFFFu;
                int mi = -1;
                for (int i = 0; i < nmods; i++) {
                    if (used[i]) continue;
                    if (mods[i].start == s && mods[i].end == e && mods[i].aoi == a &&
                        mods[i].chars == ch && mods[i].idx == ix) { mi = i; break; }
                }
                if (mi < 0) { ok = 0; break; }
                used[mi] = 1;
                count++;
                cur = *(uint64_t *)(uintptr_t)cur;
                if (count == nmods && cur != head) { ok = 0; break; }
            }
            if (ok && count == nmods) {
                if (found && found != (void *)(uintptr_t)head) return NULL; /* ambiguous */
                found = (void *)(uintptr_t)head;
                found_count = count;
            }
        }
    }
    if (!found) return NULL;
    *out_count = found_count;
    return found;
}

/* The process heap from the PEB (gs:[0x60] -> ProcessHeap at +0x30). Older
   ntdll builds (e.g. Windows 10 19041/19045) allocate TLS vectors and TLS
   blocks from the process heap instead of a private LdrpTlsHeap. */
static void *peb_process_heap(void) {
    uint8_t *peb = NULL;
    __asm__("movq %%gs:0x60, %0" : "=r"(peb));
    if (!peb || !range_accessible((uintptr_t)peb + 0x30, 8, 0)) return NULL;
    void *heap = NULL;
    memcpy(&heap, peb + 0x30, sizeof(heap));
    return heap;
}

static int tls_heap_ok(void *h) {
    if (!h || (uintptr_t)h < 0x10000 || (uintptr_t)h > 0x7FFFFFFFFFFFULL) return 0;
    if (!range_accessible((uintptr_t)h, 0x100, 0)) return 0;
    if (!tls_heap_valid) return 0;
    return tls_heap_valid((HANDLE)h, 0, NULL) ? 1 : 0;
}

/* Pick the heap the loader uses for TLS vectors / blocks. Newer ntdll keeps a
   private heap handle right after the bitmap fields (slot - 0x20); older ones
   use PEB->ProcessHeap. Both are validated with HeapValidate; an unknown
   layout yields NULL and the caller stays in legacy mode. */
static void *find_tls_heap(uint8_t *ntdll, uint64_t slot) {
    uint64_t img_end = (uintptr_t)ntdll;
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)ntdll;
    if (dos->e_magic == IMAGE_DOS_SIGNATURE) {
        IMAGE_NT_HEADERS64 *nt = (IMAGE_NT_HEADERS64 *)(ntdll + dos->e_lfanew);
        if (nt->Signature == IMAGE_NT_SIGNATURE) img_end += nt->OptionalHeader.SizeOfImage;
    }
    if (slot >= 0x20 && slot - 0x20 >= (uintptr_t)ntdll) {
        uint64_t cand = *(uint64_t *)(uintptr_t)(slot - 0x20);
        if (cand < (uintptr_t)ntdll || cand >= img_end) {
            if (tls_heap_ok((void *)(uintptr_t)cand)) {
                mm_log("[mm] tls: heap from slot-0x20: %p\n", (void *)(uintptr_t)cand);
                return (void *)(uintptr_t)cand;
            }
        }
    }
    void *ph = peb_process_heap();
    if (tls_heap_ok(ph)) {
        mm_log("[mm] tls: heap from PEB->ProcessHeap: %p\n", ph);
        return ph;
    }
    return NULL;
}

/* Find the pointer slot that references the loader's TLS-index bitmap. The
   bitmap lives in ntdll's data (inline single word) or in a buffer it points
   to; the slot is preceded by the capacity counter (-8). The heap handle is
   located separately (find_tls_heap) because its position differs between
   ntdll builds. */
static int find_tls_bitmap_slot(uint8_t *ntdll, const uint32_t *idxs, int nidx, int maxidx,
                                void **out_slot, uint32_t **out_cap, void **out_heap, uint32_t *out_count) {
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)ntdll;
    IMAGE_NT_HEADERS64 *nt = (IMAGE_NT_HEADERS64 *)(ntdll + dos->e_lfanew);
    IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);
    struct { uint64_t slot; uint32_t cap; } cands[8];
    int ncand = 0;
    for (WORD si = 0; si < nt->FileHeader.NumberOfSections; si++, sec++) {
        if (!(sec->Characteristics & IMAGE_SCN_MEM_WRITE)) continue;
        uint64_t start = (uintptr_t)ntdll + sec->VirtualAddress;
        uint64_t vsz = sec->Misc.VirtualSize ? sec->Misc.VirtualSize : sec->SizeOfRawData;
        if (vsz < 0x28) continue;
        if (!range_accessible((uintptr_t)start, (size_t)vsz, 0)) continue;
        for (uint64_t off = 0; off + 8 <= vsz; off += 4) {
            uint64_t slot = start + off;
            if (slot < start + 0x20 || slot + 8 > start + vsz) continue;
            uint64_t p = *(uint64_t *)(uintptr_t)slot;
            if (p < 0x10000 || p > 0x7FFFFFFFFFFFULL || (p & 3)) continue;
            uint32_t C = *(uint32_t *)(uintptr_t)(slot - 8);
            if (C < (uint32_t)(maxidx + 1) || C > 128 || C > (uint32_t)nidx + 64) continue;
            if (!range_accessible((uintptr_t)p, ((C + 31) / 32) * 4, 0)) continue;
            if (!range_accessible((uintptr_t)(slot - 8), 4, 1)) continue;
            if (!range_accessible((uintptr_t)p, ((C + 31) / 32) * 4, 1)) continue;
            int ok = 1;
            uint32_t pop = 0;
            for (uint32_t w = 0; w < (C + 31) / 32; w++) {
                uint32_t word = ((const uint32_t *)(uintptr_t)p)[w];
                uint32_t mask = (C - 32 * w >= 32) ? 0xFFFFFFFFu : ((1u << (C - 32 * w)) - 1u);
                if (word & ~mask) { ok = 0; break; }
                pop += (uint32_t)__builtin_popcount(word & mask);
            }
            if (!ok || pop != (uint32_t)nidx) continue;
            const uint32_t *bits = (const uint32_t *)(uintptr_t)p;
            for (int i = 0; i < nidx; i++) {
                if (!((bits[idxs[i] >> 5] >> (idxs[i] & 31)) & 1)) { ok = 0; break; }
            }
            if (!ok) continue;
            if (ncand >= (int)(sizeof(cands) / sizeof(cands[0]))) return -1; /* too ambiguous */
            cands[ncand].slot = slot;
            cands[ncand].cap = C;
            ncand++;
        }
    }
    if (ncand == 0) return -1;
    uint64_t use_slot = 0;
    uint32_t use_cap = 0;
    void *heap = NULL;
    if (ncand > 1) {
        /* Several pointer slots match the bitmap pattern (can happen when the
           loader keeps the bits in a buffer). Prefer the one preceded by a
           valid private heap handle (newer ntdll); if that is not unique the
           layout is not recognised and we stay in legacy mode. */
        int good = 0;
        for (int i = 0; i < ncand; i++) {
            uint64_t c = *(uint64_t *)(uintptr_t)(cands[i].slot - 0x20);
            uint64_t img_end = (uintptr_t)ntdll + nt->OptionalHeader.SizeOfImage;
            if (c < 0x10000 || c > 0x7FFFFFFFFFFFULL) continue;
            if (c >= (uintptr_t)ntdll && c < img_end) continue;
            if (tls_heap_ok((void *)(uintptr_t)c)) { use_slot = cands[i].slot; use_cap = cands[i].cap; heap = (void *)(uintptr_t)c; good++; }
        }
        if (good != 1) return -1;
    } else {
        use_slot = cands[0].slot;
        use_cap = cands[0].cap;
        heap = find_tls_heap(ntdll, use_slot);
        if (!heap) {
            mm_log("[mm] tls: no usable loader TLS heap (neither slot-0x20 nor PEB->ProcessHeap)\n");
            return -1;
        }
    }
    *out_slot = (void *)(uintptr_t)use_slot;
    *out_cap = (uint32_t *)(uintptr_t)(use_slot - 8);
    *out_heap = heap;
    *out_count = use_cap;
    return 0;
}

/* Discover the loader TLS bookkeeping. Returns 1 when usable. */
static int tls_integration_probe(void) {
    if (tls_int_state != 0) return tls_int_state > 0;
    tls_int_state = -1;
    uint8_t *ntdll = (uint8_t *)GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) return 0;
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    if (!k32) return 0;
    tls_rtl_alloc = (RtlAllocateHeap_fn)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlAllocateHeap");
    tls_heap_valid = (HeapValidate_fn)GetProcAddress(k32, "HeapValidate");
    if (!tls_rtl_alloc) return 0;

    TlsMod mods[TLS_MODS_MAX];
    int nmods = snapshot_tls_modules(mods, TLS_MODS_MAX);
    if (nmods <= 0 || nmods >= TLS_MODS_MAX) {
        mm_log("[mm] tls: module snapshot failed (%d)\n", nmods);
        return 0;
    }
    int list_count = 0;
    void *head = find_tls_list_head(ntdll, mods, nmods, &list_count);
    if (!head) {
        mm_log("[mm] tls: LdrpTlsList not found\n");
        return 0;
    }
    /* collect entry indices from the discovered list */
    uint32_t idxs[TLS_MODS_MAX];
    int maxidx = 0;
    void *cur = *(void **)head;
    int n = 0;
    while (cur != head && n < list_count) {
        if (!range_accessible((uintptr_t)cur, TLS_ENTRY_SIZE, 0)) return 0;
        uint32_t ix = *(uint32_t *)((uint8_t *)cur + 0x40);
        idxs[n++] = ix;
        if ((int)ix > maxidx) maxidx = (int)ix;
        cur = *(void **)cur;
    }
    if (n != list_count) return 0;

    void *slot = NULL, *heap = NULL;
    uint32_t *cap_ptr = NULL, cap = 0;
    mm_log("[mm] tls probe: nmods=%d list_count=%d maxidx=%d idxs=", nmods, list_count, maxidx);
    for (int i = 0; i < n; i++) mm_log("%u ", (unsigned)idxs[i]);
    mm_log("\n");
    if (find_tls_bitmap_slot(ntdll, idxs, n, maxidx, &slot, &cap_ptr, &heap, &cap) != 0) {
        mm_log("[mm] tls: bitmap state not found\n");
        return 0;
    }
    tls_list_head = head;
    tls_bitmap_slot = slot;
    tls_capacity = cap_ptr;
    tls_heap = heap;
    tls_int_state = 1;
    g_tls_integrated = 1;
    mm_log("[mm] tls integration: list=%p bitmap_slot=%p cap=%u heap=%p (%d entries)\n",
           head, slot, cap, heap, n);
    return 1;
}

/* Register a manual module's TLS directory in the loader list and provision
   the current thread. Returns the assigned index, or -1 (caller falls back
   to the legacy hijack path). */
static int tls_register_module(IMAGE_TLS_DIRECTORY64 *tls) {
    if (!tls_integration_probe()) return -1;
    if (tls_n_entries >= TLS_ENTRY_MAX) return -1;
    uint32_t **bits_slot = (uint32_t **)tls_bitmap_slot;
    if (!bits_slot || !range_accessible((uintptr_t)bits_slot, 8, 0)) return -1;
    uint32_t *bits = *bits_slot;
    if (!bits || !range_accessible((uintptr_t)bits, 8, 1)) return -1;

    int idx = -1;
    for (int i = 0; i < 32; i++) {
        if (!((bits[i >> 5] >> (i & 31)) & 1)) { idx = i; break; }
    }
    if (idx < 0) return -1;
    if (!range_accessible((uintptr_t)tls_capacity, 4, 1)) return -1;
    uint32_t C = *tls_capacity;
    uint32_t needC = C;
    if ((uint32_t)(idx + 1) > C) needC = (uint32_t)((idx + 8) & ~7);
    if (needC > 32) return -1;
    uint8_t *head = (uint8_t *)tls_list_head;
    uint8_t *tail = *(uint8_t **)(head + 8);
    if (!range_accessible((uintptr_t)tail, TLS_ENTRY_SIZE, 1)) return -1;
    if (tls->AddressOfIndex && !range_accessible((uintptr_t)tls->AddressOfIndex, 4, 1)) return -1;

    /* template size / alignment (same rules ntdll uses for TLS blocks) */
    size_t raw = 0;
    if (tls->StartAddressOfRawData && tls->EndAddressOfRawData && tls->EndAddressOfRawData > tls->StartAddressOfRawData)
        raw = (size_t)(tls->EndAddressOfRawData - tls->StartAddressOfRawData);
    size_t total = raw + (size_t)tls->SizeOfZeroFill;
    if (total == 0) total = 1;
    size_t align = 16;
    unsigned abits = (unsigned)((tls->Characteristics >> 20) & 0xf);
    if (abits) {
        size_t a = (size_t)1 << abits;
        if (a >= 16 && a <= 0x10000) align = a;
    }

    /* All fallible work first; once we start mutating loader state there is
       no way back, so everything after the commit below must succeed. */

    /* TLS block, laid out like LdrpAllocateTls: allocated from LdrpTlsHeap,
       base pointer stored right before the aligned block for LdrpFreeTls. */
    uint8_t *alloc = (uint8_t *)tls_rtl_alloc(tls_heap, 0, total + align);
    if (!alloc) return -1;
    uint8_t *blk = (uint8_t *)(((uintptr_t)alloc + align) & ~(uintptr_t)(align - 1));
    *(uint64_t *)(blk - 8) = (uint64_t)(uintptr_t)alloc;
    if (raw && range_accessible((uintptr_t)tls->StartAddressOfRawData, raw, 0))
        memcpy(blk, (void *)(uintptr_t)tls->StartAddressOfRawData, raw);
    else if (raw)
        memset(blk, 0, raw);
    if (total > raw) memset(blk + raw, 0, total - raw);

    /* Current thread's TLS vector: grow in loader format if the index does
       not fit. Existing slots are preserved. */
    uint8_t *vec = (uint8_t *)read_tls_vector();
    uint32_t cap = 0;
    if (vec && range_accessible((uintptr_t)vec - 0x10, 0x10, 0)) cap = *(uint32_t *)(vec - 0x10);
    if (cap > 4096) return -1;
    uint8_t *nvec = NULL;
    if ((uint32_t)(idx + 1) > cap) {
        uint32_t newcap = (uint32_t)((idx + 8) & ~7);
        uint8_t *nv = (uint8_t *)tls_rtl_alloc(tls_heap, 0x08 /* HEAP_ZERO_MEMORY */, 0x10 + (size_t)newcap * 8);
        if (!nv) return -1;
        *(uint32_t *)nv = newcap;
        nvec = nv + 0x10;
        for (uint32_t i = 0; i < cap; i++) ((uint64_t *)nvec)[i] = ((uint64_t *)vec)[i];
        vec = nvec;
    }
    ((uint64_t *)vec)[idx] = (uint64_t)(uintptr_t)blk;

    /* ---- commit: no failure paths from here on ---- */

    uint8_t *ent = tls_entries[tls_n_entries];
    memset(ent, 0, TLS_ENTRY_SIZE);
    *(uint64_t *)(ent + 0x10) = (uint64_t)tls->StartAddressOfRawData;
    *(uint64_t *)(ent + 0x18) = (uint64_t)tls->EndAddressOfRawData;
    *(uint64_t *)(ent + 0x20) = (uint64_t)tls->AddressOfIndex;
    *(uint64_t *)(ent + 0x28) = 0;          /* callbacks are run by mm.c */
    *(uint32_t *)(ent + 0x30) = tls->SizeOfZeroFill;
    *(uint32_t *)(ent + 0x34) = tls->Characteristics;
    *(uint64_t *)(ent + 0x38) = 0;          /* not a loader-visible module */
    *(uint32_t *)(ent + 0x40) = (uint32_t)idx;
    *(uint64_t *)(ent + 0x00) = (uint64_t)(uintptr_t)head;
    *(uint64_t *)(ent + 0x08) = (uint64_t)(uintptr_t)tail;
    *(uint64_t *)tail = (uint64_t)(uintptr_t)ent;
    *(uint64_t *)(head + 8) = (uint64_t)(uintptr_t)ent;

    bits[idx >> 5] |= (1u << (idx & 31));
    if (needC > C) *tls_capacity = needC;
    if (tls->AddressOfIndex) *(DWORD *)(uintptr_t)tls->AddressOfIndex = (DWORD)idx;
    if (nvec) write_tls_vector(vec);
    tls_n_entries++;
    mm_log("[mm] tls: registered manual module idx=%lu (cap=%u)\n", (unsigned long)idx, *tls_capacity);
    return idx;
}

/* ---- load config / reloc / imports ------------------------------------ */

static uint32_t rd32(const uint8_t *p) {
    uint32_t v; memcpy(&v, p, 4); return v;
}
static uint64_t rd64(const uint8_t *p) {
    uint64_t v; memcpy(&v, p, 8); return v;
}

static int apply_relocs(void *base, uint8_t *mem, IMAGE_DATA_DIRECTORY *dir, int64_t delta) {
    if (delta == 0) return 0;
    if (dir->VirtualAddress == 0 || dir->Size == 0) {
        fprintf(stderr, "pycker: image needs relocation but has no .reloc\n");
        return -1;
    }
    uint8_t *p = (uint8_t *)base + dir->VirtualAddress;
    uint8_t *end = p + dir->Size;
    while (p + 8 <= end) {
        uint32_t page_rva = rd32(p);
        uint32_t block_size = rd32(p + 4);
        if (block_size < 8 || p + block_size > end) break;
        if (page_rva == 0) break;
        uint32_t n = (block_size - 8) / 2;
        for (uint32_t i = 0; i < n; i++) {
            uint16_t e = (uint16_t)(p[8 + i * 2] | (p[9 + i * 2] << 8));
            uint32_t type = e >> 12;
            uint32_t off = e & 0xfff;
            uint8_t *t = (uint8_t *)base + page_rva + off;
            if (type == IMAGE_REL_BASED_ABSOLUTE) continue;
            else if (type == IMAGE_REL_BASED_DIR64) {
                uint64_t v = rd64(t) + (uint64_t)delta;
                memcpy(t, &v, 8);
            } else if (type == IMAGE_REL_BASED_HIGHLOW) {
                uint32_t v = rd32(t) + (uint32_t)delta;
                memcpy(t, &v, 4);
            } else {
                fprintf(stderr, "pycker: unsupported relocation type %u\n", type);
                return -1;
            }
        }
        p += block_size;
    }
    (void)mem;
    return 0;
}

static int fixup_load_config(void *base, IMAGE_DATA_DIRECTORY *dir) {
    if (dir->VirtualAddress == 0 || dir->Size < 0x70) return 0;
    uint8_t *lc = (uint8_t *)base + dir->VirtualAddress;
    uint32_t size = rd32(lc);
    if (size < 0x70) return 0;

    /* security cookie: pointer is an absolute VA (already relocated) */
    uint64_t cookie_va = rd64(lc + 0x58);
    if (cookie_va) {
        LARGE_INTEGER pc;
        QueryPerformanceCounter(&pc);
        uint64_t r = (uint64_t)pc.QuadPart ^ ((uint64_t)GetTickCount64() << 17) ^ ((uint64_t)(uintptr_t)&r << 7);
        r |= 1;
        uint64_t *slot = (uint64_t *)(uintptr_t)cookie_va;
        slot[0] = r;   /* only 8 bytes: the complement is not stored next to it */
    }

    if (size >= 0x94) {
        uint32_t guard_flags = rd32(lc + 0x90);
        if (guard_flags & 0x100 /* IMAGE_GUARD_CF_INSTRUMENTED */) {
            uint64_t chk_slot = rd64(lc + 0x70);
            uint64_t disp_slot = rd64(lc + 0x78);
            if (chk_slot && g_guard_check) *(uint64_t *)(uintptr_t)chk_slot = (uint64_t)(uintptr_t)g_guard_check;
            if (disp_slot && g_guard_dispatch) *(uint64_t *)(uintptr_t)disp_slot = (uint64_t)(uintptr_t)g_guard_dispatch;
            mm_log("[mm] CFG pointers patched (flags=%08x)\n", guard_flags);
        }
    }
    return 0;
}

static int resolve_imports(Mod *m) {
    uint8_t *base = (uint8_t *)m->base;
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)base;
    IMAGE_NT_HEADERS64 *nt = (IMAGE_NT_HEADERS64 *)(base + dos->e_lfanew);
    IMAGE_DATA_DIRECTORY *dir = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (dir->VirtualAddress == 0 || dir->Size == 0) return 0;

    IMAGE_IMPORT_DESCRIPTOR *desc = (IMAGE_IMPORT_DESCRIPTOR *)(base + dir->VirtualAddress);
    for (; desc->Name; desc++) {
        const char *dllname = (const char *)(base + desc->Name);
        void *imp_base = mm_get_or_load(dllname);
        if (!imp_base) {
            fprintf(stderr, "pycker: %s: failed to resolve import module %s\n", m->name, dllname);
            return -1;
        }
        uint32_t oft_rva = desc->OriginalFirstThunk ? desc->OriginalFirstThunk : desc->FirstThunk;
        uint64_t *oft = (uint64_t *)(base + oft_rva);
        uint64_t *iat = (uint64_t *)(base + desc->FirstThunk);
        for (DWORD i = 0; oft[i]; i++) {
            uint64_t t = oft[i];
            void *fn = NULL;
            if (t & 0x8000000000000000ull) {
                WORD ord = (WORD)(t & 0xffff);
                fn = get_export_ordinal(imp_base, ord);
                if (!fn) fprintf(stderr, "pycker: %s: missing ordinal %u in %s\n", m->name, ord, dllname);
            } else {
                const char *fname = (const char *)(base + (uint32_t)t + 2);
                fn = mm_get_export(imp_base, fname);
                if (!fn) {
                    fprintf(stderr, "pycker: %s: missing import %s!%s\n", m->name, dllname, fname);
                } else {
                    fn = fixup_import_func(imp_base, fname, fn);
                }
            }
            if (!fn) return -1;
            iat[i] = (uint64_t)(uintptr_t)fn;
        }
    }
    return 0;
}

/* ---- main mapping ----------------------------------------------------- */

void *mm_load_blob(const char *name, const uint8_t *data, size_t size) {
    char lname[64];
    base_name_lower(name, lname, sizeof(lname));
    Mod *existing = find_mod(lname);
    if (existing && existing->ready) return existing->base;
    if (g_nmods >= MAX_MODULES) return NULL;

    if (size < sizeof(IMAGE_DOS_HEADER)) return NULL;
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)data;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) { fprintf(stderr, "pycker: %s: bad DOS header\n", lname); return NULL; }
    if ((size_t)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64) > size) return NULL;
    IMAGE_NT_HEADERS64 *nt = (IMAGE_NT_HEADERS64 *)(data + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return NULL;
    if (nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64 || nt->OptionalHeader.Magic != 0x20B) {
        fprintf(stderr, "pycker: %s: not a PE32+ x64 image\n", lname);
        return NULL;
    }
    size_t image_size = nt->OptionalHeader.SizeOfImage;
    size_t headers_size = nt->OptionalHeader.SizeOfHeaders;
    uint64_t preferred = nt->OptionalHeader.ImageBase;

    void *base = VirtualAlloc((void *)(uintptr_t)preferred, image_size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!base) {
        base = VirtualAlloc(NULL, image_size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    }
    if (!base) { fprintf(stderr, "pycker: %s: VirtualAlloc failed\n", lname); return NULL; }
    int64_t delta = (int64_t)(uintptr_t)base - (int64_t)preferred;

    Mod *m = &g_mods[g_nmods++];
    memset(m, 0, sizeof(*m));
    strncpy(m->name, lname, sizeof(m->name) - 1);
    m->base = base;
    m->size = image_size;
    m->manual = 1;
    m->hmod = (HMODULE)base;
    m->ready = 0;

    mm_log("[mm] mapping %s: base=%p (pref=%p, delta=%lld) size=%zx\n", lname, base,
           (void *)(uintptr_t)preferred, (long long)delta, image_size);

    /* headers + sections */
    if (headers_size > size || headers_size > image_size) { fprintf(stderr, "pycker: %s: bad headers size\n", lname); return NULL; }
    memcpy(base, data, headers_size);
    IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++, sec++) {
        if (sec->SizeOfRawData == 0) continue;
        if (sec->PointerToRawData >= size) continue;
        size_t raw = sec->SizeOfRawData;
        if (raw > size - sec->PointerToRawData) raw = size - sec->PointerToRawData;
        size_t va = sec->VirtualAddress;
        if (va >= image_size) continue;
        if (raw > image_size - va) raw = image_size - va;
        memcpy((uint8_t *)base + va, data + sec->PointerToRawData, raw);
    }

    IMAGE_DATA_DIRECTORY *dd = nt->OptionalHeader.DataDirectory;
    /* NOTE: dd points into the mapped headers at 'base', which is what we want
       (relocations below modify mapped memory, not the source blob). */
    dd = ((IMAGE_NT_HEADERS64 *)((uint8_t *)base + dos->e_lfanew))->OptionalHeader.DataDirectory;

    if (apply_relocs(base, (uint8_t *)base, &dd[IMAGE_DIRECTORY_ENTRY_BASERELOC], delta) != 0) return NULL;
    if (resolve_imports(m) != 0) return NULL;
    fixup_load_config(base, &dd[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG]);

    /* static TLS */
    IMAGE_DATA_DIRECTORY *tlsdir = &dd[IMAGE_DIRECTORY_ENTRY_TLS];
    if (tlsdir->VirtualAddress && tlsdir->Size) {
        IMAGE_TLS_DIRECTORY64 *tls = (IMAGE_TLS_DIRECTORY64 *)((uint8_t *)base + tlsdir->VirtualAddress);
        uint8_t *raw = (uint8_t *)(uintptr_t)tls->StartAddressOfRawData;
        uint8_t *raw_end = (uint8_t *)(uintptr_t)tls->EndAddressOfRawData;
        m->tls_raw = raw;
        m->tls_raw_size = (raw && raw_end && raw_end > raw) ? (size_t)(raw_end - raw) : 0;
        m->tls_zero = (size_t)tls->SizeOfZeroFill;
        m->tls_callbacks = (uint64_t *)(uintptr_t)tls->AddressOfCallBacks;
        m->has_tls = 1;

        int idx = tls_register_module(tls);
        int integrated = (idx >= 0);
        if (!integrated) {
            /* Legacy path: ntdll has no record of this module, so we keep an
               extended TLS vector for every thread ourselves. */
            idx = MM_TLS_BASE + g_manual_tls_used;
            if (idx >= MM_TLS_CAP) {
                fprintf(stderr, "pycker: %s: out of manual TLS slots\n", lname);
                return NULL;
            }
            g_manual_tls_used++;
            m->tls_index = (DWORD)idx;
            if (tls->AddressOfIndex) *(DWORD *)(uintptr_t)tls->AddressOfIndex = (DWORD)idx;
            tls_hijack_current_thread();
            tls_prepare_thread(m, NULL); /* main thread */
        }
        m->tls_index = (DWORD)idx;
        mm_log("[mm] %s: TLS index=%lu raw=%zu zero=%zu callbacks=%p (%s)\n", lname, (unsigned long)idx,
               m->tls_raw_size, m->tls_zero, (void *)m->tls_callbacks,
               integrated ? "loader list" : "legacy vector");
    }

    /* x64 unwind info */
    IMAGE_DATA_DIRECTORY *exc = &dd[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    if (exc->VirtualAddress && exc->Size) {
        typedef BOOLEAN (WINAPI *RtlAddFunctionTable_fn)(PRUNTIME_FUNCTION, DWORD, DWORD64);
        static RtlAddFunctionTable_fn pAdd;
        if (!pAdd) pAdd = (RtlAddFunctionTable_fn)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlAddFunctionTable");
        if (pAdd) {
            if (!pAdd((PRUNTIME_FUNCTION)((uint8_t *)base + exc->VirtualAddress), exc->Size / sizeof(RUNTIME_FUNCTION), (DWORD64)(uintptr_t)base)) {
                fprintf(stderr, "pycker: %s: RtlAddFunctionTable failed\n", lname);
            }
        }
    }

    /* section protections */
    sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++, sec++) {
        size_t sz = sec->Misc.VirtualSize ? sec->Misc.VirtualSize : sec->SizeOfRawData;
        if (sz == 0) continue;
        DWORD prot;
        DWORD ch = sec->Characteristics;
        if (ch & IMAGE_SCN_MEM_EXECUTE) prot = (ch & IMAGE_SCN_MEM_WRITE) ? PAGE_EXECUTE_READWRITE : PAGE_EXECUTE_READ;
        else if (ch & IMAGE_SCN_MEM_WRITE) prot = PAGE_READWRITE;
        else if (ch & IMAGE_SCN_MEM_READ) prot = PAGE_READONLY;
        else prot = PAGE_NOACCESS;
        DWORD old;
        sz = align_up(sz, 0x1000);
        if (sec->VirtualAddress + sz > image_size) sz = image_size - sec->VirtualAddress;
        VirtualProtect((uint8_t *)base + sec->VirtualAddress, sz, prot, &old);
    }
    mm_log("[mm] %s: registering exception table (%p, %u entries)\n", lname,
           (void *)((uint8_t *)base + exc->VirtualAddress), (unsigned)(exc->Size / sizeof(RUNTIME_FUNCTION)));
    FlushInstructionCache(GetCurrentProcess(), base, image_size);
    mm_log("[mm] %s: sections protected, invoking TLS callbacks\n", lname);

    /* TLS callbacks (process attach) */
    if (m->tls_callbacks) {
        for (uint64_t *cb = m->tls_callbacks; *cb; cb++) {
            typedef void (NTAPI *TlsCb)(void *, DWORD, void *);
            mm_log("[mm] %s: TLS callback %p\n", lname, (void *)(uintptr_t)*cb);
            ((TlsCb)(uintptr_t)*cb)(m->base, DLL_PROCESS_ATTACH, NULL);
        }
        mm_log("[mm] %s: TLS callbacks done\n", lname);
    }

    /* DllMain */
    if (nt->OptionalHeader.AddressOfEntryPoint) {
        typedef BOOL (NTAPI *DllMain_fn)(void *, DWORD, void *);
        DllMain_fn entry = (DllMain_fn)((uint8_t *)base + nt->OptionalHeader.AddressOfEntryPoint);
        mm_log("[mm] %s: calling DllMain %p\n", lname, (void *)entry);
        BOOL ok = entry(m->base, DLL_PROCESS_ATTACH, NULL);
        mm_log("[mm] %s: DllMain returned %d\n", lname, (int)ok);
        if (!ok) { fprintf(stderr, "pycker: %s: DllMain(PROCESS_ATTACH) returned FALSE\n", lname); return NULL; }
    }

    m->ready = 1;
    mm_log("[mm] mapped %s ok\n", lname);
    return base;
}

/* ---- init ------------------------------------------------------------- */

int mm_init(void) {
    const char *v = getenv("PYCKER_VERBOSE");
    g_verbose = (v && *v && *v != '0');
    const char *d = getenv("PYCKER_DISK");
    g_disk_mode = (d && *d && *d != '0');

    /* CFG trampolines: check = ret ; dispatch = jmp rax */
    uint8_t *page = (uint8_t *)VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!page) return -1;
    page[0] = 0xC3;                    /* ret */
    page[16] = 0xFF; page[17] = 0xE0;  /* jmp rax */
    DWORD old;
    VirtualProtect(page, 0x1000, PAGE_EXECUTE_READ, &old);
    g_guard_check = page;
    g_guard_dispatch = page + 16;
    return 0;
}

void mm_set_blob_provider(PackBlobFn fn) { g_blob_provider = fn; }
void mm_set_disk_mode(int on) { g_disk_mode = on; }
int mm_in_disk_mode(void) { return g_disk_mode; }

/* ---- exe dir helper --------------------------------------------------- */

int get_exe_dir_w(wchar_t *out, size_t cap) {
    DWORD n = GetModuleFileNameW(NULL, out, (DWORD)cap);
    if (n == 0 || n >= cap) return 0;
    wchar_t *slash = wcsrchr(out, L'\\');
    if (!slash) return 0;
    *slash = 0;
    return 1;
}