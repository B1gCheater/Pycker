/* main.c - pycker stub entry point.
 *
 * The stub is a template PE: the builder appends the pack payload to the
 * `.pyck` section and patches the section header. At runtime everything is
 * served from that mapped section - no file is read and nothing is written
 * to disk.
 */
#include "stub.h"
#include "pack.h"
#include "mm.h"
#include "pyhost.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>

int stub_is_gui(void) {
    static int cached = -1;
    if (cached < 0) {
        cached = 0;
        uint8_t *base = (uint8_t *)GetModuleHandleW(NULL);
        if (base) {
            IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)base;
            if (dos->e_magic == IMAGE_DOS_SIGNATURE) {
                IMAGE_NT_HEADERS64 *nt = (IMAGE_NT_HEADERS64 *)(base + dos->e_lfanew);
                if (nt->Signature == IMAGE_NT_SIGNATURE) {
                    cached = nt->OptionalHeader.Subsystem == IMAGE_SUBSYSTEM_WINDOWS_GUI;
                }
            }
        }
    }
    return cached;
}

void stub_message_box(const char *title, const char *text) {
    wchar_t wtitle[256] = L"Pycker";
    wchar_t wtext[4096] = L"(no message)";
    MultiByteToWideChar(CP_UTF8, 0, title, -1, wtitle, 256);
    MultiByteToWideChar(CP_UTF8, 0, text, -1, wtext, 4096);
    MessageBoxW(NULL, wtext, wtitle, MB_ICONERROR | MB_OK);
}

/* Report a fatal startup error: stderr when there is one, plus a message box
   for GUI-subsystem builds (no console to print to). */
static void fatal(const char *fmt, ...) {
    char buf[4096];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    buf[sizeof(buf) - 1] = 0;
    fputs(buf, stderr);
    fflush(stderr);
    if (stub_is_gui()) stub_message_box("Pycker", buf);
}

static LONG CALLBACK crash_logger(EXCEPTION_POINTERS *ep) {
    EXCEPTION_RECORD *er = ep->ExceptionRecord;
    CONTEXT *ctx = ep->ContextRecord;
    fprintf(stderr, "\n[pycker] EXCEPTION code=%08lx addr=%p\n", (unsigned long)er->ExceptionCode, er->ExceptionAddress);
    fprintf(stderr, "  rip=%p rsp=%p rbp=%p\n", (void *)ctx->Rip, (void *)ctx->Rsp, (void *)ctx->Rbp);
    fprintf(stderr, "  rax=%p rbx=%p rcx=%p rdx=%p\n", (void *)ctx->Rax, (void *)ctx->Rbx, (void *)ctx->Rcx, (void *)ctx->Rdx);
    fprintf(stderr, "  rsi=%p rdi=%p r8=%p r9=%p\n", (void *)ctx->Rsi, (void *)ctx->Rdi, (void *)ctx->R8, (void *)ctx->R9);
    if (er->ExceptionCode == 0xC0000005) {
        fprintf(stderr, "  access violation: %s address %p\n",
                er->ExceptionInformation[0] ? "write to" : "read from",
                (void *)er->ExceptionInformation[1]);
    }
    if (er->ExceptionCode == 0xC0000409) {
        fprintf(stderr, "  fail-fast / __fastfail at %p (GS:[0x60]=%p)\n", er->ExceptionAddress, (void *)ctx->Rip);
    }
    uint64_t *sp = (uint64_t *)(uintptr_t)ctx->Rsp;
    fprintf(stderr, "  stack:");
    for (int i = 0; i < 64; i++) {
        if (i % 4 == 0) fprintf(stderr, "\n   +%03x:", i * 8);
        fprintf(stderr, " %p", (void *)(uintptr_t)sp[i]);
    }
    fprintf(stderr, "\n");
    return EXCEPTION_CONTINUE_SEARCH;
}

/* The pack payload is embedded at link time (assembled via .incbin into the
   .pyck section, see tools/pycker.py). Because we reference it through
   link-time symbols instead of parsing PE section names at runtime, the stub
   also works after PE rewriters such as UPX replace the section table. */
extern const uint8_t g_pyck_start[];
extern const uint8_t g_pyck_end[];

static const uint8_t *stub_blob_provider(const char *lname, size_t *out_size) {
    const PackEntry *e = pack_find_name(lname);
    if (!e) return NULL;
    if (e->kind != PACK_KIND_CORE && e->kind != PACK_KIND_NATIVE && e->kind != PACK_KIND_PYD) return NULL;
    *out_size = (size_t)e->size;
    return e->data;
}

int wmain(int argc, wchar_t **argv) {
    setvbuf(stderr, NULL, _IONBF, 0);
    setvbuf(stdout, NULL, _IONBF, 0);
    if (getenv("PYCKER_CRASHLOG")) AddVectoredExceptionHandler(1, crash_logger);

    if (mm_init() != 0) {
        fatal("pycker: mm_init failed\n");
        return 99;
    }

    const uint8_t *pack = g_pyck_start;
    size_t pack_len = (size_t)(g_pyck_end - g_pyck_start);
    if (pack_len < 64) {
        fatal("pycker: this is a bare stub (no payload linked)\n");
        return 99;
    }
    if (pack_load(pack, pack_len) != 0) {
        const char *detail = pack_last_error();
        if (detail && *detail) fatal("pycker: invalid pack payload: %s\n", detail);
        else fatal("pycker: invalid pack payload\n");
        return 99;
    }
    mm_set_blob_provider(stub_blob_provider);

    wchar_t exe_path[MAX_PATH];
    if (!GetModuleFileNameW(NULL, exe_path, MAX_PATH)) {
        fatal("pycker: GetModuleFileNameW failed\n");
        return 99;
    }

    if (pyhost_start(exe_path, argc, argv) != 0) {
        fatal("pycker: interpreter startup failed\n");
        mm_restore_start_tls();
        return 1;
    }

    int rc = pyhost_run_app(exe_path);
    pyhost_finalize();
    /* Hand the loader's TLS vector back before returning: if the host ran the
       stub on a worker thread (shellcode `entry thread`), that thread's exit
       goes through LdrShutdownThread, which must not see our extended vector. */
    mm_restore_start_tls();
    return rc;
}
