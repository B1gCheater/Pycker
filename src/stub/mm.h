/* mm.h - in-memory PE image loader (manual mapper) + embedded/system DLL resolution. */
#ifndef PYCKER_MM_H
#define PYCKER_MM_H

#include <windows.h>
#include <stdint.h>
#include <stddef.h>

/* Returns the embedded blob for a module base name (e.g. "python314.dll"), or NULL.
   *out_size receives the blob size. */
typedef const uint8_t *(*PackBlobFn)(const char *name, size_t *out_size);

void mm_set_blob_provider(PackBlobFn fn);
void mm_set_disk_mode(int on);
int mm_in_disk_mode(void);

/* Create executable trampolines used to satisfy CFG dispatch pointers. */
int mm_init(void);

/* Resolve a module by name: embedded -> manual map; otherwise system DLL.
   Returns image base / HMODULE, or NULL. */
void *mm_get_or_load(const char *name);

/* Manual-map an image from a memory blob. name is the module base name. */
void *mm_load_blob(const char *name, const uint8_t *data, size_t size);

/* Resolve an export by name (handles forwarders for manual modules). */
void *mm_get_export(void *base, const char *name);

/* Whether base refers to a manually mapped module. */
int mm_is_manual(void *base);

/* Helpers for thread wrappers. Returns the previous TLS vector pointer. */
void *mm_thread_attach(void);
void mm_thread_detach(void *old_vec);

/* Restore the loader's TLS vector on the thread that started the runtime.
   Needed before the entry thread exits (e.g. a shellcode `entry thread` host
   or any in-process caller) so ntdll's LdrShutdownThread does not see the
   extended vector we installed for python314.dll. */
void mm_restore_start_tls(void);

#endif /* PYCKER_MM_H */
