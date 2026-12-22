/* pyhost.h - embedded CPython hosting: bootstrap, stdlib memory import, app run. */
#ifndef PYCKER_PYHOST_H
#define PYCKER_PYHOST_H

#include <windows.h>

/* Load python314.dll (manual map or disk in dev mode), initialize an isolated
   interpreter with the _pycker + encodings builtins. Returns 0 on success. */
int pyhost_start(const wchar_t *exe_path, int argc, wchar_t **argv);

/* Execute the embedded entry script as __main__. Returns the process exit code.
   (SystemExit is handled by PyErr_Print and terminates the process directly.) */
int pyhost_run_app(const wchar_t *exe_path);

void pyhost_finalize(void);

#endif
