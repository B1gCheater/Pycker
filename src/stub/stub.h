/* stub.h - shared declarations for the Pycker stub. */
#ifndef PYCKER_STUB_H
#define PYCKER_STUB_H

#include <windows.h>
#include <stddef.h>

/* main.c */
int get_exe_dir_w(wchar_t *out, size_t cap);
int stub_is_gui(void);                       /* PE subsystem == WINDOWS_GUI */
void stub_message_box(const char *title, const char *text);

#endif
