#ifndef SCRUPLE_GUI_NATIVE_PLUGIN_H
#define SCRUPLE_GUI_NATIVE_PLUGIN_H

#include <stddef.h>

/* Native launcher configuration; never sourced from WebView JavaScript. Keep
 * these arguments valid until the last bridge request has been drained. */
void scruple_gui_configure(const char *loopback, const char *cookie_path);

enum { SCRUPLE_IPC_MESSAGE_CAP = 4096 };
/* Validate/canonicalize the small UI-facing envelope BEFORE giving it to the
 * pinned CrossWeb queue. Unknown keys and commands do not reach the broker. */
int scruple_gui_ipc_message(const char *, char *, size_t);

#endif
