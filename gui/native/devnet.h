#ifndef XSL_GUI_DEVNET_H
#define XSL_GUI_DEVNET_H
#include <sys/types.h>
typedef struct {
    pid_t pid;
    char directory[4096], cookie[4096], endpoint[32];
} ScrupleDevnet;
/* A trusted executable in a fresh private directory; no shell or public peers. */
int scruple_devnet_start(ScrupleDevnet *, const char *binary);
/* Stop and reap only the owned daemon. Keep its private logs. */
int scruple_devnet_stop(ScrupleDevnet *);
#endif
