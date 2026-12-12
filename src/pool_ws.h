#ifndef XSL_POOL_WS_H
#define XSL_POOL_WS_H
#include <stddef.h>

typedef struct XslPoolWs XslPoolWs;
typedef enum {
    XSL_WS_TEXT, XSL_WS_AGAIN, XSL_WS_CONTROL, XSL_WS_CLOSED, XSL_WS_LIMIT, XSL_WS_ERROR
} XslPoolWsResult;

/* Caller owns curl_global_init/cleanup. Each connection has a single owner.
 * ca_file may be NULL for system trust. No proxies, redirects or URL credentials. */
XslPoolWs *xsl_pool_ws_open(const char *url, const char *ca_file, long timeout_ms,
                            char *error, size_t error_size);
void xsl_pool_ws_close(XslPoolWs *);
/* Sends one nonempty text message, with a bounded write deadline. A failed
 * send is terminal for this connection: a partial frame may be on the wire. */
int xsl_pool_ws_send(XslPoolWs *, const char *, size_t, long timeout_ms);
/* Attempts one nonblocking read. TEXT borrows bytes until the next call;
 * binary messages are discarded without disturbing text reassembly. */
XslPoolWsResult xsl_pool_ws_recv(XslPoolWs *, const unsigned char **, size_t *);
#endif
