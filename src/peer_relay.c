#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "peer_relay.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

enum { SESSION_MAX = 128, MAX_BEHIND = 16 };

struct XslRelayPeer {
    uint64_t id, height;
    int pipefd[2], hello;
    XslHash queued[XSL_RELAY_QUEUE];
    size_t count;
};

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static XslRelayPeer *peers[SESSION_MAX];
static uint64_t last_id;

static int nonblocking_pipe(int fds[2])
{
    if (pipe(fds) != 0) return 0;
    for (size_t i = 0; i < 2; ++i) {
        if (fcntl(fds[i], F_SETFL, O_NONBLOCK) != 0 ||
            fcntl(fds[i], F_SETFD, FD_CLOEXEC) != 0) {
            close(fds[0]);
            close(fds[1]);
            return 0;
        }
    }
    return 1;
}

XslRelayPeer *xsl_relay_open(void)
{
    XslRelayPeer *p = calloc(1, sizeof *p);
    if (!p) return NULL;
    if (!nonblocking_pipe(p->pipefd)) {
        free(p);
        return NULL;
    }
    pthread_mutex_lock(&lock);
    for (size_t i = 0; i < SESSION_MAX && last_id != UINT64_MAX; ++i) {
        if (!peers[i]) {
            p->id = ++last_id;
            peers[i] = p;
            break;
        }
    }
    pthread_mutex_unlock(&lock);
    if (p->id) return p;
    xsl_relay_close(p);
    return NULL;
}

void xsl_relay_close(XslRelayPeer *p)
{
    pthread_mutex_lock(&lock);
    for (size_t i = 0; i < SESSION_MAX; ++i) {
        if (peers[i] == p) {
            peers[i] = NULL;
            break;
        }
    }
    pthread_mutex_unlock(&lock);
    close(p->pipefd[0]);
    close(p->pipefd[1]);
    free(p);
}

uint64_t xsl_relay_id(const XslRelayPeer *p) { return p->id; }
int xsl_relay_wake_fd(const XslRelayPeer *p) { return p->pipefd[0]; }

void xsl_relay_hello(XslRelayPeer *p, uint64_t height)
{
    pthread_mutex_lock(&lock);
    p->hello = 1;
    if (p->height < height) p->height = height;
    pthread_mutex_unlock(&lock);
}

void xsl_relay_seen(XslRelayPeer *p, uint64_t height)
{
    pthread_mutex_lock(&lock);
    if (p->height < height) p->height = height;
    pthread_mutex_unlock(&lock);
}

size_t xsl_relay_take(XslRelayPeer *p, XslHash *out, size_t capacity)
{
    pthread_mutex_lock(&lock);
    size_t n = p->count < capacity ? p->count : capacity;
    memcpy(out, p->queued, n * sizeof *out);
    p->count -= n;
    if (p->count)
        memmove(p->queued, p->queued + n, p->count * sizeof *out);
    else {
        uint8_t wake[XSL_RELAY_QUEUE];
        ssize_t got;
        do { got = read(p->pipefd[0], wake, sizeof wake); } while (got < 0 && errno == EINTR);
    }
    pthread_mutex_unlock(&lock);
    return n;
}

void xsl_relay_tip(uint64_t origin, const XslIndexedHeader *tip)
{
    pthread_mutex_lock(&lock);
    for (size_t i = 0; i < SESSION_MAX; ++i) {
        XslRelayPeer *p = peers[i];
        if (!p || !p->hello) continue;
        if (p->id == origin) {
            if (p->height < tip->height) p->height = tip->height;
            continue;
        }
        if (p->count == XSL_RELAY_QUEUE ||
            (tip->height > p->height && tip->height - p->height > MAX_BEHIND)) continue;
        if (p->count == 0) {
            uint8_t wake = 1;
            ssize_t sent;
            do { sent = write(p->pipefd[1], &wake, 1); } while (sent < 0 && errno == EINTR);
            if (sent != 1 && !(sent < 0 && errno == EAGAIN)) continue;
        }
        memcpy(p->queued[p->count++], tip->id, XSL_HASH_SIZE);
    }
    pthread_mutex_unlock(&lock);
}
