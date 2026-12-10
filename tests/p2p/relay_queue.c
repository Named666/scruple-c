#include "peer_relay.h"

#include <assert.h>
#include <poll.h>
#include <string.h>

static int awake(XslRelayPeer *peer)
{
    struct pollfd p = {xsl_relay_wake_fd(peer), POLLIN, 0};
    return poll(&p, 1, 0) == 1 && (p.revents & POLLIN);
}

int main(void)
{
    XslRelayPeer *source = xsl_relay_open(), *ahead = xsl_relay_open();
    XslRelayPeer *behind = xsl_relay_open(), *not_ready = xsl_relay_open();
    assert(source && ahead && behind && not_ready);
    xsl_relay_hello(source, 1);
    xsl_relay_hello(ahead, 1);
    xsl_relay_hello(behind, 0);
    XslIndexedHeader tip = {0};
    tip.height = 17;
    for (size_t i = 0; i <= XSL_RELAY_QUEUE; ++i) {
        tip.id[0] = (uint8_t)i;
        xsl_relay_tip(xsl_relay_id(source), &tip);
    }
    assert(!awake(source) && !awake(behind) && !awake(not_ready));
    assert(awake(ahead));
    XslHash result[XSL_RELAY_QUEUE];
    assert(xsl_relay_take(ahead, result, 1) == 1 && result[0][0] == 0 && awake(ahead));
    assert(xsl_relay_take(ahead, result, XSL_RELAY_QUEUE) == XSL_RELAY_QUEUE - 1);
    for (size_t i = 0; i < XSL_RELAY_QUEUE - 1; ++i) assert(result[i][0] == i + 1);
    assert(!awake(ahead));
    xsl_relay_seen(behind, 2);
    xsl_relay_tip(xsl_relay_id(source), &tip);
    assert(awake(behind) && awake(ahead));
    assert(xsl_relay_take(behind, result, XSL_RELAY_QUEUE) == 1);
    assert(memcmp(result[0], tip.id, sizeof tip.id) == 0);
    xsl_relay_close(source);
    xsl_relay_close(ahead);
    xsl_relay_close(behind);
    xsl_relay_close(not_ready);
    return 0;
}
