#include "peer_relay.h"
#include "p2p_wire.h"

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
    xsl_relay_hello(source, 1, NULL);
    xsl_relay_hello(ahead, 1, NULL);
    xsl_relay_hello(behind, 0, NULL);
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
    /* The same pipe carries validation progress, without queuing fake blocks. */
    assert(xsl_relay_take(ahead, result, XSL_RELAY_QUEUE) == 1);
    xsl_relay_progress(xsl_relay_id(source), &tip, 512, 512);
    assert(awake(source) && !awake(ahead));
    assert(xsl_relay_take(source, result, XSL_RELAY_QUEUE) == 0 && !awake(source));
    size_t page;
    assert(xsl_relay_take_headers(source, &page) && page == 512);
    assert(!xsl_relay_take_headers(source, &page) && page == 0);
    XslHash end;
    uint64_t height;
    assert(xsl_relay_download_tip(source, end, &height) && height == tip.height);
    assert(!memcmp(end, tip.id, sizeof end));
    assert(!xsl_relay_download_tip(ahead, end, &height));

    /* The mining path targets only the negotiated relay, not the observer,
     * other registered sessions, or an endpoint that has not sent HELLO. */
    XslNumericPeer relay_ip = {"127.0.0.1", "28333"}, observer = {"127.0.0.1", "28334"};
    XslNumericPeer unopened = {"127.0.0.1", "28335"};
    xsl_relay_set_endpoint(ahead, &relay_ip);
    xsl_relay_set_endpoint(behind, &observer);
    xsl_relay_set_endpoint(not_ready, &unopened);
    assert(xsl_relay_endpoint_ready(&relay_ip));
    assert(!xsl_relay_endpoint_ready(&unopened) && !xsl_relay_tip_to(&unopened, &tip));
    for (size_t i = 0; i < XSL_RELAY_QUEUE; ++i) assert(xsl_relay_tip_to(&relay_ip, &tip));
    assert(!xsl_relay_tip_to(&relay_ip, &tip));
    assert(!awake(behind) && !awake(source) && awake(ahead));
    assert(xsl_relay_take(ahead, result, XSL_RELAY_QUEUE) == XSL_RELAY_QUEUE);
    for (size_t i = 0; i < XSL_RELAY_QUEUE; ++i) assert(!memcmp(result[i], tip.id, sizeof tip.id));

    /* One claim per hash, with release and expiry allowing a different owner. */
    xsl_relay_progress(xsl_relay_id(ahead), &tip, 1, 0);
    assert(xsl_relay_take(ahead, result, XSL_RELAY_QUEUE) == 0);
    assert(xsl_relay_claim(source, tip.id, 10, 25));
    assert(!xsl_relay_claim(ahead, tip.id, 24, 39));
    xsl_relay_release(source);
    assert(awake(ahead) && xsl_relay_take(ahead, result, XSL_RELAY_QUEUE) == 0);
    assert(xsl_relay_take_headers(ahead, &page) && page == 0);
    assert(xsl_relay_claim(ahead, tip.id, 24, 39));
    assert(xsl_relay_claim(source, tip.id, 39, 54));
    xsl_relay_progress(xsl_relay_id(source), NULL, 0, 0);
    assert(awake(source) && awake(ahead) && !awake(not_ready));
    /* Consume the earlier progress wake before asserting tx-origin exclusion. */
    assert(xsl_relay_take(source, result, XSL_RELAY_QUEUE) == 0 && !awake(source));
    assert(xsl_relay_take(ahead, result, XSL_RELAY_QUEUE) == 0 && !awake(ahead));
    /* Structurally valid body for the relay layer, which derives txids. */
    uint8_t transaction[37] = {1, 1, 1, 1, [36] = 1};
    xsl_relay_tx(xsl_relay_id(source), XSL_P2P_MSG_TX_FLUFF, transaction, sizeof transaction, 0);
    assert(awake(ahead) && awake(behind) && !awake(source) && !awake(not_ready));
    XslRelayTx relayed[XSL_RELAY_TX_QUEUE];
    size_t relayed_count = xsl_relay_take_txs(ahead, relayed, XSL_RELAY_TX_QUEUE);
    assert(relayed_count == 1 && relayed[0].kind == XSL_P2P_MSG_TX_FLUFF &&
           relayed[0].len == sizeof transaction);
    assert(memcmp(relayed[0].bytes, transaction, sizeof transaction) == 0);
    xsl_relay_tx_free(&relayed[0]);
    relayed_count = xsl_relay_take_txs(behind, relayed, XSL_RELAY_TX_QUEUE);
    assert(relayed_count == 1 && relayed[0].kind == XSL_P2P_MSG_TX_FLUFF &&
           memcmp(relayed[0].bytes, transaction, sizeof transaction) == 0);
    xsl_relay_tx_free(&relayed[0]);
    assert(!awake(ahead) && !awake(behind));

    /* One eligible outbound; the other outbound has not sent HELLO. */
    xsl_relay_identify(ahead, "127.0.0.1:20001", 1, 0);
    xsl_relay_identify(not_ready, "127.0.0.1:20002", 1, 0);
    /* Isolate route selection from the random continuation decision. */
    transaction[1] = 2; /* A distinct transaction, not already fluffed. */
    xsl_relay_tx(xsl_relay_id(source), XSL_P2P_MSG_TX_STEM, transaction,
                 sizeof transaction, 0);
    size_t ahead_count = xsl_relay_take_txs(ahead, relayed, XSL_RELAY_TX_QUEUE);
    size_t behind_count = xsl_relay_take_txs(behind, relayed, XSL_RELAY_TX_QUEUE);
    assert(ahead_count == 1 && behind_count == 0);
    assert(relayed[0].kind == XSL_P2P_MSG_TX_STEM);
    xsl_relay_tx_free(&relayed[0]);
    assert(!awake(ahead) && !awake(behind));

    /* If the sender is the only outbound and the epoch peer, pick a ready
     * inbound instead and remember that fallback for the same sender. */
    XslRelayPeer *fallback = NULL;
    for (uint8_t i = 3; i <= 4; ++i) {
        transaction[1] = i;
        xsl_relay_tx(xsl_relay_id(ahead), XSL_P2P_MSG_TX_STEM, transaction,
                     sizeof transaction, 0);
        int at_source = awake(source), at_behind = awake(behind);
        assert(at_source + at_behind == 1 && !awake(ahead) && !awake(not_ready));
        XslRelayPeer *recipient = at_source ? source : behind;
        assert(!fallback || fallback == recipient);
        fallback = recipient;
        assert(xsl_relay_take_txs(recipient, relayed, XSL_RELAY_TX_QUEUE) == 1);
        assert(relayed[0].kind == XSL_P2P_MSG_TX_STEM);
        xsl_relay_tx_free(&relayed[0]);
    }
    /* Only live outbound endpoints with a HELLO can be handed to clients. */
    const XslNumericPeer endpoint = {"127.0.0.1", "20332"};
    XslNumericPeer healthy[XSL_FOLLOW_MAX];
    xsl_relay_set_endpoint(ahead, &endpoint);
    xsl_relay_set_endpoint(not_ready, &endpoint);
    xsl_relay_mark_community(ahead);
    xsl_relay_mark_community(not_ready);
    xsl_relay_mark_community(behind);
    assert(xsl_relay_community(healthy) == 1 && !strcmp(healthy[0].port, "20332"));
    /* A retirement cannot race a new body claim or take one in progress. */
    assert(xsl_relay_claim(ahead, tip.id, 100, 150));
    assert(!xsl_relay_retire_idle(ahead, 120));
    xsl_relay_release(ahead);
    assert(xsl_relay_retire_idle(ahead, 120));
    assert(!xsl_relay_claim(ahead, tip.id, 121, 151));
    assert(xsl_relay_community(healthy) == 0);
    xsl_relay_close(source);
    xsl_relay_close(ahead);
    xsl_relay_close(behind);
    xsl_relay_close(not_ready);
    return 0;
}
