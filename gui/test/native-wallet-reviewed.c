/* Private devnet fixture. No UI or CLI entry point can submit this test. */
#include "wallet_send_devnet.h"
#include "wallet_balance.h"
#include "wallet_pending_status.h"
#include "wallet_pending_internal.h"
#include "sqi_verify_ref.h"
#include "wallet_history.h"
#include "wallet_reservations.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static const char *password(void *unused)
{
    return unused ? "wrong-fixture-passphrase" : "native-wallet-fixture-only";
}

int main(int argc, char **argv)
{
    assert(argc == 5 || argc == 7);
    XslRpcClient rpc = {argv[2], argv[3], 3000};
    if (argc == 7 && !strcmp(argv[4], "reservations")) {
        ScrupleReservations r;
        assert(scruple_wallet_reservations(argv[1], password, NULL, &r) == SCRUPLE_RESERVATIONS_OK);
        if (!strcmp(argv[6], "empty")) assert(!r.total && !r.count);
        else {
            assert(!strcmp(argv[6], "held") && r.total == 1 && r.count == 1 && r.linked == 1);
            assert(r.transactions == 1 && r.rows[0].held == 1 && r.rows[0].inputs == 1);
            assert(!strcmp(r.rows[0].txid, argv[5]));
        }
        return 0;
    }
    if (argc == 7 && !strcmp(argv[4], "history")) {
        ScrupleWalletHistory h;
        ScrupleHistoryStatus result = scruple_wallet_history(argv[1], password, NULL, &rpc, XSL_DEVNET, &h);
        assert(result == SCRUPLE_HISTORY_OK && !h.more);
        ScrupleWalletHistory confirmed;
        ScrupleHistoryCursor cursor = {.confirmed_only = 1};
        assert(scruple_wallet_history_page(argv[1], password, NULL, &rpc, XSL_DEVNET, cursor, &confirmed) == SCRUPLE_HISTORY_OK);
        assert(confirmed.count == (!strcmp(argv[6], "confirmed") ? 2u : 1u));
        assert(!confirmed.more && confirmed.cursor.anchored && !confirmed.rows[0].pending);
        cursor = confirmed.cursor;
        cursor.offset = SCRUPLE_HISTORY_ROWS;
        assert(scruple_wallet_history_page(argv[1], password, NULL, &rpc, XSL_DEVNET, cursor, &confirmed) == SCRUPLE_HISTORY_OK);
        assert(!confirmed.count && !confirmed.more);
        if (!strcmp(argv[6], "mined")) {
            const ScrupleHistoryRow *r = &h.rows[0];
            assert(h.count == 1 && !r->pending && r->direction == SCRUPLE_HISTORY_MINED &&
                   r->height == 1 && r->confirmations == 2 && !r->negative &&
                   r->magnitude == 100000000 && r->fee == 0);
        } else {
            const ScrupleHistoryRow *r = &h.rows[0];
            assert(h.count == 2 && r->negative && r->magnitude == 10000341 &&
                   r->fee == 341 && r->direction == SCRUPLE_HISTORY_SENT && !strcmp(r->txid, argv[5]));
            assert(h.rows[1].direction == SCRUPLE_HISTORY_MINED);
            if (!strcmp(argv[6], "mempool")) assert(r->pending && !r->confirmations);
            else assert(!strcmp(argv[6], "confirmed") && !r->pending && r->height == h.height && r->confirmations == 1);
        }
        return 0;
    }
    if (argc == 7 && (!strcmp(argv[4], "bump-witness") || !strcmp(argv[4], "bump-inputs"))) {
        XslPendingBumpWitness w;
        XslBlockDelta *delta = NULL;
        int inputs = !strcmp(argv[4], "bump-inputs");
        XslPendingStatus status = inputs
            ? xsl_wallet_pending_bump_inputs(argv[1], argv[5], password, NULL, &rpc,
                                              xsl_verify_signature_reference, NULL, &w, &delta)
            : xsl_wallet_pending_bump_witness(argv[1], argv[5], password, NULL, &rpc, &w);
        if (!strcmp(argv[6], "mempool")) {
            assert(status == XSL_PENDING_STATUS_MEMPOOL && w.raw.size == 341 && w.fee == 341 && w.height);
            assert((delta != NULL) == inputs);
            if (inputs) {
                size_t count;
                const XslUtxo *coin = xsl_block_spent(delta, &count);
                assert(coin && count == 1 && coin[0].point.height == 1 && coin[0].coinbase &&
                       coin[0].output.amount == 100000000 && xsl_block_fees(delta) == 341);
                xsl_block_delta_free(delta);
            }
            xsl_wallet_bytes_wipe(w.raw);
        } else {
            XslPendingStatus expected = !strcmp(argv[6], "stale") ? XSL_PENDING_STATUS_STALE :
                !strcmp(argv[6], "mismatch") ? XSL_PENDING_STATUS_MISMATCH : XSL_PENDING_STATUS_UNKNOWN;
            assert(status == expected && !w.raw.data && !w.raw.size && !w.fee && !w.height && !delta);
        }
        return 0;
    }
    if (argc == 7) {
        assert(!strcmp(argv[4], "observe"));
        XslPendingObservation obs;
        XslPendingStatus result = xsl_wallet_pending_status_private(argv[1], argv[5], XSL_DEVNET,
                                                                  password, NULL, &rpc, &obs);
        if (!strcmp(argv[6], "mempool")) assert(result == XSL_PENDING_STATUS_MEMPOOL);
        else if (!strcmp(argv[6], "missing")) assert(result == XSL_PENDING_STATUS_LOCAL_MISSING);
        else if (!strcmp(argv[6], "confirmed")) {
            assert(result == XSL_PENDING_STATUS_CONFIRMED && obs.height > 0 && xsl_rpc_client_hash(obs.block_hash));
        } else if (!strcmp(argv[6], "stale")) {
            assert(result == XSL_PENDING_STATUS_STALE && !obs.height && !obs.block_hash[0]);
        } else if (!strcmp(argv[6], "unsafe-file")) {
            assert(result == XSL_PENDING_STATUS_BAD_WALLET);
        } else assert(0);
        return 0;
    }
    uint8_t hash[32] = {0x71};
    char to[XSL_ADDRESS_TEXT_MAX];
    assert(xsl_address_format_bech32m(XSL_DEVNET, 1, hash, to, sizeof to));
    XslDevnetPayment order = {to, UINT64_C(10000000), 1, 500};
    XslDevnetReview *review;
    XslDevnetReviewInfo info;
    const char *mode = argv[4];
    int selecting = !strncmp(mode, "selected-", 9);
    int sweeping = !strncmp(mode + (selecting ? 9 : 0), "sweep-", 6);
    uint64_t sweep_total = 0;
    if (sweeping) {
        XslWalletCoinPage page;
        assert(xsl_wallet_coins_desktop(argv[1], password, NULL, &rpc, &page) == XSL_WALLET_BALANCE_OK);
        size_t count = 0;
        for (size_t i = 0; i < page.count; ++i) {
            if (!page.rows[i].selectable) continue;
            assert(UINT64_MAX - sweep_total >= page.rows[i].amount);
            sweep_total += page.rows[i].amount;
            ++count;
        }
        assert(count >= 2 && page.rows[0].selectable);
        if (selecting) sweep_total = page.rows[0].amount;
        /* A 1-grain absolute fee limit cannot permit the reviewed sweep. */
        if (!selecting)
            assert(xsl_wallet_review_sweep_devnet(argv[1], password, NULL, &rpc, to, 7, 1, NULL, &review, &info) ==
                   XSL_DEVNET_SEND_FEE_LIMIT && !review && !info.quote.inputs);
    }
    if (!strncmp(mode, "selected-", 9)) {
        mode += 9;
        XslWalletCoinPage page;
        assert(xsl_wallet_coins_desktop(argv[1], password, NULL, &rpc, &page) == XSL_WALLET_BALANCE_OK);
        if (sweeping || !strcmp(mode, "newest-sent")) {
            /* Another mature spendable coin is deliberately available. */
            size_t count = 0;
            for (size_t i = 0; i < page.count; ++i) count += !!page.rows[i].selectable;
            assert(count >= 2 && page.rows[0].selectable && (sweeping || page.rows[0].coinbase));
        } else assert(page.count == 1 && page.rows[0].selectable);
        const XslWalletCoinRow *row = page.rows;
        XslUtxo coin = {.point = row->point, .coinbase = row->coinbase,
            .output = {.amount = row->amount, .address_version = row->address_version}};
        memcpy(coin.output.address_hash, row->address_hash, sizeof row->address_hash);
        memcpy(coin.output.creating_txid, row->creating_txid, sizeof row->creating_txid);
        const XslReviewedCoins coins = {&coin, 1, page.height, page.tip};
        if (sweeping)
            assert(xsl_wallet_review_sweep_devnet(argv[1], password, NULL, &rpc, to, 7, 5000, &coins, &review, &info)
                   == XSL_DEVNET_SEND_OK);
        else
            assert(xsl_wallet_review_selected_devnet(argv[1], password, NULL, &rpc, &order, &coins, &review, &info)
                   == XSL_DEVNET_SEND_OK);
        /* Confirmation must own its witness, not borrow the caller's stack. */
        memset(&coin, 0, sizeof coin);
    } else if (sweeping)
        assert(xsl_wallet_review_sweep_devnet(argv[1], password, NULL, &rpc, to, 7, 5000, NULL, &review, &info)
               == XSL_DEVNET_SEND_OK);
    else assert(xsl_wallet_review_devnet(argv[1], password, NULL, &rpc, &order, &review, &info)
                == XSL_DEVNET_SEND_OK);
    assert(!strcmp(info.recipient, to));
    if (sweeping) {
        assert(info.quote.outputs == 1 && !info.quote.change && info.quote.fee == 7 * info.quote.bytes);
        assert(info.quote.send == sweep_total - info.quote.fee);
        assert(selecting ? info.quote.inputs == 1 : info.quote.inputs >= 2);
    } else {
        assert(info.quote.send == order.amount && info.quote.fee == 341);
        assert(info.quote.change == UINT64_C(89999659) && info.quote.inputs == 1 && info.quote.outputs == 2);
    }
    puts("review-ready");
    fflush(stdout);
    assert(getchar() == '\n');
    XslDevnetSendReceipt receipt, again;
    XslDevnetSendStatus status;
    int expired = !strcmp(mode, "expired-lease");
    int wrong = !strcmp(mode, "lease-wrong-pass");
    int sent = !strcmp(mode, "sent") || !strcmp(mode, "newest-sent") || !strcmp(mode, "sweep-sent");
    if (sent || expired || wrong) {
        XslWalletLock held, competing;
        assert(xsl_wallet_lock_acquire(argv[1], &held) == XSL_WALLET_LOCK_OK);
        assert(xsl_wallet_lock_acquire(argv[1], &competing) == XSL_WALLET_LOCK_BUSY);
        if (expired) xsl_wallet_lock_release(&held);
        status = xsl_wallet_confirm_devnet_leased(review, password, wrong ? &held : NULL,
                                                  &receipt, &held);
        if (!expired) {
            assert(xsl_wallet_lock_acquire(argv[1], &competing) == XSL_WALLET_LOCK_BUSY);
            xsl_wallet_lock_release(&held);
        }
    } else {
        status = xsl_wallet_confirm_devnet(review, password, NULL, &receipt);
    }
    if (sent) {
        assert(status == XSL_DEVNET_SEND_OK);
        assert(receipt.rpc == XSL_RPC_CALL_OK && strlen(receipt.txid) == 64);
        puts(receipt.txid);
    } else {
        assert(!receipt.txid[0]);
        if (expired) assert(status == XSL_DEVNET_SEND_WALLET);
        else if (wrong) assert(status == XSL_DEVNET_SEND_AUTH);
        else assert((!strcmp(mode, "changed") || !strcmp(mode, "sweep-changed")) &&
                    status == XSL_DEVNET_SEND_REVIEW_CHANGED);
    }
    assert(xsl_wallet_confirm_devnet(review, password, NULL, &again) == XSL_DEVNET_SEND_REVIEW_CHANGED);
    assert(!again.txid[0]);
    xsl_wallet_review_free(review);
    return 0;
}
