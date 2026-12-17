/* Test-only entry point for the native wallet backend, with synthetic funds. */
#define _POSIX_C_SOURCE 200809L
#include "wallet.h"
#include "wallet_catalog.h"
#include "wallet_byoe.h"
#include "wallet_crypto.h"
#include "wallet_document.h"
#include "wallet_encrypt.h"
#include "wallet_file.h"
#include "wallet_coin_edit.h"
#include "wallet_coin_label.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#define PASS "native-wallet-fixture-only"
static const char *fixture_pass(void *unused) { (void)unused; return PASS; }
static const char *wrong_pass(void *unused) { (void)unused; return "wrong"; }

static XslUtxo coin_witness(const XslWalletCoinRow *row)
{
    XslUtxo result = {.point = row->point, .coinbase = row->coinbase,
        .output = {.amount = row->amount, .address_version = row->address_version}};
    memcpy(result.output.address_hash, row->address_hash, sizeof row->address_hash);
    memcpy(result.output.creating_txid, row->creating_txid, sizeof row->creating_txid);
    return result;
}

int main(int argc, char **argv)
{
    assert(argc >= 3 && argc <= 7);
    XslWalletReceive first, current;
    int encrypted;
    if (!strcmp(argv[1], "legacy-backup")) {
        assert(argc == 4);
        int hd = !strcmp(argv[3], "hd");
        ScrupleWalletBackup info;
        memset(&info, 0x5a, sizeof info);
        assert(scruple_gui_wallet_backup_read(argv[2], "not-the-passphrase", &info) == XSL_WALLET_VIEW_AUTH);
        for (size_t i = 0; i < sizeof info; ++i) assert(!((unsigned char *)&info)[i]);
        assert(scruple_gui_wallet_backup_read(argv[2], PASS, &info) == XSL_WALLET_VIEW_OK);
        assert(info.kind == (hd ? SCRUPLE_BACKUP_LEGACY_HD : SCRUPLE_BACKUP_LEGACY));
        assert(!info.mnemonic[0]);
        if (hd) {
            assert(strlen(info.seed_hex) == 128);
            for (size_t i = 0; i < 128; ++i) assert(info.seed_hex[i] == 'b');
        } else assert(!info.seed_hex[0]);
        xsl_wallet_crypto_wipe(&info, sizeof info);
        return 0;
    }
    if (!strcmp(argv[1], "encrypt-existing")) {
        assert(argc == 3);
        XslWalletDocument before, after;
        XslWalletLock lock, conflicting;
        assert(xsl_wallet_lock_acquire(argv[2], &lock) == XSL_WALLET_LOCK_OK);
        assert(xsl_wallet_document_load(argv[2], 1, NULL, NULL, &before) == XSL_WALLET_VIEW_OK);
        assert(!before.encrypted);
        struct stat stale = before.identity;
        stale.st_size++;
        assert(xsl_wallet_encrypt_leased(argv[2], "", "", &before.identity, &lock)
               == XSL_WALLET_ENCRYPT_INVALID);
        assert(xsl_wallet_encrypt_leased(argv[2], PASS, "not-the-same", &before.identity, &lock)
               == XSL_WALLET_ENCRYPT_INVALID);
        assert(xsl_wallet_encrypt_leased(argv[2], PASS, PASS, &before.identity, NULL)
               == XSL_WALLET_ENCRYPT_LOCK);
        assert(xsl_wallet_encrypt_leased(argv[2], PASS, PASS, &stale, &lock) == XSL_WALLET_ENCRYPT_STALE);
        assert(xsl_wallet_document_load(argv[2], 1, NULL, NULL, &after) == XSL_WALLET_VIEW_OK);
        assert(!after.encrypted && before.file.size == after.file.size &&
               !memcmp(before.file.data, after.file.data, before.file.size) &&
               xsl_wallet_file_identity_equal(&before.identity, &after.identity));
        xsl_wallet_document_wipe(&after);
        assert(xsl_wallet_encrypt_leased(argv[2], PASS, PASS, &before.identity, &lock)
               == XSL_WALLET_ENCRYPT_OK);
        assert(xsl_wallet_lock_acquire(argv[2], &conflicting) == XSL_WALLET_LOCK_BUSY);
        assert(xsl_wallet_document_load(argv[2], 1, wrong_pass, NULL, &after) == XSL_WALLET_VIEW_AUTH);
        assert(xsl_wallet_document_load(argv[2], 1, NULL, NULL, &after) == XSL_WALLET_VIEW_AUTH);
        assert(xsl_wallet_document_load(argv[2], 1, fixture_pass, NULL, &after) == XSL_WALLET_VIEW_OK);
        assert(after.encrypted && (after.identity.st_mode & 0777) == 0600);
        size_t length = (size_t)(before.payload.end - before.payload.start);
        assert((size_t)(after.payload.end - after.payload.start) == length &&
               !memcmp(before.payload.start, after.payload.start, length));
        assert(xsl_wallet_encrypt_leased(argv[2], PASS, PASS, &after.identity, &lock)
               == XSL_WALLET_ENCRYPT_ALREADY);
        struct stat unchanged;
        assert(!lstat(argv[2], &unchanged) && xsl_wallet_file_identity_equal(&unchanged, &after.identity));
        xsl_wallet_document_wipe(&after);
        xsl_wallet_document_wipe(&before);
        xsl_wallet_lock_release(&lock);
        assert(scruple_gui_wallet_open(argv[2], PASS, &first, &encrypted) == XSL_WALLET_VIEW_OK);
        assert(encrypted && first.address[0]);
        puts(first.address);
        return 0;
    }
    if (!strcmp(argv[1], "byoe") || !strcmp(argv[1], "byoe-mixed")) {
        assert(argc == 5);
        static const char *const kinds[] = {"dice", "coins", "hex", "text"};
        size_t kind = 0;
        while (kind < sizeof kinds / sizeof *kinds && strcmp(kinds[kind], argv[3])) ++kind;
        assert(kind < sizeof kinds / sizeof *kinds);
        char text[SCRUPLE_BYOE_MAX_BYTES + 2] = {0};
        size_t n = fread(text, 1, sizeof text - 1, stdin);
        uint8_t entropy[XSL_WALLET_ENTROPY_BYTES];
        memset(entropy, 0x5a, sizeof entropy);
        XslWalletEntropyStatus status = XSL_WALLET_ENTROPY_INVALID;
        if (!ferror(stdin) && !memchr(text, 0, n))
            status = scruple_wallet_byoe((ScrupleByoeSource)kind, text,
                !strcmp(argv[1], "byoe-mixed"), entropy);
        xsl_wallet_crypto_wipe(text, sizeof text);
        if (!strcmp(argv[4], "invalid") || !strcmp(argv[4], "short")) {
            assert(status == (!strcmp(argv[4], "invalid") ? XSL_WALLET_ENTROPY_INVALID :
                                                               XSL_WALLET_ENTROPY_TOO_SHORT));
            for (size_t j = 0; j < sizeof entropy; ++j) assert(entropy[j] == 0x5a);
            xsl_wallet_crypto_wipe(entropy, sizeof entropy);
            return 0;
        }
        assert(!strcmp(argv[4], "ok") && status == XSL_WALLET_ENTROPY_OK);
        char phrase[XSL_BIP39_PHRASE_MAX];
        XslWalletLock lock, competing;
        assert(xsl_wallet_lock_acquire(argv[2], &lock) == XSL_WALLET_LOCK_OK);
        assert(scruple_gui_wallet_create_byoe_leased(argv[2], PASS, entropy, phrase, &first, &lock)
               == XSL_WALLET_CREATE_OK);
        assert(xsl_wallet_lock_acquire(argv[2], &competing) == XSL_WALLET_LOCK_BUSY);
        assert(scruple_gui_wallet_create_byoe_leased(argv[2], PASS, entropy, phrase, &current, &lock)
               == XSL_WALLET_CREATE_EXISTS);
        xsl_wallet_crypto_wipe(entropy, sizeof entropy);
        xsl_wallet_crypto_wipe(phrase, sizeof phrase);
        xsl_wallet_lock_release(&lock);
        puts(first.address);
        return 0;
    }
    if (!strcmp(argv[1], "coins-fixture")) {
        assert(argc == 3);
        char phrase[XSL_BIP39_PHRASE_MAX];
        assert(scruple_gui_wallet_create(argv[2], NULL, phrase, &first) == XSL_WALLET_CREATE_OK);
        xsl_wallet_crypto_wipe(phrase, sizeof phrase);
        return 0;
    }
    if (!strncmp(argv[1], "coins-", 6)) {
        assert(argc == 5);
        XslRpcClient rpc = {argv[3], argv[4], 2000};
        XslWalletCoinPage page;
        XslWalletBalanceResult r = scruple_gui_wallet_coins(argv[2], NULL, &rpc, &page);
        if (!strcmp(argv[1], "coins-selected") || !strcmp(argv[1], "coins-selected-reorg")) {
            assert(r == XSL_WALLET_BALANCE_OK && page.count == 6 && page.rows[3].selectable &&
                   page.rows[4].selectable && page.rows[5].selectable);
            XslUtxo selected[3] = {coin_witness(&page.rows[3]), coin_witness(&page.rows[5]),
                                  coin_witness(&page.rows[5])};
            XslReviewedCoins reviewed = {.coins = selected, .count = 3, .height = page.height, .tip_hash = page.tip};
            XslHash recipient_hash = {0x71};
            char recipient[XSL_ADDRESS_TEXT_MAX];
            assert(xsl_address_format_bech32m(XSL_DEVNET, 1, recipient_hash, recipient, sizeof recipient));
            XslWalletPreview q;
            XslPreviewStatus status = xsl_wallet_preview_selected_private(argv[2], NULL, NULL, &rpc,
                XSL_DEVNET, recipient, NULL, 1, 0, &reviewed, &q);
            if (!strcmp(argv[1], "coins-selected-reorg")) {
                assert(status == XSL_PREVIEW_CHAIN && !q.quote.inputs && !q.height);
                return 0;
            }
            assert(status == XSL_PREVIEW_OK && q.quote.inputs == 2 && q.quote.outputs == 1 &&
                   q.quote.send + q.quote.fee == UINT64_C(14000));
            assert(q.selected[0].point.height == 1 && q.selected[1].point.height == 3 &&
                   q.selected[1].point.tx_index == 1);
            reviewed.count = XSL_REVIEWED_COIN_MAX + 1;
            assert(xsl_wallet_preview_selected_private(argv[2], NULL, NULL, &rpc, XSL_DEVNET,
                recipient, NULL, 1, 0, &reviewed, &q) == XSL_PREVIEW_INVALID);
            reviewed.count = 2;
            for (size_t j = 0; j < 3; ++j) {
                selected[1] = coin_witness(&page.rows[j]); /* immature, frozen, reserved */
                assert(xsl_wallet_preview_selected_private(argv[2], NULL, NULL, &rpc, XSL_DEVNET,
                    recipient, NULL, 1, 0, &reviewed, &q) == XSL_PREVIEW_QUOTE && !q.quote.inputs);
            }
            return 0;
        }
        if (!strcmp(argv[1], "coins-freeze-reorg")) {
            assert(r == XSL_WALLET_BALANCE_OK && page.count == 5);
            XslWalletLock lock;
            assert(xsl_wallet_lock_acquire(argv[2], &lock) == XSL_WALLET_LOCK_OK);
            assert(!page.rows[0].frozen);
            assert(xsl_wallet_freeze_leased(argv[2], NULL, NULL, &rpc, &lock,
                page.tip, page.height, page.rows, 1) == XSL_COIN_FREEZE_STALE);
            xsl_wallet_lock_release(&lock);
            return 0;
        }
        if (!strcmp(argv[1], "coins-stale") || !strcmp(argv[1], "coins-conflict") ||
            !strcmp(argv[1], "coins-foreign")) {
            assert(r == (!strcmp(argv[1], "coins-stale") ? XSL_WALLET_BALANCE_STALE :
                                                           XSL_WALLET_BALANCE_RESPONSE));
            assert(!page.count && !page.total && !page.tip[0]);
            return 0;
        }
        assert(!strcmp(argv[1], "coins-classify") && r == XSL_WALLET_BALANCE_OK);
        assert(page.count == 5 && page.total == 5 && page.height == 4 && page.tip[0] == '1');
        const XslWalletCoinRow *c = page.rows;
        assert(c[0].point.height == 4 && c[0].confirmations == 1 && c[0].coinbase &&
               !c[0].mature && !c[0].selectable && c[0].creating_txid[0] == 4);
        assert(c[1].point.height == 3 && c[1].point.tx_index == 2 && c[1].point.out_index == 0 &&
               c[1].amount == 7000 && c[1].mature && c[1].frozen && !c[1].selectable &&
               !strcmp(c[1].label, "keep frozen"));
        assert(c[2].point.height == 3 && c[2].point.tx_index == 2 && c[2].point.out_index == 1 &&
               c[2].mature && c[2].pending && !c[2].selectable);
        assert(c[3].point.height == 3 && c[3].point.tx_index == 1 && c[3].selectable &&
               c[3].label_too_long && !c[3].label[0]);
        assert(c[4].point.height == 1 && c[4].confirmations == 4 && c[4].selectable);
        return 0;
    }
    if (!strcmp(argv[1], "catalog")) {
        assert(argc == 3 || argc == 4);
        ScrupleWalletCatalog list;
        if (!scruple_wallet_catalog(argv[2], argc == 4 ? argv[3] : NULL, &list)) return 2;
        for (size_t i = 0; i < list.count; ++i)
            printf("%s\t%d\n", list.rows[i].name, list.rows[i].encrypted);
        if (list.limited) puts("limited");
        scruple_wallet_catalog_free(&list);
        return 0;
    }
    assert(argc != 4);
    if (!strcmp(argv[1], "create")) {
        char words[XSL_BIP39_PHRASE_MAX];
        assert(scruple_gui_wallet_create(argv[2], PASS, words, &first) == XSL_WALLET_CREATE_OK);
        unsigned spaces = 0;
        for (const char *p = words; *p; ++p) spaces += *p == ' ';
        xsl_wallet_crypto_wipe(words, sizeof words);
        assert(spaces == 23 && first.index == 0 && first.address[0]);
        struct stat st;
        assert(!stat(argv[2], &st) && (st.st_mode & 0777) == 0600);
        assert(scruple_gui_wallet_create(argv[2], PASS, words, &current) == XSL_WALLET_CREATE_EXISTS);
        assert(scruple_gui_wallet_open(argv[2], "wrong", &current, &encrypted) == XSL_WALLET_VIEW_AUTH);
        assert(scruple_gui_wallet_open(argv[2], PASS, &current, &encrypted) == XSL_WALLET_VIEW_OK);
        assert(current.index == 0 && encrypted && !strcmp(current.address, first.address));
        assert(scruple_gui_wallet_receive(argv[2], "wrong", &current) == XSL_WALLET_APPEND_AUTH);
        assert(scruple_gui_wallet_receive(argv[2], PASS, &current) == XSL_WALLET_APPEND_OK);
        assert(current.index == 2 && strcmp(current.address, first.address));
    } else if (!strcmp(argv[1], "lease")) {
        char words[XSL_BIP39_PHRASE_MAX];
        assert(scruple_gui_wallet_create(argv[2], PASS, words, &first) == XSL_WALLET_CREATE_OK);
        xsl_wallet_crypto_wipe(words, sizeof words);
        XslWalletLock lock;
        assert(xsl_wallet_lock_acquire(argv[2], &lock) == XSL_WALLET_LOCK_OK);
        assert(xsl_wallet_append_receive(argv[2], NULL, NULL, &current) == XSL_WALLET_APPEND_BUSY);
        assert(xsl_wallet_append_receive_leased("/tmp/unrelated.json", NULL, NULL, &current, &lock)
               == XSL_WALLET_APPEND_IO);
        assert(xsl_wallet_append_receive_leased(argv[2], wrong_pass, NULL, &current, &lock)
               == XSL_WALLET_APPEND_AUTH);
        assert(xsl_wallet_append_receive_leased(argv[2], fixture_pass, NULL, &current, &lock)
               == XSL_WALLET_APPEND_OK);
        assert(current.index == 2 && xsl_wallet_lock_matches(&lock, argv[2]));
        puts("lease-held");
        fflush(stdout);
        assert(getchar() == '\n');
        xsl_wallet_lock_release(&lock);
        assert(xsl_wallet_append_receive_leased(argv[2], fixture_pass, NULL, &current, &lock)
               == XSL_WALLET_APPEND_IO);
        return 0;
    } else if (!strncmp(argv[1], "backup-", 7)) {
        assert(argc == 3);
        char words[XSL_BIP39_PHRASE_MAX];
        memset(words, 'x', sizeof words);
        if (!strcmp(argv[1], "backup-zero")) {
            assert(scruple_gui_wallet_backup(argv[2], "wrong", words) == XSL_WALLET_VIEW_AUTH);
            for (size_t i = 0; i < sizeof words; ++i) assert(!words[i]);
            assert(scruple_gui_wallet_backup(argv[2], PASS, words) == XSL_WALLET_VIEW_OK);
            const char *tail = words;
            for (unsigned i = 0; i < 23; ++i) {
                assert(!strncmp(tail, "abandon ", 8));
                tail += 8;
            }
            assert(!strcmp(tail, "art"));
        } else {
            XslWalletViewResult expected;
            if (!strcmp(argv[1], "backup-missing")) expected = XSL_WALLET_VIEW_NO_KEY;
            else if (!strcmp(argv[1], "backup-unsafe")) expected = XSL_WALLET_VIEW_IO;
            else {
                assert(!strcmp(argv[1], "backup-invalid"));
                expected = XSL_WALLET_VIEW_INVALID;
            }
            assert(scruple_gui_wallet_backup(argv[2], NULL, words) == expected);
            for (size_t i = 0; i < sizeof words; ++i) assert(!words[i]);
        }
        xsl_wallet_crypto_wipe(words, sizeof words);
        return 0;
    } else if (!strcmp(argv[1], "recover")) {
        char words[XSL_BIP39_PHRASE_MAX];
        uint8_t entropy[32] = {0}; /* Public deterministic recovery fixture, never user data. */
        assert(xsl_bip39_entropy_to_mnemonic(entropy, words, sizeof words));
        assert(scruple_gui_wallet_recover(argv[2], "invalid", PASS) == XSL_WALLET_CREATE_INPUT);
        assert(scruple_gui_wallet_recover(argv[2], words, PASS) == XSL_WALLET_CREATE_OK);
        assert(scruple_gui_wallet_recover(argv[2], words, PASS) == XSL_WALLET_CREATE_EXISTS);
        xsl_wallet_crypto_wipe(words, sizeof words);
        assert(scruple_gui_wallet_open(argv[2], PASS, &current, &encrypted) == XSL_WALLET_VIEW_OK);
        assert(current.index == 38 && encrypted && current.address[0]);
    } else if (!strcmp(argv[1], "next-receive")) {
        assert(argc == 7);
        XslRpcClient rpc = {argv[3], argv[4], 2000};
        ScrupleNextReceive next;
        assert(scruple_gui_wallet_next_receive(argv[2], "wrong", &rpc, XSL_DEVNET, &next) == SCRUPLE_RECEIVE_WALLET);
        assert(scruple_gui_wallet_next_receive(argv[2], PASS, &rpc, XSL_MAINNET, &next) == SCRUPLE_RECEIVE_UNAVAILABLE);
        assert(!next.key.address[0]);
        ScrupleReceiveStatus status = scruple_gui_wallet_next_receive(argv[2], PASS, &rpc, XSL_DEVNET, &next);
        assert(status == (!strcmp(argv[6], "fallback") ? SCRUPLE_RECEIVE_FALLBACK : SCRUPLE_RECEIVE_OK));
        assert(next.indexed && next.key.index == strtoul(argv[5], NULL, 10));
        int net;
        uint8_t version;
        XslHash hash;
        assert(xsl_address_parse(next.key.address, &net, &version, hash) && net == -1 && version == 1);
        return 0;
    } else if (!strcmp(argv[1], "receive-stale")) {
        assert(argc == 5);
        XslRpcClient rpc = {argv[3], argv[4], 2000};
        ScrupleNextReceive next;
        assert(scruple_gui_wallet_next_receive(argv[2], PASS, &rpc, XSL_DEVNET, &next) == SCRUPLE_RECEIVE_STALE);
        assert(!next.key.address[0]);
        return 0;
    } else if (!strncmp(argv[1], "reservations-", 13)) {
        assert(argc == 3);
        ScrupleReservations r;
        ScrupleReservationStatus status = scruple_gui_wallet_reservations(argv[2], PASS, &r);
        if (!strcmp(argv[1], "reservations-unlinked"))
            assert(status == SCRUPLE_RESERVATIONS_OK && r.total == 1 && !r.linked &&
                   !r.count && !r.transactions);
        else if (!strcmp(argv[1], "reservations-unsafe"))
            assert(status == SCRUPLE_RESERVATIONS_WALLET && !r.total);
        else assert(!strcmp(argv[1], "reservations-invalid") &&
                    status == SCRUPLE_RESERVATIONS_INVALID && !r.total);
        return 0;
    } else if (!strcmp(argv[1], "history-browse")) {
        assert(argc == 5);
        XslRpcClient rpc = {argv[3], argv[4], 2000};
        ScrupleWalletHistory page;
        ScrupleHistoryCursor cursor = {.confirmed_only = 1};
        assert(scruple_gui_wallet_history_page(argv[2], PASS, &rpc, XSL_DEVNET, cursor, &page) == SCRUPLE_HISTORY_OK);
        assert(page.count == SCRUPLE_HISTORY_ROWS && page.more && !page.rows[0].pending);
        assert(page.cursor.anchored && page.cursor.confirmed_only && !page.cursor.offset);
        cursor = page.cursor;
        cursor.offset = SCRUPLE_HISTORY_ROWS;
        assert(scruple_gui_wallet_history_page(argv[2], PASS, &rpc, XSL_DEVNET, cursor, &page) == SCRUPLE_HISTORY_OK);
        assert(page.count == 1 && !page.more && !page.rows[0].pending && page.rows[0].height == 1);
        ScrupleHistoryCursor changed = cursor;
        changed.keys[0] ^= 1;
        assert(scruple_gui_wallet_history_page(argv[2], PASS, &rpc, XSL_DEVNET, changed, &page) == SCRUPLE_HISTORY_STALE);
        assert(!page.count);
        assert(scruple_gui_wallet_history_page(argv[2], PASS, &rpc, XSL_DEVNET, cursor, &page) == SCRUPLE_HISTORY_STALE);
        assert(!page.count);
    } else if (!strncmp(argv[1], "history-", 8)) {
        assert(argc == 5);
        XslRpcClient rpc = {argv[3], argv[4], 2000};
        ScrupleWalletHistory page;
        ScrupleHistoryStatus result = scruple_gui_wallet_history(argv[2], PASS, &rpc, XSL_DEVNET, &page);
        if (!strcmp(argv[1], "history-stale"))
            assert(result == SCRUPLE_HISTORY_STALE && page.count == 0);
        else if (!strcmp(argv[1], "history-malformed"))
            assert(result == SCRUPLE_HISTORY_RESPONSE && page.count == 0);
        else {
            assert(!strcmp(argv[1], "history-page") && result == SCRUPLE_HISTORY_OK &&
                   page.count == SCRUPLE_HISTORY_ROWS && page.more && page.rows[0].pending);
        }
        return 0;
    } else if (!strcmp(argv[1], "desktop-stale")) {
        assert(argc == 5);
        XslRpcClient rpc = {argv[3], argv[4], 2000};
        XslWalletBalance b;
        assert(scruple_gui_wallet_balance(argv[2], PASS, &rpc, &b) == XSL_WALLET_BALANCE_STALE);
        assert(!b.spendable && !b.frozen && !b.pending && !b.immature);
        return 0;
    } else if (!strcmp(argv[1], "payment-preview")) {
        assert(argc == 6);
        XslRpcClient rpc = {argv[3], argv[4], 2500};
        uint8_t hash[32] = {0x71};
        char to[XSL_ADDRESS_TEXT_MAX], wrong[XSL_ADDRESS_TEXT_MAX];
        assert(xsl_address_format_bech32m(XSL_DEVNET, 1, hash, to, sizeof to));
        assert(xsl_address_format_bech32m(XSL_TESTNET, 1, hash, wrong, sizeof wrong));
        ScruplePaymentPreview q;
        const char *bad[] = {"", "0", "0.000000001", "1e-1", "184467440737.09551616"};
        for (size_t i = 0; i < sizeof bad / sizeof *bad; ++i)
            assert(scruple_gui_wallet_payment_preview(argv[2], PASS, &rpc, to, bad[i], 1, &q) == XSL_PREVIEW_INVALID);
        assert(scruple_gui_wallet_payment_preview(argv[2], "wrong", &rpc, to, "0.1", 1, &q) == XSL_PREVIEW_WALLET);
        assert(scruple_gui_wallet_payment_preview(argv[2], PASS, &rpc, wrong, "0.1", 1, &q) == XSL_PREVIEW_CHAIN);
        XslPreviewStatus status = scruple_gui_wallet_payment_preview(argv[2], PASS, &rpc, to, "0.1", 1, &q);
        if (!strcmp(argv[5], "immature")) {
            assert(status == XSL_PREVIEW_QUOTE && q.selection == XSL_WALLET_QUOTE_INSUFFICIENT);
            return 0;
        }
        assert(!strcmp(argv[5], "mature") && status == XSL_PREVIEW_OK && q.height == 2 && q.network == XSL_DEVNET);
        /* Official Rust v0.0.7 c_wallet_quote_oracle select, one mature 1 XSL v1 input. */
        assert(q.quote.send == UINT64_C(10000000) && q.quote.fee == 341 && q.quote.bytes == 341);
        assert(q.quote.change == UINT64_C(89999659) && q.quote.inputs == 1 && q.quote.outputs == 2);
        assert(scruple_gui_wallet_payment_preview(argv[2], PASS, &rpc, to, NULL, 1, &q) == XSL_PREVIEW_OK);
        assert(q.quote.send == UINT64_C(99999696) && q.quote.fee == 304 && q.quote.bytes == 304);
        assert(q.quote.change == 0 && q.quote.inputs == 1 && q.quote.outputs == 1);
        assert(scruple_gui_wallet_payment_preview(argv[2], PASS, &rpc, to, "0.1", 7, &q) == XSL_PREVIEW_OK);
        assert(q.quote.fee == 2387 && q.quote.change == UINT64_C(89997613) && q.quote.bytes == 341);
        assert(scruple_gui_wallet_payment_preview(argv[2], PASS, &rpc, to, NULL, 7, &q) == XSL_PREVIEW_OK);
        assert(q.quote.fee == 2128 && q.quote.send == UINT64_C(99997872) && q.quote.bytes == 304);
        assert(scruple_gui_wallet_payment_preview(argv[2], PASS, &rpc, to, "0.1", UINT64_MAX, &q) ==
               XSL_PREVIEW_QUOTE && q.selection == XSL_WALLET_QUOTE_INSUFFICIENT);
        return 0;
    } else if (!strcmp(argv[1], "desktop-selected-preview")) {
        assert(argc == 5);
        XslRpcClient rpc = {argv[3], argv[4], 2500};
        XslWalletCoinPage page;
        assert(scruple_gui_wallet_coins(argv[2], PASS, &rpc, &page) == XSL_WALLET_BALANCE_OK);
        assert(page.count == 1 && page.rows[0].selectable);
        const XslWalletCoinRow *row = page.rows;
        XslUtxo selected[2] = {coin_witness(row)};
        selected[1] = selected[0];
        XslReviewedCoins reviewed = {.coins = selected, .count = 2, .height = page.height, .tip_hash = page.tip};
        XslHash recipient_hash = {0x71};
        char recipient[XSL_ADDRESS_TEXT_MAX];
        assert(xsl_address_format_bech32m(XSL_DEVNET, 1, recipient_hash, recipient, sizeof recipient));
        XslWalletPreview q;
        uint64_t amount = UINT64_C(10000000);
        assert(xsl_wallet_preview_selected_private(argv[2], fixture_pass, NULL, &rpc, XSL_DEVNET,
            recipient, &amount, 1, 0, &reviewed, &q) == XSL_PREVIEW_OK);
        assert(q.quote.inputs == 1 && q.quote.outputs == 2 && q.quote.fee == 341 &&
               q.quote.change == UINT64_C(89999659) && q.quote.bytes == 341);
        assert(!memcmp(q.selected[0].output.creating_txid, row->creating_txid, sizeof row->creating_txid));
        assert(xsl_wallet_preview_selected_private(argv[2], fixture_pass, NULL, &rpc, XSL_DEVNET,
            recipient, NULL, 1, 0, &reviewed, &q) == XSL_PREVIEW_OK);
        assert(q.quote.inputs == 1 && q.quote.outputs == 1 && q.quote.fee == 304 &&
               q.quote.send == UINT64_C(99999696) && q.quote.bytes == 304);
        selected[1].output.creating_txid[0] ^= 1;
        assert(xsl_wallet_preview_selected_private(argv[2], fixture_pass, NULL, &rpc, XSL_DEVNET,
            recipient, &amount, 1, 0, &reviewed, &q) == XSL_PREVIEW_QUOTE);
        assert(!q.quote.inputs);
        reviewed.count = 1;
        --reviewed.height;
        assert(xsl_wallet_preview_selected_private(argv[2], fixture_pass, NULL, &rpc, XSL_DEVNET,
            recipient, &amount, 1, 0, &reviewed, &q) == XSL_PREVIEW_CHAIN);
        ++reviewed.height;
        XslWalletLock lock;
        assert(xsl_wallet_lock_acquire(argv[2], &lock) == XSL_WALLET_LOCK_OK);
        assert(xsl_wallet_freeze_leased(argv[2], fixture_pass, NULL, &rpc, &lock,
            page.tip, page.height, row, 1) == XSL_COIN_FREEZE_OK);
        assert(xsl_wallet_preview_selected_private(argv[2], fixture_pass, NULL, &rpc, XSL_DEVNET,
            recipient, &amount, 1, 0, &reviewed, &q) == XSL_PREVIEW_QUOTE);
        page.rows[0].frozen = 1;
        assert(xsl_wallet_freeze_leased(argv[2], fixture_pass, NULL, &rpc, &lock,
            page.tip, page.height, row, 0) == XSL_COIN_FREEZE_OK);
        xsl_wallet_lock_release(&lock);
        return 0;
    } else if (!strcmp(argv[1], "desktop-coin-label")) {
        assert(argc == 5);
        XslRpcClient rpc = {argv[3], argv[4], 2500};
        XslWalletLock lock;
        XslWalletCoinPage page, current;
        assert(xsl_wallet_lock_acquire(argv[2], &lock) == XSL_WALLET_LOCK_OK);
        assert(scruple_gui_wallet_coins(argv[2], PASS, &rpc, &page) == XSL_WALLET_BALANCE_OK);
        assert(page.count == 1 && !page.rows[0].label_too_long);
        XslWalletCoinRow bad = page.rows[0];
        bad.creating_txid[0] ^= 1;
        assert(xsl_wallet_coin_label_leased(argv[2], fixture_pass, NULL, &rpc, &lock,
            page.tip, page.height, &bad, "other") == XSL_COIN_FREEZE_STALE);
        assert(xsl_wallet_coin_label_leased(argv[2], wrong_pass, NULL, &rpc, &lock,
            page.tip, page.height, page.rows, "other") == XSL_COIN_FREEZE_LOAD);
        const char *label = "Devnet reward: 備考";
        assert(xsl_wallet_coin_label_leased(argv[2], fixture_pass, NULL, &rpc, &lock,
            page.tip, page.height, page.rows, " \xe3\x80\x80" "Devnet reward: 備考" "\xc2\xa0 ") == XSL_COIN_FREEZE_OK);
        assert(scruple_gui_wallet_coins(argv[2], PASS, &rpc, &current) == XSL_WALLET_BALANCE_OK);
        assert(current.count == 1 && !strcmp(current.rows[0].label, label));
        assert(current.rows[0].frozen == page.rows[0].frozen &&
               current.rows[0].pending == page.rows[0].pending &&
               current.rows[0].selectable == page.rows[0].selectable);
        assert(xsl_wallet_coin_label_leased(argv[2], fixture_pass, NULL, &rpc, &lock,
            page.tip, page.height, page.rows, "wrong stale write") == XSL_COIN_FREEZE_STALE);
        assert(xsl_wallet_coin_label_leased(argv[2], fixture_pass, NULL, &rpc, &lock,
            current.tip, current.height, current.rows, label) == XSL_COIN_FREEZE_UNCHANGED);
        assert(xsl_wallet_coin_label_leased(argv[2], fixture_pass, NULL, &rpc, &lock,
            current.tip, current.height, current.rows, " \xe2\x80\x87 ") == XSL_COIN_FREEZE_OK);
        xsl_wallet_lock_release(&lock);
        assert(scruple_gui_wallet_coins(argv[2], PASS, &rpc, &current) == XSL_WALLET_BALANCE_OK);
        assert(current.count == 1 && !current.rows[0].label[0] && current.rows[0].selectable);
        return 0;
    } else if (!strcmp(argv[1], "desktop-freeze")) {
        assert(argc == 5);
        XslRpcClient rpc = {argv[3], argv[4], 2500};
        XslWalletLock lock, competing;
        XslWalletCoinPage page, current;
        assert(xsl_wallet_lock_acquire(argv[2], &lock) == XSL_WALLET_LOCK_OK);
        assert(scruple_gui_wallet_coins(argv[2], PASS, &rpc, &page) == XSL_WALLET_BALANCE_OK);
        assert(page.count == 1 && !page.rows[0].frozen);
        XslWalletCoinRow bad = page.rows[0];
        bad.address_hash[0] ^= 1;
        assert(xsl_wallet_freeze_leased(argv[2], fixture_pass, NULL, &rpc, &lock,
            page.tip, page.height, &bad, 1) == XSL_COIN_FREEZE_STALE);
        bad = page.rows[0];
        bad.creating_txid[0] ^= 1;
        assert(xsl_wallet_freeze_leased(argv[2], fixture_pass, NULL, &rpc, &lock,
            page.tip, page.height, &bad, 1) == XSL_COIN_FREEZE_STALE);
        assert(xsl_wallet_freeze_leased(argv[2], wrong_pass, NULL, &rpc, &lock,
            page.tip, page.height, page.rows, 1) == XSL_COIN_FREEZE_LOAD);
        assert(xsl_wallet_freeze_leased(argv[2], fixture_pass, NULL, &rpc, &lock,
            page.tip, page.height - 1, page.rows, 1) ==
            (page.height == 1 ? XSL_COIN_FREEZE_INVALID : XSL_COIN_FREEZE_STALE));
        assert(xsl_wallet_freeze_leased(argv[2], fixture_pass, NULL, &rpc, &lock,
            page.tip, page.height, page.rows, 1) == XSL_COIN_FREEZE_OK);
        assert(xsl_wallet_lock_acquire(argv[2], &competing) == XSL_WALLET_LOCK_BUSY);
        assert(scruple_gui_wallet_coins(argv[2], PASS, &rpc, &current) == XSL_WALLET_BALANCE_OK);
        assert(current.count == 1 && current.rows[0].frozen && !current.rows[0].selectable &&
               current.rows[0].mature == page.rows[0].mature);
        assert(xsl_wallet_freeze_leased(argv[2], fixture_pass, NULL, &rpc, &lock,
            page.tip, page.height, page.rows, 1) == XSL_COIN_FREEZE_STALE);
        assert(xsl_wallet_freeze_leased(argv[2], fixture_pass, NULL, &rpc, &lock,
            current.tip, current.height, current.rows, 1) == XSL_COIN_FREEZE_UNCHANGED);
        if (current.rows[0].mature) {
            uint8_t hash[32] = {0x71};
            char to[XSL_ADDRESS_TEXT_MAX];
            ScruplePaymentPreview q;
            assert(xsl_address_format_bech32m(XSL_DEVNET, 1, hash, to, sizeof to));
            assert(scruple_gui_wallet_payment_preview(argv[2], PASS, &rpc, to, "0.1", 1, &q) ==
                   XSL_PREVIEW_QUOTE && q.selection == XSL_WALLET_QUOTE_INSUFFICIENT);
        }
        assert(xsl_wallet_freeze_leased(argv[2], fixture_pass, NULL, &rpc, &lock,
            current.tip, current.height, current.rows, 0) == XSL_COIN_FREEZE_OK);
        xsl_wallet_lock_release(&lock);
        assert(xsl_wallet_freeze_leased(argv[2], fixture_pass, NULL, &rpc, &lock,
            page.tip, page.height, page.rows, 1) == XSL_COIN_FREEZE_LOCK);
        assert(scruple_gui_wallet_coins(argv[2], PASS, &rpc, &current) == XSL_WALLET_BALANCE_OK);
        assert(current.count == 1 && !current.rows[0].frozen &&
               current.rows[0].selectable == page.rows[0].selectable);
        return 0;
    } else if (!strcmp(argv[1], "desktop-balance")) {
        assert(argc == 7);
        XslRpcClient rpc = {argv[3], argv[4], 2000};
        uint64_t expected_height = (uint64_t)strtoull(argv[5], NULL, 10);
        uint64_t spend = (uint64_t)strtoull(argv[6], NULL, 10);
        XslWalletBalance b;
        assert(scruple_gui_wallet_balance(argv[2], "wrong", &rpc, &b) == XSL_WALLET_BALANCE_LOAD);
        assert(b.wallet_error == XSL_WALLET_VIEW_AUTH);
        assert(scruple_gui_wallet_balance(argv[2], PASS, &rpc, &b) == XSL_WALLET_BALANCE_OK);
        assert(b.height == expected_height);
        assert(b.output_count == (b.height ? 1 : 0));
        assert(b.spendable == spend && b.frozen == 0 && b.pending == 0);
        assert(b.immature == (b.height == 1 ? UINT64_C(100000000) : 0));
        XslWalletCoinPage coins;
        assert(scruple_gui_wallet_coins(argv[2], PASS, &rpc, &coins) == XSL_WALLET_BALANCE_OK);
        assert(coins.height == b.height && coins.count == b.output_count && coins.total == coins.count);
        if (coins.count) {
            const XslWalletCoinRow *coin = &coins.rows[0];
            assert(coin->point.height == 1 && coin->point.tx_index == 0 && coin->point.out_index == 0);
            assert(coin->amount == UINT64_C(100000000) && coin->coinbase &&
                   coin->confirmations == b.height && coin->mature == (b.height == 2) &&
                   coin->selectable == (b.height == 2) && !coin->frozen && !coin->pending);
        }
        return 0;
    } else if (!strcmp(argv[1], "rescan") || !strcmp(argv[1], "funded-rescan")) {
        assert(argc == 5);
        XslRpcClient rpc = {argv[3], argv[4], 2000};
        XslRescanSummary summary;
        assert(scruple_gui_wallet_rescan(argv[2], "wrong", &rpc, &summary) == XSL_RESCAN_AUTH);
        XslWalletLock scan_lock, competing_lock;
        assert(xsl_wallet_lock_acquire(argv[2], &scan_lock) == XSL_WALLET_LOCK_OK);
        assert(scruple_gui_wallet_rescan(argv[2], PASS, &rpc, &summary) == XSL_RESCAN_BUSY);
        assert(scruple_gui_wallet_rescan_leased(argv[2], "wrong", &rpc, &summary, &scan_lock)
               == XSL_RESCAN_AUTH);
        assert(scruple_gui_wallet_rescan_leased(argv[2], PASS, &rpc, &summary, &scan_lock)
               == XSL_RESCAN_OK);
        assert(xsl_wallet_lock_acquire(argv[2], &competing_lock) == XSL_WALLET_LOCK_BUSY);
        xsl_wallet_lock_release(&scan_lock);
        XslRescanSummary rejected;
        assert(scruple_gui_wallet_rescan_leased(argv[2], PASS, &rpc, &rejected, &scan_lock)
               == XSL_RESCAN_IO);
        if (!strcmp(argv[1], "funded-rescan")) {
            assert(summary.utxos == 1 && summary.balance == UINT64_C(100000000) && summary.highest_used == 38);
            assert(summary.derived >= XSL_WALLET_DEFAULT_GAP);
        } else assert(summary.utxos == 0 && summary.balance == 0);
        assert(scruple_gui_wallet_open(argv[2], PASS, &current, &encrypted) == XSL_WALLET_VIEW_OK);
        assert(current.index >= 38 && encrypted && current.address[0]);
    } else {
        assert(!strcmp(argv[1], "open"));
        assert(scruple_gui_wallet_open(argv[2], PASS, &current, &encrypted) == XSL_WALLET_VIEW_OK);
        assert(current.index == 2 && encrypted);
    }
    printf("%s\n", current.address);
    return 0;
}
