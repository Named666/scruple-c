/* Bootstrap feature macros are local to nob, not the protocol library. */
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE 1
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#define NOB_IMPLEMENTATION
#include "vendor/nob.h"

int main(int argc, char **argv)
{
    Nob_Cmd cmd = {0};
    const char *cc = getenv("CC");
    const char *task = argc > 1 ? argv[1] : "test";
    bool gui_native = strcmp(task, "gui-native") == 0;
    bool sanitize = strcmp(task, "sanitize") == 0;
    bool test = strcmp(task, "test") == 0 || sanitize;
    bool parity = strcmp(task, "parity-probe") == 0;
    bool proof = strcmp(task, "proof-probe") == 0;
    bool pool_probe = strcmp(task, "pool-probe") == 0;
    bool pool_mine = strcmp(task, "pool-mine") == 0;
    bool pool_ws = strcmp(task, "pool-ws-probe") == 0;
    bool pool_json = strcmp(task, "pool-json-probe") == 0;
    bool miner = strcmp(task, "mine") == 0;
    bool solo = strcmp(task, "solo-probe") == 0;
    bool headers = strcmp(task, "header-probe") == 0;
    bool bodies = strcmp(task, "body-probe") == 0;
    bool rpc_client = strcmp(task, "rpc-client") == 0;
    bool wallet = strcmp(task, "wallet-crypto") == 0;
    bool wallet_cli_write = strcmp(task, "wallet-write") == 0;
    bool wallet_cli = strcmp(task, "wallet") == 0 || wallet_cli_write;
    bool wallet_sqi = strcmp(task, "wallet-sqi") == 0;
    bool wallet_quote = strcmp(task, "wallet-quote-probe") == 0;
    bool wallet_hd = strcmp(task, "wallet-hd") == 0;
    bool wallet_bip39 = strcmp(task, "wallet-bip39") == 0;
    bool address = strcmp(task, "address-probe") == 0;
    bool wallet_lock = strcmp(task, "wallet-lock-test") == 0;
    bool wallet_file = strcmp(task, "wallet-file-test") == 0;
    bool wallet_entropy = strcmp(task, "wallet-entropy") == 0;
    bool signature = strcmp(task, "signature-probe") == 0;
    bool native_body = strcmp(task, "body-native-probe") == 0;
    bool mempool = strcmp(task, "mempool-probe") == 0;
    bool sync = strcmp(task, "sync") == 0;
    bool serve = strcmp(task, "serve") == 0;
    bool node_page_probe = strcmp(task, "node-page-probe") == 0;
    bool node = strcmp(task, "node") == 0 || node_page_probe;
    bool store = strcmp(task, "store-probe") == 0 || sync || node;
    const char *sqlite_include = getenv("SQLITE_INCLUDE_DIR");
    const char *sqlite_library = getenv("SQLITE_LIBRARY");
    if (store && (!sqlite_include || !sqlite_library)) {
        nob_log(NOB_ERROR, "%s requires SQLITE_INCLUDE_DIR and SQLITE_LIBRARY", task);
        return 2;
    }
    if (serve && (!sqlite_include || !sqlite_library)) {
        nob_log(NOB_ERROR, "serve requires SQLITE_INCLUDE_DIR and SQLITE_LIBRARY");
        return 2;
    }
    const char *sqi_include = getenv("SQISIGN_INCLUDE_DIR");
    const char *sqi_library = getenv("SQISIGN_LIBRARY");
    if ((signature || native_body || mempool || store) && (!sqi_include || !sqi_library)) {
        nob_log(NOB_ERROR, "%s requires SQISIGN_INCLUDE_DIR and SQISIGN_LIBRARY", task);
        return 2;
    }
    const char *rx_include = getenv("RANDOMX_INCLUDE_DIR");
    const char *rx_library = getenv("RANDOMX_LIBRARY");
    const char *cxx = getenv("CXX");
    if ((proof || pool_probe || pool_mine || miner || headers || solo || store) && (!rx_include || !rx_library)) {
        nob_log(NOB_ERROR, "%s needs RANDOMX_INCLUDE_DIR and RANDOMX_LIBRARY", task);
        return 2;
    }
    if (argc > 2 || (!gui_native && !test && !parity && !proof && !pool_probe && !pool_json && !pool_ws && !pool_mine && !miner && !headers && !bodies && !solo && !wallet && !wallet_cli && !rpc_client && !wallet_sqi && !wallet_quote && !wallet_hd && !wallet_bip39 && !address && !wallet_lock && !wallet_file && !wallet_entropy && !signature && !native_body && !mempool && !store && !serve && strcmp(task, "build") != 0)) {
        nob_log(NOB_ERROR, "usage: %s [build|gui-native|test|sanitize|parity-probe|proof-probe|pool-probe|pool-json-probe|pool-ws-probe|pool-mine|mine|header-probe|body-probe|rpc-client|wallet|wallet-write|wallet-crypto|wallet-sqi|wallet-quote-probe|wallet-hd|wallet-bip39|wallet-lock-test|wallet-file-test|wallet-entropy|address-probe|signature-probe|body-native-probe|mempool-probe|store-probe|sync|serve|node|node-page-probe]", argv[0]);
        return 2;
    }
    if (!nob_mkdir_if_not_exists("build")) return 1;
    if (rpc_client) {
        nob_cmd_append(&cmd, cc && *cc ? cc : "cc", "-std=c99", "-pedantic",
                       "-Wall", "-Wextra", "-Werror", "-O2", "-Isrc",
                       "tools/rpc_client.c", "src/rpc_client.c", "src/rpc_json.c",
                       "-o", "build/scruple-c-rpc");
        return nob_cmd_run(&cmd) ? 0 : 1;
    }
    if (wallet) {
        const char *argon2 = getenv("WALLET_LIBARGON2");
        bool separate = argon2 && strcmp(argon2, "1") == 0;
        nob_cmd_append(&cmd, cc && *cc ? cc : "cc", "-std=c99", "-pedantic",
                       "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC");
        if (separate) nob_cmd_append(&cmd, "-DXSL_WALLET_USE_LIBARGON2");
        nob_cmd_append(&cmd, "src/wallet_crypto.c", "-lcrypto");
        if (separate) nob_cmd_append(&cmd, "-largon2");
        nob_cmd_append(&cmd, "-o", "build/libwallet_crypto.so");
        return nob_cmd_run(&cmd) ? 0 : 1;
    }
    if (wallet_bip39) {
        nob_cmd_append(&cmd, cc && *cc ? cc : "cc", "-std=c99", "-pedantic",
                       "-Wall", "-Wextra", "-Werror", "-O2", "-Isrc",
                       "-Ivendor/utf8proc", "src/bip39.c",
                       "vendor/utf8proc/utf8proc.c", "tests/parity/wallet_bip39_probe.c",
                       "-lcrypto", "-o", "build/wallet-bip39-probe");
        if (!nob_cmd_run(&cmd)) return 1;
        nob_cmd_append(&cmd, cc && *cc ? cc : "cc", "-std=c99", "-pedantic",
                       "-Wall", "-Wextra", "-Werror", "-O2", "-Isrc",
                       "-Ivendor/utf8proc", "src/bip39.c",
                       "vendor/utf8proc/utf8proc.c",
                       "tests/parity/wallet_bip39_seed_probe.c", "-lcrypto",
                       "-o", "build/wallet-bip39-seed-probe");
        return nob_cmd_run(&cmd) ? 0 : 1;
    }
    if (wallet_sqi) {
        const char *sqi_include = getenv("SQISIGN_INCLUDE_DIR");
        const char *sqi_library = getenv("SQISIGN_LIBRARY");
        if (!sqi_include || !sqi_library) {
            nob_log(NOB_ERROR, "wallet-sqi requires SQISIGN_INCLUDE_DIR and SQISIGN_LIBRARY from a pinned ENABLE_SIGN=ON p324_3 build");
            return 2;
        }
        nob_cmd_append(&cmd, cc && *cc ? cc : "cc", "-std=c99",
                       "-Wall", "-Wextra", "-Werror", "-O2", "-shared", "-fPIC",
                       "-DENABLE_SIGN", "-DSQISIGN_VARIANT=p324_3", "-DSQISIGN_BUILD_TYPE_REF",
                       "-DBLAKE3_NO_SSE2", "-DBLAKE3_NO_SSE41", "-DBLAKE3_NO_AVX2",
                       "-DBLAKE3_NO_AVX512", "-DBLAKE3_USE_NEON=0", "-Isrc",
                       "-Ivendor/blake3", "-Ivendor/utf8proc", "-I", sqi_include,
                       "src/wallet_sqi.c", "src/wallet_key.c", "src/wallet_hd.c",
                       "src/bip39.c", "vendor/utf8proc/utf8proc.c",
                       "vendor/blake3/blake3.c", "vendor/blake3/blake3_dispatch.c",
                       "vendor/blake3/blake3_portable.c", sqi_library, "-lcrypto", "-lm",
                       "-o", "build/libwallet_sqi.so");
        if (!nob_cmd_run(&cmd)) return 1;
        nob_cmd_append(&cmd, cc && *cc ? cc : "cc", "-std=c99", "-pedantic",
                       "-Wall", "-Wextra", "-Werror", "-O2", "-Isrc", "-I",
                       sqi_include, "-Ivendor/utf8proc", "-Ivendor/blake3", "-DSQISIGN_VARIANT=p324_3",
                       "-DSQISIGN_BUILD_TYPE_REF", "-DENABLE_SIGN", "src/wallet_sqi.c",
                       "src/wallet_key.c", "src/bip39.c", "vendor/utf8proc/utf8proc.c",
                       "src/sqi_verify_ref.c", "tests/wallet_sqi_probe.c",
                       "build/libscruple.a", sqi_library, "-lcrypto", "-lm",
                       "-o", "build/wallet-sqi-probe");
        if (!nob_cmd_run(&cmd)) return 1;
        nob_cmd_append(&cmd, cc && *cc ? cc : "cc", "-std=c99", "-pedantic",
                       "-Wall", "-Wextra", "-Werror", "-O2", "-Isrc", "-I",
                       sqi_include, "-DSQISIGN_VARIANT=p324_3",
                       "-DSQISIGN_BUILD_TYPE_REF", "src/sqi_verify_ref.c",
                       "tests/parity/verify_ref_probe.c", "build/libscruple.a",
                       sqi_library, "-o", "build/wallet-sqi-verify");
        if (!nob_cmd_run(&cmd)) return 1;
        nob_cmd_append(&cmd, cc && *cc ? cc : "cc", "-std=c99", "-pedantic",
                       "-Wall", "-Wextra", "-Werror", "-O2", "-Isrc", "-I", sqi_include,
                       "-DSQISIGN_VARIANT=p324_3", "-DSQISIGN_BUILD_TYPE_REF", "-DENABLE_SIGN",
                       "src/wallet_sqi.c", "src/sqi_verify_ref.c", "src/wallet_tx.c",
                       "tests/wallet_tx_probe.c", "build/libscruple.a", sqi_library, "-lm",
                       "-o", "build/wallet-tx-probe");
        if (!nob_cmd_run(&cmd)) return 1;
        nob_cmd_append(&cmd, "build/wallet-sqi-probe");
        return nob_cmd_run(&cmd) ? 0 : 1;
    }
    const char *sources[] = {
        "src/wire.c", "src/commitment.c", "src/difficulty.c", "src/header_index.c", "src/block.c", "src/mempool.c", "src/sqisign.c", "src/sqi_field.c", "src/sqi_curve.c", "src/sqi_pairing.c", "src/sqi_challenge.c", "src/p2p_wire.c", "src/wallet_hd.c", "src/address.c", "src/wallet_entropy.c", "src/wallet_file.c", "src/wallet_quote.c", "src/wallet_rbf_quote.c",
        "src/pool_work.c", "src/utxo_analytics.c", "src/miner_dominance.c", "src/multisig_descriptor.c", "src/multisig_public_pool.c", "src/multisig_manual.c", "src/base64url.c", "src/multisig_invite.c", "src/multisig_pop.c", "src/multisig_qr_codec.c", "src/multisig_response.c", "src/multisig_final.c", "src/multisig_chunks.c", "src/multisig_key_share.c", "src/multisig_pair_session.c", "src/multisig_cosign.c", "src/multisig_cosign_json.c", "src/multisig_cosign_json_read.c", "src/multisig_cosign_verify.c",
        "src/multisig_backup_check.c", "src/multisig_backup_json.c", "src/multisig_rotation.c", "src/rpc_json.c", "vendor/blake3/blake3.c",
        "vendor/blake3/blake3_dispatch.c", "vendor/blake3/blake3_portable.c"
    };
    const char *objects[] = {
        "build/wire.o", "build/commitment.o", "build/difficulty.o", "build/header_index.o", "build/block.o", "build/mempool.o", "build/sqisign.o", "build/sqi_field.o", "build/sqi_curve.o", "build/sqi_pairing.o", "build/sqi_challenge.o", "build/p2p_wire.o", "build/wallet_hd.o", "build/address.o", "build/wallet_entropy.o", "build/wallet_file.o", "build/wallet_quote.o", "build/wallet_rbf_quote.o",
        "build/pool_work.o", "build/utxo_analytics.o", "build/miner_dominance.o", "build/multisig_descriptor.o", "build/multisig_public_pool.o", "build/multisig_manual.o", "build/base64url.o", "build/multisig_invite.o", "build/multisig_pop.o", "build/multisig_qr_codec.o", "build/multisig_response.o", "build/multisig_final.o", "build/multisig_chunks.o", "build/multisig_key_share.o", "build/multisig_pair_session.o", "build/multisig_cosign.o", "build/multisig_cosign_json.o", "build/multisig_cosign_json_read.o", "build/multisig_cosign_verify.o",
        "build/multisig_backup_check.o", "build/multisig_backup_json.o", "build/multisig_rotation.o", "build/rpc_json.o", "build/blake3.o",
        "build/blake3_dispatch.o", "build/blake3_portable.o"
    };
    for (size_t i = 0; i < sizeof sources / sizeof sources[0]; ++i) {
        nob_cmd_append(&cmd, cc && *cc ? cc : "cc", "-std=c99", "-Wall", "-Wextra",
                       "-Werror", "-O2", "-Isrc", "-Ivendor/blake3");
        if (strncmp(sources[i], "vendor/blake3/", sizeof "vendor/blake3/" - 1)) nob_cmd_append(&cmd, "-pedantic");
        else nob_cmd_append(&cmd, "-DBLAKE3_NO_SSE2", "-DBLAKE3_NO_SSE41",
                            "-DBLAKE3_NO_AVX2", "-DBLAKE3_NO_AVX512", "-DBLAKE3_USE_NEON=0");
        if (sanitize)
            nob_cmd_append(&cmd, "-O1", "-g", "-fsanitize=address,undefined",
                           "-fno-omit-frame-pointer");
        nob_cmd_append(&cmd, "-c", sources[i], "-o", objects[i]);
        if (!nob_cmd_run(&cmd)) return 1;
    }
    nob_cmd_append(&cmd, "ar", "rcs", "build/libscruple.a");
    for (size_t i = 0; i < sizeof objects / sizeof objects[0]; ++i)
        nob_cmd_append(&cmd, objects[i]);
    if (!nob_cmd_run(&cmd)) return 1;
    if (gui_native) {
        nob_cmd_append(&cmd, "sh", "gui/native/build.sh");
        return nob_cmd_run(&cmd) ? 0 : 1;
    }
    if (pool_ws || pool_mine) {
        const char *include = getenv("CURL_INCLUDE_DIR");
        const char *lib = getenv("CURL_LIBRARY");
        if (pool_mine) {
            const char *argon2 = getenv("WALLET_LIBARGON2");
            bool separate = argon2 && strcmp(argon2, "1") == 0;
            const char *pool_src[] = {"tools/pool_mine.c", "src/pool_workers.c", "src/pool_ws.c",
                                     "src/pool_session.c", "src/pool_json.c", "src/rpc_json.c",
                                     "src/wallet_payout.c", "src/wallet_document.c", "src/wallet_crypto.c",
                                     "src/bip39.c", "vendor/utf8proc/utf8proc.c"};
            const char *pool_obj[] = {"build/pool-main.o", "build/pool-workers.o", "build/pool-ws.o",
                                     "build/pool-session.o", "build/pool-json.o", "build/pool-rpc-json.o",
                                     "build/pool-wallet-payout.o", "build/pool-wallet-document.o",
                                     "build/pool-wallet-crypto.o", "build/pool-wallet-bip39.o",
                                     "build/pool-wallet-utf8proc.o"};
            for (size_t i = 0; i < sizeof pool_src / sizeof pool_src[0]; ++i) {
                nob_cmd_append(&cmd, cc && *cc ? cc : "cc", "-std=c99", "-pedantic",
                               "-Wall", "-Wextra", "-Werror", "-O2", "-pthread", "-Isrc",
                               "-Ivendor/utf8proc", "-I", rx_include);
                if (include && *include) nob_cmd_append(&cmd, "-I", include);
                if (separate) nob_cmd_append(&cmd, "-DXSL_WALLET_USE_LIBARGON2");
                nob_cmd_append(&cmd, "-c", pool_src[i], "-o", pool_obj[i]);
                if (!nob_cmd_run(&cmd)) return 1;
            }
            nob_cmd_append(&cmd, cxx && *cxx ? cxx : "c++", "-pthread");
            for (size_t i = 0; i < sizeof pool_obj / sizeof pool_obj[0]; ++i)
                nob_cmd_append(&cmd, pool_obj[i]);
            nob_cmd_append(&cmd, "build/libscruple.a", rx_library, lib && *lib ? lib : "-lcurl",
                           "-lcrypto");
            if (separate) nob_cmd_append(&cmd, "-largon2");
            nob_cmd_append(&cmd, "-o", "build/scruple-c-pool-mine");
        } else {
            nob_cmd_append(&cmd, cc && *cc ? cc : "cc", "-std=c99", "-pedantic", "-Wall",
                           "-Wextra", "-Werror", "-Isrc");
            if (include && *include) nob_cmd_append(&cmd, "-I", include);
            nob_cmd_append(&cmd, "tests/pool/ws_probe.c", "src/pool_ws.c", "src/pool_session.c",
                           "src/pool_json.c", "src/rpc_json.c", "build/libscruple.a",
                           lib && *lib ? lib : "-lcurl", "-o", "build/pool-ws-probe");
        }
        return nob_cmd_run(&cmd) ? 0 : 1;
    }
    if (pool_json) {
        nob_cmd_append(&cmd, cc && *cc ? cc : "cc", "-std=c99", "-pedantic", "-Wall",
                       "-Wextra", "-Werror", "-Isrc", "tests/pool/json_probe.c", "src/pool_json.c",
                       "src/rpc_json.c", "build/libscruple.a", "-o", "build/pool-json-probe");
        return nob_cmd_run(&cmd) ? 0 : 1;
    }
    if (wallet_quote) {
        nob_cmd_append(&cmd, cc && *cc ? cc : "cc", "-std=c99", "-pedantic",
                       "-Wall", "-Wextra", "-Werror", "-O2", "-Isrc",
                       "tests/wallet_quote/probe.c", "build/libscruple.a",
                       "-o", "build/wallet-quote-probe");
        return nob_cmd_run(&cmd) ? 0 : 1;
    }
    if (wallet_cli) {
        if (wallet_cli_write && (!sqi_include || !sqi_library)) {
            nob_log(NOB_ERROR, "wallet-write needs ENABLE_SIGN=ON SQISIGN_INCLUDE_DIR and SQISIGN_LIBRARY");
            return 2;
        }
        const char *argon2 = getenv("WALLET_LIBARGON2");
        bool separate = argon2 && strcmp(argon2, "1") == 0;
        nob_cmd_append(&cmd, cc && *cc ? cc : "cc", "-std=c99", "-pedantic",
                       "-Wall", "-Wextra", "-Werror", "-O2", "-Isrc",
                       "-Ivendor/utf8proc");
        if (separate) nob_cmd_append(&cmd, "-DXSL_WALLET_USE_LIBARGON2");
        if (wallet_cli_write)
            nob_cmd_append(&cmd, "-DXSL_WALLET_ENABLE_WRITE", "-DENABLE_SIGN", "-DSQISIGN_VARIANT=p324_3",
                           "-DSQISIGN_BUILD_TYPE_REF", "-I", sqi_include, "-Ivendor/blake3",
                           "src/wallet_sqi.c", "src/wallet_key.c", "src/wallet_lock.c", "src/wallet_create.c", "src/wallet_append.c", "src/wallet_update.c", "src/wallet_scan.c", "src/wallet_rescan.c",
                           "src/wallet_tx.c", "src/sqi_verify_ref.c",
                           "src/wallet_pending.c", "src/wallet_send_devnet.c");
        nob_cmd_append(&cmd, "tools/wallet.c", "src/wallet_view.c", "src/wallet_document.c",
                       "src/wallet_balance.c", "src/wallet_preview.c", "src/wallet_pending_status.c", "src/wallet_rpc_coin.c", "src/rpc_client.c", "src/rpc_json.c",
                       "src/wallet_crypto.c", "src/bip39.c", "vendor/utf8proc/utf8proc.c",
                       "build/libscruple.a", "-lcrypto");
        if (separate) nob_cmd_append(&cmd, "-largon2");
        if (wallet_cli_write) nob_cmd_append(&cmd, sqi_library, "-lm");
        nob_cmd_append(&cmd, "-o", "build/scruple-c-wallet");
        return nob_cmd_run(&cmd) ? 0 : 1;
    }
    if (wallet_hd) {
        nob_cmd_append(&cmd, cc && *cc ? cc : "cc", "-std=c99", "-pedantic", "-Wall",
                       "-Wextra", "-Werror", "-O2", "-Isrc",
                       "tests/parity/wallet_hd_probe.c", "build/libscruple.a",
                       "-o", "build/wallet-hd-probe");
        return nob_cmd_run(&cmd) ? 0 : 1;
    }
    if (wallet_entropy) {
        nob_cmd_append(&cmd, cc && *cc ? cc : "cc", "-std=c99", "-pedantic",
                       "-Wall", "-Wextra", "-Werror", "-O2", "-Isrc",
                       "tests/parity/wallet_entropy_probe.c", "build/libscruple.a",
                       "-o", "build/wallet-entropy-probe");
        return nob_cmd_run(&cmd) ? 0 : 1;
    }
    if (wallet_file) {
        nob_cmd_append(&cmd, cc && *cc ? cc : "cc", "-std=c99", "-pedantic",
                       "-Wall", "-Wextra", "-Werror", "-O2", "-Isrc",
                       "tests/wallet_file_probe.c", "build/libscruple.a",
                       "-o", "build/wallet-file-probe");
        if (!nob_cmd_run(&cmd)) return 1;
        nob_cmd_append(&cmd, "build/wallet-file-probe");
        return nob_cmd_run(&cmd) ? 0 : 1;
    }
    if (wallet_lock) {
        nob_cmd_append(&cmd, cc && *cc ? cc : "cc", "-std=c99", "-pedantic",
                       "-Wall", "-Wextra", "-Werror", "-O2", "-Isrc",
                       "src/wallet_lock.c", "tests/wallet_lock_probe.c",
                       "-o", "build/wallet-lock-probe");
        if (!nob_cmd_run(&cmd)) return 1;
        nob_cmd_append(&cmd, "build/wallet-lock-probe");
        return nob_cmd_run(&cmd) ? 0 : 1;
    }
    if (address) {
        nob_cmd_append(&cmd, cc && *cc ? cc : "cc", "-std=c99", "-pedantic",
                       "-Wall", "-Wextra", "-Werror", "-O2", "-Isrc",
                       "tests/parity/address_probe.c", "build/libscruple.a",
                       "-o", "build/address-probe");
        return nob_cmd_run(&cmd) ? 0 : 1;
    }
    if (serve) {
        nob_cmd_append(&cmd, cc && *cc ? cc : "cc", "-std=c99", "-pedantic", "-Wall",
                       "-Wextra", "-Werror", "-O2", "-pthread", "-Isrc", "-I", sqlite_include,
                       "tools/serve.c", "src/store.c", "build/libscruple.a", sqlite_library,
                       "-o", "build/scruple-c-serve");
        return nob_cmd_run(&cmd) ? 0 : 1;
    }
    if (signature || native_body || mempool) {
        nob_cmd_append(&cmd, cc && *cc ? cc : "cc", "-std=c99", "-pedantic", "-Wall", "-Wextra",
                       "-Werror", "-O2", "-Isrc", "-I", sqi_include,
                       "-DSQISIGN_VARIANT=p324_3", "-DSQISIGN_BUILD_TYPE_REF");
        if (native_body) nob_cmd_append(&cmd, "-DXSL_USE_NATIVE_SQI");
        const char *probe = mempool ? "tests/parity/mempool_probe.c" :
                            native_body ? "tests/devnet/body_probe.c" :
                            "tests/parity/verify_ref_probe.c";
        const char *output = mempool ? "build/mempool-probe" :
                             native_body ? "build/body-native-probe" :
                             "build/signature-probe";
        nob_cmd_append(&cmd, "src/sqi_verify_ref.c", probe,
                       "build/libscruple.a", sqi_library, "-o", output);
        return nob_cmd_run(&cmd) ? 0 : 1;
    }
    if (proof || pool_probe || miner || headers || solo || store) {
        nob_cmd_append(&cmd, cc && *cc ? cc : "cc", "-std=c99", "-pedantic",
                       "-Wall", "-Wextra", "-Werror", "-O2", "-Isrc", "-I", rx_include,
                       "-c", "src/proof.c", "-o", "build/proof.o");
        if (!nob_cmd_run(&cmd)) return 1;
        if (store) {
            nob_cmd_append(&cmd, cc && *cc ? cc : "cc", "-std=c99", "-pedantic",
                           "-Wall", "-Wextra", "-Werror", "-O2", "-Isrc",
                           "-I", sqlite_include, "-c", "src/store.c", "-o", "build/store.o");
            if (!nob_cmd_run(&cmd)) return 1;
            nob_cmd_append(&cmd, cc && *cc ? cc : "cc", "-std=c99", "-pedantic", "-Wall",
                           "-Wextra", "-Werror", "-O2", "-Isrc", "-I", sqi_include,
                           "-DSQISIGN_VARIANT=p324_3", "-DSQISIGN_BUILD_TYPE_REF",
                           "-c", "src/sqi_verify_ref.c", "-o", "build/store-sqi.o");
            if (!nob_cmd_run(&cmd)) return 1;
            nob_cmd_append(&cmd, cc && *cc ? cc : "cc", "-std=c99", "-pedantic",
                           "-Wall", "-Wextra", "-Werror", "-Isrc");
            if (node) nob_cmd_append(&cmd, "-pthread", "-DXSL_FOLLOW_ENABLED");
            if (node_page_probe) nob_cmd_append(&cmd, "-DXSL_LIVE_HEADER_PAGE=2");
            nob_cmd_append(&cmd, "-c", node ? "tools/serve.c" :
                           sync ? "tools/sync.c" : "tests/devnet/store_probe.c",
                           "-o", "build/store-main.o");
            if (!nob_cmd_run(&cmd)) return 1;
            if (node) {
                nob_cmd_append(&cmd, cc && *cc ? cc : "cc", "-std=c99", "-pedantic", "-Wall",
                               "-Wextra", "-Werror", "-O2", "-pthread", "-Isrc",
                               "-I", rx_include, "-c", "src/rpc_pow.c", "-o", "build/rpc-pow.o");
                if (!nob_cmd_run(&cmd)) return 1;
                nob_cmd_append(&cmd, cc && *cc ? cc : "cc", "-std=c99", "-pedantic", "-Wall",
                               "-Wextra", "-Werror", "-O2", "-pthread", "-Isrc", "-c",
                               "src/node_rpc.c", "-o", "build/node-rpc.o");
                if (!nob_cmd_run(&cmd)) return 1;
                nob_cmd_append(&cmd, cc && *cc ? cc : "cc", "-std=c99", "-pedantic", "-Wall",
                               "-Wextra", "-Werror", "-O2", "-Isrc", "-c",
                               "src/rpc_json.c", "-o", "build/rpc-json.o");
                if (!nob_cmd_run(&cmd)) return 1;
                nob_cmd_append(&cmd, cc && *cc ? cc : "cc", "-std=c99", "-pedantic", "-Wall",
                               "-Wextra", "-Werror", "-O2", "-Isrc", "-c",
                               "src/rpc_prevouts.c", "-o", "build/rpc-prevouts.o");
                if (!nob_cmd_run(&cmd)) return 1;
                nob_cmd_append(&cmd, cc && *cc ? cc : "cc", "-std=c99", "-pedantic", "-Wall",
                               "-Wextra", "-Werror", "-O2", "-pthread", "-Isrc", "-c",
                               "src/node_miner.c", "-o", "build/node-miner.o");
                if (!nob_cmd_run(&cmd)) return 1;
                nob_cmd_append(&cmd, cc && *cc ? cc : "cc", "-std=c99", "-pedantic", "-Wall",
                               "-Wextra", "-Werror", "-O2", "-pthread", "-Isrc", "-c",
                               "src/peer_follow.c", "-o", "build/peer-follow.o");
                if (!nob_cmd_run(&cmd)) return 1;
                nob_cmd_append(&cmd, cc && *cc ? cc : "cc", "-std=c99", "-pedantic", "-Wall",
                               "-Wextra", "-Werror", "-O2", "-pthread", "-Isrc", "-c",
                               "src/peer_feeler.c", "-o", "build/peer-feeler.o");
                if (!nob_cmd_run(&cmd)) return 1;
                nob_cmd_append(&cmd, cc && *cc ? cc : "cc", "-std=c99", "-pedantic", "-Wall",
                               "-Wextra", "-Werror", "-O2", "-pthread", "-Isrc", "-c",
                               "src/peer_inbox.c", "-o", "build/peer-inbox.o");
                if (!nob_cmd_run(&cmd)) return 1;
                nob_cmd_append(&cmd, cc && *cc ? cc : "cc", "-std=c99", "-pedantic", "-Wall",
                               "-Wextra", "-Werror", "-O2", "-pthread", "-Isrc", "-c",
                               "src/peer_relay.c", "-o", "build/peer-relay.o");
                if (!nob_cmd_run(&cmd)) return 1;
            }
            nob_cmd_append(&cmd, cc && *cc ? cc : "cc", "-std=c99", "-pedantic", "-Wall",
                           "-Wextra", "-Werror", "-O2", "-Isrc", "-c", "src/mining.c",
                           "-o", "build/mining.o");
            if (!nob_cmd_run(&cmd)) return 1;
            if (sync || node) {
                nob_cmd_append(&cmd, cc && *cc ? cc : "cc", "-std=c99", "-pedantic", "-Wall",
                               "-Wextra", "-Werror", "-O2", "-Isrc", "-c", "src/peer_sync.c",
                               "-o", "build/peer-sync.o");
                if (!nob_cmd_run(&cmd)) return 1;
            }
            nob_cmd_append(&cmd, cxx && *cxx ? cxx : "c++", "-pthread",
                           "build/store-main.o", "build/store.o", "build/store-sqi.o",
                           "build/proof.o", "build/mining.o");
            if (sync || node) nob_cmd_append(&cmd, "build/peer-sync.o");
            if (node) nob_cmd_append(&cmd, "build/node-rpc.o", "build/rpc-pow.o", "build/rpc-json.o", "build/rpc-prevouts.o", "build/node-miner.o", "build/peer-follow.o", "build/peer-feeler.o", "build/peer-inbox.o", "build/peer-relay.o");
            nob_cmd_append(&cmd, "build/libscruple.a", rx_library, sqi_library,
                           sqlite_library, "-lm", "-o",
                           node_page_probe ? "build/node-page-probe" :
                           node ? "build/scruple-c-node" : sync ? "build/scruple-c-sync" : "build/store-probe");
#if defined(__linux__)
            nob_cmd_append(&cmd, "-ldl");
#endif
            return nob_cmd_run(&cmd) ? 0 : 1;
        }
        if (miner || solo) {
            nob_cmd_append(&cmd, cc && *cc ? cc : "cc", "-std=c99", "-pedantic",
                           "-Wall", "-Wextra", "-Werror", "-O2", "-Isrc",
                           "-c", "src/mining.c", "-o", "build/mining.o");
            if (!nob_cmd_run(&cmd)) return 1;
        }
        nob_cmd_append(&cmd, cc && *cc ? cc : "cc", "-std=c99", "-pedantic",
                       "-Wall", "-Wextra", "-Werror", "-Isrc", "-c",
                       miner ? "tools/mine.c" : solo ? "tests/devnet/solo_probe.c" :
                       headers ? "tests/devnet/header_probe.c" : pool_probe ? "tests/pool/probe.c" :
                       "tests/parity/proof_probe.c",
                       "-o", "build/proof-main.o");
        if (!nob_cmd_run(&cmd)) return 1;
        nob_cmd_append(&cmd, cxx && *cxx ? cxx : "c++", "-pthread", "build/proof-main.o",
                       "build/proof.o");
        if (miner || solo) nob_cmd_append(&cmd, "build/mining.o");
        nob_cmd_append(&cmd, "build/libscruple.a", rx_library, "-o",
                       miner ? "build/scruple-c-mine" : solo ? "build/solo-probe" :
                       headers ? "build/header-probe" : pool_probe ? "build/pool-probe" :
                       "build/proof-probe");
        return nob_cmd_run(&cmd) ? 0 : 1;
    }
    if (!test && !parity && !bodies) return 0;
    nob_cmd_append(&cmd, cc && *cc ? cc : "cc", "-std=c99", "-pedantic",
                   "-Wall", "-Wextra", "-Werror", "-Isrc");
    if (sanitize) nob_cmd_append(&cmd, "-fsanitize=address,undefined");
    nob_cmd_append(&cmd, parity ? "tests/parity/probe.c" : bodies ? "tests/devnet/body_probe.c" : "tests/wire.c",
                   "build/libscruple.a", "-o", parity ? "build/parity-probe" : bodies ? "build/body-probe" : "build/wire-test");
    if (!nob_cmd_run(&cmd)) return 1;
    if (parity || bodies) return 0;
    nob_cmd_append(&cmd, "build/wire-test");
    if (!nob_cmd_run(&cmd)) return 1;
    nob_cmd_append(&cmd, cc && *cc ? cc : "cc", "-std=c99", "-pedantic", "-Wall",
                   "-Wextra", "-Werror", "-Isrc");
    if (sanitize) nob_cmd_append(&cmd, "-fsanitize=address,undefined");
    nob_cmd_append(&cmd, "tests/p2p/wire_test.c", "build/libscruple.a", "-o", "build/p2p-wire-test");
    if (!nob_cmd_run(&cmd)) return 1;
    nob_cmd_append(&cmd, "build/p2p-wire-test");
    if (!nob_cmd_run(&cmd)) return 1;
    nob_cmd_append(&cmd, cc && *cc ? cc : "cc", "-std=c99", "-pedantic", "-Wall",
                   "-Wextra", "-Werror", "-Isrc");
    if (sanitize) nob_cmd_append(&cmd, "-fsanitize=address,undefined");
    nob_cmd_append(&cmd, "tests/pool/work_test.c", "build/libscruple.a", "-o", "build/pool-work-test");
    if (!nob_cmd_run(&cmd)) return 1;
    nob_cmd_append(&cmd, "build/pool-work-test");
    if (!nob_cmd_run(&cmd)) return 1;
    nob_cmd_append(&cmd, cc && *cc ? cc : "cc", "-std=c99", "-pedantic", "-Wall",
                   "-Wextra", "-Werror", "-Isrc");
    if (sanitize) nob_cmd_append(&cmd, "-fsanitize=address,undefined");
    nob_cmd_append(&cmd, "tests/pool/session_test.c", "src/pool_session.c", "src/pool_json.c",
                   "src/rpc_json.c", "build/libscruple.a", "-o", "build/pool-session-test");
    if (!nob_cmd_run(&cmd)) return 1;
    nob_cmd_append(&cmd, "build/pool-session-test");
    if (!nob_cmd_run(&cmd)) return 1;
    nob_cmd_append(&cmd, cc && *cc ? cc : "cc", "-std=c99", "-pedantic", "-Wall",
                   "-Wextra", "-Werror", "-Isrc");
    if (sanitize) nob_cmd_append(&cmd, "-fsanitize=address,undefined");
    nob_cmd_append(&cmd, "tests/wallet_rbf/quote.c", "build/libscruple.a", "-o", "build/wallet-rbf-quote-test");
    if (!nob_cmd_run(&cmd)) return 1;
    nob_cmd_append(&cmd, "build/wallet-rbf-quote-test");
    if (!nob_cmd_run(&cmd)) return 1;
    nob_cmd_append(&cmd, cc && *cc ? cc : "cc", "-std=c99", "-pedantic",
                   "-Wall", "-Wextra", "-Werror", "-Isrc");
    if (sanitize) nob_cmd_append(&cmd, "-fsanitize=address,undefined");
    nob_cmd_append(&cmd, "tests/analytics/utxo.c", "build/libscruple.a", "-o", "build/utxo-analytics-test");
    if (!nob_cmd_run(&cmd)) return 1;
    nob_cmd_append(&cmd, "build/utxo-analytics-test");
    if (!nob_cmd_run(&cmd)) return 1;
    nob_cmd_append(&cmd, cc && *cc ? cc : "cc", "-std=c99", "-pedantic",
                   "-Wall", "-Wextra", "-Werror", "-Isrc");
    if (sanitize) nob_cmd_append(&cmd, "-fsanitize=address,undefined");
    nob_cmd_append(&cmd, "tests/analytics/dominance.c", "build/libscruple.a", "-o", "build/miner-dominance-test");
    if (!nob_cmd_run(&cmd)) return 1;
    nob_cmd_append(&cmd, "build/miner-dominance-test");
    if (!nob_cmd_run(&cmd)) return 1;
    nob_cmd_append(&cmd, cc && *cc ? cc : "cc", "-std=c99", "-pedantic",
                   "-Wall", "-Wextra", "-Werror", "-Isrc");
    if (sanitize) nob_cmd_append(&cmd, "-fsanitize=address,undefined");
    nob_cmd_append(&cmd, "tests/multisig/descriptor.c", "build/libscruple.a", "-o", "build/multisig-descriptor-test");
    if (!nob_cmd_run(&cmd)) return 1;
    nob_cmd_append(&cmd, "build/multisig-descriptor-test");
    if (!nob_cmd_run(&cmd)) return 1;
    nob_cmd_append(&cmd, cc && *cc ? cc : "cc", "-std=c99", "-pedantic",
                   "-Wall", "-Wextra", "-Werror", "-Isrc");
    if (sanitize) nob_cmd_append(&cmd, "-fsanitize=address,undefined");
    nob_cmd_append(&cmd, "tests/multisig/pool_probe.c", "build/libscruple.a", "-o", "build/multisig-pool-test");
    if (!nob_cmd_run(&cmd)) return 1;
    nob_cmd_append(&cmd, "build/multisig-pool-test");
    return nob_cmd_run(&cmd) ? 0 : 1;
}
