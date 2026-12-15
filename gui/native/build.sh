#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
if [ "$(uname -s)" != Linux ]; then
    printf '%s\n' 'The native CrossWeb host currently supports Linux and WebKitGTK only.' >&2
    exit 2
fi
if ! pkg-config --atleast-version=2.40 webkit2gtk-4.1 ||
   ! pkg-config --exists gtk+-3.0 libsoup-3.0; then
    printf '%s\n' 'Install pkg-config and the GTK 3, WebKitGTK 4.1 (>=2.40), and libsoup 3 development packages.' >&2
    exit 2
fi
basedom_pin=39a1ef5987f6b21ff8041511d15f920f6106d6dc
crossweb_pin=b61b77d21373c381ec9a9d5df38614fb79041207
out=build/gui-native
mkdir -p "$out/deps"
stage=$(mktemp -d "$out/stage.XXXXXX")
trap 'rm -rf "$stage"' EXIT
trap 'exit 1' HUP INT TERM

checkout() {
    path=$1
    url=$2
    pin=$3
    allow_fetch=$4
    if [ "$allow_fetch" = yes ]; then
        mkdir -p "$path"
        if [ ! -d "$path/.git" ]; then git -C "$path" init -q; fi
        if ! git -C "$path" cat-file -e "$pin^{commit}" 2>/dev/null; then
            git -C "$path" fetch --quiet --depth=1 "$url" "$pin"
        fi
    fi
    if [ "$(git -C "$path" rev-parse --verify "$pin^{commit}")" != "$pin" ]; then
        printf '%s\n' "Pinned dependency not found: $pin ($path)" >&2
        exit 1
    fi
}

# Alternate Git checkouts containing the exact objects support a disconnected
# build. Export committed files, never edited dependency worktrees.
checkout "${BASEDOM_SOURCE:-$out/deps/basedom}" https://github.com/Named666/BaseDOM.git \
    "$basedom_pin" "$([ -z "${BASEDOM_SOURCE:-}" ] && echo yes || echo no)"
checkout "${CROSSWEB_SOURCE:-$out/deps/crossweb}" https://github.com/Named666/crossweb.git \
    "$crossweb_pin" "$([ -z "${CROSSWEB_SOURCE:-}" ] && echo yes || echo no)"
mkdir -p "$stage/assets/src" "$stage/assets/vendor/basedom" "$stage/assets/vendor/crossweb" "$stage/crossweb"
cp gui/index.html gui/style.css "$stage/assets/"
cp gui/src/*.js "$stage/assets/src/"
for file in $(git -C "${BASEDOM_SOURCE:-$out/deps/basedom}" ls-tree --name-only "$basedom_pin"); do
    case "$file" in
        *.js|package.json)
            git -C "${BASEDOM_SOURCE:-$out/deps/basedom}" show "$basedom_pin:$file" > "$stage/assets/vendor/basedom/$file" ;;
    esac
done
for file in plug.h plug.c ipc.h ipc.c; do
    git -C "${CROSSWEB_SOURCE:-$out/deps/crossweb}" show "$crossweb_pin:src/$file" > "$stage/crossweb/$file"
done
git -C "${CROSSWEB_SOURCE:-$out/deps/crossweb}" show "$crossweb_pin:src/plugins/ipc/ipc.js" > "$stage/assets/vendor/crossweb/ipc.js"
git -C "${CROSSWEB_SOURCE:-$out/deps/crossweb}" show "$crossweb_pin:LICENSE" > "$stage/assets/vendor/crossweb/LICENSE"
printf '%s\n' "$basedom_pin" > "$stage/assets/vendor/basedom/UPSTREAM"
printf '%s\n' "$crossweb_pin" > "$stage/assets/vendor/crossweb/UPSTREAM"

# Disable the pinned registry's raw payload diagnostic in the staged copy:
# even public vault keys are not appropriate desktop log material.
test "$(grep -c 'plug_invoke: cmd=%s payload=%s' "$stage/crossweb/plug.c")" -eq 1
sed '/plug_invoke: cmd=%s payload=%s/d' "$stage/crossweb/plug.c" > "$stage/crossweb/plug-no-payload-log.c"
# Only Scruple code treats warnings as errors. CrossWeb otherwise keeps the
# pinned implementation and has unused parameters on POSIX.
cc=${CC:-cc}
"$cc" -std=c99 -O2 -c "$stage/crossweb/plug-no-payload-log.c" -o "$stage/plug.o"
"$cc" -std=c99 -O2 -c "$stage/crossweb/ipc.c" -o "$stage/ipc.o"
# Build the wallet backend separately from the WebKit/CrossWeb bridge. It is
# opt-in so read-only builds do not require a signing-capable SQIsign backend.
set --
wallet_define=
if [ "${SCRUPLE_GUI_WALLET:-0}" = 1 ]; then
    if [ -z "${SQISIGN_INCLUDE_DIR:-}" ] || [ -z "${SQISIGN_LIBRARY:-}" ] ||
       [ ! -r build/libscruple.a ]; then
        printf '%s\n' 'Build ./nob build and provide the signing-enabled SQISIGN_INCLUDE_DIR and SQISIGN_LIBRARY.' >&2
        exit 2
    fi
    wallet_define=-DSCRUPLE_GUI_WALLET
    argon_define=
    if [ "${WALLET_LIBARGON2:-0}" = 1 ]; then argon_define=-DXSL_WALLET_USE_LIBARGON2; fi
    for unit in gui/native/wallet.c gui/native/wallet_fee_presets.c gui/native/wallet_byoe.c gui/native/wallet_catalog.c gui/native/wallet_receive.c gui/native/wallet_history.c gui/native/wallet_reservations.c gui/native/wallet_qr.c gui/vendor-src/qrcode/qrcodegen.c src/wallet_create.c src/wallet_append.c src/wallet_document.c \
        src/wallet_scan.c src/wallet_rescan.c src/wallet_rpc_coin.c src/wallet_cosign_anchor.c src/wallet_cosign_submit.c src/wallet_cosign_inspect.c src/cosign_fee.c src/wallet_balance.c src/wallet_preview.c \
        src/wallet_send_devnet.c src/wallet_pending.c src/wallet_pending_status.c src/wallet_tx.c src/sqi_verify_ref.c \
        src/wallet_update.c src/wallet_multisig_pool.c src/wallet_vault_stage.c src/wallet_vault_save.c src/wallet_vault_catalog.c src/wallet_encrypt.c src/wallet_coin_edit.c src/wallet_coin_label.c src/wallet_sqi.c src/wallet_key.c src/wallet_lock.c src/wallet_crypto.c src/bip39.c \
        vendor/utf8proc/utf8proc.c; do
        obj="$stage/wallet-$(basename "$unit" .c).o"
        "$cc" -std=c99 -pedantic -O2 -Wall -Wextra -Werror $argon_define \
            -DENABLE_SIGN -DSQISIGN_VARIANT=p324_3 -DSQISIGN_BUILD_TYPE_REF \
            -Isrc -Ivendor/blake3 -Ivendor/utf8proc -Igui/vendor-src/qrcode -I"$SQISIGN_INCLUDE_DIR" -c "$unit" -o "$obj"
        set -- "$@" "$obj"
    done
    for unit in gui/native/camera_scan_gtk.c gui/native/camera_jpeg.c gui/native/camera_v4l2.c gui/native/camera_luma.c gui/native/cosign_scan.c; do
        obj="$stage/wallet-$(basename "$unit" .c).o"
        "$cc" -std=c99 -pedantic -O2 -Wall -Wextra -Werror \
            $(pkg-config --cflags-only-I gtk+-3.0 | sed 's/-I/-isystem /g') \
            $(pkg-config --cflags-only-other gtk+-3.0) -c "$unit" -o "$obj"
    done
    "${AR:-ar}" rcs "$stage/wallet-camera.a" "$stage/wallet-camera_scan_gtk.o" \
        "$stage/wallet-camera_jpeg.o" "$stage/wallet-camera_v4l2.o" "$stage/wallet-camera_luma.o" "$stage/wallet-cosign_scan.o"
    set -- "$@" "$stage/wallet-camera.a"
    # rpc_json is already part of the native host and supplies the document parser.
    set -- "$@" build/libscruple.a "$SQISIGN_LIBRARY" -lcrypto -lm -ldl
    if [ "${WALLET_LIBARGON2:-0}" = 1 ]; then set -- "$@" -largon2; fi
    if [ "${SCRUPLE_GUI_SMOKE_BUILD:-0}" = 1 ]; then
        "$cc" -std=c99 -pedantic -O2 -Wall -Wextra -Werror -Isrc -Igui/native \
            gui/test/native-wallet-fees.c src/rpc_json.c "$stage/wallet-wallet_fee_presets.o" \
            -o "$stage/native-wallet-fee-presets-test"
        "$stage/native-wallet-fee-presets-test"
        "$cc" -std=c99 -pedantic -O2 -Wall -Wextra -Werror -Isrc -Igui/native \
            gui/test/native-wallet-qr.c "$stage/wallet-wallet_qr.o" "$stage/wallet-qrcodegen.o" \
            build/libscruple.a -o "$stage/native-wallet-qr-test"
        "$cc" -std=c99 -pedantic -O2 -Wall -Wextra -Werror -Isrc -Igui/native \
            gui/test/native-wallet-coin-edit.c src/rpc_json.c src/rpc_client.c "$@" \
            -o "$stage/native-wallet-coin-edit-test"
        "$stage/native-wallet-coin-edit-test"
        "$cc" -std=c99 -pedantic -O2 -Wall -Wextra -Werror -Isrc \
            tests/multisig/wallet_save_probe.c src/rpc_client.c src/rpc_json.c "$@" -o "$stage/native-wallet-vault-save-test"
        "$cc" -std=c99 -pedantic -O2 -Wall -Wextra -Werror -Isrc \
            tests/multisig/new_vault_save_probe.c src/rpc_client.c src/rpc_json.c "$@" -o "$stage/native-new-vault-save-test"
        "$cc" -std=c99 -pedantic -O2 -Wall -Wextra -Werror -Isrc \
            tests/multisig/hd_pool_probe.c src/rpc_client.c src/rpc_json.c "$@" -o "$stage/native-wallet-hd-pool-test"
        "$cc" -std=c99 -pedantic -O2 -Wall -Wextra -Werror -Isrc -Igui/native -Igui/vendor-src/qrcode \
            $(pkg-config --cflags-only-I gtk+-3.0 | sed 's/-I/-isystem /g') \
            $(pkg-config --cflags-only-other gtk+-3.0) \
            gui/test/native-vault-pair-gtk.c gui/native/vault_pair_gtk.c src/rpc_client.c src/rpc_json.c "$@" \
            -Wl,--wrap=scruple_gui_camera_scan $(pkg-config --libs gtk+-3.0) -o "$stage/native-vault-pair-gtk-test"
        "$cc" -std=c99 -pedantic -O2 -Wall -Wextra -Werror -Isrc \
            tests/multisig/wallet_vault_catalog_probe.c src/rpc_client.c src/rpc_json.c "$@" -o "$stage/native-wallet-vault-catalog-test"
        "$cc" -std=c99 -pedantic -O2 -Wall -Wextra -Werror -Isrc \
            tests/multisig/wallet_vault_receive_probe.c src/rpc_client.c src/rpc_json.c "$@" -o "$stage/native-wallet-vault-receive-test"
        "$cc" -std=c99 -pedantic -O2 -Wall -Wextra -Werror -Isrc \
            tests/multisig/wallet_vault_match_probe.c src/rpc_client.c src/rpc_json.c "$@" -o "$stage/native-wallet-vault-match-test"
        "$cc" -std=c99 -pedantic -O2 -Wall -Wextra -Werror -Isrc -Igui/native \
            gui/test/native-wallet-coin-label.c src/rpc_json.c src/rpc_client.c "$@" \
            -o "$stage/native-wallet-coin-label-test"
        "$stage/native-wallet-coin-label-test"
        "$cc" -std=c99 -pedantic -O2 -Wall -Wextra -Werror -Isrc -Igui/native \
            gui/test/native-wallet.c src/rpc_json.c src/rpc_client.c "$@" -o "$stage/native-wallet-test"
        "$cc" -std=c99 -pedantic -O2 -Wall -Wextra -Werror -Isrc -Igui/native -Ivendor/blake3 -I"$SQISIGN_INCLUDE_DIR" \
            -DENABLE_SIGN -DSQISIGN_VARIANT=p324_3 -DSQISIGN_BUILD_TYPE_REF \
            gui/test/native-wallet-reviewed.c src/rpc_json.c src/rpc_client.c "$@" \
            -o "$stage/native-wallet-reviewed-test"
        "$cc" -std=c99 -pedantic -O2 -Wall -Wextra -Werror -Isrc -Igui/native -Igui/vendor-src/qrcode \
            $(pkg-config --cflags-only-I gtk+-3.0 | sed 's/-I/-isystem /g') \
            $(pkg-config --cflags-only-other gtk+-3.0) \
            gui/test/native-wallet-dialogs.c gui/native/wallet_gtk.c gui/native/vault_pair_gtk.c gui/native/vault_cosign_gtk.c gui/native/devnet.c src/rpc_client.c src/rpc_json.c \
            "$@" $(pkg-config --libs gtk+-3.0) -o "$stage/native-wallet-dialog-test"
        "$cc" -std=c99 -pedantic -O2 -Wall -Wextra -Werror -Isrc -Igui/native -Igui/vendor-src/qrcode \
            $(pkg-config --cflags-only-I gtk+-3.0 | sed 's/-I/-isystem /g') \
            $(pkg-config --cflags-only-other gtk+-3.0) \
            gui/test/native-vault-restore-gtk.c gui/native/wallet_gtk.c gui/native/vault_pair_gtk.c gui/native/vault_cosign_gtk.c gui/native/vault_backup_file.c \
            gui/native/vault_backup_gtk.c src/rpc_client.c src/rpc_json.c "$@" \
            $(pkg-config --libs gtk+-3.0) -o "$stage/native-vault-restore-gtk-test"
        "$cc" -std=c99 -pedantic -O2 -Wall -Wextra -Werror -Isrc -Igui/native -Igui/vendor-src/qrcode \
            $(pkg-config --cflags-only-I gtk+-3.0 | sed 's/-I/-isystem /g') \
            $(pkg-config --cflags-only-other gtk+-3.0) \
            gui/test/native-vault-receive-gtk.c gui/native/wallet_gtk.c gui/native/vault_pair_gtk.c gui/native/vault_cosign_gtk.c src/rpc_client.c src/rpc_json.c "$@" \
            $(pkg-config --libs gtk+-3.0) -o "$stage/native-vault-receive-gtk-test"
        "$cc" -std=c99 -pedantic -O2 -Wall -Wextra -Werror -Isrc -Igui/native \
            $(pkg-config --cflags-only-I gtk+-3.0 | sed 's/-I/-isystem /g') \
            $(pkg-config --cflags-only-other gtk+-3.0) \
            gui/test/native-vault-cosign-gtk.c gui/native/vault_cosign_gtk.c src/rpc_client.c src/rpc_json.c "$@" \
            -Wl,--wrap=scruple_gui_camera_scan $(pkg-config --libs gtk+-3.0) -o "$stage/native-vault-cosign-gtk-test"
    fi
    set -- gui/native/wallet_gtk.c gui/native/vault_pair_gtk.c gui/native/vault_cosign_gtk.c "$@"
fi
solo_define=
if [ "${SCRUPLE_GUI_SOLO:-0}" = 1 ]; then
    : "${RANDOMX_INCLUDE_DIR:?Set the pinned upstream RandomX include directory}"
    : "${RANDOMX_LIBRARY:?Set the pinned upstream RandomX static library}"
    if [ ! -r build/libscruple.a ]; then
        printf '%s\n' 'Build ./nob build before enabling native solo mining.' >&2
        exit 2
    fi
    solo_define=-DSCRUPLE_GUI_SOLO
    set -- "$@" gui/native/solo_gtk.c gui/native/solo_job.c gui/native/mining_template.c \
        src/mining.c src/proof.c -I"$RANDOMX_INCLUDE_DIR" -pthread \
        build/libscruple.a "$RANDOMX_LIBRARY" -lstdc++ -lm
fi
smoke=
binary=scruple-c-gui
if [ "${SCRUPLE_GUI_SMOKE_BUILD:-0}" = 1 ]; then
    smoke=-DSCRUPLE_GUI_SMOKE
    binary=scruple-c-gui-smoke
    if [ -n "$solo_define" ]; then
        "$cc" -std=c99 -pedantic -O2 -Wall -Wextra -Werror -Isrc -Igui/native \
            $(pkg-config --cflags-only-I gtk+-3.0 | sed 's/-I/-isystem /g') \
            $(pkg-config --cflags-only-other gtk+-3.0) \
            gui/test/native-solo-dialog.c gui/native/devnet.c gui/native/solo_gtk.c \
            gui/native/solo_job.c gui/native/mining_template.c src/rpc_client.c src/rpc_json.c \
            src/mining.c src/proof.c -I"$RANDOMX_INCLUDE_DIR" -pthread \
            build/libscruple.a "$RANDOMX_LIBRARY" -lstdc++ -lm $(pkg-config --libs gtk+-3.0) \
            -o "$stage/native-solo-dialog-test"
    fi
    "$cc" -std=c99 -pedantic -O2 -Wall -Wextra -Werror -Isrc -Igui/native \
        gui/test/native-vault-backup-file.c gui/native/vault_backup_file.c build/libscruple.a \
        -o "$stage/native-vault-backup-file-test"
    "$cc" -std=c99 -pedantic -O2 -Wall -Wextra -Werror -Isrc -Igui/native \
        $(pkg-config --cflags-only-I gtk+-3.0 | sed 's/-I/-isystem /g') \
        $(pkg-config --cflags-only-other gtk+-3.0) \
        gui/test/native-vault-backup-gtk.c gui/native/vault_backup_file.c gui/native/vault_backup_gtk.c \
        build/libscruple.a $(pkg-config --libs gtk+-3.0) -o "$stage/native-vault-backup-gtk-test"
    "$cc" -std=c99 -pedantic -O2 -Wall -Wextra -Werror -Isrc -Igui/native \
        $(pkg-config --cflags-only-I gtk+-3.0 | sed 's/-I/-isystem /g') \
        $(pkg-config --cflags-only-other gtk+-3.0) \
        gui/test/native-vault-qr-gtk.c gui/native/vault_qr_gtk.c \
        build/libscruple.a $(pkg-config --libs gtk+-3.0) -o "$stage/native-vault-qr-gtk-test"
    "$cc" -std=c99 -pedantic -O2 -Wall -Wextra -Werror -Isrc -I"$stage/crossweb" \
        gui/test/native-ipc.c gui/native/plugin.c src/rpc_client.c src/rpc_json.c "$stage/plug.o" "$stage/ipc.o" \
        build/libscruple.a -o "$stage/native-ipc-test"
    "$cc" -std=c99 -pedantic -O2 -Wall -Wextra -Werror -Isrc -Igui/native \
        gui/test/native-devnet.c gui/native/devnet.c src/rpc_client.c src/rpc_json.c \
        -o "$stage/native-devnet-test"
fi
# pkg-config's argument list is intentionally word-split.
"$cc" -std=c99 -pedantic -O2 -Wall -Wextra -Werror $smoke $wallet_define $solo_define -Isrc -Igui/vendor-src/qrcode -I"$stage/crossweb" \
    $(pkg-config --cflags-only-I gtk+-3.0 webkit2gtk-4.1 libsoup-3.0 | sed 's/-I/-isystem /g') \
    $(pkg-config --cflags-only-other gtk+-3.0 webkit2gtk-4.1 libsoup-3.0) \
    gui/native/linux.c gui/native/plugin.c gui/native/devnet.c gui/native/vault_backup_file.c gui/native/vault_backup_gtk.c gui/native/vault_qr_gtk.c \
    src/rpc_client.c src/rpc_json.c "$stage/plug.o" "$stage/ipc.o" \
    "$@" build/libscruple.a $(pkg-config --libs gtk+-3.0 webkit2gtk-4.1 libsoup-3.0) -o "$stage/$binary"
# Stage assets only after the native executable has linked successfully.
rm -rf "$out/assets"
mv "$stage/assets" "$out/assets"
mv "$stage/$binary" "$out/$binary"
if [ -f "$stage/native-ipc-test" ]; then
    mv "$stage/native-ipc-test" "$stage/native-devnet-test" "$stage/native-vault-backup-file-test" "$stage/native-vault-backup-gtk-test" "$stage/native-vault-qr-gtk-test" "$out/"
fi
if [ -f "$stage/native-solo-dialog-test" ]; then
    mv "$stage/native-solo-dialog-test" "$out/"
fi
if [ -f "$stage/native-wallet-test" ]; then
    mv "$stage/native-wallet-vault-match-test" "$stage/native-vault-cosign-gtk-test" "$stage/native-new-vault-save-test" "$stage/native-vault-pair-gtk-test" "$stage/native-wallet-hd-pool-test" "$stage/native-wallet-test" "$stage/native-vault-restore-gtk-test" "$stage/native-wallet-vault-save-test" "$stage/native-wallet-vault-catalog-test" "$stage/native-wallet-vault-receive-test" "$stage/native-vault-receive-gtk-test" "$stage/native-wallet-dialog-test" "$stage/native-wallet-reviewed-test" "$stage/native-wallet-qr-test" "$out/"
fi
printf 'Built %s/%s\n' "$out" "$binary"
