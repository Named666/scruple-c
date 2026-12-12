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

# Only Scruple code treats warnings as errors. The pinned CrossWeb registry
# has unused parameters on POSIX, but is built unmodified for this host.
cc=${CC:-cc}
"$cc" -std=c99 -O2 -c "$stage/crossweb/plug.c" -o "$stage/plug.o"
"$cc" -std=c99 -O2 -c "$stage/crossweb/ipc.c" -o "$stage/ipc.o"
smoke=
binary=scruple-c-gui
if [ "${SCRUPLE_GUI_SMOKE_BUILD:-0}" = 1 ]; then
    smoke=-DSCRUPLE_GUI_SMOKE
    binary=scruple-c-gui-smoke
    "$cc" -std=c99 -pedantic -O2 -Wall -Wextra -Werror -Isrc -I"$stage/crossweb" \
        gui/test/native-ipc.c gui/native/plugin.c src/rpc_client.c src/rpc_json.c "$stage/plug.o" "$stage/ipc.o" \
        -o "$stage/native-ipc-test"
    "$cc" -std=c99 -pedantic -O2 -Wall -Wextra -Werror -Isrc -Igui/native \
        gui/test/native-devnet.c gui/native/devnet.c src/rpc_client.c src/rpc_json.c \
        -o "$stage/native-devnet-test"
fi
# pkg-config's argument list is intentionally word-split.
"$cc" -std=c99 -pedantic -O2 -Wall -Wextra -Werror $smoke -Isrc -I"$stage/crossweb" \
    $(pkg-config --cflags-only-I gtk+-3.0 webkit2gtk-4.1 libsoup-3.0 | sed 's/-I/-isystem /g') \
    $(pkg-config --cflags-only-other gtk+-3.0 webkit2gtk-4.1 libsoup-3.0) \
    gui/native/linux.c gui/native/plugin.c gui/native/devnet.c src/rpc_client.c src/rpc_json.c "$stage/plug.o" "$stage/ipc.o" \
    $(pkg-config --libs gtk+-3.0 webkit2gtk-4.1 libsoup-3.0) -o "$stage/$binary"
# Stage assets only after the native executable has linked successfully.
rm -rf "$out/assets"
mv "$stage/assets" "$out/assets"
mv "$stage/$binary" "$out/$binary"
if [ -f "$stage/native-ipc-test" ]; then
    mv "$stage/native-ipc-test" "$stage/native-devnet-test" "$out/"
fi
printf 'Built %s/%s\n' "$out" "$binary"
