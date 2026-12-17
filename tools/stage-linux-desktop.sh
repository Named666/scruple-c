#!/bin/sh
# Assemble existing native build outputs without installing system files.
set -eu
if [ "$#" -ne 1 ]; then
    printf 'usage: %s NEW_DIRECTORY\n' "$0" >&2
    exit 2
fi
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd -P)
parent=$(CDPATH='' cd -- "$(dirname -- "$1")" && pwd -P)
leaf=$(basename -- "$1")
if [ "$leaf" = . ] || [ "$leaf" = .. ] || [ "$leaf" = / ]; then
    printf '%s\n' 'Choose a new directory name, not an existing prefix.' >&2
    exit 2
fi
dest="$parent/$leaf"
if [ -e "$dest" ] || [ -L "$dest" ]; then
    printf 'Refusing to replace %s\n' "$dest" >&2
    exit 2
fi
build="$root/build"
assets="$build/gui-native/assets"
for file in "$build/scruple-c-node" "$build/scruple-c-rpc" "$build/gui-native/scruple-c-gui"; do
    if [ ! -f "$file" ] || [ ! -x "$file" ]; then
        printf 'Missing native build output %s. See docs/GETTING-STARTED.md.\n' "$file" >&2
        exit 2
    fi
done
for file in index.html style.css src/app.js vendor/basedom/index.js vendor/crossweb/ipc.js vendor/crossweb/LICENSE; do
    if [ ! -f "$assets/$file" ]; then
        printf 'Incomplete desktop assets: %s\n' "$file" >&2
        exit 2
    fi
done
# Do not stage symlinks, devices, or sockets carried over from a local build.
if [ -n "$(find "$assets" ! -type f ! -type d -print -quit)" ]; then
    printf '%s\n' 'Rebuild the native desktop: its asset tree must contain only regular files and directories.' >&2
    exit 2
fi
stage=$(mktemp -d "$parent/.scruple-desktop.XXXXXXXX")
trap 'if [ -d "$stage" ]; then rm -rf -- "$stage"; fi' EXIT
trap 'exit 1' HUP INT TERM
mkdir -p "$stage/bin" "$stage/libexec" "$stage/share/scruple/assets"
install -m 0755 "$build/scruple-c-node" "$build/scruple-c-rpc" "$stage/bin/"
install -m 0755 "$build/gui-native/scruple-c-gui" "$stage/libexec/scruple-c-gui"
cp -R -- "$assets/." "$stage/share/scruple/assets/"
install -m 0644 "$root/LICENSE" "$root/docs/GETTING-STARTED.md" "$stage/share/scruple/"
install -m 0755 "$root/gui/native/launch-installed.sh" "$stage/bin/scruple-c-desktop"
# Keep this new layout private to the caller. Linux mv -n may return success
# after skipping a conflicting destination, so check that staging moved.
mv -nT -- "$stage" "$dest"
if [ -e "$stage" ]; then
    printf 'Refusing to replace %s\n' "$dest" >&2
    exit 2
fi
printf 'Staged %s\n' "$dest"
