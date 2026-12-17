#!/bin/sh
# Native Linux build without a Rust checkout or Cargo.
set -eu

root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"

if [ "$(uname -s)" != Linux ]; then
    printf '%s\n' 'This helper targets Linux. See docs/GETTING-STARTED.md.' >&2
    exit 2
fi
for cmd in git cmake curl unzip sha256sum ar "${CC:-cc}" "${CXX:-c++}"; do
    command -v "$cmd" >/dev/null 2>&1 || { printf 'Missing build tool: %s\n' "$cmd" >&2; exit 2; }
done

deps="$root/build/native-deps"
mkdir -p "$deps"
fetch_git() {
    origin=$1
    pin=$2
    checkout=$3
    if [ ! -d "$checkout" ]; then
        git init -q "$checkout"
        git -C "$checkout" remote add origin "$origin"
    fi
    if ! git -C "$checkout" cat-file -e "$pin^{commit}" 2>/dev/null; then
        git -C "$checkout" fetch --depth 1 origin "$pin"
    fi
    if [ "$(git -C "$checkout" rev-parse HEAD 2>/dev/null || :)" != "$pin" ]; then
        git -C "$checkout" checkout --detach "$pin"
    fi
    if [ "$(git -C "$checkout" rev-parse HEAD)" != "$pin" ] ||
       ! git -C "$checkout" diff --quiet HEAD --; then
        printf 'Native dependency is not a clean pinned checkout: %s\n' "$checkout" >&2
        exit 2
    fi
}

# The RandomX gitlink used by randomx-rs 1.6.0 in Rust Scruple v0.0.7.
fetch_git https://github.com/tevador/RandomX.git \
    12f2c2ffe2108d6cf54c391fee33c8bc3646cdab "$deps/randomx"
cmake -S "$deps/randomx" -B "$deps/randomx-build" -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF
cmake --build "$deps/randomx-build" --target randomx --parallel "${JOBS:-2}"

fetch_git https://github.com/SQISign/the-sqisign.git \
    6d017708db403bf83977fa70770fc4f7f9e9ff21 "$deps/sqisign"
cmake -S "$deps/sqisign" -B "$deps/sqisign-build" -DCMAKE_BUILD_TYPE=Release \
    -DSQISIGN_BUILD_TYPE=ref -DENABLE_TESTS=OFF -DENABLE_SIGN=OFF -DBUILD_SHARED_LIBS=OFF
cmake --build "$deps/sqisign-build" --target sqisign_p324_3 --parallel "${JOBS:-2}"

# CMake's reference target links several companion archives. Collect them
# into one static input to make node startup independent of library paths.
(
    cd "$deps/sqisign-build/src"
    {
        printf '%s\n' 'CREATE ../../libsqisign-scruple.a'
        find . -type f -name 'libsqisign_*.a' | sort | sed 's/^/ADDLIB /'
        printf '%s\n' 'SAVE' 'END'
    } | ar -M
)

sqlite=sqlite-amalgamation-3530200
archive="$deps/sqlite.zip"
if [ ! -f "$archive" ]; then
    curl --fail --silent --show-error --location \
        https://sqlite.org/2026/sqlite-amalgamation-3530200.zip -o "$archive.part"
    mv "$archive.part" "$archive"
fi
(cd "$deps" && printf '%s  sqlite.zip\n' 8a310d0a16c7a90cacd4c884e70faa51c902afed2a89f63aaa0126ab83558a32 | sha256sum -c -)
unzip -oq "$archive" -d "$deps"
"${CC:-cc}" -O2 -c "$deps/$sqlite/sqlite3.c" -o "$deps/sqlite3.o"
ar rcs "$deps/libsqlite3.a" "$deps/sqlite3.o"

export RANDOMX_INCLUDE_DIR="$deps/randomx/src"
export RANDOMX_LIBRARY="$deps/randomx-build/librandomx.a"
export SQISIGN_INCLUDE_DIR="$deps/sqisign/include"
export SQISIGN_LIBRARY="$deps/libsqisign-scruple.a"
export SQLITE_INCLUDE_DIR="$deps/$sqlite"
export SQLITE_LIBRARY="$deps/libsqlite3.a"
"${CC:-cc}" -std=c99 -O2 nob.c -o nob
./nob node
./nob rpc-client
printf '%s\n' 'Built build/scruple-c-node and build/scruple-c-rpc. Nothing was started.'
