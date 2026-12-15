#!/bin/sh
set -eu
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cc=${CC:-cc}
"$cc" -std=c99 -pedantic -O2 -Wall -Wextra -Werror -Igui/native \
    gui/native/camera_luma.c gui/test/native-camera-luma.c -o "$work/luma"
"$cc" -std=c99 -pedantic -O2 -Wall -Wextra -Werror -Igui/native \
    gui/native/camera_luma.c gui/native/camera_v4l2.c gui/test/native-camera-v4l2.c \
    -Wl,--wrap=open,--wrap=fstat,--wrap=close,--wrap=mmap,--wrap=munmap,--wrap=ioctl -o "$work/stream"
"$work/luma"
"$work/stream"
