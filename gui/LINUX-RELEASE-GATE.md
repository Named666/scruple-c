# Linux native release gate

Behavior is compared with Rust at
[`653b6e8`](https://github.com/scruple-money/scruple/tree/653b6e82b6c9fb75383ddeda6c4c2bcf0b4570a1).
For packaging and artifact comparison, use the
[published v0.0.7 release assets](https://github.com/scruple-money/scruple/releases/tag/v0.0.7)
at tag commit `3a92cb1`. The diff from the behavioral oracle to the
published tag changes CI, the release workflow and a macOS icon, not Rust
behavior. The [published inventory](https://github.com/scruple-money/scruple/releases/expanded_assets/v0.0.7)
includes x86-64 Linux tarball, AppImage, Flatpak and Debian packages,
a Windows x86-64 ZIP, and arm64/x86-64 macOS tarballs and disk images.
The [official Linux release workflow](https://github.com/scruple-money/scruple/blob/3a92cb1f1657b0bc10237f4e6d85651565ebb11e/.github/workflows/release.yml)
builds on Ubuntu 22.04, caps direct glibc symbol requirements at 2.35, and runs
a Debian 12 smoke test. That is the published baseline to reproduce, not a
claimed compatibility floor of scruple-c. The staged C check is not parity
with any of the distribution formats.

The staged Linux smoke takes the built executables and assets out of the
build directory. It starts the production binary against its own private
node, observes genesis through authenticated loopback, and checks child
shutdown. Separately, a test-only executable renders the same assets in
the staged layout. This does not qualify any archive, installer, Linux
distribution compatibility floor, Windows, macOS or WSL.

Before publishing Linux binaries:

1. Declare the oldest supported distribution and its GTK 3, WebKitGTK 4.1,
   libsoup 3 and libc versions. Include OpenSSL and the signing libraries
   if packaging wallet support.
2. Build for that baseline. Record the highest directly required
   `GLIBC_*` symbol version for each ELF, and verify dynamically loaded
   libraries on a clean copy of the baseline. A symbol version alone is
   not a distribution compatibility claim.
3. Install the actual published artifact on that clean baseline with no
   repository checkout, dev SDK, build-directory libraries, or Node.js.
   Launch the managed private devnet, verify height 0 and no peers, open
   the explorer at genesis, and close the host. Check it reaps its own
   daemon. Test wallet/package variants separately.
4. Record the tested artifact checksum and platform versions. Do not treat
   an ubuntu-latest build-tree smoke as packaged compatibility.

The official project encountered a previous
[Linux release failure from a newer glibc](https://github.com/scruple-money/scruple/pull/35).
The staged check prints direct ELF requirements so that mismatches are
visible before this final installed-release gate.
