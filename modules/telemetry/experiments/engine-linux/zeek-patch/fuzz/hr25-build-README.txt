What this archive is

This archive is a CI build of Zeek 9.0.1's fuzz targets, made by GitHub
Actions run @RUN_ID@ at commit @COMMIT@ of the repository whose workflow
made it, for that run's fuzz job only.

It is not a release. It is not signed, it is not the engine the project
ships, and it comes with no warranty.

Zeek 9.0.1 and its bundled components are under the licences in
zeek-9.0.1/: COPYING, COPYING-3rdparty, and each component's own file.

The sanitizer and fuzzer runtimes linked into the binaries are LLVM's,
under the texts in this folder: compiler-rt-LICENSE.TXT (LLVM's
compiler-rt/LICENSE.TXT at the tag llvmorg-18.1.3) and
libclang-rt-18-dev.copyright (the runner's copyright file of that package).

glibc's parts linked into the binaries are under the terms in
libc6-dev.copyright (the runner's copyright file of that package). glibc's
source, Ubuntu's source package at the version the build record names, is
in this archive's fuzz/glibc-src folder.

The project's own files are under LICENSE.md, which no third-party licence
covers or changes.

Where the sources are:
- Zeek 9.0.1: https://github.com/zeek/zeek/releases/download/v9.0.1/zeek-9.0.1.tar.gz,
  SHA-256 fbee2eb5ee6ebd64ef0db830fbb9fa1d702d58807643c719e8338a59329197f2,
  with its signature. It is also unpacked in this archive.
- The project's files: the repository at the commit above, under
  modules/telemetry/experiments/engine-linux/zeek-patch/ (the patches,
  fuzz/hr25-fuzz-harness.patch, fuzz/hr25-mutator.cc, fuzz/hr25_fuzz.sh,
  fuzz/hr25_fuzz.env, build.env, build.sh), and the workflow.
- LLVM's runtimes, GCC, glibc, bison and flex: Ubuntu 24.04's source
  packages (llvm-toolchain-18, the GCC the build record names, glibc, bison,
  flex) at the versions the build record names, and upstream at their
  tags.
