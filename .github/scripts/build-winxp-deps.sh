#!/usr/bin/env bash
# Dependencies for the Windows XP build of i2pd (MSYS2 MINGW32 environment).
#
# - mingw-w64 headers, crt, winpthreads and openssl are rebuilt from the MSYS2
#   PKGBUILDs with Windows XP compatible settings. Built packages are kept in
#   $WINXP_PKG_DIR (one subdirectory per package and version), so the directory
#   can be cached between CI runs and only changed packages are rebuilt.
# - Boost and miniupnpc are built from source as static libraries.
#
# Usage: build-winxp-deps.sh <command>
#   cache-key    print a short key describing the current package set
#   packages     build missing packages, then install all of them
#   boost        build and install Boost and miniupnpc
#   check FILE   fail if FILE imports functions that Windows XP does not have
#   all          packages + boost
set -euo pipefail

WINXP_PKG_DIR=${WINXP_PKG_DIR:-$PWD/winxp-pkgs}
WORK_DIR=$(cygpath -u "${RUNNER_TEMP:-/tmp}")/winxp-build

# Build order matters: each package is built against the previously installed ones
PACKAGES="headers crt winpthreads openssl"

# Bump a revision when the way a package is patched changes, to rebuild it
declare -A PKG_REV=([headers]=1 [crt]=1 [winpthreads]=2 [openssl]=3)

BOOST_VERSION=1.85.0
BOOST_SHA256=be0d91732d5b0cc6fbb275c7939974457e79b54d6f07ce2e3dfdd68bef883b0b
MINIUPNPC_VERSION=2.3.3
MINIUPNPC_SHA256=d52a0afa614ad6c088cc9ddff1ae7d29c8c595ac5fdd321170a05f41e634bd1a

# Functions that are imported by Windows 7+ builds but are missing on Windows XP
XP_MISSING_IMPORTS='wcscpy_s|GetProcessGroupAffinity|GetThreadGroupAffinity|SetThreadGroupAffinity|GetTickCount64|InitializeSRWLock|InitializeConditionVariable|InitOnceExecuteOnce|inet_pton|inet_ntop'

pkg_version() {
  pacman -Si "mingw-w64-i686-$1" | grep -Po '^Version\s*: \K.+'
}

pkg_dir() {
  echo "$WINXP_PKG_DIR/$1/$(pkg_version "$1")-r${PKG_REV[$1]}"
}

ensure_packages_repo() {
  if [ ! -d "$WORK_DIR/MINGW-packages" ]; then
    mkdir -p "$WORK_DIR"
    git clone --depth 1 https://github.com/msys2/MINGW-packages "$WORK_DIR/MINGW-packages"
  fi
}

# Per-package PKGBUILD changes, run inside the package directory

patch_headers() {
  # Default _WIN32_WINNT: Windows 7 -> Windows XP
  sed -i 's/0x601/0x501/' PKGBUILD
  grep -q 'with-default-win32-winnt=0x501' PKGBUILD
}

patch_crt() {
  :
}

patch_winpthreads() {
  # MSYS2 builds winpthreads with a Windows 7 baseline, so it calls Windows 7
  # functions (GetProcessGroupAffinity, ...) directly. With an XP baseline
  # winpthreads loads them at runtime and falls back when they are missing.
  sed -i 's/--with-winnt=win7/--with-winnt=winxp/' PKGBUILD
  grep -q -- '--with-winnt=winxp' PKGBUILD
}

patch_openssl() {
  # no-uplink: ms/uplink.c imports msvcrt.dll!wcscpy_s, which Windows XP does not have
  # no-tests: the test suite uses inet_pton, which is declared only for Vista and newer
  sed -i 's/^    shared \\$/    shared no-uplink no-tests \\/' PKGBUILD
  grep -q '^    shared no-uplink no-tests \\$' PKGBUILD
  curl -fsSL https://openssl-library.org/source/pubkeys.asc | gpg --import
}

build_package() {
  local pkg=$1 dest=$2
  ensure_packages_repo
  (
    cd "$WORK_DIR/MINGW-packages/mingw-w64-$pkg"
    git checkout -- PKGBUILD
    "patch_$pkg"
    MINGW_ARCH=mingw32 makepkg-mingw -sCLf --noconfirm --nocheck
    mkdir -p "$dest"
    cp mingw-w64-i686-*-any.pkg.tar.zst "$dest/"
  )
}

cmd_cache_key() {
  local pkg list=""
  for pkg in $PACKAGES; do
    list+="$pkg=$(pkg_version "$pkg")-r${PKG_REV[$pkg]};"
  done
  echo -n "$list" | sha256sum | cut -c1-16
}

cmd_packages() {
  local pkg dest
  for pkg in $PACKAGES; do
    dest=$(pkg_dir "$pkg")
    if compgen -G "$dest/*.pkg.tar.zst" > /dev/null; then
      echo "Using cached $pkg package from $dest"
    else
      echo "Building WinXP-capable $pkg package"
      build_package "$pkg" "$dest"
    fi
    # drop packages of older versions, so the cache does not grow
    find "$WINXP_PKG_DIR/$pkg" -mindepth 1 -maxdepth 1 ! -path "$dest" -exec rm -rf {} +
    pacman --noconfirm -U "$dest"/*.pkg.tar.zst
  done
}

cmd_boost() {
  mkdir -p "$WORK_DIR"
  cd "$WORK_DIR"

  curl -fsSL -o boost.tar.gz "https://archives.boost.io/release/$BOOST_VERSION/source/boost_${BOOST_VERSION//./_}.tar.gz"
  echo "$BOOST_SHA256  boost.tar.gz" | sha256sum -c -
  tar xzf boost.tar.gz
  (
    cd "boost_${BOOST_VERSION//./_}"
    ./bootstrap.sh --with-toolset=gcc
    ./b2 -j"$(nproc)" toolset=gcc target-os=windows threadapi=win32 address-model=32 architecture=x86 \
      link=static threading=multi variant=release --layout=system \
      --with-filesystem --with-program_options --with-json --with-url stage
    cp -r boost "$MINGW_PREFIX/include/"
    # Makefile.mingw links the MSYS2 library names with the -mt suffix
    for lib in filesystem program_options json url; do
      cp "stage/lib/libboost_$lib.a" "$MINGW_PREFIX/lib/libboost_$lib-mt.a"
    done
  )

  curl -fsSL -o miniupnpc.tar.gz "https://github.com/miniupnp/miniupnp/releases/download/miniupnpc_${MINIUPNPC_VERSION//./_}/miniupnpc-$MINIUPNPC_VERSION.tar.gz"
  echo "$MINIUPNPC_SHA256  miniupnpc.tar.gz" | sha256sum -c -
  tar xzf miniupnpc.tar.gz
  cmake -S "miniupnpc-$MINIUPNPC_VERSION" -B miniupnpc-build -G Ninja \
    -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX="$MINGW_PREFIX" \
    -DUPNPC_BUILD_SHARED=OFF -DUPNPC_BUILD_TESTS=OFF -DUPNPC_BUILD_SAMPLE=OFF
  cmake --build miniupnpc-build
  cmake --install miniupnpc-build
}

cmd_check() {
  local file=${1:?usage: $0 check FILE}
  if objdump -p "$file" | grep -wE "$XP_MISSING_IMPORTS"; then
    echo "$file imports functions that are missing on Windows XP" >&2
    exit 1
  fi
  echo "$file: no imports missing on Windows XP found"
}

case "${1:-}" in
  cache-key) cmd_cache_key ;;
  packages)  cmd_packages ;;
  boost)     cmd_boost ;;
  check)     shift; cmd_check "$@" ;;
  all)       cmd_packages; cmd_boost ;;
  *) echo "usage: $0 {cache-key|packages|boost|check FILE|all}" >&2; exit 1 ;;
esac
