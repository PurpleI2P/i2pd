#!/usr/bin/env bash
# MSYS2 no longer ships Boost and miniupnpc for MINGW32 (i686) and MINGW64 (x86_64),
# so build static versions from source and install them into $MINGW_PREFIX.
# Used by both the Makefile and the CMake jobs in build-windows.yml.
#
# With WINXP=yes (used by build-winxp-deps.sh) the libraries are built for Windows XP:
# _WIN32_WINNT is set to XP and only the libraries that Makefile.mingw links are built.
set -euo pipefail

BOOST_VERSION=1.92.0
BOOST_SHA256=ea7b982002cc9dfbe59b0b217b206f470dc75f3de0bb2973d844118934d82411
MINIUPNPC_VERSION=2.3.3
MINIUPNPC_SHA256=d52a0afa614ad6c088cc9ddff1ae7d29c8c595ac5fdd321170a05f41e634bd1a

# atomic is required by build/CMakeLists.txt, the rest by Makefile.mingw
BOOST_LIBS="atomic charconv filesystem program_options json url"
B2_EXTRA_ARGS=""
if [ "${WINXP:-no}" = "yes" ]; then
  # Boost.Filesystem forces _WIN32_WINNT=0x0A00 in its Jamfile and i2pd does not use it;
  # atomic is needed only by the CMake build, which is not used for XP
  BOOST_LIBS="charconv program_options json url"
  B2_EXTRA_ARGS="define=_WIN32_WINNT=0x0501 define=WINVER=0x0501"
fi

case "${MSYSTEM:-}" in
  MINGW32) ADDRESS_MODEL=32 ;;
  MINGW64) ADDRESS_MODEL=64 ;;
  *) echo "Unsupported MSYSTEM '${MSYSTEM:-}'" >&2; exit 1 ;;
esac

# b2 is a native Windows program, so give it a Windows-style prefix path
PREFIX_WIN=$(cygpath -m "$MINGW_PREFIX")
WORK_DIR=$(cygpath -u "${RUNNER_TEMP:-/tmp}")/deps
mkdir -p "$WORK_DIR"
cd "$WORK_DIR"

# Boost
curl -fsSL -o boost.tar.xz "https://github.com/boostorg/boost/releases/download/boost-$BOOST_VERSION/boost-$BOOST_VERSION-b2-nodocs.tar.xz"
echo "$BOOST_SHA256  boost.tar.xz" | sha256sum -c -
tar xJf boost.tar.xz
(
  cd "boost-$BOOST_VERSION"
  ./bootstrap.sh --with-toolset=gcc
  WITH_ARGS=""
  for lib in $BOOST_LIBS; do WITH_ARGS="$WITH_ARGS --with-$lib"; done
  # 'install' also puts the BoostConfig CMake files into lib/cmake for find_package(Boost)
  ./b2 -j"$(nproc)" toolset=gcc target-os=windows threadapi=win32 \
    address-model=$ADDRESS_MODEL architecture=x86 \
    link=static threading=multi variant=release --layout=system \
    --prefix="$PREFIX_WIN" $B2_EXTRA_ARGS $WITH_ARGS install
)
# Makefile.mingw links the MSYS2 library names with the -mt suffix
for lib in $BOOST_LIBS; do
  cp "$MINGW_PREFIX/lib/libboost_$lib.a" "$MINGW_PREFIX/lib/libboost_$lib-mt.a"
done

# miniupnpc
curl -fsSL -o miniupnpc.tar.gz "https://github.com/miniupnp/miniupnp/releases/download/miniupnpc_${MINIUPNPC_VERSION//./_}/miniupnpc-$MINIUPNPC_VERSION.tar.gz"
echo "$MINIUPNPC_SHA256  miniupnpc.tar.gz" | sha256sum -c -
tar xzf miniupnpc.tar.gz
cmake -S "miniupnpc-$MINIUPNPC_VERSION" -B miniupnpc-build -G Ninja \
  -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX="$MINGW_PREFIX" \
  -DUPNPC_BUILD_SHARED=OFF -DUPNPC_BUILD_TESTS=OFF -DUPNPC_BUILD_SAMPLE=OFF
cmake --build miniupnpc-build
cmake --install miniupnpc-build
