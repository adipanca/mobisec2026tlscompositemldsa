#!/usr/bin/env bash
# revisions4.md Task B, step B2: build the NETCONF/TLS stack for the O1-style
# session against the patched OpenSSL 3.0.13, as an unprivileged user.
#
# Reproduces the Task A feasibility build (same tags, same options):
#   OpenSSL 3.0.13 + openssl-3.0.13-composite.patch (0x0908, sidecar ML-DSA)
#   PCRE2 10.49, libyang v5.8.6, libssh 0.12.2, curl 8.22.0 (no TLS backend),
#   libnetconf2 v4.4.10, sysrepo v5.1.0, netopeer2 v2.8.7
# Every source is pinned by SHA-256 and verified before use.
#
# Install prefix defaults to OUTSIDE the repository so no build artifact can
# be committed:  ORAN_PREFIX=<dir> oran/scripts/build_stack.sh
# Layout:  $PREFIX/ossl   patched OpenSSL (lib/, bin/, include/)
#          $PREFIX/stack  NETCONF stack (bin/, sbin/, lib/)
#          $PREFIX/var    sysrepo repository + SHM, netopeer2 pidfile/server dir
#          $PREFIX/BUILD_INFO.txt  versions, hashes, toolchain
# Each source and build tree lives in a temporary work directory that is
# deleted after its `install` (disk is tight); steps already installed are
# skipped, so the script can be re-run after a partial build.
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
PREFIX="${ORAN_PREFIX:-$HOME/oran-stack}"
OSSL="$PREFIX/ossl"
STACK="$PREFIX/stack"
VAR="$PREFIX/var"
OQS="$ROOT/openssl-poc/setup/oqs-install"
J="${JOBS:-$(nproc)}"
WORK=$(mktemp -d "${TMPDIR:-/tmp}/oran-build.XXXXXX")
LOGDIR="${ORAN_LOGDIR:-$ROOT/oran/results/b4}"

# On failure, save every build log from $WORK (our cmake/ninja/configure/make
# logs plus CMake's own CMakeError.log, CMakeOutput.log and, for CMake >=
# 3.26, CMakeFiles/CMakeConfigureLog.yaml) to $LOGDIR/build_failure/ BEFORE
# $WORK is removed, then exit with the original non-zero status.
cleanup() {
    local rc=$?
    if [[ $rc -ne 0 ]]; then
        mkdir -p "$LOGDIR/build_failure"
        (cd "$WORK" && find . \( -name '*.log' -o -name 'CMakeConfigureLog.yaml' \) -print0 \
            | tar --null -T - -cf -) | tar -xf - -C "$LOGDIR/build_failure"
        echo "BUILD FAILED (exit $rc); logs saved to $LOGDIR/build_failure/" >&2
    fi
    rm -rf "$WORK"
    exit "$rc"
}
trap cleanup EXIT
mkdir -p "$OSSL" "$STACK" "$VAR/run" "$VAR/np2srv"
# System curl, resolved BEFORE PATH changes: the curl built below has no TLS
# backend and must never be used for downloads.
SYS_CURL=$(command -v curl) || { echo "system curl not found" >&2; exit 1; }
export PKG_CONFIG_PATH="$STACK/lib/pkgconfig"
# Stack tools (sysrepoctl for netopeer2's SYSREPO_SETUP, ...) go at the BACK.
export PATH="$PATH:$STACK/bin:$STACK/sbin"

# name|url|sha256
SOURCES=(
"openssl|file://$ROOT/openssl-poc/setup/openssl-3.0.13.tar.gz|88525753f79d3bec27d2fa7c66aa0b92b3aa9498dafd93d7cfa4b3780cdae313"
"patch|file://$ROOT/openssl-poc/setup/openssl-3.0.13-composite.patch|a92aaa16b8b29a32bb4e1131955630ea15c78c89625e5335420dd3ec77fa0425"
"pcre2|https://github.com/PCRE2Project/pcre2/releases/download/pcre2-10.49/pcre2-10.49.tar.gz|929f0b20e62879252a15886b06c89f1edef61a363cbd5826fb041080a5e557ae"
"libyang|https://github.com/CESNET/libyang/archive/refs/tags/v5.8.6.tar.gz|6906b0f26c1d4494c5c2464313b16169ec92ccd07b45ecf3a1e9eb9cd7a55c0b"
"libssh|https://www.libssh.org/files/0.12/libssh-0.12.2.tar.xz|49560f677d96e3706a904ac2de1116e25f3680937d51e5c92198fcba4a1c1e9f"
"curl|https://curl.se/download/curl-8.22.0.tar.gz|d54dd598bf05927a726deb38df31c6a255ba83ff1de57c5d1464dac3ed8f44a1"
"libnetconf2|https://github.com/CESNET/libnetconf2/archive/refs/tags/v4.4.10.tar.gz|ee52910da3e09f7cfb00f980ec7adb66b792373278b28ec43476934cb123112b"
"sysrepo|https://github.com/sysrepo/sysrepo/archive/refs/tags/v5.1.0.tar.gz|e43d59320309f81c14f7f4224661253df767ebcc9a9b269a54b3577c96f406e4"
"netopeer2|https://github.com/CESNET/netopeer2/archive/refs/tags/v2.8.7.tar.gz|15fc71bc79e0dd69d741b1c396615260971cf418029183456ece55ae68b4897f"
)

log() { printf '\n==== %s [%s free] ====\n' "$*" "$(df -h "$PREFIX" | awk 'NR==2{print $4}')"; }

# Download (with the system curl) and verify EVERY source up front, before any
# build step; builds then only read these local files. A download failure and
# a hash mismatch are reported separately; pinned hashes are never changed.
mkdir -p "$WORK/dl"
for entry in "${SOURCES[@]}"; do
    IFS='|' read -r name url sum <<<"$entry"
    f="$WORK/dl/$name.src"
    case "$url" in
        file://*) cp "${url#file://}" "$f" \
                      || { echo "COPY FAILED: $name ($url)" >&2; exit 1; } ;;
        *) "$SYS_CURL" -sSfL -o "$f" "$url" \
               || { echo "DOWNLOAD FAILED: $name ($url) with $SYS_CURL" >&2; exit 1; } ;;
    esac
    got=$(sha256sum "$f" | cut -d' ' -f1)
    if [[ "$got" != "$sum" ]]; then
        echo "SHA-256 MISMATCH: $name expected $sum got $got" >&2
        exit 1
    fi
done
echo "all ${#SOURCES[@]} sources downloaded with $SYS_CURL and SHA-256 verified"

fetch() {  # fetch <name> -> prints path of the pre-downloaded, verified file
    local f="$WORK/dl/$1.src"
    [[ -f "$f" ]] || { echo "source not pre-downloaded: $1" >&2; exit 1; }
    echo "$f"
}

unpack() {  # unpack <name> -> prints source dir
    local f d
    f=$(fetch "$1")
    d="$WORK/$1"
    rm -rf "$d" && mkdir -p "$d"
    tar xf "$f" -C "$d" --strip-components=1
    rm -f "$f"
    echo "$d"
}

cm() {  # cm <srcdir> <extra cmake args...>
    local s=$1; shift
    cmake -S "$s" -B "$WORK/b" -G Ninja -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_INSTALL_PREFIX="$STACK" -DCMAKE_PREFIX_PATH="$STACK" \
        -DCMAKE_INSTALL_LIBDIR=lib \
        -DCMAKE_INSTALL_RPATH="$STACK/lib;$OSSL/lib" \
        -DOPENSSL_ROOT_DIR="$OSSL" "$@" >"$WORK/cmake.log"
    ninja -C "$WORK/b" -j "$J" >"$WORK/ninja.log"
    ninja -C "$WORK/b" install >/dev/null
    rm -rf "$WORK/b" "$s"
}

# ---- 1. patched OpenSSL 3.0.13 (built in $WORK, never in the repo tree) ----
if [[ ! -e "$OSSL/lib/libssl.so.3" ]]; then
    log "OpenSSL 3.0.13 + composite patch -> $OSSL"
    [[ -f "$OQS/lib/liboqs.a" ]] || { echo "liboqs missing: run run_all.sh build first" >&2; exit 1; }
    s=$(unpack openssl)
    p=$(fetch patch)
    patch -p1 -d "$s" <"$p" >/dev/null
    # libssl compiles ../composite/composite_demo.c (ssl/build.info). Copy the
    # sources (not a symlink) so no object file is written into the repo.
    mkdir -p "$s/composite"
    cp "$ROOT/openssl-poc/composite/composite_demo.c" \
       "$ROOT/openssl-poc/composite/composite_tls.h" "$s/composite/"
    (cd "$s" \
     && CFLAGS="-I$OQS/include -DCOMPOSITE_TLS_LIBRARY" \
        LDFLAGS="-L$OQS/lib -Wl,--no-as-needed -loqs -lpthread -Wl,--as-needed -Wl,-rpath,$OSSL/lib" \
        LDLIBS="-L$OQS/lib -loqs" \
        ./Configure --prefix="$OSSL" --libdir=lib shared no-tests >"$WORK/ossl-configure.log" \
     && make -j "$J" >"$WORK/ossl-make.log" 2>&1 \
     && make install_sw >/dev/null)
    rm -rf "$s"
    grep -aq mldsa65_ecdsa_p256_sha512 "$OSSL/lib/libssl.so.3" \
        || { echo "patched sigalg missing from libssl" >&2; exit 1; }
fi

# ---- 2. dependencies ----
if [[ ! -e "$STACK/lib/libpcre2-8.so" ]]; then
    log "PCRE2 10.49"
    s=$(unpack pcre2)
    cm "$s" -DBUILD_STATIC_LIBS=OFF -DBUILD_SHARED_LIBS=ON \
        -DPCRE2_BUILD_PCRE2GREP=OFF -DPCRE2_BUILD_TESTS=OFF
fi
if [[ ! -e "$STACK/bin/yanglint" ]]; then
    log "libyang v5.8.6"
    s=$(unpack libyang)
    cm "$s" -DENABLE_TESTS=OFF -DENABLE_VALGRIND_TESTS=OFF
fi
if [[ ! -e "$STACK/include/libssh/libssh.h" ]]; then
    log "libssh 0.12.2 (crypto: patched OpenSSL)"
    s=$(unpack libssh)
    cm "$s" -DWITH_EXAMPLES=OFF -DWITH_GSSAPI=OFF -DWITH_ZLIB=OFF \
        -DUNIT_TESTING=OFF -DWITH_SERVER=ON -DWITH_PCAP=OFF
fi
if [[ ! -e "$STACK/include/curl/curl.h" ]]; then
    log "curl 8.22.0 (no TLS backend: the patched OpenSSL is the only TLS stack)"
    s=$(unpack curl)
    (cd "$s" && ./configure --prefix="$STACK" --without-ssl --without-libpsl \
        --without-zlib --without-brotli --without-zstd --without-nghttp2 \
        --without-libidn2 --disable-ldap --disable-docs --disable-manual \
        --disable-static >"$WORK/curl-configure.log" \
     && make -j "$J" >"$WORK/curl-make.log" && make install >/dev/null)
    rm -rf "$s"
fi

# ---- 3. NETCONF stack ----
if [[ ! -e "$STACK/include/nc_client.h" ]]; then
    log "libnetconf2 v4.4.10 (TLS backend: patched OpenSSL; no mbedTLS present)"
    s=$(unpack libnetconf2)
    cm "$s" -DENABLE_TESTS=OFF -DENABLE_EXAMPLES=OFF -DENABLE_PAM=OFF
fi
if [[ ! -e "$STACK/bin/sysrepoctl" ]]; then
    log "sysrepo v5.1.0"
    s=$(unpack sysrepo)
    cm "$s" -DENABLE_TESTS=OFF -DENABLE_EXAMPLES=OFF \
        -DREPO_PATH="$VAR/sysrepo" -DSHM_DIR="$VAR/shm" \
        -DNACM_RECOVERY_USER="$(id -un)"
fi
if [[ ! -e "$STACK/sbin/netopeer2-server" ]]; then
    log "netopeer2 v2.8.7"
    s=$(unpack netopeer2)
    cm "$s" -DENABLE_TESTS=OFF -DENABLE_URL=OFF \
        -DPIDFILE_PREFIX="$VAR/run" -DSERVER_DIR="$VAR/np2srv" -DSYSREPO_SETUP=ON
fi

# ---- 4. record what was built ----
{
    echo "built: $(date -u +%Y-%m-%dT%H:%M:%SZ) by oran/scripts/build_stack.sh"
    echo "repo commit: $(git -C "$ROOT" rev-parse HEAD)"
    echo "os: $(. /etc/os-release && echo "$PRETTY_NAME"), kernel $(uname -r), $(uname -m)"
    echo "toolchain: $(gcc --version | head -1); $(cmake --version | head -1); ninja $(ninja --version)"
    echo "openssl: $(LD_LIBRARY_PATH="$OSSL/lib" "$OSSL/bin/openssl" version) + composite patch"
    echo "netopeer2-server: $("$STACK/sbin/netopeer2-server" -V)"
    for entry in "${SOURCES[@]}"; do
        IFS='|' read -r name url sum <<<"$entry"
        echo "source $name: ${url#file://$ROOT/} sha256=$sum"
    done
} >"$PREFIX/BUILD_INFO.txt"
log done
cat "$PREFIX/BUILD_INFO.txt"
