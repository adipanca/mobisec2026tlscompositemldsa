#!/usr/bin/env bash
# Rebuild every component from the sources in this repository and re-run
# every experiment whose output RESULTS.md cites.
#
#   ./run_all.sh              build + run
#   SKIP_BUILD=1 ./run_all.sh run only (reuse existing builds)
#
# Build order: ProVerif 2.05 -> liboqs -> OpenSSL 3.0.13 (+ composite
# patch, which links liboqs) -> composite_demo -> TLS runner.
# Run order:   ProVerif models -> splice/replay PoC -> TLS Gate 2 checks
#              -> signature-size, CertificateVerify CPU, handshake latency
#              benchmarks -> analysis/summarize.py.
# Everything is logged to run_all.log.
set -euo pipefail
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$ROOT"
SETUP="$ROOT/openssl-poc/setup"
JOBS="${JOBS:-$(nproc)}"
exec > >(tee "$ROOT/run_all.log") 2>&1

stage() { printf '\n==== [%s] %s ====\n' "$(date -u +%H:%M:%S)" "$*"; }

if [[ -z "${SKIP_BUILD:-}" ]]; then
    stage "build ProVerif 2.05"
    (
        cd "$SETUP/proverif-src/proverif2.05"
        eval "$(opam env --switch=default --set-switch)"
        ./build -nointeract
    )
    mkdir -p "$HOME/bin"
    cp "$SETUP/proverif-src/proverif2.05/proverif" "$HOME/bin/proverif"

    stage "build liboqs -> openssl-poc/setup/oqs-install"
    rm -rf "$SETUP/liboqs/build"
    cmake -S "$SETUP/liboqs" -B "$SETUP/liboqs/build" -GNinja \
        -DCMAKE_BUILD_TYPE=Release -DOQS_BUILD_ONLY_LIB=ON -DOQS_DIST_BUILD=ON \
        -DCMAKE_INSTALL_PREFIX="$SETUP/oqs-install"
    ninja -C "$SETUP/liboqs/build" -j "$JOBS"
    rm -rf "$SETUP/oqs-install"
    ninja -C "$SETUP/liboqs/build" install
    rm -rf "$SETUP/liboqs/build"   # disk is tight; install tree is what's used

    stage "build patched OpenSSL 3.0.13"
    (
        cd "$SETUP/openssl-3.0.13"
        # Source is the release tarball + openssl-3.0.13-composite.patch
        # (already applied in this tree); configdata.pm keeps the options.
        make clean >/dev/null
        make -j "$JOBS" >/dev/null
    )
    grep -q mldsa65_ecdsa_p256_sha512 "$SETUP/openssl-3.0.13/libssl.so.3"

    stage "build composite_demo"
    make -C openssl-poc/composite clean
    make -C openssl-poc/composite

    stage "build TLS runner"
    rm -f openssl-poc/tls_runner/tls_client openssl-poc/tls_runner/tls_server
    source openssl-poc/tls_runner/env.sh
    build_runner
fi

stage "ProVerif models"
for model in vuln:tls13_certverify_vuln fixed_prefix:tls13_certverify_fixed_prefix \
             fixed_ctx:tls13_certverify_fixed_ctx fixed_ctx_bare:tls13_certverify_fixed_ctx_bare; do
    "$HOME/bin/proverif" -lib proverif/lib_composite "proverif/${model#*:}.pv" \
        > "proverif/results/${model%%:*}.log"
    echo "${model%%:*}:"; grep '^RESULT' "proverif/results/${model%%:*}.log"
done
"$HOME/bin/proverif" proverif/negative_control.pv > proverif/results/negative_control.log
echo "negative_control:"; grep '^RESULT' proverif/results/negative_control.log

stage "splice/replay PoC (real crypto)"
workdir=$(mktemp -d)
openssl-poc/attacker/splice_replay.sh "$workdir" | tail -1
cp "$workdir/splice_replay.log" openssl-poc/logs/splice_replay.log
rm -rf "$workdir"

stage "TLS 1.3 Gate 2 checks"
openssl-poc/tls_runner/run_tls_handshake.sh | tail -1

stage "benchmark: signature size (n=200/variant)"
N=200 bench/run_sig_size_bench.sh
stage "benchmark: CertificateVerify CPU (n=10000/variant)"
N=10000 bench/run_certverify_bench.sh
stage "benchmark: TLS 1.3 handshake latency (v2, n=100 and n=500/variant, + reversed-order control)"
N=100 bench/run_handshake_bench.sh
N=500 bench/run_handshake_bench.sh
# run-order control: same n=500 with the variant order reversed
VARIANTS="fixed_ctx fixed_prefix vulnerable" N=500 \
    OUT=bench/results/handshake_bench_v2_n500_reversed.csv bench/run_handshake_bench.sh

stage "summary"
python3 analysis/summarize.py
stage "done"
