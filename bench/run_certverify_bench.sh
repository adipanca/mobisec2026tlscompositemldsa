#!/usr/bin/env bash
# README §8 "CPU overhead": sign+verify cost of the composite
# CertificateVerify, isolated from network, N iterations (default
# 10,000); also isolates the extra cost of the prefix-guard / ctx
# structural check at Context B (expected negligible).
#
# Real liboqs ML-DSA-65 + real OpenSSL ECDSA-P256, via
# openssl-poc/composite/composite_demo (see openssl-poc/setup/README.md
# for why not oqs-provider).
set -euo pipefail
cd "$(dirname "$0")/.."

BIN=openssl-poc/composite/composite_demo
[ -x "$BIN" ] || { echo "Build first: (cd openssl-poc/composite && make)"; exit 1; }

N="${N:-10000}"
OUT_CSV="bench/results/certverify_bench.csv"
mkdir -p bench/results

WORKDIR=$(mktemp -d)
"$BIN" keygen "$WORKDIR" >/dev/null

echo "variant,trial,sign_us,verify_us,guard_us" > "$OUT_CSV"
for variant in vulnerable fixed_prefix fixed_ctx; do
  echo "Running $variant x$N ..."
  "$BIN" bench "$WORKDIR" "$variant" "$N" >> "$OUT_CSV"
done

rm -rf "$WORKDIR"
echo "Wrote $OUT_CSV ($((N*3)) rows)"
