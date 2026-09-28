#!/usr/bin/env bash
# Measure composite ML-DSA signature size overhead: VULNERABLE (ctx="")
# vs FIXED (prefix-guard / ctx-binding). Per README §8: expected ~0 byte
# change under the fix, since all three mitigations are Context-B
# verifier-side logic changes (or, for FIXED-ctx, a change to what's
# INSIDE M' -- ctx bytes -- not to SerializeSignatureValue's structure)
# -- this script confirms that expectation empirically across N trials
# rather than assuming it from one manual run.
#
# Uses openssl-poc/composite/composite_demo directly (real liboqs
# ML-DSA-65 + real OpenSSL ECDSA-P256) -- see openssl-poc/setup/README.md
# for why this isn't driven through oqs-provider (composite support
# removed upstream).
set -euo pipefail
cd "$(dirname "$0")/.."

BIN=openssl-poc/composite/composite_demo
[ -x "$BIN" ] || { echo "Build first: (cd openssl-poc/composite && make)"; exit 1; }

N="${N:-100}"
OUT_CSV="bench/results/sig_size_bench.csv"
mkdir -p bench/results

WORKDIR=$(mktemp -d)
mkdir -p "$WORKDIR/keys" "$WORKDIR/out"
"$BIN" keygen "$WORKDIR/keys" >/dev/null

echo "variant,trial,mldsasig_bytes,tradsig_bytes,composite_total_bytes" > "$OUT_CSV"

measure () {
  local variant="$1" ctx_mode="$2"
  for i in $(seq 1 "$N"); do
    "$BIN" sign_tls "$WORKDIR/keys" "$ctx_mode" "$WORKDIR/out/s" >/dev/null
    local mlen tlen
    mlen=$(stat -c%s "$WORKDIR/out/s.mldsasig")
    tlen=$(stat -c%s "$WORKDIR/out/s.tradsig")
    echo "${variant},${i},${mlen},${tlen},$((mlen+tlen))" >> "$OUT_CSV"
  done
}

measure vulnerable empty      # ctx="", no Context-B guard (guard is verifier-side, doesn't affect sig bytes)
measure fixed_prefix empty    # same signed material as vulnerable; only Context B's logic differs
measure fixed_ctx session     # ctx=session-bound 16 random bytes

rm -rf "$WORKDIR"
echo "Wrote $OUT_CSV ($((N*3)) rows)"
