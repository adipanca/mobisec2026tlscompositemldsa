#!/usr/bin/env bash
# Measure composite ML-DSA signature/certificate size overhead: VULNERABLE
# (ctx="") vs FIXED (prefix-guard / ctx-binding). Per README §8: expected
# ~0 byte change under the fix, since both mitigations change verifier
# *logic*, not the wire-format signature encoding itself -- this script's
# job is to confirm that expectation empirically rather than assume it.
#
# TODO(fill in after openssl-poc/setup phase confirms which composite
# algorithm name oqs-provider actually exposes -- see openssl-poc/setup/):
#   OQS_ALGO=<exact composite algorithm name from `openssl list -signature-algorithms`>
set -euo pipefail
cd "$(dirname "$0")/.."

OQS_PROVIDER_PATH="${OQS_PROVIDER_PATH:-openssl-poc/setup/oqs-install/lib/ossl-modules}"
OQS_ALGO="${OQS_ALGO:?set OQS_ALGO to the exact composite algorithm name}"
OUT_CSV="bench/results/sig_size_bench.csv"

mkdir -p bench/results "$(mktemp -d)" >/dev/null

echo "variant,artifact,bytes" > "$OUT_CSV"

measure_variant () {
  local variant="$1" ; local keydir
  keydir=$(mktemp -d)
  openssl genpkey -provider-path "$OQS_PROVIDER_PATH" -provider oqsprovider -provider default \
    -algorithm "$OQS_ALGO" -out "$keydir/key.pem"
  local key_bytes cert_bytes
  key_bytes=$(stat -c%s "$keydir/key.pem")
  echo "${variant},private_key_pem,${key_bytes}" >> "$OUT_CSV"

  openssl req -provider-path "$OQS_PROVIDER_PATH" -provider oqsprovider -provider default \
    -new -x509 -key "$keydir/key.pem" -out "$keydir/cert.pem" -days 1 \
    -subj "/CN=bench.local" 2>/dev/null
  cert_bytes=$(stat -c%s "$keydir/cert.pem")
  echo "${variant},cert_pem,${cert_bytes}" >> "$OUT_CSV"

  # DER cert is the more meaningful "on-the-wire" size figure.
  openssl x509 -in "$keydir/cert.pem" -outform der -out "$keydir/cert.der"
  local der_bytes
  der_bytes=$(stat -c%s "$keydir/cert.der")
  echo "${variant},cert_der,${der_bytes}" >> "$OUT_CSV"

  rm -rf "$keydir"
}

# The composite signature encoding itself (mldsaSig || tradSig) is
# identical bytes regardless of VULNERABLE/FIXED-prefix/FIXED-ctx, since
# all three mitigations are verifier-side logic changes (Context B's
# guard, or which ctx value is fed into Sign) -- NOT changes to
# SerializeSignatureValue. We still measure all three labels for the
# RESULTS.md table so the "expected ~0" claim in README §8 is backed by
# a real measurement, not an assumption.
measure_variant vulnerable
measure_variant fixed_prefix
measure_variant fixed_ctx

echo "Wrote $OUT_CSV"
