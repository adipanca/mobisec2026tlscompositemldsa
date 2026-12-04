#!/usr/bin/env bash
# revisions7.md Task G, Step B: build the `classical_padded` control certificate.
#
# Same ECDSA P-256 key as composite-server.key (so the ECDSA signing path is
# byte-identical), but the leaf certificate carries a ~3309-byte NON-critical
# private extension (OID 1.3.6.1.4.1.99999.1). The client ignores unknown
# non-critical extensions, so verification is unaffected; the only wire effect
# is that the TLS Certificate message grows by ~3.3 KB, making the classical
# server flight take ~4 data segments like the composite flight (pktcount.csv).
# This isolates flight SIZE from the signature algorithm (H1).
#
# Deterministic: the padding is a fixed repeated byte pattern, so re-running
# reproduces the same certificate bytes.
set -euo pipefail
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
KEY="$HERE/composite-server.key"
OUT="$HERE/padded-server.crt"
PAD_BYTES="${PAD_BYTES:-3309}"            # extension value length (frozen)
PAD_OID="1.3.6.1.4.1.99999.1"             # private arc, non-critical

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
# Deterministic padding: PAD_BYTES of 0xAB as hex (frozen pattern).
python3 -I - "$PAD_BYTES" >"$tmp/pad.hex" <<'PY'
import sys
print(("ab" * int(sys.argv[1])), end="")
PY
{
  printf '[req]\ndistinguished_name=dn\nx509_extensions=v3\nprompt=no\n'
  printf '[dn]\nCN=localhost\n'
  printf '[v3]\nbasicConstraints=critical,CA:TRUE\n'
  printf '%s=DER:%s\n' "$PAD_OID" "$(cat "$tmp/pad.hex")"
} >"$tmp/pad.cnf"

# Self-signed, <=397 days (ETSI TS 104 107), same key as composite-server.key.
openssl req -x509 -new -key "$KEY" -config "$tmp/pad.cnf" \
    -sha256 -days 397 -out "$OUT" >/dev/null 2>&1

echo "wrote $OUT"
echo "  DER size: $(openssl x509 -in "$OUT" -outform DER | wc -c) B"
echo "  subject : $(openssl x509 -in "$OUT" -noout -subject)"
echo "  pubkey sha256/16 (must match composite-server.crt): $(openssl x509 -in "$OUT" -noout -pubkey | sha256sum | cut -c1-16)"
echo "  ref     composite-server.crt pubkey sha256/16:      $(openssl x509 -in "$HERE/composite-server.crt" -noout -pubkey | sha256sum | cut -c1-16)"
