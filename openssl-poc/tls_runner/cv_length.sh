#!/usr/bin/env bash
# CertificateVerify message length and negotiated group, shared vs S3
# dedicated TLS key (revisions3.md Task C2). N handshakes per key with
# `s_client -msg`; the CertificateVerify length varies by 1-2 bytes per
# handshake because the ECDSA component is DER-encoded.
# Log: openssl-poc/logs/cv_length_keysep.log
set -euo pipefail
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
N="${N:-30}"
LOG="$ROOT/openssl-poc/logs/cv_length_keysep.log"
: >"$LOG"
for k in shared dedicated; do
    (
        if [[ $k == dedicated ]]; then
            export KEY_DIR="$ROOT/openssl-poc/certs/keysep-keydir"
            export SERVER_CERT="$ROOT/openssl-poc/certs/keysep-server.crt"
            export SERVER_KEY="$ROOT/openssl-poc/certs/keysep-server.key"
        fi
        source "$ROOT/openssl-poc/tls_runner/env.sh"
        for i in $(seq 1 "$N"); do
            start_server $((19800 + i)) 1 empty
            echo Q | "$OPENSSL_ROOT/apps/openssl" s_client -connect "127.0.0.1:$((19800 + i))" \
                -tls1_3 -sigalgs mldsa65_ecdsa_p256_sha512 -CAfile "$SERVER_CERT" -msg 2>/dev/null \
                | grep -oE "length [0-9a-f]+\], CertificateVerify|Server Temp Key: .*|Verify return code: .*"
            wait "$SERVER_PID"
        done
    ) | python3 -c '
import collections, sys
key = sys.argv[1]
lines = [l.strip() for l in sys.stdin if l.strip()]
cv = collections.Counter(int(l.split()[1].rstrip("],"), 16) for l in lines if "CertificateVerify" in l)
grp = collections.Counter(l for l in lines if l.startswith("Server Temp Key"))
ver = collections.Counter(l for l in lines if l.startswith("Verify return code"))
print(f"{key}: CertificateVerify message bytes {dict(sorted(cv.items()))} n={sum(cv.values())}")
print(f"{key}: {dict(grp)}")
print(f"{key}: {dict(ver)}")' "$k" | tee -a "$LOG"
done
