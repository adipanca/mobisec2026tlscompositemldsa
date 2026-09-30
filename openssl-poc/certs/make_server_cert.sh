#!/usr/bin/env bash
# (Re)issue the self-signed TLS server certificate used by the Option C
# handshake runner. The certificate carries only the ECDSA P-256 key
# (composite-server.key == composite-keydir/trad_sk.pem); the ML-DSA-65
# component is the sidecar key in composite-keydir/.
#
# Usage: make_server_cert.sh [--if-expiring]
#   --if-expiring  only reissue when the current certificate expires
#                  within 30 days (used by run_all.sh)
set -euo pipefail
DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
CRT="$DIR/composite-server.crt"
KEY="$DIR/composite-server.key"
DAYS="${DAYS:-3650}"

if [[ "${1:-}" == --if-expiring && -f "$CRT" ]] \
   && openssl x509 -in "$CRT" -noout -checkend $((30 * 86400)) >/dev/null; then
    exit 0
fi

cnf=$(mktemp)
trap 'rm -f "$cnf"' EXIT
printf '[req]\ndistinguished_name = dn\nprompt = no\n[dn]\nCN = localhost\n' >"$cnf"
openssl req -x509 -new -key "$KEY" -config "$cnf" -sha256 -days "$DAYS" -out "$CRT"
openssl x509 -in "$CRT" -noout -subject -dates
