#!/usr/bin/env bash
# revisions4.md Task B, step B1: (re)issue the server and client test
# certificates for the NETCONF/TLS session with a validity of at most 397
# days (ETSI TS 104 107 V9.0.0, clause 4.2.3).
#
# Keys are reused so they stay paired with their ML-DSA-65 sidecar keys:
#   server: openssl-poc/certs/composite-server.key  (read only, not modified)
#           sidecar openssl-poc/certs/composite-keydir/
#   client: oran/certs/client/client.key
#           sidecar oran/certs/client/mldsa_{sk,pk}.bin
#           (gitignored). If NONE of the three client files exist they are
#           generated here with composite_demo keygen (ECDSA P-256 + ML-DSA-65);
#           if all three exist they are kept as they are; if only some exist
#           the script stops rather than pair a new key with an old sidecar.
# Both certificates are self-signed (CN=localhost, CN=smo-client), no
# extensions, signed with ECDSA P-256 / SHA-256, like the earlier PoC certs.
#
# Note: re-running re-issues server.crt and client.crt (new serial/signature,
# so new fingerprints); the sysrepo truststore and cert-to-name entry
# (oran/results/b3/in_*.xml) must then be regenerated and re-imported.
#
# Output: oran/certs/server.crt, oran/certs/client.crt, oran/certs/certs.log
set -euo pipefail
DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$DIR/../.." && pwd)
DAYS="${DAYS:-397}"
LOG="$DIR/certs.log"
[[ "$DAYS" -le 397 ]] || { echo "DAYS must be <= 397 (TS 104 107 cl. 4.2.3)" >&2; exit 1; }

# ---- client keys: generate only if absent, never overwrite ----
CK="$DIR/client"
have=0
for f in client.key mldsa_sk.bin mldsa_pk.bin; do [[ -e "$CK/$f" ]] && have=$((have + 1)); done
if [[ $have -eq 0 ]]; then
    tmp=$(mktemp -d)
    LD_LIBRARY_PATH="$ROOT/openssl-poc/setup/oqs-install/lib" \
        "$ROOT/openssl-poc/composite/composite_demo" keygen "$tmp" >/dev/null
    mkdir -p "$CK"
    install -m 600 "$tmp/trad_sk.pem" "$CK/client.key"
    install -m 600 "$tmp/mldsa_sk.bin" "$CK/mldsa_sk.bin"
    install -m 644 "$tmp/mldsa_pk.bin" "$CK/mldsa_pk.bin"
    rm -rf "$tmp"
    CLIENT_KEYS="generated now with composite_demo keygen"
elif [[ $have -eq 3 ]]; then
    CLIENT_KEYS="existing keys kept (not regenerated)"
else
    echo "oran/certs/client/ has only $have of client.key, mldsa_sk.bin, mldsa_pk.bin;" \
         "refusing to mix a new key with an old one -- remove or restore them" >&2
    exit 1
fi

issue() {  # issue <key> <CN> <out.crt>
    local cnf
    cnf=$(mktemp)
    printf '[req]\ndistinguished_name = dn\nprompt = no\n[dn]\nCN = %s\n' "$2" >"$cnf"
    echo "+ openssl req -x509 -new -key ${1#$ROOT/} -config <CN=$2> -sha256 -days $DAYS -out ${3#$ROOT/}"
    openssl req -x509 -new -key "$1" -config "$cnf" -sha256 -days "$DAYS" -out "$3" 2>/dev/null
    rm -f "$cnf"
}

describe() {  # describe <crt> <key>
    echo "  $(openssl x509 -in "$1" -noout -subject)"
    echo "  $(openssl x509 -in "$1" -noout -startdate)"
    echo "  $(openssl x509 -in "$1" -noout -enddate)"
    echo "  validity days: $(( ($(date -d "$(openssl x509 -in "$1" -noout -enddate | cut -d= -f2)" +%s) - $(date -d "$(openssl x509 -in "$1" -noout -startdate | cut -d= -f2)" +%s)) / 86400 ))"
    echo "  key: $(openssl x509 -in "$1" -noout -text | grep -m1 'Public Key Algorithm' | sed 's/^ *//'), $(openssl x509 -in "$1" -noout -text | grep -m1 'ASN1 OID' | sed 's/^ *//')"
    echo "  $(openssl x509 -in "$1" -noout -fingerprint -sha256)"
    echo "  $(openssl x509 -in "$1" -noout -fingerprint -sha1)"
    local a b
    a=$(openssl x509 -in "$1" -noout -pubkey | sha256sum | cut -c1-16)
    b=$(openssl pkey -in "$2" -pubout | sha256sum | cut -c1-16)
    echo "  certificate public key matches private key: $([[ $a == "$b" ]] && echo yes || echo NO) ($a)"
}

{
    echo "# make_certs.sh -- $(date -u +%Y-%m-%dT%H:%M:%SZ), $(openssl version)"
    echo "# client keys: $CLIENT_KEYS"
    issue "$ROOT/openssl-poc/certs/composite-server.key" localhost "$DIR/server.crt"
    issue "$DIR/client/client.key" smo-client "$DIR/client.crt"
    echo "server.crt (key: openssl-poc/certs/composite-server.key, sidecar: openssl-poc/certs/composite-keydir/)"
    describe "$DIR/server.crt" "$ROOT/openssl-poc/certs/composite-server.key"
    echo "client.crt (key: oran/certs/client/client.key, sidecar: oran/certs/client/)"
    describe "$DIR/client.crt" "$DIR/client/client.key"
} | tee "$LOG"
