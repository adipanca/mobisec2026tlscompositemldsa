#!/usr/bin/env bash
# e_setup.sh -- per-variant server state for Task E (revisions5.md §2).
#
#   e_setup.sh <variant> config          reset + preflight, then apply the
#                                        variant's sysrepo keystore (fixed-keysep:
#                                        the four README import steps with the S3
#                                        keystore; others: nothing to change)
#   e_setup.sh <variant> start <outdir>  reset + preflight, start netopeer2-server
#                                        WITHOUT tracer (no LD_PRELOAD), pinned to
#                                        $SRV_CORE; record its libssl mapping
#   e_setup.sh <variant> stop  <outdir>  stop the server, reset
#   e_setup.sh <variant> restore         reset + base keystore/trust/listen via
#                                        the four README import steps, then
#                                        verify the stored server certificate
#
# One variant at a time; var/shm is never deleted (reset.sh only clears the
# /dev/shm/sr_* files, as documented in oran/README_sysrepo.md).
set -euo pipefail
VARIANT=${1:?variant}; ACTION=${2:?config|start|stop|restore}
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
source "$ROOT/oran/scripts/e_env.sh" "$VARIANT"
export PATH=$P/stack/bin:$P/stack/sbin:$PATH

preflight() {
    "$ROOT/oran/scripts/reset.sh"
    if pgrep -f '[n]etopeer2-server|[s]ysrepo-plugind|[s]ysrepod' >/dev/null; then
        echo "preflight failed: leftover netopeer2/sysrepo process" >&2; exit 1
    fi
    if ss -ltn 2>/dev/null | grep -q ':6513 '; then
        echo "preflight failed: port 6513 in use" >&2; exit 1
    fi
}

import4() {  # import4 <keystore.xml>: README_sysrepo.md order
    sysrepocfg --edit="$1"               -d running -m ietf-keystore       -f xml
    sysrepocfg --import="$BASE_TRUSTSTORE" -d running -m ietf-truststore     -f xml
    sysrepocfg --import="$BASE_LISTEN"     -d running -m ietf-netconf-server -f xml
    sysrepocfg --import="$1"             -d running -m ietf-keystore       -f xml
}

stored_cert_sha() {  # SHA-256/16 of the servercert DER now in sysrepo
    sysrepocfg -X -d running -m ietf-keystore -f xml \
        | sed -n 's:.*<cert-data>\(.*\)</cert-data>.*:\1:p' | head -1 \
        | base64 -d | sha256sum | cut -c1-16
}

case $ACTION in
config)
    preflight
    if [[ -n $KEYSTORE ]]; then
        mkdir -p "$EVAR"; chmod 700 "$EVAR"
        "$ROOT/oran/scripts/make_keystore_xml.sh" \
            "$ROOT/openssl-poc/certs/keysep-server.key" \
            "$ROOT/openssl-poc/certs/keysep-server.crt" >"$KEYSTORE"
        chmod 600 "$KEYSTORE"
        cp "$ROOT/openssl-poc/certs/keysep-server.crt" "$KEYSEP_TRUST"
        import4 "$KEYSTORE"
        want=$(openssl x509 -in "$ROOT/openssl-poc/certs/keysep-server.crt" -outform DER | sha256sum | cut -c1-16)
    else
        want=$(openssl x509 -in "$ROOT/oran/certs/server.crt" -outform DER | sha256sum | cut -c1-16)
    fi
    got=$(stored_cert_sha)
    echo "config $VARIANT: stored servercert sha256/16=$got expected=$want"
    [[ $got == "$want" ]] || { echo "config failed: unexpected servercert" >&2; exit 1; }
    ;;
start)
    OUT=${3:?outdir}; mkdir -p "$OUT"
    preflight
    echo "env ${SRV_ENV[*]} taskset -c $SRV_CORE netopeer2-server -d -v1" >"$OUT/server_cmd.txt"
    env -u LD_PRELOAD "${SRV_ENV[@]}" taskset -c "$SRV_CORE" \
        netopeer2-server -d -v1 >"$OUT/server.log" 2>&1 &
    SP=$!
    echo "$SP" >"$OUT/server.pid"
    for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q '127.0.0.1:6513 ' && break; sleep 0.1; done
    ss -ltn | grep -q '127.0.0.1:6513 ' || { echo "server did not listen" >&2; cat "$OUT/server.log" >&2; exit 1; }
    {
        echo "server pid=$SP"
        echo "affinity: $(taskset -pc "$SP")"
        echo "LD_PRELOAD in environ: $(tr '\0' '\n' </proc/$SP/environ | grep -c '^LD_PRELOAD=' || true)"
        grep -E 'libssl|hs_trace' /proc/$SP/maps | awk '{print $6}' | sort -u
    } >"$OUT/server_maps.txt"
    if ! grep -q "^$P/ossl/lib/libssl.so.3$" "$OUT/server_maps.txt" \
        || grep -qE '^/lib/x86_64-linux-gnu/libssl|hs_trace' "$OUT/server_maps.txt"; then
        echo "server libssl check failed" >&2; cat "$OUT/server_maps.txt" >&2; exit 1
    fi
    cat "$OUT/server_maps.txt"
    ;;
stop)
    OUT=${3:?outdir}
    if [[ -f $OUT/server.pid ]]; then
        kill "$(cat "$OUT/server.pid")" 2>/dev/null || true
    fi
    "$ROOT/oran/scripts/reset.sh"
    ;;
restore)
    preflight
    import4 "$BASE_KEYSTORE"
    want=$(openssl x509 -in "$ROOT/oran/certs/server.crt" -outform DER | sha256sum | cut -c1-16)
    got=$(stored_cert_sha)
    echo "restore: stored servercert sha256/16=$got expected=$want"
    [[ $got == "$want" ]] || { echo "restore failed" >&2; exit 1; }
    ;;
*) echo "unknown action $ACTION" >&2; exit 2 ;;
esac
