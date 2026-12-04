#!/usr/bin/env bash
# Task F timed packet-loss run (revisions6.md §3-§4). Generalises
# run_packetloss_bench.sh: adds an RTT (netem delay) condition, a `condition`
# and `block` column, and per-trial append so a late failure keeps earlier data.
# No LD_PRELOAD tracer. Same tls_server/tls_client, same cert+key for both
# schemes; four configs interleaved; primary comparison classical vs
# composite(vulnerable).
#
# Env: CONDITION (label), DELAY (netem delay, e.g. "20ms" or empty), N,
#      LOSSES, BLOCK, OUT.
# Output CSV columns:
#   condition,loss_pct,scheme,variant,block,trial,status,handshake_ms,total_ms
set -euo pipefail
if [[ -z "${IN_NETNS:-}" ]]; then exec unshare -rn env IN_NETNS=1 "$0" "$@"; fi
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
source "$ROOT/openssl-poc/tls_runner/env.sh"
build_runner
CONDITION="${CONDITION:-loopback}"
DELAY="${DELAY:-}"
N="${N:-5000}"
LOSSES="${LOSSES:-1 2 5 10}"
BLOCK="${BLOCK:-1000}"
MTU="${MTU:-1500}"
TIMEOUT="${TIMEOUT:-60}"
OUT="${OUT:-$ROOT/bench/results/packetloss7.csv}"
PORT_BASE="${PORT_BASE:-20600}"
COMPOSITE=mldsa65_ecdsa_p256_sha512
CLASSICAL=ecdsa_secp256r1_sha256
PADDED_CERT="$ROOT/openssl-poc/certs/padded-server.crt"
# scheme:variant:ctxmode:sigalgs:cert   (cert=default -> $SERVER_CERT)
# Task G Step B: classical, classical_padded (ECDSA + composite-sized flight),
# composite(fixed_prefix) [primary composite from RESULTS6], composite(fixed_ctx).
CONFIGS=("classical:ecdsa:empty:$CLASSICAL:default"
         "classical:padded:empty:$CLASSICAL:$PADDED_CERT"
         "composite:fixed_prefix:empty:$COMPOSITE:default"
         "composite:fixed_ctx:session:$COMPOSITE:default")
ip link set lo up
ip link set lo mtu "$MTU"
mkdir -p "$(dirname -- "$OUT")"
[[ -f "$OUT" ]] || echo "condition,loss_pct,scheme,variant,block,trial,status,handshake_ms,total_ms" >"$OUT"
echo "# condition=$CONDITION delay='${DELAY}' mtu=$MTU n=$N block=$BLOCK losses='$LOSSES'"

for loss in $LOSSES; do
    if [[ -n "$DELAY" ]]; then
        tc qdisc replace dev lo root netem delay "$DELAY" loss "${loss}%"
    else
        tc qdisc replace dev lo root netem loss "${loss}%"
    fi
    echo "# $(tc qdisc show dev lo)"
    pids=()
    for i in "${!CONFIGS[@]}"; do
        IFS=: read -r scheme variant mode sigalgs cert <<<"${CONFIGS[$i]}"
        crt="$SERVER_CERT"; [[ "$cert" != default ]] && crt="$cert"
        SERVER_CERT="$crt" TLS_SIGALGS="$sigalgs" start_server $((PORT_BASE + i)) "$N" "$mode"
        pids+=("$SERVER_PID")
    done
    ncfg=${#CONFIGS[@]}
    for trial in $(seq 1 "$N"); do
        blk=$(( (trial - 1) / BLOCK + 1 ))
        # ROTATE=1: start each trial at a different config so no single config
        # is always first-accepted (avoids a first-server timeout cascade).
        off=0; [[ "${ROTATE:-0}" == 1 ]] && off=$(( (trial - 1) % ncfg ))
        for j in "${!CONFIGS[@]}"; do
            i=$(( (j + off) % ncfg ))
            IFS=: read -r scheme variant mode sigalgs cert <<<"${CONFIGS[$i]}"
            crt="$SERVER_CERT"; [[ "$cert" != default ]] && crt="$cert"
            if lat=$(COMPOSITE_TLS_CTX_MODE="$mode" TLS_SIGALGS="$sigalgs" TLS_CLIENT_TOTAL=1 \
                     timeout "$TIMEOUT" "$CLIENT" 127.0.0.1 $((PORT_BASE + i)) \
                     "$crt" 2>/dev/null); then
                status=ok
            else
                status=fail; lat=,
            fi
            printf '%s,%s,%s,%s,%s,%s,%s,%s\n' "$CONDITION" "$loss" "$scheme" \
                "$variant" "$blk" "$trial" "$status" "$lat" >>"$OUT"
        done
    done
    for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; done
    echo "# loss ${loss}% done ($CONDITION)"
done
echo "Wrote $OUT ($CONDITION)"