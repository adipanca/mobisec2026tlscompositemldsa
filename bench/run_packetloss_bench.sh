#!/usr/bin/env bash
# TLS 1.3 handshake latency under packet loss.
#
# Runs inside an unprivileged user + network namespace (`unshare -rn`, no
# root needed), where the namespace's own loopback gets a real kernel
# netem qdisc: `tc qdisc replace dev lo root netem loss <p>%`. The loopback
# MTU is set to 1500 (Ethernet) so that the ~3.4 KB composite
# CertificateVerify is split into segments the way it would be on a real
# link; at the default loopback MTU (65536) it would fit in one segment.
# netem drops each packet independently with probability p (no
# correlation); every packet crosses lo once, so both directions see p.
#
# Configurations, interleaved trial by trial (one server each, all running
# concurrently, so run order cannot bias any configuration):
#   composite/vulnerable, composite/fixed_prefix, composite/fixed_ctx
#     -- SignatureScheme 0x0908 on the patched libssl (RESULTS.md §4)
#   classical/ecdsa
#     -- ecdsa_secp256r1_sha256 with the same certificate and ECDSA key:
#        baseline showing what the larger PQ signature adds under loss
#
# Output: bench/results/packetloss_bench.csv
#   loss_pct,scheme,variant,trial,status,handshake_ms,total_ms
# handshake_ms: outgoing ClientHello -> incoming server Finished (as in the
# other handshake benchmarks); total_ms: connect() start -> server Finished,
# i.e. including the TCP handshake and any SYN retransmission.
# status is ok, or fail if the handshake did not complete within TIMEOUT s.
set -euo pipefail

if [[ -z "${IN_NETNS:-}" ]]; then
    exec unshare -rn env IN_NETNS=1 "$0" "$@"
fi

source "$(dirname -- "$0")/../openssl-poc/tls_runner/env.sh"
build_runner

N="${N:-200}"
LOSSES="${LOSSES:-0 1 2 5 10}"
MTU="${MTU:-1500}"
TIMEOUT="${TIMEOUT:-60}"
OUT="${OUT:-$ROOT/bench/results/packetloss_bench.csv}"
PORT_BASE="${PORT_BASE:-20400}"
COMPOSITE=mldsa65_ecdsa_p256_sha512
CLASSICAL=ecdsa_secp256r1_sha256
# scheme:variant:ctx-mode:sigalgs
CONFIGS=("composite:vulnerable:empty:$COMPOSITE"
         "composite:fixed_prefix:empty:$COMPOSITE"
         "composite:fixed_ctx:session:$COMPOSITE"
         "classical:ecdsa:empty:$CLASSICAL")

ip link set lo up
ip link set lo mtu "$MTU"
mkdir -p "$(dirname -- "$OUT")"
echo "loss_pct,scheme,variant,trial,status,handshake_ms,total_ms" >"$OUT"
echo "# netns loopback mtu=$MTU, n=$N per configuration per loss rate"

for loss in $LOSSES; do
    tc qdisc replace dev lo root netem loss "${loss}%"
    echo "# $(tc qdisc show dev lo)"
    pids=()
    for i in "${!CONFIGS[@]}"; do
        IFS=: read -r scheme variant mode sigalgs <<<"${CONFIGS[$i]}"
        export TLS_SIGALGS="$sigalgs"
        start_server $((PORT_BASE + i)) "$N" "$mode"
        unset TLS_SIGALGS
        pids+=("$SERVER_PID")
    done
    for trial in $(seq 1 "$N"); do
        for i in "${!CONFIGS[@]}"; do
            IFS=: read -r scheme variant mode sigalgs <<<"${CONFIGS[$i]}"
            if latency=$(COMPOSITE_TLS_CTX_MODE="$mode" TLS_SIGALGS="$sigalgs" TLS_CLIENT_TOTAL=1 \
                         timeout "$TIMEOUT" "$CLIENT" 127.0.0.1 $((PORT_BASE + i)) \
                         "$SERVER_CERT" 2>/dev/null); then
                status=ok
            else
                status=fail
                latency=,
            fi
            printf '%s,%s,%s,%s,%s,%s\n' "$loss" "$scheme" "$variant" "$trial" \
                "$status" "$latency" >>"$OUT"
        done
    done
    # A client that timed out before its connection reached the server
    # leaves that server waiting for its N-th connection: stop them all.
    for pid in "${pids[@]}"; do
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    done
    echo "# loss ${loss}% done"
done
echo "Wrote $OUT"
