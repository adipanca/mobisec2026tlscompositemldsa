#!/usr/bin/env bash
# Task G Step A (revisions7.md §2): capture N handshakes per variant at a fixed
# loss rate and attribute each >=200 ms handshake to a cause. UNTIMED gate (run
# alone, never during a timed run). Same tls_server/tls_client, lo MTU 1500,
# TSO/GSO off, netem loss LOSS%. One continuous pcap per variant (client uses a
# fresh ephemeral port per handshake -> connection = client port).
#
# Env: LOSS (default 5), N (default 500).
# Output: bench/results/attribution7/<variant>.pcap and, via
# attribute_delays7.py, bench/results/delay_attribution.csv + a 2x2 summary.
set -euo pipefail
if [[ -z "${IN_NETNS:-}" ]]; then exec unshare -rn env IN_NETNS=1 "$0" "$@"; fi
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
source "$ROOT/openssl-poc/tls_runner/env.sh"
build_runner >/dev/null 2>&1
LOSS="${LOSS:-5}"; N="${N:-500}"
OUT="$ROOT/bench/results/attribution7"; mkdir -p "$OUT"
ip link set lo up
ethtool -K lo tso off gso off >/dev/null 2>&1 || true
ip link set lo mtu 1500
tc qdisc replace dev lo root netem loss "${LOSS}%"
echo "# $(tc qdisc show dev lo); N=$N per variant"

COMPOSITE=mldsa65_ecdsa_p256_sha512
CLASSICAL=ecdsa_secp256r1_sha256
# variant:ctxmode:sigalgs:port
CONFIGS=("classical:empty:$CLASSICAL:20531"
         "composite:empty:$COMPOSITE:20532")
for cfg in "${CONFIGS[@]}"; do
    IFS=: read -r variant mode sigalgs port <<<"$cfg"
    python3 "$ROOT/oran/scripts/pcap_capture.py" lo "$port" "$OUT/$variant.pcap" \
        >"$OUT/$variant.caplog" 2>&1 &
    cap=$!
    for _ in $(seq 1 50); do grep -q capturing "$OUT/$variant.caplog" && break; sleep 0.1; done
    TLS_SIGALGS="$sigalgs" start_server "$port" "$N" "$mode"
    for _ in $(seq 1 "$N"); do
        COMPOSITE_TLS_CTX_MODE="$mode" TLS_SIGALGS="$sigalgs" TLS_CLIENT_TOTAL=1 \
            timeout 60 "$CLIENT" 127.0.0.1 "$port" "$SERVER_CERT" >/dev/null 2>&1 || true
    done
    wait "$SERVER_PID" 2>/dev/null || true
    sleep 0.5; kill "$cap" 2>/dev/null || true; wait "$cap" 2>/dev/null || true
    echo "# $variant captured ($(du -h "$OUT/$variant.pcap" | cut -f1))"
done
ip link set lo mtu 65536

cd "$ROOT"
python3 -I bench/attribute_delays7.py \
    "classical=$OUT/classical.pcap:20531" \
    "composite=$OUT/composite.pcap:20532"
