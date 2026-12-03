#!/usr/bin/env bash
# e_crypto.sh -- isolate the TLS handshake CRYPTO cost from server scheduling
# AND from run-order drift (revisions5 follow-up).
#
# Why: Task E measured handshake latency against netopeer2, whose worker loop
# sleeps PS_BACKOFF_SLEEP=30 ms / polls POLL_IO_TIMEOUT=10 ms when idle. That
# adds up to ~30 ms of random server wait per connection and buries the
# ~0.5 ms signature-scheme cost, so classical and composite look identical in
# the median (oran/results/e). In theory classical ECDSA must be faster than
# composite (composite = ECDSA + ML-DSA), so Task E's wall-clock median is the
# wrong instrument, not evidence that ECDSA is slow.
#
# This script removes both confounders:
#   1. the peer is an immediate-response `openssl s_server` (mutual TLS,
#      -Verify), not netopeer2, so the time reflects the handshake;
#   2. the four variants are INTERLEAVED round by round (all four servers stay
#      up; the probe rotates), so slow machine drift hits them equally.
# Same patched OpenSSL, same certificates, same tls_probe client as Task E.
#
# Usage: oran/scripts/e_crypto.sh <outdir> [rounds] [per_round] [warmup]
# Output: <outdir>/e_crypto.csv  (order column = round number)
set -euo pipefail
OUT=${1:?outdir}; ROUNDS=${2:-20}; PER=${3:-50}; W=${4:-100}
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
P=${ORAN_PREFIX:-$HOME/oran-stack}
OSSL=$P/ossl/bin/openssl
PROBE=$P/e-bin/tls_probe
SRV_CORE=${SRV_CORE:-2}; CLI_CORE=${CLI_CORE:-4}
CCNF=$ROOT/oran/scripts/openssl-classical.cnf
XCNF=$ROOT/oran/scripts/openssl-composite.cnf
mkdir -p "$OUT"; OUT=$(CDPATH= cd -- "$OUT" && pwd)
CSV=$OUT/e_crypto.csv
echo "variant,run_id,order,trial,warmup,t_tcp_ns,t_tls_ns,t_hello_ns,bytes_rd,bytes_wr,ok,peer_md,own_md" >"$CSV"

CLIENT_CRT=$ROOT/oran/certs/client.crt
CLIENT_KEY=$ROOT/oran/certs/client/client.key
CSK=$ROOT/oran/certs/client/mldsa_sk.bin
CPK=$ROOT/oran/certs/client/mldsa_pk.bin
BASE_SK=$ROOT/openssl-poc/certs/composite-keydir/mldsa_sk.bin
BASE_PK=$ROOT/openssl-poc/certs/composite-keydir/mldsa_pk.bin
BASE_CRT=$ROOT/oran/certs/server.crt
BASE_KEY=$ROOT/openssl-poc/certs/composite-server.key
KS_SK=$ROOT/openssl-poc/certs/keysep-keydir/mldsa_sk.bin
KS_PK=$ROOT/openssl-poc/certs/keysep-keydir/mldsa_pk.bin
KS_CRT=$ROOT/openssl-poc/certs/keysep-server.crt
KS_KEY=$ROOT/openssl-poc/certs/keysep-server.key

# variant : port : cnf : srv_sk : srv_pk(=client's view) : srv_crt : srv_key : ctx
V_classical="6520:$CCNF:$BASE_SK:$BASE_PK:$BASE_CRT:$BASE_KEY:"
V_vulnerable="6521:$XCNF:$BASE_SK:$BASE_PK:$BASE_CRT:$BASE_KEY:"
V_fixedctx="6522:$XCNF:$BASE_SK:$BASE_PK:$BASE_CRT:$BASE_KEY:session"
V_fixedkeysep="6523:$XCNF:$KS_SK:$KS_PK:$KS_CRT:$KS_KEY:"
VARIANTS="classical vulnerable fixed-ctx fixed-keysep"
cfg() { case $1 in classical) echo "$V_classical";; vulnerable) echo "$V_vulnerable";;
    fixed-ctx) echo "$V_fixedctx";; fixed-keysep) echo "$V_fixedkeysep";; esac; }

{
    echo "date: $(date -u +%Y-%m-%dT%H:%M:%SZ)  rounds=$ROUNDS per_round=$PER warmup=$W"
    echo "server: $OSSL s_server (immediate, mutual TLS -Verify), 4 variants interleaved"
    echo "openssl: $(LD_LIBRARY_PATH=$P/ossl/lib $OSSL version) + composite patch"
    echo "kernel: $(uname -srm); repo commit: $(git -C "$ROOT" rev-parse HEAD)"
} >"$OUT/env.txt"

declare -A SPID
NACC=$((W + ROUNDS * PER + 5))
for V in $VARIANTS; do
    IFS=: read -r port cnf ssk spk scrt skey ctx <<<"$(cfg "$V")"
    env -u LD_PRELOAD OPENSSL_CONF="$cnf" COMPOSITE_MLDSA_SK="$ssk" COMPOSITE_MLDSA_PK="$CPK" \
        ${ctx:+COMPOSITE_TLS_CTX_MODE=$ctx} \
        taskset -c "$SRV_CORE" "$OSSL" s_server -accept "$port" -naccept "$NACC" -tls1_3 \
        -cert "$scrt" -key "$skey" -Verify 1 -CAfile "$CLIENT_CRT" -quiet \
        >"$OUT/${V}_server.log" 2>&1 &
    SPID[$V]=$!
    for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q "127.0.0.1:$port " && break; sleep 0.05; done
done

probe() {  # probe <variant> <n> <warmup> <round>
    local V=$1 n=$2 wu=$3 rnd=$4
    IFS=: read -r port cnf ssk spk scrt skey ctx <<<"$(cfg "$V")"
    env -u LD_PRELOAD OPENSSL_CONF="$cnf" COMPOSITE_MLDSA_SK="$CSK" COMPOSITE_MLDSA_PK="$spk" \
        ${ctx:+COMPOSITE_TLS_CTX_MODE=$ctx} \
        taskset -c "$CLI_CORE" "$PROBE" 127.0.0.1 "$port" "$CLIENT_CRT" "$CLIENT_KEY" "$scrt" \
        "$n" "$wu" "$V" run1 "$rnd" "$CSV" 2>>"$OUT/${V}_probe.log"
}

echo "warm-up ($W per variant)"
for V in $VARIANTS; do probe "$V" 1 $((W-1)) warmup; done   # 1 timed + W-1 warmup, timed row tagged round 'warmup'
for r in $(seq 1 "$ROUNDS"); do
    for V in $VARIANTS; do probe "$V" "$PER" 0 "r$r"; done
    printf 'round %s/%s\r' "$r" "$ROUNDS"
done
echo
for V in $VARIANTS; do kill "${SPID[$V]}" 2>/dev/null || true; wait "${SPID[$V]}" 2>/dev/null || true; done
echo "done: $(($(wc -l <"$CSV") - 1)) rows"
