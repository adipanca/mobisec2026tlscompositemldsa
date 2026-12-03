#!/usr/bin/env bash
# e_run.sh -- Task E timed blocks for one order (revisions5.md §2-§5).
#
# Usage: oran/scripts/e_run.sh fwd|rev <outdir> [n] [warmup]
#   fwd: classical vulnerable fixed-ctx fixed-keysep vulnerable(run2)
#   rev: fixed-keysep fixed-ctx vulnerable classical vulnerable(run2)
# The second vulnerable block (run_id run2) is the noise-floor control.
#
# Per block: config -> traced gate (run_gates.sh, before) -> untraced server
# -> tls_probe and nc_probe (client libssl mapping checked in /proc) -> stop
# -> traced gate (after) -> restore base keystore (fixed-keysep only).
# Timed runs never use hs_trace.so or any LD_PRELOAD.
#
# Output: <outdir>/env.txt, <outdir>/e_tls.csv, <outdir>/e_hello.csv,
#         <outdir>/<variant>_<run>/{gate_before,gate_after,server.log,
#         server_maps.txt,client_maps_*.txt,loadavg.txt,probe_*.log}
set -euo pipefail
ORDER=${1:?fwd|rev}; OUT=${2:?outdir}; N=${3:-500}; W=${4:-50}
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
P=${ORAN_PREFIX:-$HOME/oran-stack}
BIN=$P/e-bin
YANG=$P/stack/share/yang/modules/libyang:$P/stack/share/yang/modules/libnetconf2
mkdir -p "$OUT"; OUT=$(CDPATH= cd -- "$OUT" && pwd)
case $ORDER in
    fwd) BLOCKS="classical:run1 vulnerable:run1 fixed-ctx:run1 fixed-keysep:run1 vulnerable:run2" ;;
    rev) BLOCKS="fixed-keysep:run1 fixed-ctx:run1 vulnerable:run1 classical:run1 vulnerable:run2" ;;
    *) echo "order must be fwd or rev" >&2; exit 2 ;;
esac
HDR="variant,run_id,order,trial,warmup,t_tcp_ns,t_tls_ns,t_hello_ns,bytes_rd,bytes_wr,ok,peer_md,own_md"
for f in e_tls.csv e_hello.csv; do [[ -f $OUT/$f ]] || echo "$HDR" >"$OUT/$f"; done

{
    echo "date: $(date -u +%Y-%m-%dT%H:%M:%SZ)  order=$ORDER n=$N warmup=$W"
    echo "kernel: $(uname -srm)"
    echo "governor: $(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor 2>/dev/null || echo 'not exposed (no cpufreq)')"
    echo "loopback mtu: $(cat /sys/class/net/lo/mtu)"
    echo "openssl: $(LD_LIBRARY_PATH=$P/ossl/lib $P/ossl/bin/openssl version)"
    echo "netopeer2-server: $($P/stack/sbin/netopeer2-server -V)"
    echo "repo commit: $(git -C "$ROOT" rev-parse HEAD)"
    echo "--- lscpu"; lscpu
} >"$OUT/env_$ORDER.txt"

client_maps() {  # client_maps <pid> <file>: libssl mapped by the probe
    for _ in $(seq 1 50); do
        grep -q libssl "/proc/$1/maps" 2>/dev/null && break; sleep 0.02
    done
    { echo "pid=$1"; grep -E 'libssl|hs_trace' "/proc/$1/maps" | awk '{print $6}' | sort -u
      echo "LD_PRELOAD in environ: $(tr '\0' '\n' <"/proc/$1/environ" | grep -c '^LD_PRELOAD=' || true)"; } >"$2" 2>&1 || true
}

for b in $BLOCKS; do
    V=${b%%:*}; RUN=${b##*:}; D=$OUT/${V}_${RUN}_$ORDER
    mkdir -p "$D"
    echo "==== $V $RUN ($ORDER)  load: $(cut -d' ' -f1-3 /proc/loadavg)"
    cut -d' ' -f1-3 /proc/loadavg >"$D/loadavg.txt"
    (
        source "$ROOT/oran/scripts/e_env.sh" "$V"
        "$ROOT/oran/scripts/e_setup.sh" "$V" config >"$D/config.txt"
        GENV=(ORAN_TLS_MLDSA_SK="$SRV_SK" ORAN_TLS_MLDSA_PK="$SRV_PK" ORAN_SERVER_TRUST="$TRUST")
        [[ -n $CTX_MODE ]] && GENV+=(COMPOSITE_TLS_CTX_MODE="$CTX_MODE")
        env "${GENV[@]}" "$ROOT/oran/scripts/run_gates.sh" "$GATE_MODE" "$D/gate_before" >/dev/null \
            || { echo "gate BEFORE failed for $V" >&2; cat "$D/gate_before/gates.txt" >&2; exit 1; }
        "$ROOT/oran/scripts/e_setup.sh" "$V" start "$D" >/dev/null
        for probe in tls_probe nc_probe; do
            if [[ $probe == tls_probe ]]; then HOST=127.0.0.1; CSV=$OUT/e_tls.csv; else HOST=localhost; CSV=$OUT/e_hello.csv; fi
            env -u LD_PRELOAD "${CLI_ENV[@]}" NC_PROBE_YANG_DIR="$YANG" taskset -c "$CLI_CORE" \
                "$BIN/$probe" "$HOST" 6513 "$CLIENT_CRT" "$CLIENT_KEY" "$TRUST" "$N" "$W" \
                "$V" "$RUN" "$ORDER" "$CSV" 2>"$D/probe_$probe.log" &
            PID=$!
            client_maps "$PID" "$D/client_maps_$probe.txt"
            wait "$PID"
            if ! grep -q "^$P/ossl/lib/libssl.so.3$" "$D/client_maps_$probe.txt" \
                || grep -qE '^/lib/x86_64-linux-gnu/libssl|hs_trace|^LD_PRELOAD in environ: [1-9]' "$D/client_maps_$probe.txt"; then
                echo "client libssl check failed ($probe, $V)" >&2; cat "$D/client_maps_$probe.txt" >&2; exit 1
            fi
            tail -1 "$D/probe_$probe.log"
        done
        "$ROOT/oran/scripts/e_setup.sh" "$V" stop "$D"
        env "${GENV[@]}" "$ROOT/oran/scripts/run_gates.sh" "$GATE_MODE" "$D/gate_after" >/dev/null \
            || { echo "gate AFTER failed for $V" >&2; cat "$D/gate_after/gates.txt" >&2; exit 1; }
        if [[ -n $KEYSTORE ]]; then "$ROOT/oran/scripts/e_setup.sh" "$V" restore >"$D/restore.txt"; fi
        echo "  gates before/after: $(grep -c '^LULUS' "$D/gate_before/gates.txt")/5, $(grep -c '^LULUS' "$D/gate_after/gates.txt")/5"
    )
done
