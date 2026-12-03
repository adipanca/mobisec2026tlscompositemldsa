#!/usr/bin/env bash
# e_pcap.sh -- TCP bytes and segments on the wire (revisions5.md §6, E2).
# Untimed. Runs the whole stack inside an unprivileged user+network namespace
# (unshare -rn), where capturing the namespace's own loopback needs no root.
# Capture tool: oran/scripts/pcap_capture.py (AF_PACKET), because tcpdump
# cannot run in the namespace (it aborts switching to its 'tcpdump' user and
# segfaults with -Z root).
#
# Usage: oran/scripts/e_pcap.sh <outdir> [n] [mtu...]
#   for each MTU (default: 65536 1500) and variant (classical, vulnerable):
#   untraced server, capture on lo (tcp port 6513), n tls_probe trials and n
#   nc_probe trials, each probe in its own capture file.
# Output: <outdir>/<variant>_mtu<mtu>_{tls,hello}.pcap, <outdir>/pcap_run.log
set -euo pipefail
OUT=${1:?outdir}; N=${2:-20}; shift 2 || true
MTUS=${*:-65536 1500}
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
P=${ORAN_PREFIX:-$HOME/oran-stack}
mkdir -p "$OUT"; OUT=$(CDPATH= cd -- "$OUT" && pwd)

if [[ -z ${IN_NETNS:-} ]]; then
    exec unshare -rn env IN_NETNS=1 "$0" "$OUT" "$N" $MTUS
fi

ip link set lo up
# Loopback uses TSO/GSO by default: captured "segments" would then be
# pre-segmentation super-packets (e.g. one 4010-byte packet at MTU 1500).
# Turn the offloads off so captured segments follow the MSS of each MTU.
ethtool -K lo tso off gso off >/dev/null 2>&1 || true
YANG=$P/stack/share/yang/modules/libyang:$P/stack/share/yang/modules/libnetconf2
exec >>"$OUT/pcap_run.log" 2>&1
echo "# e_pcap.sh $(date -u +%Y-%m-%dT%H:%M:%SZ) n=$N mtus=$MTUS (unprivileged netns)"
echo "# lo offloads: $(ethtool -k lo | grep -E '^(tcp|generic)-segmentation-offload' | tr '\n' ' ')"
for mtu in $MTUS; do
    ip link set lo mtu "$mtu"
    for V in classical vulnerable; do
        (
            source "$ROOT/oran/scripts/e_env.sh" "$V"
            D=$OUT/${V}_mtu$mtu; mkdir -p "$D"
            "$ROOT/oran/scripts/e_setup.sh" "$V" config >"$D/config.txt"
            "$ROOT/oran/scripts/e_setup.sh" "$V" start "$D" >/dev/null
            for probe in tls_probe nc_probe; do
                if [[ $probe == tls_probe ]]; then HOST=127.0.0.1; tag=tls; else HOST=localhost; tag=hello; fi
                python3 "$ROOT/oran/scripts/pcap_capture.py" lo 6513 "$OUT/${V}_mtu${mtu}_$tag.pcap" \
                    >"$D/capture_$tag.log" 2>&1 &
                TD=$!
                for _ in $(seq 1 50); do grep -q capturing "$D/capture_$tag.log" && break; sleep 0.1; done
                env -u LD_PRELOAD "${CLI_ENV[@]}" NC_PROBE_YANG_DIR="$YANG" \
                    "$P/e-bin/$probe" "$HOST" 6513 "$CLIENT_CRT" "$CLIENT_KEY" "$TRUST" "$N" 0 \
                    "$V" "pcap_mtu$mtu" capture "$D/$probe.csv" 2>>"$D/probe.log"
                sleep 0.5; kill "$TD"; wait "$TD" 2>/dev/null || true
            done
            "$ROOT/oran/scripts/e_setup.sh" "$V" stop "$D"
            echo "$V mtu=$mtu: $(tail -2 "$D/probe.log" | tr '\n' ' ')"
        )
    done
done
ip link set lo mtu 65536
