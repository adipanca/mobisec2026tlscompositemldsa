#!/usr/bin/env bash
# Task F §2 gate: count packets/bytes per variant at loss 0%, with the SAME
# tls_server/tls_client handshake as the timed packet-loss run. Capture tool is
# oran/scripts/pcap_capture.py (AF_PACKET in the netns; tcpdump cannot run in an
# unprivileged user namespace here). Runs inside `unshare -rn`, lo MTU 1500,
# TSO/GSO off so captured segments follow the MSS.
#
# Output: bench/results/pktcount/<variant>.pcap and bench/results/pktcount.csv
#   (variant,dir,packets,payload_bytes,frame_bytes,data_segments)
set -euo pipefail
if [[ -z "${IN_NETNS:-}" ]]; then exec unshare -rn env IN_NETNS=1 "$0" "$@"; fi
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
source "$ROOT/openssl-poc/tls_runner/env.sh"
build_runner >/dev/null 2>&1
OUT="$ROOT/bench/results/pktcount"; mkdir -p "$OUT"
ip link set lo up
ethtool -K lo tso off gso off >/dev/null 2>&1 || true
ip link set lo mtu 1500
tc qdisc replace dev lo root netem loss 0% 2>/dev/null || true

COMPOSITE=mldsa65_ecdsa_p256_sha512
CLASSICAL=ecdsa_secp256r1_sha256
# variant:ctxmode:sigalgs
CONFIGS=("classical:empty:$CLASSICAL" "vulnerable:empty:$COMPOSITE"
         "fixed_prefix:empty:$COMPOSITE" "fixed_ctx:session:$COMPOSITE")
port=20500
for cfg in "${CONFIGS[@]}"; do
    IFS=: read -r variant mode sigalgs <<<"$cfg"
    port=$((port+1))
    python3 "$ROOT/oran/scripts/pcap_capture.py" lo "$port" "$OUT/$variant.pcap" >"$OUT/$variant.caplog" 2>&1 &
    cap=$!
    for _ in $(seq 1 50); do grep -q capturing "$OUT/$variant.caplog" && break; sleep 0.1; done
    TLS_SIGALGS="$sigalgs" start_server "$port" 1 "$mode"
    COMPOSITE_TLS_CTX_MODE="$mode" TLS_SIGALGS="$sigalgs" TLS_CLIENT_TOTAL=1 \
        "$CLIENT" 127.0.0.1 "$port" "$SERVER_CERT" >"$OUT/$variant.cli" 2>&1 || true
    wait "$SERVER_PID" 2>/dev/null || true
    sleep 0.3; kill "$cap" 2>/dev/null || true; wait "$cap" 2>/dev/null || true
done
ip link set lo mtu 65536

python3 - "$OUT" "$ROOT/bench/results/pktcount.csv" <<'PY'
import glob, os, struct, sys
d, outcsv = sys.argv[1], sys.argv[2]
PORT0 = 20501
rows = []
for path in sorted(glob.glob(os.path.join(d, "*.pcap"))):
    variant = os.path.basename(path)[:-5]
    c2s = {"packets": 0, "payload": 0, "frame": 0, "data": 0}
    s2c = {"packets": 0, "payload": 0, "frame": 0, "data": 0}
    with open(path, "rb") as f:
        if struct.unpack("<I", f.read(24)[:4])[0] != 0xA1B2C3D4:
            continue
        while True:
            rh = f.read(16)
            if len(rh) < 16:
                break
            _, _, incl, orig = struct.unpack("<IIII", rh)
            fr = f.read(incl)
            ihl = (fr[14] & 0x0F) * 4
            tot = struct.unpack("!H", fr[16:18])[0]
            t = 14 + ihl
            sport, dport = struct.unpack("!HH", fr[t:t+4])
            doff = (fr[t+12] >> 4) * 4
            payload = tot - ihl - doff
            side = c2s if dport in range(20501, 20505) else s2c
            side["packets"] += 1
            side["frame"] += orig
            if payload > 0:
                side["payload"] += payload
                side["data"] += 1
    for name, s in (("c2s", c2s), ("s2c", s2c)):
        rows.append((variant, name, s["packets"], s["payload"], s["frame"], s["data"]))
with open(outcsv, "w") as f:
    f.write("variant,dir,packets,payload_bytes,frame_bytes,data_segments\n")
    for r in rows:
        f.write(",".join(map(str, r)) + "\n")
# print a readable summary (total packets per variant = c2s+s2c)
from collections import defaultdict
tot = defaultdict(int)
for r in rows:
    tot[r[0]] += r[2]
print("variant        c2s(pkts/dataSeg/payloadB)   s2c(pkts/dataSeg/payloadB)   total_pkts")
byv = defaultdict(dict)
for r in rows:
    byv[r[0]][r[1]] = r
for v in ("classical", "vulnerable", "fixed_prefix", "fixed_ctx"):
    a, b = byv[v]["c2s"], byv[v]["s2c"]
    print(f"{v:14} {a[2]:3}/{a[5]:2}/{a[3]:6}            {b[2]:3}/{b[5]:2}/{b[3]:6}           {tot[v]}")
PY
echo "wrote bench/results/pktcount.csv"