#!/usr/bin/env bash
# revisions7.md Task G §3.1 gate: packet counts for the classical_padded control
# (and classical + composite=fixed_prefix re-captured in the same run for an
# apples-to-apples comparison). Same capture path as gate_pktcount6.sh
# (oran/scripts/pcap_capture.py, AF_PACKET in the netns, lo MTU 1500, TSO/GSO
# off). classical_padded uses padded-server.crt (same ECDSA key, +3309 B private
# extension) as BOTH the server cert and the client CAfile.
#
# Output: bench/results/pktcount7/<variant>.pcap and, appended, rows in
# bench/results/pktcount.csv (variant,dir,packets,payload_bytes,frame_bytes,data_segments).
set -euo pipefail
if [[ -z "${IN_NETNS:-}" ]]; then exec unshare -rn env IN_NETNS=1 "$0" "$@"; fi
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
source "$ROOT/openssl-poc/tls_runner/env.sh"
build_runner >/dev/null 2>&1
OUT="$ROOT/bench/results/pktcount7"; mkdir -p "$OUT"
PADDED="$ROOT/openssl-poc/certs/padded-server.crt"
ip link set lo up
ethtool -K lo tso off gso off >/dev/null 2>&1 || true
ip link set lo mtu 1500
tc qdisc replace dev lo root netem loss 0% 2>/dev/null || true

COMPOSITE=mldsa65_ecdsa_p256_sha512
CLASSICAL=ecdsa_secp256r1_sha256
# variant:ctxmode:sigalgs:cert   (cert=default uses $SERVER_CERT)
CONFIGS=("classical:empty:$CLASSICAL:default"
         "composite:empty:$COMPOSITE:default"
         "classical_padded:empty:$CLASSICAL:$PADDED")
port=20520
declare -A PMAP
for cfg in "${CONFIGS[@]}"; do
    IFS=: read -r variant mode sigalgs cert <<<"$cfg"
    port=$((port+1)); PMAP[$port]=1
    crt="$SERVER_CERT"; [[ "$cert" != default ]] && crt="$cert"
    python3 "$ROOT/oran/scripts/pcap_capture.py" lo "$port" "$OUT/$variant.pcap" >"$OUT/$variant.caplog" 2>&1 &
    cap=$!
    for _ in $(seq 1 50); do grep -q capturing "$OUT/$variant.caplog" && break; sleep 0.1; done
    SERVER_CERT="$crt" TLS_SIGALGS="$sigalgs" start_server "$port" 1 "$mode"
    COMPOSITE_TLS_CTX_MODE="$mode" TLS_SIGALGS="$sigalgs" TLS_CLIENT_TOTAL=1 \
        "$CLIENT" 127.0.0.1 "$port" "$crt" >"$OUT/$variant.cli" 2>&1 || true
    wait "$SERVER_PID" 2>/dev/null || true
    sleep 0.3; kill "$cap" 2>/dev/null || true; wait "$cap" 2>/dev/null || true
done
ip link set lo mtu 65536

python3 - "$OUT" "$ROOT/bench/results/pktcount.csv" <<'PY'
import glob, os, struct, sys
d, outcsv = sys.argv[1], sys.argv[2]
C2S_PORTS = set(range(20521, 20524))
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
            side = c2s if dport in C2S_PORTS else s2c
            side["packets"] += 1
            side["frame"] += orig
            if payload > 0:
                side["payload"] += payload
                side["data"] += 1
    for name, s in (("c2s", c2s), ("s2c", s2c)):
        rows.append((variant, name, s["packets"], s["payload"], s["frame"], s["data"]))
# Append classical_padded rows to the committed pktcount.csv; print full summary.
existing = open(outcsv).read() if os.path.exists(outcsv) else ""
with open(outcsv, "a") as f:
    for r in rows:
        if r[0] == "classical_padded":
            f.write(",".join(map(str, r)) + "\n")
from collections import defaultdict
byv = defaultdict(dict); tot = defaultdict(int)
for r in rows:
    byv[r[0]][r[1]] = r; tot[r[0]] += r[2]
print("variant          c2s(pkts/dataSeg/payloadB)   s2c(pkts/dataSeg/payloadB)   total")
for v in ("classical", "composite", "classical_padded"):
    if v not in byv: continue
    a, b = byv[v]["c2s"], byv[v]["s2c"]
    print(f"{v:16} {a[2]:3}/{a[5]:2}/{a[3]:6}            {b[2]:3}/{b[5]:2}/{b[3]:6}           {tot[v]}")
PY
echo "appended classical_padded to bench/results/pktcount.csv"