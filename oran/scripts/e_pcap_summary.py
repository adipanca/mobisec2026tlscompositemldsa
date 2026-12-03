#!/usr/bin/env python3
"""e_pcap_summary.py -- TCP segments and bytes per connection (revisions5.md §6).

For each <variant>_mtu<mtu>_<tls|hello>.pcap in <dir> (written by e_pcap.sh),
groups packets by TCP connection (client port), and per connection counts:
  segs_c2s / segs_s2c        all TCP segments client->server / server->client
  data_c2s / data_s2c        segments carrying payload
  payload_c2s / payload_s2c  TCP payload bytes
  frame_bytes                Ethernet frame bytes, both directions
Prints the median over connections (and min-max) per capture file.
"""
import glob
import os
import statistics
import struct
import sys
from collections import defaultdict

PORT = 6513


def connections(path):
    conns = defaultdict(lambda: defaultdict(int))
    with open(path, "rb") as f:
        hdr = f.read(24)
        if len(hdr) < 24 or struct.unpack("<I", hdr[:4])[0] != 0xA1B2C3D4:
            raise SystemExit(f"{path}: not a little-endian pcap")
        while True:
            rh = f.read(16)
            if len(rh) < 16:
                break
            _, _, incl, orig = struct.unpack("<IIII", rh)
            fr = f.read(incl)
            ihl = (fr[14] & 0x0F) * 4
            tot = struct.unpack("!H", fr[16:18])[0]
            t = 14 + ihl
            sport, dport = struct.unpack("!HH", fr[t:t + 4])
            doff = (fr[t + 12] >> 4) * 4
            payload = tot - ihl - doff
            c2s = dport == PORT
            c = conns[sport if c2s else dport]
            d = "c2s" if c2s else "s2c"
            c["segs_" + d] += 1
            c["frame_bytes"] += orig
            if payload > 0:
                c["data_" + d] += 1
                c["payload_" + d] += payload
    return conns


def main(d):
    keys = ["segs_c2s", "segs_s2c", "data_c2s", "data_s2c", "payload_c2s", "payload_s2c", "frame_bytes"]
    print("| capture | conns | " + " | ".join(keys) + " |")
    print("|---|---:|" + "---:|" * len(keys))
    for path in sorted(glob.glob(os.path.join(d, "*_mtu*_*.pcap"))):
        conns = connections(path)
        cells = []
        for k in keys:
            v = [c[k] for c in conns.values()]
            med = statistics.median(v)
            cells.append(f"{med:g}" + ("" if min(v) == max(v) else f" ({min(v)}-{max(v)})"))
        print(f"| {os.path.basename(path)[:-5]} | {len(conns)} | " + " | ".join(cells) + " |")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "oran/results/e/pcap")
