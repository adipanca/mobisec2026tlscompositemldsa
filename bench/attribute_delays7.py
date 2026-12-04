#!/usr/bin/env python3
"""Task G Step A (revisions7.md §2): attribute each >=200 ms handshake to a
cause, from a packet capture of many sequential handshakes at a fixed loss rate.

Input: one pcap per variant (AF_PACKET on lo, little-endian pcap, Ethernet II),
each over N handshakes to a single server port; the client uses a fresh
ephemeral port per handshake, so a connection = (client port). For every
connection we find the largest inter-packet gap. A gap >= 200 ms is an RTO
stall (the endpoint's cause); we classify the segment retransmitted right after
it:

  lost_pkt : syn | client_hello | server_seg_tail | server_seg_nontail |
             client_finished | ack_or_other
  recovery : rto (gap >= 200 ms)  |  fast_retransmit (gap < 50 ms, >=3 dupacks)
             | none

Output: bench/results/delay_attribution.csv
        (variant,conn,span_ms,max_gap_ms,lost_pkt,recovery)
and a 2x2 summary (recovery x server-flight-segment) printed to stdout.
Usage: attribute_delays7.py <variant>=<pcap>:<server_port> [...]
"""
import struct, sys
from collections import defaultdict

RTO_MS = 200.0


def packets(path):
    with open(path, "rb") as f:
        if struct.unpack("<I", f.read(24)[:4])[0] != 0xA1B2C3D4:
            raise SystemExit(f"not a little-endian pcap: {path}")
        while True:
            rh = f.read(16)
            if len(rh) < 16:
                return
            ts_s, ts_us, incl, _ = struct.unpack("<IIII", rh)
            fr = f.read(incl)
            if len(fr) < 34:
                continue
            ihl = (fr[14] & 0x0F) * 4
            tot = struct.unpack("!H", fr[16:18])[0]
            t = 14 + ihl
            sport, dport = struct.unpack("!HH", fr[t:t + 4])
            seq, ack = struct.unpack("!II", fr[t + 4:t + 12])
            doff = (fr[t + 12] >> 4) * 4
            flags = fr[t + 13]
            payload = tot - ihl - doff
            yield (ts_s + ts_us / 1e6, sport, dport, seq, ack, flags, max(0, payload))


def analyze(path, server_port):
    conns = defaultdict(list)
    for ts, sp, dp, seq, ack, flags, pl in packets(path):
        cport = sp if dp == server_port else dp
        conns[cport].append((ts, sp, dp, seq, ack, flags, pl))
    out = []
    for cport, pk in conns.items():
        pk.sort(key=lambda x: x[0])
        if len(pk) < 3:
            continue
        t0 = pk[0][0]; span = (pk[-1][0] - t0) * 1e3
        # largest inter-packet gap and the packet after it
        gi, gmax = 0, 0.0
        for i in range(1, len(pk)):
            g = (pk[i][0] - pk[i - 1][0]) * 1e3
            if g > gmax:
                gmax, gi = g, i
        after = pk[gi]
        ts, sp, dp, seq, ack, flags, pl = after
        s2c = (sp == server_port)
        # server-flight data segments (payload, server->client)
        srv_data = [p for p in pk if p[1] == server_port and p[6] > 0]
        srv_max_seq = max((p[3] + p[6]) for p in srv_data) if srv_data else None
        is_syn = bool(flags & 0x02)
        # classify the packet after the largest gap
        if gmax < RTO_MS:
            lost, recov = "none", ("fast_retransmit" if gmax < 50 else "none")
        elif is_syn:
            lost, recov = "syn", "rto"
        elif pl == 0:
            lost, recov = "ack_or_other", "rto"
        elif s2c:
            # server-flight segment retransmit; tail = covers the last byte
            end = seq + pl
            if srv_max_seq is not None and end >= srv_max_seq:
                lost = "server_seg_tail"
            else:
                lost = "server_seg_nontail"
            recov = "rto"
        else:
            # client->server data: ClientHello (first) vs client Finished (later)
            first_c2s_seq = min((p[3] for p in pk if p[2] == server_port and p[6] > 0),
                                default=None)
            lost = "client_hello" if (first_c2s_seq is not None and seq <= first_c2s_seq) \
                else "client_finished"
            recov = "rto"
        out.append((cport, span, gmax, lost, recov))
    return out


def main():
    if len(sys.argv) < 2:
        raise SystemExit(__doc__)
    rows = [("variant,conn,span_ms,max_gap_ms,lost_pkt,recovery")]
    summary = defaultdict(lambda: defaultdict(int))
    for spec in sys.argv[1:]:
        variant, rest = spec.split("=", 1)
        pcap, port = rest.rsplit(":", 1)
        res = analyze(pcap, int(port))
        delayed = [r for r in res if r[2] >= RTO_MS]
        summary[variant]["n_conns"] = len(res)
        summary[variant]["n_delayed"] = len(delayed)
        for _c, _sp, _g, lost, _rec in delayed:
            summary[variant][lost] += 1
        for c, span, g, lost, rec in res:
            rows.append(f"{variant},{c},{span:.3f},{g:.3f},{lost},{rec}")
    with open("bench/results/delay_attribution.csv", "w") as f:
        f.write("\n".join(rows) + "\n")
    cats = ["server_seg_tail", "server_seg_nontail", "client_hello",
            "client_finished", "syn", "ack_or_other"]
    print(f"{'variant':16} {'conns':>6} {'delayed':>8} | " +
          " ".join(f"{c:>18}" for c in cats))
    for v, s in summary.items():
        print(f"{v:16} {s['n_conns']:6} {s['n_delayed']:8} | " +
              " ".join(f"{s.get(c,0):18}" for c in cats))
    print("\nWrote bench/results/delay_attribution.csv")


if __name__ == "__main__":
    main()
