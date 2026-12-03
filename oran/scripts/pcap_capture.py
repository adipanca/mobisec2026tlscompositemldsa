#!/usr/bin/env python3
"""pcap_capture.py -- minimal loopback capture (revisions5.md §6).
EMULATED (capture tool): project code, used because tcpdump cannot run in an
unprivileged user namespace here (it aborts when it cannot switch to its
'tcpdump' user, and segfaults with -Z root).

Reads frames from an AF_PACKET raw socket bound to <ifname>, keeps IPv4/TCP
frames with source or destination port <port>, skips PACKET_OUTGOING copies
(on loopback every frame is seen once outgoing and once incoming; libpcap
also drops the outgoing copy on lo), and writes a standard pcap file
(link type 1, Ethernet) until SIGTERM/SIGINT.

Usage: pcap_capture.py <ifname> <port> <out.pcap>
"""
import signal
import socket
import struct
import sys
import time

ETH_P_ALL = 0x0003
PACKET_OUTGOING = 4


def main(ifname, port, path):
    port = int(port)
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    s.bind((ifname, 0))
    s.settimeout(0.2)
    stop = []
    signal.signal(signal.SIGTERM, lambda *_: stop.append(1))
    signal.signal(signal.SIGINT, lambda *_: stop.append(1))
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1))
        f.flush()
        print("capturing", flush=True)
        while not stop:
            try:
                frame, addr = s.recvfrom(262144)
            except socket.timeout:
                continue
            except InterruptedError:
                continue
            if addr[2] == PACKET_OUTGOING or len(frame) < 34:
                continue
            if struct.unpack("!H", frame[12:14])[0] != 0x0800 or frame[23] != 6:
                continue
            ihl = (frame[14] & 0x0F) * 4
            sport, dport = struct.unpack("!HH", frame[14 + ihl:18 + ihl])
            if port not in (sport, dport):
                continue
            t = time.time()
            f.write(struct.pack("<IIII", int(t), int((t % 1) * 1e6), len(frame), len(frame)))
            f.write(frame)
        f.flush()


if __name__ == "__main__":
    main(*sys.argv[1:4])
