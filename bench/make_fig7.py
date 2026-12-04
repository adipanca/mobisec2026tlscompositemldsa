#!/usr/bin/env python3
"""Dependency-free SVG for Task G: P(handshake >= 200 ms) vs loss for
classical, classical_padded, composite, with Wilson 95% bands.
Reads bench/results/packetloss7_summary.csv -> bench/results/fig_loss7_loopback.svg
(matplotlib is not installed in this environment)."""
import csv
from collections import defaultdict

S = defaultdict(dict)
for r in csv.DictReader(open("bench/results/packetloss7_summary.csv")):
    if r["condition"] != "loopback":
        continue
    S[r["variant"]][float(r["loss_pct"])] = (
        float(r["ge200_pct"]), float(r["ge200_lo"]), float(r["ge200_hi"]))

losses = [1, 2, 5, 10]
series = [("classical", "#1f77b4"), ("classical_padded", "#ff7f0e"),
          ("composite", "#2ca02c")]
W, H, ml, mt, pw, ph = 720, 420, 60, 40, 600, 320
ymax = 22.0
def X(i): return ml + pw * i / (len(losses) - 1)
def Y(v): return mt + ph * (1 - v / ymax)

out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" '
       f'font-family="sans-serif" font-size="12">']
out.append(f'<rect width="{W}" height="{H}" fill="white"/>')
out.append(f'<text x="{ml}" y="24" font-size="15">P(handshake ≥ 200 ms) vs '
           f'packet loss — loopback, n=5000</text>')
# axes
for g in range(0, int(ymax) + 1, 5):
    y = Y(g)
    out.append(f'<line x1="{ml}" y1="{y:.1f}" x2="{ml+pw}" y2="{y:.1f}" '
               f'stroke="#eee"/><text x="{ml-28}" y="{y+4:.1f}">{g}%</text>')
for i, L in enumerate(losses):
    out.append(f'<text x="{X(i)-8:.1f}" y="{mt+ph+20}">{L}%</text>')
out.append(f'<text x="{ml+pw/2-30}" y="{H-6}">packet loss</text>')
# bands + lines
for name, col in series:
    pts = S.get(name, {})
    band_hi = " ".join(f"{X(i):.1f},{Y(pts[L][2]):.1f}" for i, L in enumerate(losses))
    band_lo = " ".join(f"{X(i):.1f},{Y(pts[L][1]):.1f}" for i, L in reversed(list(enumerate(losses))))
    out.append(f'<polygon points="{band_hi} {band_lo}" fill="{col}" opacity="0.12"/>')
    line = " ".join(f"{X(i):.1f},{Y(pts[L][0]):.1f}" for i, L in enumerate(losses))
    out.append(f'<polyline points="{line}" fill="none" stroke="{col}" stroke-width="2"/>')
    for i, L in enumerate(losses):
        out.append(f'<circle cx="{X(i):.1f}" cy="{Y(pts[L][0]):.1f}" r="3" fill="{col}"/>')
# legend
ly = mt + 6
for name, col in series:
    out.append(f'<rect x="{ml+pw-150}" y="{ly-10}" width="12" height="12" fill="{col}"/>'
               f'<text x="{ml+pw-134}" y="{ly}">{name}</text>')
    ly += 18
out.append("</svg>")
open("bench/results/fig_loss7_loopback.svg", "w").write("\n".join(out))
print("wrote bench/results/fig_loss7_loopback.svg")
