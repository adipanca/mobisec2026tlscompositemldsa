#!/usr/bin/env python3
"""e_crypto_summary.py -- summary for the crypto-isolation handshake runs
(oran/scripts/e_crypto.sh). Prints Markdown: per-variant median/p5/p95 with
10,000-resample percentile-bootstrap 95% CI, and the difference of medians of
each composite variant vs classical. Warm-up rows (order=warmup) and failed
rows are excluded from statistics.

Usage: e_crypto_summary.py <dir with e_crypto.csv>
"""
import csv, math, random, statistics as st, sys
from collections import defaultdict

B = 10000
random.seed(42)
V = ["classical", "vulnerable", "fixed-ctx", "fixed-keysep"]


def pct(v, q):
    v = sorted(v)
    return v[max(0, math.ceil(q * len(v)) - 1)]


def boot_med(v):
    m = sorted(st.median(random.choices(v, k=len(v))) for _ in range(B))
    return m[int(.025 * B)], m[int(.975 * B) - 1]


def boot_diff(a, b):
    m = sorted(st.median(random.choices(a, k=len(a))) - st.median(random.choices(b, k=len(b)))
               for _ in range(B))
    return m[int(.025 * B)], m[int(.975 * B) - 1]


def main(d):
    rows = [r for r in csv.DictReader(open(f"{d}/e_crypto.csv"))
            if r["ok"] == "1" and r["order"] != "warmup"]
    g = defaultdict(list)
    for r in rows:
        g[r["variant"]].append(int(r["t_tls_ns"]) / 1e6)
    print("TLS handshake (`SSL_connect`) against an immediate-response "
          "mutual-TLS `openssl s_server`, 4 variants interleaved. ms.\n")
    print("| variant | n | p5 | median [95% CI] | p95 |")
    print("|---|---:|---:|---|---:|")
    for v in V:
        x = g[v]
        lo, hi = boot_med(x)
        print(f"| {v} | {len(x)} | {pct(x, .05):.3f} | {st.median(x):.3f} "
              f"[{lo:.3f}, {hi:.3f}] | {pct(x, .95):.3f} |")
    print("\nDifference of medians vs classical, ms [95% bootstrap CI]:\n")
    c = g["classical"]
    for v in V[1:]:
        lo, hi = boot_diff(g[v], c)
        print(f"- {v} - classical = {st.median(g[v]) - st.median(c):+.3f} [{lo:+.3f}, {hi:+.3f}]")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "oran/results/e_crypto")
