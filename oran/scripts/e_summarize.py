#!/usr/bin/env python3
"""e_summarize.py -- Task E summary tables (revisions5.md §5, §6).

Reads <dir>/e_tls.csv and <dir>/e_hello.csv written by e_run.sh and prints
Markdown tables. Warm-up rows (warmup=1) and failed rows stay in the CSVs;
they are excluded only from the latency statistics, and counted.

Per-trial scheme guard (§3): a trial is FLAGGED if its CertificateVerify
hash (peer_md / own_md) is not the expected one (SHA256 = 0x0403 for
classical, SHA512 = 0x0908 for the composite variants) or if its TLS byte
counters fall on the wrong side of the classical/composite gap (the composite
handshake carries ~3.3 KB more in each direction). Flagged trials are
excluded from the statistics and reported.

Statistics per (variant, run, order) and metric: n, median, p5, p95,
relative spread (p95-p5)/median, percentile-bootstrap 95% CI of the median
(10,000 resamples, fixed seed). Differences of medians (composite minus
classical; vulnerable run2 minus run1 as the noise floor) use a paired-free
two-sample bootstrap of the difference of medians, also 10,000 resamples.
"""
import csv
import math
import random
import statistics
import sys
from collections import defaultdict

B = 10000
random.seed(20261001)
COMPOSITE = {"vulnerable", "fixed-ctx", "fixed-keysep"}
# byte thresholds between the classical and composite clusters (see RESULTS5.md)
GAP = {"e_tls": {"rd": 2500, "wr": 2500}, "e_hello": {"rd": 6500, "wr": 2500}}
METRICS = {"e_tls": [("t_tls_ns", "TLS handshake (SSL_connect)"), ("t_tcp_ns", "TCP connect")],
           "e_hello": [("t_hello_ns", "nc_connect_tls (TCP+TLS+<hello>)")]}


def pct(v, q):
    v = sorted(v)
    return v[max(0, math.ceil(q * len(v)) - 1)]


def boot_median(v):
    n = len(v)
    meds = sorted(statistics.median(random.choices(v, k=n)) for _ in range(B))
    return meds[int(0.025 * B)], meds[int(0.975 * B) - 1]


def boot_diff(a, b):
    na, nb = len(a), len(b)
    d = sorted(statistics.median(random.choices(a, k=na)) - statistics.median(random.choices(b, k=nb))
               for _ in range(B))
    return d[int(0.025 * B)], d[int(0.975 * B) - 1]


def flagged(r, kind):
    want = "SHA256" if r["variant"] == "classical" else "SHA512"
    rd, wr = int(r["bytes_rd"] or 0), int(r["bytes_wr"] or 0)
    big = rd > GAP[kind]["rd"] and wr > GAP[kind]["wr"]
    small = rd < GAP[kind]["rd"] and wr < GAP[kind]["wr"]
    bytes_ok = big if r["variant"] in COMPOSITE else small
    return not (r["peer_md"] == want and r["own_md"] == want and bytes_ok)


def ms(x):
    return f"{x / 1e6:.3f}"


def main(d):
    for kind in ("e_tls", "e_hello"):
        rows = list(csv.DictReader(open(f"{d}/{kind}.csv")))
        groups = defaultdict(list)
        counts = defaultdict(lambda: [0, 0, 0, 0])  # timed, ok=0, flagged, warmup
        for r in rows:
            key = (r["variant"], r["run_id"], r["order"])
            c = counts[key]
            if r["warmup"] == "1":
                c[3] += 1
                continue
            c[0] += 1
            if r["ok"] != "1":
                c[1] += 1
                continue
            if flagged(r, kind):
                c[2] += 1
                continue
            groups[key].append(r)
        print(f"\n## {kind}.csv\n")
        print("| variant | run | order | timed n | ok=0 | flagged | warm-up rows | bytes rd / wr (median) |")
        print("|---|---|---|---:|---:|---:|---:|---|")
        for key in sorted(counts):
            g = groups[key]
            br = statistics.median(int(r["bytes_rd"]) for r in g) if g else float("nan")
            bw = statistics.median(int(r["bytes_wr"]) for r in g) if g else float("nan")
            c = counts[key]
            print(f"| {key[0]} | {key[1]} | {key[2]} | {c[0]} | {c[1]} | {c[2]} | {c[3]} | {br:.0f} / {bw:.0f} |")
        for col, label in METRICS[kind]:
            vals = {k: [int(r[col]) for r in g] for k, g in groups.items()}
            print(f"\n### {label} (`{col}`), ms\n")
            print("| variant | run | order | n | median [95% CI] | p5 | p95 | spread (p95-p5)/median |")
            print("|---|---|---|---:|---|---:|---:|---:|")
            for key in sorted(vals):
                v = vals[key]
                lo, hi = boot_median(v)
                med = statistics.median(v)
                print(f"| {key[0]} | {key[1]} | {key[2]} | {len(v)} | {ms(med)} [{ms(lo)}, {ms(hi)}] | "
                      f"{ms(pct(v, .05))} | {ms(pct(v, .95))} | {(pct(v, .95) - pct(v, .05)) / med:.2f} |")
            print(f"\nDifferences of medians, ms [95% bootstrap CI]:\n")
            for order in ("fwd", "rev"):
                c = vals.get(("classical", "run1", order))
                for var in ("vulnerable", "fixed-ctx", "fixed-keysep"):
                    v = vals.get((var, "run1", order))
                    if c and v:
                        lo, hi = boot_diff(v, c)
                        dm = statistics.median(v) - statistics.median(c)
                        print(f"- {order}: {var} - classical = {ms(dm)} [{ms(lo)}, {ms(hi)}]")
                a, b = vals.get(("vulnerable", "run2", order)), vals.get(("vulnerable", "run1", order))
                if a and b:
                    lo, hi = boot_diff(a, b)
                    dm = statistics.median(a) - statistics.median(b)
                    print(f"- {order}: noise floor, vulnerable run2 - run1 = {ms(dm)} [{ms(lo)}, {ms(hi)}]")
            for var in ("classical", "vulnerable", "fixed-ctx", "fixed-keysep"):
                a, b = vals.get((var, "run1", "rev")), vals.get((var, "run1", "fwd"))
                if a and b:
                    lo, hi = boot_diff(a, b)
                    dm = statistics.median(a) - statistics.median(b)
                    print(f"- drift, {var} rev - fwd = {ms(dm)} [{ms(lo)}, {ms(hi)}]")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "oran/results/e")
