#!/usr/bin/env python3
"""Task G (revisions7.md) analysis: classical vs classical_padded vs composite.

Stdlib only (run with `python3 -I`). Endpoints: P(handshake_ms >= 200 ms),
P(>= 1 s), and median handshake (10000-resample percentile bootstrap).
Wilson 95% per share, Newcombe 95% for a difference, two-proportion z-test
Holm-corrected across loss rates per comparison. Failed trials (timeout) count
toward n as handshake_ms = +inf.

The three pairwise comparisons test H1 (prediction7.md):
  classical vs composite        -- reproduce the RESULTS6 tail gap
  classical vs classical_padded -- does composite-sized ECDSA flight close it?
  classical_padded vs composite -- are the two 4-segment flights equal?
"""
import csv, math, random, statistics as st, sys
from collections import defaultdict, OrderedDict

CSV = sys.argv[1] if len(sys.argv) > 1 else "bench/results/packetloss7.csv"
SEED, B, Z = 20261204, 10000, 1.959964

# scheme:variant -> label
LABEL = {("classical", "ecdsa"): "classical",
         ("classical", "padded"): "classical_padded",
         ("composite", "fixed_prefix"): "composite",
         ("composite", "fixed_ctx"): "composite_fixedctx"}


def load():
    rows = [r for r in csv.DictReader(open(CSV))]
    hs = defaultdict(list)  # (cond, loss, label) -> [ms...]
    for r in rows:
        lab = LABEL.get((r["scheme"], r["variant"]))
        if lab is None:
            continue
        v = float("inf") if r["status"] != "ok" else float(r["handshake_ms"])
        hs[(r["condition"], r["loss_pct"], lab)].append(v)
    return rows, hs


def wilson(k, n):
    if n == 0:
        return 0.0, 0.0, 0.0
    p = k / n; d = 1 + Z * Z / n
    c = (p + Z * Z / (2 * n)) / d
    h = Z * math.sqrt(p * (1 - p) / n + Z * Z / (4 * n * n)) / d
    return p, max(0.0, c - h), min(1.0, c + h)


def newcombe(x1, n1, x2, n2):
    _, l1, u1 = wilson(x1, n1); _, l2, u2 = wilson(x2, n2)
    p1, p2 = x1 / n1, x2 / n2; d = p2 - p1
    return d, d - math.sqrt((p2 - l2) ** 2 + (u1 - p1) ** 2), \
           d + math.sqrt((u2 - p2) ** 2 + (p1 - l1) ** 2)


def ztest(x1, n1, x2, n2):
    p1, p2 = x1 / n1, x2 / n2; ph = (x1 + x2) / (n1 + n2)
    se = math.sqrt(ph * (1 - ph) * (1 / n1 + 1 / n2))
    if se == 0:
        return 1.0
    z = (p2 - p1) / se
    return 2 * (1 - 0.5 * (1 + math.erf(abs(z) / math.sqrt(2))))


def holm(ps):
    idx = sorted(range(len(ps)), key=lambda i: ps[i]); adj = [0.0] * len(ps); run = 0.0
    for r, i in enumerate(idx):
        run = max(run, min(1.0, (len(ps) - r) * ps[i])); adj[i] = run
    return adj


def bmed(v):
    rnd = random.Random(SEED); vv = [x for x in v if math.isfinite(x)]
    if not vv:
        return float("nan"), float("nan"), float("nan")
    m = sorted(st.median(rnd.choices(vv, k=len(vv))) for _ in range(B))
    return st.median(vv), m[int(.025 * B)], m[int(.975 * B) - 1]


def ge(v, t):
    return sum(1 for x in v if x >= t)


def main():
    rows, hs = load()
    conditions = list(OrderedDict((r["condition"], 1) for r in rows))
    losses = sorted(OrderedDict((r["loss_pct"], 1) for r in rows),
                    key=lambda x: float(x))
    tmo = defaultdict(lambda: [0, 0])
    for r in rows:
        lab = LABEL.get((r["scheme"], r["variant"]))
        if lab:
            tmo[(r["condition"], r["loss_pct"], lab)][0] += 1
            if r["status"] != "ok":
                tmo[(r["condition"], r["loss_pct"], lab)][1] += 1
    print(f"# Task G analysis  (seed={SEED}, {B} bootstrap, n per cell below)\n")
    any_t = [f"{c} {L}% {v}: {k}/{n}" for (c, L, v), (n, k) in sorted(tmo.items()) if k]
    print("Timeouts (60 s):", "; ".join(any_t) if any_t else "none", "\n")

    summ = [("condition,loss_pct,variant,n,median_ms,med_lo,med_hi,"
             "ge200_pct,ge200_lo,ge200_hi,ge1s_pct")]
    for cond in conditions:
        print(f"## condition: {cond}\n")
        # per-variant table
        print("| loss | variant | n | median [95% CI] | ≥200 ms [Wilson] | ≥1 s |")
        print("|---:|---|---:|---|---:|---:|")
        for L in losses:
            for lab in ("classical", "classical_padded", "composite", "composite_fixedctx"):
                v = hs.get((cond, L, lab))
                if not v:
                    continue
                n = len(v); md = bmed(v)
                p2, l2, u2 = wilson(ge(v, 200), n); p1k = ge(v, 1000) / n
                print(f"| {L}% | {lab} | {n} | {md[0]:.3f} [{md[1]:.3f},{md[2]:.3f}] "
                      f"| {100*p2:.1f}% [{100*l2:.1f},{100*u2:.1f}] | {100*p1k:.1f}% |")
                summ.append(f"{cond},{L},{lab},{n},{md[0]:.3f},{md[1]:.3f},{md[2]:.3f},"
                            f"{100*p2:.2f},{100*l2:.2f},{100*u2:.2f},{100*p1k:.2f}")
        print()
        # pairwise ≥200 ms comparisons, Holm across loss within each pair
        pairs = [("classical", "composite"), ("classical", "classical_padded"),
                 ("classical_padded", "composite")]
        for a, b in pairs:
            print(f"### {a} vs {b} — P(≥200 ms), diff = {b}−{a} [Newcombe], Holm over loss")
            cells, praw = [], []
            for L in losses:
                va, vb = hs.get((cond, L, a)), hs.get((cond, L, b))
                if not va or not vb:
                    continue
                ka, kb = ge(va, 200), ge(vb, 200)
                d, dl, dh = newcombe(ka, len(va), kb, len(vb))
                praw.append(ztest(ka, len(va), kb, len(vb)))
                cells.append((L, 100 * ka / len(va), 100 * kb / len(vb), 100 * d, 100 * dl, 100 * dh))
            adj = holm(praw)
            print("| loss | " + f"{a} | {b} | diff pp | 95% CI | z p (Holm) |")
            print("|---:|---:|---:|---:|---:|---:|")
            for (L, pa, pb, d, dl, dh), pr, pa_ in zip(cells, praw, adj):
                print(f"| {L}% | {pa:.1f}% | {pb:.1f}% | {d:+.1f} | [{dl:+.1f},{dh:+.1f}] | {pr:.3f} ({pa_:.3f}) |")
            print()
    with open("bench/results/packetloss7_summary.csv", "w") as f:
        f.write("\n".join(summ) + "\n")
    print("Wrote bench/results/packetloss7_summary.csv")


if __name__ == "__main__":
    main()
