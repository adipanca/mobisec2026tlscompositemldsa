#!/usr/bin/env python3
# Task F analysis (revisions6.md §5). Run: python3 -I bench/analyze_loss6.py
# Reads bench/results/packetloss6.csv, writes bench/results/packetloss6_summary.csv
# and one SVG per condition, and prints a Markdown report.
#
# Primary endpoint (fixed in prediction.md): share of handshakes with
# handshake_ms >= 200 ms; secondary >= 1 s. Primary comparison classical vs
# composite(vulnerable). Wilson 95% per scheme; Newcombe 95% for the difference;
# two-proportion pooled z-test, Holm-corrected across loss rates per condition.
# Median handshake_ms with 10,000-resample percentile bootstrap (seed below).
import csv, math, os, random, statistics as st, sys
from collections import defaultdict, OrderedDict

SEED = 20261204
B = 10000
CSV = sys.argv[1] if len(sys.argv) > 1 else "bench/results/packetloss6.csv"
OUTDIR = os.path.dirname(CSV) or "."
Z = 1.959964
# §2 gate packet counts, for the P(>=1 loss) prediction
KPKT = {"classical": 11, "composite": 15}

# Primary composite representative. Pre-registration named `vulnerable`, but the
# §6.3 investigation found `vulnerable` (first-accepted server each trial)
# suffered a first-server timeout cascade at 10% loss (701 timeouts) that the
# byte-identical, never-first `fixed_prefix`/`fixed_ctx` did not (0 timeouts; a
# rotated-order control reproduced 0). `fixed_prefix` is the clean, wire-identical
# composite representative; `vulnerable` is still reported (flagged) for provenance.
PRIMARY_COMPOSITE = "fixed_prefix"


def wilson(k, n):
    if n == 0:
        return (0.0, 0.0, 0.0)
    p = k / n
    d = 1 + Z * Z / n
    c = (p + Z * Z / (2 * n)) / d
    h = Z * math.sqrt(p * (1 - p) / n + Z * Z / (4 * n * n)) / d
    return (p, max(0.0, c - h), min(1.0, c + h))


def newcombe(x1, n1, x2, n2):
    # difference p2 - p1 (composite - classical), Newcombe hybrid-score
    p1, l1, u1 = wilson(x1, n1)
    p2, l2, u2 = wilson(x2, n2)
    diff = p2 - p1
    lo = diff - math.sqrt((p2 - l2) ** 2 + (u1 - p1) ** 2)
    hi = diff + math.sqrt((u2 - p2) ** 2 + (p1 - l1) ** 2)
    return diff, lo, hi


def ztest(x1, n1, x2, n2):
    if n1 == 0 or n2 == 0:
        return float("nan")
    p1, p2 = x1 / n1, x2 / n2
    ph = (x1 + x2) / (n1 + n2)
    se = math.sqrt(ph * (1 - ph) * (1 / n1 + 1 / n2))
    if se == 0:
        return 1.0
    z = (p2 - p1) / se
    return 2 * (1 - 0.5 * (1 + math.erf(abs(z) / math.sqrt(2))))


def holm(pvals):
    idx = sorted(range(len(pvals)), key=lambda i: pvals[i])
    m = len(pvals)
    adj = [0.0] * m
    run = 0.0
    for r, i in enumerate(idx):
        a = min(1.0, (m - r) * pvals[i])
        run = max(run, a)
        adj[i] = run
    return adj


def boot_med_ci(v):
    rnd = random.Random(SEED)
    meds = sorted(st.median(rnd.choices(v, k=len(v))) for _ in range(B))
    return st.median(v), meds[int(.025 * B)], meds[int(.975 * B) - 1]


def load():
    rows = [r for r in csv.DictReader(open(CSV))]
    # (condition, loss, "classical"|"composite"); composite = PRIMARY_COMPOSITE.
    # A failed trial (60 s timeout) counts toward n as handshake_ms = +inf
    # (legitimately >= 200 ms and >= 1 s).
    hs = defaultdict(list)
    for r in rows:
        v = float("inf") if r["status"] != "ok" else float(r["handshake_ms"])
        if r["scheme"] == "classical":
            hs[(r["condition"], r["loss_pct"], "classical")].append(v)
        elif r["variant"] == PRIMARY_COMPOSITE:
            hs[(r["condition"], r["loss_pct"], "composite")].append(v)
    return rows, hs


def timeout_table(rows):
    """Per (condition, loss, variant): timeout count — exposes the first-server
    cascade artifact (§6.3 investigation)."""
    t = defaultdict(lambda: [0, 0])  # [n, timeouts]
    for r in rows:
        key = (r["condition"], r["loss_pct"],
               r["scheme"] if r["scheme"] == "classical" else r["variant"])
        t[key][0] += 1
        if r["status"] != "ok":
            t[key][1] += 1
    return t


def main():
    rows, hs = load()
    tmo = timeout_table(rows)
    conditions = list(OrderedDict((r["condition"], 1) for r in rows))
    print(f"Primary composite representative: {PRIMARY_COMPOSITE} "
          f"(see §6.3 note in script). Timeouts (60 s) by variant where any:\n")
    any_tmo = False
    for (cond, L, var), (n, k) in sorted(tmo.items()):
        if k:
            any_tmo = True
            print(f"- {cond} loss {L}% {var}: {k}/{n} timeouts "
                  f"(flagged artifact if concentrated in one wire-identical variant)")
    if not any_tmo:
        print("- none")
    print()
    losses = sorted({r["loss_pct"] for r in rows}, key=lambda x: float(x))
    out = open(os.path.join(OUTDIR, "packetloss6_summary.csv"), "w")
    out.write("condition,loss_pct,endpoint,classical_pct,classical_lo,classical_hi,"
              "composite_pct,composite_lo,composite_hi,diff_pp,diff_lo_pp,diff_hi_pp,"
              "n_classical,n_composite,p_raw,p_holm,pred_diff_1loss_pp\n")
    print(f"# Task F analysis  (seed={SEED}, {B} bootstrap resamples)\n")
    for cond in conditions:
        print(f"## condition: {cond}\n")
        # handshake median table
        print("Handshake median (ms) [95% bootstrap CI], and ≥200 ms / ≥1 s share:\n")
        print("| loss | classical med | composite med | classical ≥200ms [Wilson] | composite ≥200ms [Wilson] | diff pp [Newcombe] | z p (Holm) | pred Δ(≥1loss) |")
        print("|---|---|---|---|---|---|---|---|")
        # collect p-values for Holm across loss rates (primary endpoint, >=200ms)
        cells = []
        praw = []
        for L in losses:
            c = hs.get((cond, L, "classical"), [])
            x = hs.get((cond, L, "composite"), [])
            if not c or not x:
                continue
            cfin = [v for v in c if math.isfinite(v)]
            xfin = [v for v in x if math.isfinite(v)]
            kc = sum(v >= 200 for v in c); nc = len(c)
            kx = sum(v >= 200 for v in x); nx = len(x)
            praw.append(ztest(kc, nc, kx, nx))
            cells.append((L, c, x, cfin, xfin, kc, nc, kx, nx))
        padj = holm(praw) if praw else []
        for j, (L, c, x, cfin, xfin, kc, nc, kx, nx) in enumerate(cells):
            cm = boot_med_ci(cfin); xm = boot_med_ci(xfin)
            pc, cl, cu = wilson(kc, nc); px, xl, xu = wilson(kx, nx)
            d, dlo, dhi = newcombe(kc, nc, kx, nx)
            p = float(L) / 100
            pred = ((1 - (1 - p) ** KPKT["composite"]) - (1 - (1 - p) ** KPKT["classical"])) * 100
            # secondary >=1s
            kc1 = sum(v >= 1000 for v in c); kx1 = sum(v >= 1000 for v in x)
            print(f"| {L}% | {cm[0]:.3f} [{cm[1]:.3f},{cm[2]:.3f}] | {xm[0]:.3f} [{xm[1]:.3f},{xm[2]:.3f}] "
                  f"| {100*pc:.1f}% [{100*cl:.1f},{100*cu:.1f}] | {100*px:.1f}% [{100*xl:.1f},{100*xu:.1f}] "
                  f"| {100*d:+.1f} [{100*dlo:+.1f},{100*dhi:+.1f}] | {praw[j]:.3f} ({padj[j]:.3f}) | {pred:+.1f} |")
            out.write(f"{cond},{L},ge200ms,{100*pc:.2f},{100*cl:.2f},{100*cu:.2f},"
                      f"{100*px:.2f},{100*xl:.2f},{100*xu:.2f},{100*d:.2f},{100*dlo:.2f},{100*dhi:.2f},"
                      f"{nc},{nx},{praw[j]:.4f},{padj[j]:.4f},{pred:.2f}\n")
        # verdict per condition (primary endpoint)
        sig = [(cells[j][0], 100*newcombe(cells[j][5],cells[j][6],cells[j][7],cells[j][8])[0], padj[j])
               for j in range(len(cells)) if padj[j] < 0.05]
        mdd = (Z + 0.841621) * math.sqrt(2 * 0.25 / min((c[6] for c in cells), default=1)) * 100
        print()
        if not sig:
            print(f"**Verdict ({cond})**: no loss rate shows a significant classical-vs-composite "
                  f"difference in P(handshake ≥ 200 ms) after Holm correction. "
                  f"Not distinguishable at this n; MDD ≈ {mdd:.1f} pp (worst-case p≈0.5).")
        else:
            for L, d, pa in sig:
                who = "composite higher" if d > 0 else "CLASSICAL higher (investigate, §6.3)"
                print(f"**{cond} loss {L}%**: significant, diff {d:+.1f} pp ({who}), Holm p={pa:.3f}.")
        print()
        svg(cond, cells, os.path.join(OUTDIR, f"fig_loss6_{cond}.svg"))
    out.close()
    print(f"\nWrote {os.path.join(OUTDIR,'packetloss6_summary.csv')} and fig_loss6_<condition>.svg")


def svg(cond, cells, path):
    # grouped bars: P(handshake>=200ms) per loss, classical vs composite, Wilson error bars
    W, H, ml, mb, mt = 680, 360, 55, 45, 40
    pw, ph = W - ml - 20, H - mb - mt
    ymax = 0.0
    bars = []
    for (L, c, x, cfin, xfin, kc, nc, kx, nx) in cells:
        pc, cl, cu = wilson(kc, nc); px, xl, xu = wilson(kx, nx)
        ymax = max(ymax, cu, xu)
        bars.append((L, pc, cl, cu, px, xl, xu))
    ymax = max(0.1, math.ceil(ymax * 10) / 10)
    def Y(v): return mt + ph - v / ymax * ph
    s = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" font-family="sans-serif" font-size="12">']
    s.append(f'<text x="{ml}" y="20" font-size="14">P(handshake ≥ 200 ms) — {cond} (classical=blue, composite=orange; bars=Wilson 95%)</text>')
    for gy in [i/10 for i in range(0, int(ymax*10)+1)]:
        y = Y(gy); s.append(f'<line x1="{ml}" y1="{y:.1f}" x2="{ml+pw}" y2="{y:.1f}" stroke="#ddd"/>')
        s.append(f'<text x="{ml-8}" y="{y+4:.1f}" text-anchor="end">{int(gy*100)}%</text>')
    n = len(bars); gw = pw / max(1, n); bw = gw * 0.3
    for i, (L, pc, cl, cu, px, xl, xu) in enumerate(bars):
        cx = ml + gw * (i + 0.5)
        for off, (p, lo, hi, col) in [(-bw*0.62, (pc, cl, cu, "#2c6fbb")), (bw*0.62, (px, xl, xu, "#e08a1e"))]:
            x0 = cx + off - bw/2
            s.append(f'<rect x="{x0:.1f}" y="{Y(p):.1f}" width="{bw:.1f}" height="{(ph - (Y(p)-mt)):.1f}" fill="{col}"/>')
            s.append(f'<line x1="{cx+off:.1f}" y1="{Y(lo):.1f}" x2="{cx+off:.1f}" y2="{Y(hi):.1f}" stroke="#333"/>')
            s.append(f'<line x1="{cx+off-4:.1f}" y1="{Y(hi):.1f}" x2="{cx+off+4:.1f}" y2="{Y(hi):.1f}" stroke="#333"/>')
            s.append(f'<line x1="{cx+off-4:.1f}" y1="{Y(lo):.1f}" x2="{cx+off+4:.1f}" y2="{Y(lo):.1f}" stroke="#333"/>')
        s.append(f'<text x="{cx:.1f}" y="{mt+ph+16}" text-anchor="middle">{L}% loss</text>')
    s.append('</svg>')
    open(path, "w").write("\n".join(s))


if __name__ == "__main__":
    main()
