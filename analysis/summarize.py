#!/usr/bin/env python3
"""Summarize ProVerif results and bench CSVs into RESULTS.md-ready tables.

Inputs (all optional -- summarizes whatever is present):
  proverif/results/*.log   -- raw `proverif ...` stdout captures, one per
                               model variant, named <variant>.log
  bench/results/*.csv      -- one row per trial; columns vary by script
                               (see bench/run_*.sh headers)

Output: prints Markdown tables to stdout (redirect into RESULTS.md by hand,
so a human always reviews the numbers before they enter the paper).
"""
import csv
import math
import re
import statistics as stats
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PROVERIF_RESULTS = ROOT / "proverif" / "results"
BENCH_RESULTS = ROOT / "bench" / "results"

# Matches ProVerif's own "RESULT <query text> is <true|false|cannot be proved>."
# lines, plus the "goal reachable" trace-found supplementary line.
RESULT_LINE = re.compile(r"^RESULT (?P<query>.+?) is (?P<verdict>true|false|cannot be proved)\.?\s*$")


def parse_proverif_log(path: Path):
    rows = []
    text = path.read_text(errors="replace")
    for line in text.splitlines():
        m = RESULT_LINE.match(line.strip())
        if m:
            rows.append((m.group("query"), m.group("verdict")))
    has_trace = "The attacker can" in text or "reachable" in text.lower()
    return rows, has_trace


def summarize_proverif():
    if not PROVERIF_RESULTS.exists():
        print("_(no proverif/results/*.log found yet)_\n")
        return
    logs = sorted(PROVERIF_RESULTS.glob("*.log"))
    if not logs:
        print("_(no proverif/results/*.log found yet)_\n")
        return
    print("## ProVerif query results\n")
    print("| Variant | Query | Verdict | Trace saved? |")
    print("|---|---|---|---|")
    for log in logs:
        rows, has_trace = parse_proverif_log(log)
        if not rows:
            print(f"| {log.stem} | _(no RESULT lines parsed -- check log manually)_ | | |")
            continue
        for query, verdict in rows:
            trace_note = "yes" if (verdict == "false" and has_trace) else ("n/a" if verdict != "false" else "check log")
            print(f"| {log.stem} | {query} | {verdict.upper()} | {trace_note} |")
    print()


def read_csv_rows(path: Path):
    with path.open(newline="") as f:
        return list(csv.DictReader(f))


def fmt(values):
    if not values:
        return "?", "?", "?"
    vals = sorted(values)
    n = len(vals)
    mean = stats.mean(vals)
    median = stats.median(vals)
    p95 = vals[math.ceil(0.95 * n) - 1]  # nearest-rank, as in RESULTS.md
    return f"{mean:.3f}", f"{median:.3f}", f"{p95:.3f}"


def summarize_packetloss():
    """Per (loss, scheme, variant): success rate, handshake/total latency,
    and the share of handshakes hit by a retransmission (>= 200 ms, Linux's
    minimum TCP RTO)."""
    path = BENCH_RESULTS / "packetloss_bench.csv"
    if not path.exists():
        return
    rows = read_csv_rows(path)
    groups = {}
    for r in rows:
        key = (float(r["loss_pct"]), r["scheme"], r["variant"])
        groups.setdefault(key, []).append(r)
    print(f"## Packet loss ({path.name}, n={len(rows)})\n")
    print("| Loss % | Scheme | Variant | n | Success | Handshake median / p95 (ms) "
          "| Total median / p95 / mean (ms) | Total >= 200 ms |")
    print("|---:|---|---|---:|---:|---|---|---:|")
    for (loss, scheme, variant), rs in sorted(groups.items(),
                                              key=lambda kv: (kv[0][0], kv[0][1] != "classical", kv[0][2])):
        ok = [r for r in rs if r["status"] == "ok"]
        hs = [float(r["handshake_ms"]) for r in ok]
        tot = [float(r["total_ms"]) for r in ok]
        _, hs_med, hs_p95 = fmt(hs)
        tot_mean, tot_med, tot_p95 = fmt(tot)
        slow = sum(1 for v in tot if v >= 200.0)
        print(f"| {loss:g} | {scheme} | {variant} | {len(rs)} | "
              f"{100.0 * len(ok) / len(rs):.1f}% | {hs_med} / {hs_p95} | "
              f"{tot_med} / {tot_p95} / {tot_mean} | "
              f"{100.0 * slow / max(1, len(tot)):.1f}% |")
    print()


def summarize_bench():
    if not BENCH_RESULTS.exists():
        print("_(no bench/results/*.csv found yet)_\n")
        return
    csvs = sorted(p for p in BENCH_RESULTS.glob("*.csv")
                  if p.name != "packetloss_bench.csv")
    if not csvs:
        print("_(no bench/results/*.csv found yet)_\n")
        return
    print("## Benchmark results\n")
    for path in csvs:
        rows = read_csv_rows(path)
        if not rows:
            continue
        print(f"### {path.name} (n={len(rows)})\n")
        numeric_cols = [
            k for k in rows[0].keys()
            if k not in ("variant", "trial", "label") and all(_is_number(r.get(k)) for r in rows)
        ]
        if "variant" in rows[0]:
            variants = sorted(set(r["variant"] for r in rows))
            print("| Metric | " + " | ".join(variants) + " |")
            print("|---" * (len(variants) + 1) + "|")
            for col in numeric_cols:
                cells = []
                for v in variants:
                    vals = [float(r[col]) for r in rows if r["variant"] == v]
                    mean, median, p95 = fmt(vals)
                    cells.append(f"mean {mean} / median {median} / p95 {p95}")
                print(f"| {col} | " + " | ".join(cells) + " |")
        else:
            for col in numeric_cols:
                vals = [float(r[col]) for r in rows]
                mean, median, p95 = fmt(vals)
                print(f"- **{col}**: mean {mean}, median {median}, p95 {p95} (n={len(vals)})")
        print()


def _is_number(x):
    try:
        float(x)
        return True
    except (TypeError, ValueError):
        return False


if __name__ == "__main__":
    summarize_proverif()
    summarize_bench()
    summarize_packetloss()
