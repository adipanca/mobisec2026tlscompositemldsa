# Task F pre-registration (written BEFORE the timed run; do not edit after)

Date written: 2026-12-04. Repo commit at pre-registration: see `git log`.
Fixed RNG seed for all bootstrap/analysis: **20261204**.

## Packet counts (from the §2 gate, loss 0%, `bench/results/pktcount.csv`)

Same tls_server/tls_client handshake as the timed run, lo MTU 1500, TSO/GSO off.

| variant | total pkts (k) | client→server | server→client | server-flight data segments / bytes |
|---|---:|---|---|---|
| classical | 11 | 7 | 4 | 2 / 689 |
| composite (vulnerable) | 15 | 9 | 6 | 4 / 3998 |

Only difference: the composite server flight is +2 data segments / +3309 B
(the ML-DSA-65 part of CertificateVerify); the extra client→server packets are
ACKs for that larger flight. Same certificate and ECDSA key for both.

## Prediction: P(at least one packet lost) = 1 − (1−p)^k  (k = total pkts)

| loss p | classical (k=11) | composite (k=15) | predicted diff |
|---:|---:|---:|---:|
| 1% | 0.105 | 0.140 | +0.035 |
| 2% | 0.199 | 0.261 | +0.062 |
| 5% | 0.431 | 0.537 | +0.106 |
| 10% | 0.686 | 0.794 | +0.108 |

This bounds, but overstates, the effect on the timed endpoint
P(handshake_ms ≥ 200 ms): a lost packet only forces a ≥200 ms RTO when it is
not recovered by fast-retransmit/SACK (mainly tail or SYN losses), so the
endpoint difference is expected to be **a few pp**, smaller than the P(≥1 loss)
difference above.

## Sample size (§3)

Two-proportion test, α = 0.05 two-sided, 80% power. n per variant per loss rate
for the smallest `(z_{α/2}√(2p̄q̄) + z_β√(p1q1+p2q2))² / δ²`:

- If δ = predicted P(≥1 loss) diff (~10.6 pp at 5%): n ≈ 345. Too optimistic —
  the endpoint effect is smaller than P(≥1 loss) (see above).
- Pre-registered target: δ = **3 pp** on the endpoint (the "few pp" of
  revisions6 §1), worst-case variance (p ≈ 0.45 at 5%): n ≈ 4338 (5%),
  ≈ 3226 (10%). **Chosen n = 5000** per variant per loss rate (uniform, covers
  both; matches the "expect n ≥ 5000" of §3).
- **MDD at n = 5000** (min detectable diff, 80%/α=.05, worst-case p≈0.5):
  **2.80 pp**. A true endpoint effect below ~2.8 pp will read as "not
  distinguishable".

Conditions and their n (RTT via `netem delay`, §4):

| condition | netem | n/variant/loss | reason |
|---|---|---:|---|
| loopback (primary) | `loss p%` | 5000 | power for 3 pp (above) |
| RTT 40 ms | `delay 20ms loss p%` | 2000 | wall-clock budget; MDD 4.43 pp (pre-registered, not result-driven) |
| RTT 100 ms | `delay 50ms loss p%` | 2000 | wall-clock budget; MDD 4.43 pp |

Loss rates: {0, 1, 2, 5, 10}%. Trials interleaved across the 4 configs as in
`run_packetloss_bench.sh`; primary comparison classical vs composite(vulnerable).
Batched in blocks of 1000, appended with `condition` and `block` columns.

## Primary endpoint and test (§5, fixed in advance)

- Primary: share of handshakes with **handshake_ms ≥ 200 ms**; secondary ≥ 1 s.
- Per scheme: Wilson 95% interval; difference: Newcombe 95% interval.
- Test: two-proportion z-test, Holm correction across the four loss rates.
- Also report median handshake_ms with 10,000-resample percentile bootstrap
  (seed 20261204). `total_ms` means are NOT a headline (RTO-dominated, swing
  both ways).

## Decision rule (§6, written now, applied after)

1. Composite tail significantly higher than classical (Holm-adjusted) → state
   it with the effect size and Newcombe interval.
2. No significant difference at the planned n → state "not distinguishable at
   n=…, minimum detectable difference = X pp"; keep the median/size cost
   (+~0.3 ms handshake, +3309 B) as the ML-DSA cost.
3. Classical tail significantly higher → report and investigate (server/client
   config, fail-open fallback guard, revisions5 §3) before writing conclusions.
