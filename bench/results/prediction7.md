# prediction7.md — Task G (revisions7.md) pre-registration — FROZEN

Written BEFORE the Step B timed run. Not to be edited after timing. Seed 20261204,
ROTATE=1, n = 5000 per variant per loss, loss {1,2,5,10}%. The hypothesis under
test is H1 (the classical > composite ≥200 ms tail is a TCP flight-SIZE effect,
not an ML-DSA effect). This file states what H1 predicts; the run decides.

## Gate (measured at loss 0%, `pktcount.csv`, gate_pktcount7.sh) — not a prediction

| variant | total pkts | server→client pkts | server-flight data segments | server-flight payload |
|---|---:|---:|---:|---:|
| classical | 11 | 4 | 2 | 689 B |
| classical_padded | 15 | 6 | 4 | 4079 B |
| composite | 15 | 6 | 4 | 3999 B |

`classical_padded` matches the composite flight geometry (6 s2c pkts, 4 data
segments, ~4 KB) but signs with ECDSA. Same ECDSA key as composite-server.crt
(pubkey sha256/16 = bae3bb2e6ab616e3). This is the fair, flight-size-matched
control.

## Primary endpoint: P(handshake_ms ≥ 200 ms)

H1 prediction (ordering, pre-registered):

    classical  >  classical_padded  ≈  composite        (within Wilson intervals)

i.e. padding the ECDSA flight to composite size should **remove** the classical
tail excess. Quantitatively, using the RESULTS6 loopback values as the anchor:

| loss | classical (prior) | composite (prior) | H1 predicts classical_padded |
|---:|---:|---:|---|
| 1% | 2.2% | 1.2% | ≈ composite (≈1–1.5%), ≪ classical |
| 2% | 3.7% | 2.7% | ≈ composite (≈2.5–3%) |
| 5% | 10.0% | 7.0% | ≈ composite (≈7%) |
| 10% | 20.0% | 16.2% | ≈ composite (≈16%) |

"≈ composite" = classical_padded vs composite Newcombe 95% difference interval
contains 0 (or |diff| < MDD). Power: n = 5000, two-proportion MDD ≈ 2.8 pp at
80%/α=0.05. Holm correction across the four loss rates, per endpoint.

## Secondary endpoint: median handshake (ms)

H1 prediction: classical ≈ classical_padded < composite. The padded flight adds
~3.4 KB of transfer but no extra crypto, so on loopback its median should sit
within a fraction of a ms of plain classical and ~0.33 ms below composite (the
ML-DSA-65 sign+verify cost measured in RESULTS6). A classical_padded median that
jumps to composite's level would falsify "it's only bytes".

## Secondary endpoint: P(handshake_ms ≥ 1 s)

H1 prediction: the ≥1 s share comes from repeated loss forcing exponential RTO
backoff. `classical_padded` should reproduce the composite ≥1 s value (both
4-segment flights), above plain classical. (revisions7.md §6.)

## Decision rule (fixed now, revisions7.md §3.4)

- **classical_padded ≈ composite and both < classical** (tail) → **H1 confirmed**:
  the tail difference is flight size, not ML-DSA. Report as a transport effect.
- **classical_padded stays above composite** (closer to classical) → H1 not
  sufficient; investigate (the ML-DSA bytes alone do not explain it).
- **classical_padded below composite** → report; then the ML-DSA bytes/compute
  do add a little tail cost beyond flight size.

Report every outcome, including "not confirmed". No CSV/log hand-editing, no
dropped outliers, no post-hoc change of n/seed/loss.
