Primary composite representative: fixed_prefix (see §6.3 note in script). Timeouts (60 s) by variant where any:

- loopback loss 10% vulnerable: 701/5000 timeouts (flagged artifact if concentrated in one wire-identical variant)

# Task F analysis  (seed=20261204, 10000 bootstrap resamples)

## condition: loopback

Handshake median (ms) [95% bootstrap CI], and ≥200 ms / ≥1 s share:

| loss | classical med | composite med | classical ≥200ms [Wilson] | composite ≥200ms [Wilson] | diff pp [Newcombe] | z p (Holm) | pred Δ(≥1loss) |
|---|---|---|---|---|---|---|---|
| 0% | 0.992 [0.987,0.996] | 1.332 [1.326,1.340] | 0.0% [0.0,0.1] | 0.0% [0.0,0.1] | +0.0 [-0.1,+0.1] | 1.000 (1.000) | +0.0 |
| 1% | 0.970 [0.966,0.974] | 1.296 [1.290,1.303] | 2.2% [1.8,2.7] | 1.2% [0.9,1.5] | -1.0 [-1.5,-0.5] | 0.000 (0.000) | +3.5 |
| 2% | 0.976 [0.972,0.981] | 1.297 [1.290,1.303] | 3.7% [3.2,4.3] | 2.7% [2.3,3.2] | -1.0 [-1.7,-0.3] | 0.003 (0.006) | +6.2 |
| 5% | 1.014 [1.006,1.022] | 1.359 [1.350,1.371] | 10.0% [9.2,10.9] | 7.0% [6.3,7.7] | -3.0 [-4.1,-2.0] | 0.000 (0.000) | +10.6 |
| 10% | 1.041 [1.034,1.051] | 1.382 [1.370,1.396] | 20.0% [18.9,21.1] | 16.2% [15.2,17.3] | -3.7 [-5.2,-2.2] | 0.000 (0.000) | +10.8 |

**loopback loss 1%**: significant, diff -1.0 pp (CLASSICAL higher (investigate, §6.3)), Holm p=0.000.
**loopback loss 2%**: significant, diff -1.0 pp (CLASSICAL higher (investigate, §6.3)), Holm p=0.006.
**loopback loss 5%**: significant, diff -3.0 pp (CLASSICAL higher (investigate, §6.3)), Holm p=0.000.
**loopback loss 10%**: significant, diff -3.7 pp (CLASSICAL higher (investigate, §6.3)), Holm p=0.000.


Wrote bench/results/packetloss6_summary.csv and fig_loss6_<condition>.svg
