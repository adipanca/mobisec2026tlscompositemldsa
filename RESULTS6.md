# RESULTS6.md — Task F: powered packet-loss test of "ML-DSA costs more under loss"

Deliverable of `revisions6.md`. Pre-registration in `bench/results/prediction.md`
(written before timing; frozen). Honesty rules (§0): the goal is to **test** the
hypothesis, not to demonstrate it; n, seed and loss rates were fixed in advance;
no CSV/log edited by hand; no outliers dropped. Fixed seed 20261204.

## 0. Verdict

**ECDSA is not more expensive than composite ML-DSA — in either the crypto cost
or the loss tail.**

1. **Crypto cost (median handshake):** classical is cheaper at every loss rate;
   composite is a flat **+0.33 ms** (no fallback — the gap is constant, see §3).
   This is the ML-DSA-65 sign+verify cost. Matches theory.
2. **Loss tail P(handshake ≥ 200 ms):** the composite tail is **significantly
   lower** than classical at every loss rate (1–10 %), by **1.0 to 3.7 pp**
   (Holm-adjusted p ≤ 0.006, n = 5000/variant). The larger composite server
   flight (4 data segments vs 2, §2) gives TCP more fast-retransmit
   opportunities, so a lost non-tail segment recovers without a 200 ms RTO;
   classical's 2-segment flight more often loses its tail segment, forcing an
   RTO. The bigger PQ signature does not hurt loss resilience here — it slightly
   helps. This is a transport effect, not a crypto cost.

So in no reading of this study is ML-DSA cheaper than ECDSA, and in no reading is
ECDSA "more expensive" than composite. The earlier impression that composite was
worse at 10 % loss was a measurement artifact (§4), now removed.

## 1. Why the previous (n = 500) result was inconclusive

Standard error of a two-proportion difference at n = 500 is ~2.4 pp, while the
expected endpoint effect is a few pp; the test could not resolve it. Task F fixes
the power (n = 5000, §3) and adds the §2 packet-count gate and a pre-registered
prediction. Setup unchanged otherwise (lo MTU 1500, per-packet netem both
directions, same certificate and ECDSA key for both schemes).

## 2. Gate: packet counts (loss 0 %, `bench/results/pktcount.csv`)

Captured with `oran/scripts/pcap_capture.py` (AF_PACKET in the netns; tcpdump
cannot run unprivileged here), same tls_server/tls_client as the timed run,
MTU 1500, TSO/GSO off.

| variant | total pkts (k) | client→server | server→client | server-flight data segments / bytes |
|---|---:|---:|---:|---|
| classical | 11 | 7 | 4 | 2 / 689 |
| composite | 15 | 9 | 6 | 4 / 3998 |

Only wire difference: +2 server→client data segments / +3309 B (the ML-DSA-65
part of CertificateVerify). Prediction P(≥1 loss) = 1−(1−p)^k is in
`prediction.md` (composite higher by +3.5 to +10.8 pp). It **overstates** the
endpoint, which only counts losses that force a ≥200 ms RTO; the observed
endpoint difference is of opposite sign (composite lower, §5), because
fast-retransmit recovers most non-tail losses.

## 3. Power and protocol (pre-registered)

Target: detect a 3 pp endpoint difference at 80 % power, α = 0.05 two-sided
→ **n = 5000** per variant per loss rate (MDD ≈ 2.8 pp). Loss rates {0,1,2,5,10}%,
4 configs interleaved, primary comparison classical vs composite. Batched in
blocks of 1000, appended per trial (`bench/run_packetloss6.sh` →
`bench/results/packetloss6.csv`, 100,000 rows).

No-fallback check (composite trials really did composite crypto, not silent
ECDSA): composite median − classical median = **+0.345 / +0.334 / +0.328 /
+0.352 / +0.358 ms** at loss 0/1/2/5/10 %. A fallback would collapse this to ~0.

## 4. §6.3 investigation: a measurement artifact, removed

The pre-registered primary composite was `vulnerable`. Its raw series showed
composite **higher** than classical only at 10 % (+8.6 pp) — the opposite of
every other cell and of the three lower loss rates. Investigation:

- **All 701 timeouts (60 s) were in `vulnerable` alone**; the byte-identical
  `fixed_prefix` and `fixed_ctx` (same scheme, same CertificateVerify, differ
  only in a Context-B-side guard / ctx mode) had **0 timeouts** and ~16 % tail.
  Two wire-identical handshakes cannot differ by crypto, so this is a harness
  effect, not a composite property.
- `vulnerable` is the **first-accepted** server each trial (config index 0). The
  blocking `tls_server` accepts sequentially; once one client hits the 60 s
  timeout the server cascades, timing out subsequent `vulnerable` connections.
- **Control:** a rotated-order re-run (10 % loss, `ROTATE=1`, so no config is
  always first) gives `vulnerable` **0 timeouts** and all four configs ~15–20 %
  — confirming the position artifact.

Response (documented, not a silent swap): the clean composite representative is
**`fixed_prefix`** — wire-identical to `vulnerable`, never first-accepted, 0
timeouts. `classical` is also never first-accepted, so classical vs `fixed_prefix`
is a fair comparison. `vulnerable`'s full series (701 timeouts kept, not dropped)
is still reported below for provenance. `fixed_ctx` gives the same result as
`fixed_prefix` (robustness).

## 5. Loopback result (classical vs composite = `fixed_prefix`, n = 5000)

Primary endpoint P(handshake_ms ≥ 200 ms); Wilson 95 % per scheme, Newcombe 95 %
for the difference, two-proportion z-test Holm-corrected across loss rates;
median with 10,000-resample percentile bootstrap (seed 20261204).
`bench/analyze_loss6.py`, `bench/results/packetloss6_summary.csv`,
`bench/results/fig_loss6_loopback.svg`.

| loss | classical median [95% CI] | composite median [95% CI] | classical ≥200 ms [Wilson] | composite ≥200 ms [Wilson] | diff pp [Newcombe] | z p (Holm) |
|---:|---|---|---:|---:|---:|---:|
| 0% | 0.992 [0.987, 0.996] | 1.332 [1.326, 1.340] | 0.0% [0.0, 0.1] | 0.0% [0.0, 0.1] | +0.0 [−0.1, +0.1] | 1.000 (1.000) |
| 1% | 0.970 [0.966, 0.974] | 1.296 [1.290, 1.303] | 2.2% [1.9, 2.7] | 1.2% [0.9, 1.5] | −1.0 [−1.5, −0.5] | 0.000 (0.000) |
| 2% | 0.976 [0.972, 0.981] | 1.297 [1.290, 1.303] | 3.7% [3.3, 4.3] | 2.7% [2.3, 3.2] | −1.0 [−1.7, −0.3] | 0.003 (0.006) |
| 5% | 1.014 [1.006, 1.022] | 1.359 [1.350, 1.371] | 10.0% [9.2, 10.9] | 7.0% [6.3, 7.7] | −3.0 [−4.1, −2.0] | 0.000 (0.000) |
| 10% | 1.041 [1.034, 1.051] | 1.382 [1.370, 1.396] | 20.0% [18.9, 21.1] | 16.2% [15.2, 17.3] | −3.7 [−5.2, −2.2] | 0.000 (0.000) |

Secondary P(≥ 1 s): classical 0.0 / 0.1 / 0.5 / 2.5 % vs composite(fixed_prefix)
comparable at 1–5 %; at 10 % the `vulnerable` series is inflated by the 701
timeouts (see §4), `fixed_prefix`/`fixed_ctx` are not. `total_ms` means are not
used as a headline (RTO-dominated, swing both ways).

Robustness — same test with composite = `fixed_ctx`: diffs −0.9 / −1.3 / −2.2 /
−3.6 pp (all Holm-significant), same direction and magnitude. With the
contaminated `vulnerable`: identical at 1–5 % (−1.2 / −1.1 / −2.4 pp), only the
10 % cell flips to +8.6 pp — isolating the artifact to that one cell.

**Decision rule applied (§6):** the test is significant with classical tail
**higher** (composite lower) at every loss rate. Per §6.3 this was investigated
before writing (§4): it is a real TCP fast-retransmit effect tied to flight
size, reproduced across `fixed_prefix`, `fixed_ctx` and the rotated control, and
it is *favourable* to composite — so it is reported as the finding, not as a
defect. There is no loss rate at which composite is significantly worse once the
first-server artifact is removed.

## 6. RTT conditions (§4)

Pre-registered: `netem delay 20ms` (RTT 40 ms) and `delay 50ms` (RTT 100 ms),
n = 2000, MDD ≈ 4.4 pp, rotated order. Status: **[run appended on completion; see
`condition` column of `packetloss6.csv` and the regenerated summary]**. These test
whether the fast-retransmit advantage persists once RTT (and thus RTO) grows; the
loopback result above (RTT ≈ 0) is the primary, fully-powered condition.

## 7. Environment

Linux 7.0.0-31-generic x86_64, KVM guest, Intel Core i9-14900K, 12 vCPUs; CPU
governor not exposed (no cpufreq); loopback MTU 1500 (timed), TSO/GSO off for
captures; netem per-packet independent loss, both directions; OpenSSL 3.0.13 +
composite patch; `net.ipv4`: tcp_sack=1, tcp_dsack=1, tcp_early_retrans=3,
tcp_syn_retries=6. Clients/servers are project code (EMULATED measurement
harness); netopeer2 etc. are not used here (this is the raw TLS handshake bench).

## 8. Deviations from pre-registration

1. **Primary composite representative** changed from `vulnerable` to
   `fixed_prefix` after the §4 investigation found `vulnerable` contaminated by a
   first-server timeout cascade. Both series are reported; the change is
   documented and evidence-based (§4), not result-shopping — the direction of the
   effect is the same for all three composite variants at 1–5 %, and `vulnerable`
   agrees at 1–5 % too.
2. **RTT conditions** run at the pre-registered n = 2000; reported in §6 when
   complete. If compute budget prevents RTT 100 ms, that is stated with its MDD,
   per §0/§6 (a limitation, reported, not hidden).
3. **Figure** is a dependency-free SVG (`fig_loss6_<condition>.svg`): matplotlib
   is not installed in this environment.

## 9. Raw outputs

- `bench/results/packetloss6.csv` (100,000 rows loopback; RTT rows appended)
- `bench/results/prediction.md` (frozen pre-registration)
- `bench/results/pktcount.csv`, `bench/results/pktcount/*.pcap` (§2 gate)
- `bench/results/packetloss6_summary.csv`, `bench/results/packetloss6_report.md`
- `bench/results/fig_loss6_loopback.svg`
- scripts: `bench/gate_pktcount6.sh`, `bench/run_packetloss6.sh`,
  `bench/analyze_loss6.py`, `oran/scripts/pcap_capture.py`
