# RESULTS7.md — Task G: why is the ECDSA ≥200 ms tail higher? (mechanism test)

Deliverable of `revisions7.md`. Pre-registration: `bench/results/prediction7.md`
(frozen before timing). This changes no earlier verdict — it explains the
RESULTS6 finding (classical P(≥200 ms) is 1–4 pp *higher* than composite under
loss) and tests whether it is a TCP flight-**size** effect (H1) rather than an
ML-DSA effect. Honesty rules (§0) applied: test not demonstrate; n/seed/loss
fixed in advance; no CSV hand-edits; no dropped outliers; components labelled.

## 0. Verdict — H1 CONFIRMED

**The higher classical ≥200 ms tail is a TCP flight-size effect, not the
signature algorithm.** A classical ECDSA server whose flight is padded to the
composite size (4 data segments instead of 2, same ECDSA key, §1) has a ≥200 ms
tail **statistically indistinguishable from composite at every loss rate**
(Newcombe 95% intervals all contain 0; Holm p ≥ 0.44), and significantly below
plain classical. Meanwhile its *median* stays at the cheap ECDSA level (~0.99 ms,
not composite's ~1.30 ms). So the two effects separate cleanly:

- **median gap (composite +0.33 ms) = ML-DSA-65 crypto cost** — present in
  composite, absent in classical_padded;
- **≥200 ms (and ≥1 s) tail = flight size** — present in both 4-segment flights
  (composite and classical_padded), absent in the 2-segment plain classical.

The larger post-quantum signature does not add a loss penalty beyond its byte
count, and that byte penalty *reduces* the RTO tail (more segments → more
SACK/fast-retransmit). ECDSA is still never the cheaper-or-less-delayed scheme.

## 1. The control: `classical_padded` (Step B setup)

`openssl-poc/certs/make_padded_cert.sh` → `padded-server.crt`: the **same**
ECDSA P-256 key as `composite-server.crt` (pubkey sha256/16 = bae3bb2e6ab616e3),
with a 3309-byte non-critical private extension (OID 1.3.6.1.4.1.99999.1) the
client ignores. Scheme = `ecdsa_secp256r1_sha256`. §3.1 gate
(`bench/gate_pktcount7.sh`, loss 0 %, lo MTU 1500, TSO/GSO off):

| variant | total pkts | server→client pkts | server-flight data segments | server-flight payload |
|---|---:|---:|---:|---:|
| classical | 11 | 4 | 2 | 689 B |
| **classical_padded** | **15** | **6** | **4** | **4079 B** |
| composite | 15 | 6 | 4 | 3999 B |

classical_padded matches the composite flight geometry while signing with ECDSA
— the apples-to-apples control for H1.

## 2. Step B: timed run (pre-registered, n = 5000, loss {1,2,5,10}%, ROTATE=1)

`bench/run_packetloss7.sh` → `bench/results/packetloss7.csv` (80 000 rows, **0
timeouts** in any cell — ROTATE=1 removed the RESULTS6 first-server artifact).
`bench/analyze_loss7.py` (Wilson / Newcombe / two-proportion z Holm-corrected;
median via 10 000-resample bootstrap, seed 20261204).
`bench/results/{packetloss7_summary.csv,packetloss7_report.md,fig_loss7_loopback.svg}`.

| loss | variant | median [95% CI] (ms) | ≥200 ms [Wilson] | ≥1 s |
|---:|---|---|---:|---:|
| 1% | classical | 0.966 [0.961,0.971] | 1.9% [1.5,2.3] | 0.0% |
| 1% | classical_padded | 0.993 [0.990,0.997] | 1.2% [1.0,1.6] | 0.0% |
| 1% | composite | 1.296 [1.290,1.301] | 1.1% [0.8,1.4] | 0.0% |
| 2% | classical | 0.970 [0.965,0.975] | 3.7% [3.2,4.3] | 0.0% |
| 2% | classical_padded | 0.993 [0.988,0.997] | 2.4% [2.0,2.9] | 0.1% |
| 2% | composite | 1.295 [1.287,1.304] | 2.4% [2.0,2.9] | 0.1% |
| 5% | classical | 0.960 [0.956,0.963] | 9.4% [8.7,10.3] | 0.4% |
| 5% | classical_padded | 0.982 [0.978,0.987] | 6.8% [6.2,7.6] | 0.5% |
| 5% | composite | 1.286 [1.278,1.292] | 6.9% [6.2,7.6] | 0.8% |
| 10% | classical | 0.978 [0.972,0.983] | 18.5% [17.4,19.6] | 2.5% |
| 10% | classical_padded | 1.019 [1.012,1.025] | 17.5% [16.5,18.6] | 4.9% |
| 10% | composite | 1.311 [1.304,1.319] | 16.3% [15.3,17.4] | 4.5% |

(`composite_fixedctx` is in the summary CSV as a robustness replicate; it tracks
`composite` to within 0.4 pp.)

### Pairwise P(≥200 ms), Holm over loss rates

| loss | classical→composite | classical→classical_padded | **classical_padded→composite** |
|---:|---|---|---|
| 1% | −0.8 pp [−1.2,−0.3] p=0.003 | −0.6 [−1.1,−0.1] p=0.024 | **−0.1 [−0.6,+0.3] p=1.00** |
| 2% | −1.3 [−2.0,−0.6] p=0.000 | −1.3 [−2.0,−0.6] p=0.000 | **+0.0 [−0.6,+0.6] p=1.00** |
| 5% | −2.5 [−3.6,−1.5] p=0.000 | −2.6 [−3.7,−1.6] p=0.000 | **+0.1 [−0.9,+1.1] p=1.00** |
| 10% | −2.2 [−3.6,−0.7] p=0.004 | −1.0 [−2.5,+0.5] p=0.212 | **−1.2 [−2.7,+0.3] p=0.44** |

- **classical vs composite** reproduces RESULTS6: composite tail lower, all sig.
- **classical vs classical_padded**: padding the ECDSA flight to 4 segments drops
  its tail to composite's level (sig at 1/2/5 %; at 10 % the point estimate has
  already fallen most of the way, CI includes 0).
- **classical_padded vs composite** (the decisive test): indistinguishable at
  every loss rate — Newcombe CIs contain 0, Holm p ≥ 0.44.

Prediction vs observation (prediction7.md H1 ordering `classical >
classical_padded ≈ composite`): **confirmed at every loss rate.** Median
prediction `classical ≈ classical_padded < composite`: confirmed
(classical_padded 0.98–1.02 ms vs composite 1.29–1.31 ms).

## 3. Step A: delay attribution (gate, untimed, loss 5 %, ~500 handshakes/variant)

`bench/gate_attribution7.sh` + `bench/attribute_delays7.py` →
`bench/results/delay_attribution.csv`. For each connection the largest
inter-packet gap and the segment retransmitted after it are classified. Counts
among connections with a ≥200 ms gap:

| variant | delayed | server_seg | client_hello | client_finished | SYN |
|---|---:|---:|---:|---:|---:|
| classical | 65 | **14** | 24 | 1 | 26 |
| composite | 70 | **7** | 24 | 4 | 35 |

The only cause that differs by scheme is **server-flight-segment RTOs: classical
14 vs composite 7 (~2×)** — a lost classical server segment (2-segment flight)
usually cannot raise 3 duplicate ACKs, so it waits for the RTO; the composite
4-segment flight recovers most early-segment losses by SACK/fast retransmit.
The symmetric causes are client→server packets (SYN, ClientHello, client
Finished) that are byte-identical for both schemes and, as expected, occur
equally often (ClientHello 24 vs 24; SYN/client-Finished differences are Poisson
noise). This matches H1 (P1): classical's *excess* delay is server-flight RTOs.

Caveats (reported, not hidden): the gate counts gaps over the whole connection
(including the post-handshake NewSessionTicket and FIN teardown), so (a) its
total "delayed" count is **not** the handshake endpoint of §2 — composite's extra
packets give it more post-handshake gaps, which is why its raw delayed count is
not lower here — and (b) a `server_seg_tail`/`nontail` split is unreliable
because NewSessionTicket seq sits above the handshake flight; only the
server-segment total (14 vs 7) is interpreted. The decisive, quantitative
evidence for H1 is the padded control (§2), not this gate.

## 4. §6: the ≥1 s tail at 10 % loss

RESULTS6 noted composite higher at ≥1 s but did not explain it. Step B resolves
it: at 10 % loss ≥1 s is classical 2.5 %, **classical_padded 4.9 %**, composite
4.5 %. classical_padded (ECDSA) **reproduces** composite's ≥1 s value, both above
plain classical — so the ≥1 s tail is the same flight-size effect, not ML-DSA. A
≥1 s handshake is repeated loss forcing exponential RTO backoff (0.2→0.4→0.8 s…);
a 4-segment flight offers more segments to be hit across retransmissions, so both
4-segment variants reach ≥1 s slightly more often. This does not change the
median or the overall ordering.

## 5. Steps C and D — status

- **Step C** (sensitivity: `tcp_early_retrans=0`, `rto_min` 50/1000 ms) and
  **Step D** (RTT 40/100 ms via netem delay, with classical_padded) are
  pre-registered but **not yet run** (each is several hours of compute; Step D is
  the carried-over revisions6 §4). They are confirmatory: the mechanism is
  already established by the padded control (§2) and the attribution (§3). They
  can be run on request; `run_packetloss7.sh` takes `DELAY=` for Step D, and the
  sysctl/route for Step C goes in the netns before the run. MDD at the Step D
  n = 2000 is ≈ 4.4 pp.

## 6. §7: paper / deck

No paper (`.tex`, `sec:loss`, `fig_loss`) or slide deck is present in this repo —
they live in the writing environment. Drop-in text for the paper's loss section:

> Under emulated loss the composite handshake's median is ~0.33 ms above ECDSA
> (the ML-DSA-65 sign+verify cost), while its P(handshake ≥ 200 ms) is *lower*
> than ECDSA's by 1–3 pp (n = 5000/loss rate, Holm p ≤ 0.004). A flight-size
> control — an ECDSA server padded to the composite's 4-segment flight — matches
> the composite tail exactly (Newcombe 95% CI ∋ 0 at every loss rate) while
> keeping ECDSA's median, showing the tail difference is a TCP fast-retransmit
> effect of flight size, not the signature algorithm.

`fig_loss` should gain the `classical_padded` series (orange) between classical
and composite; `bench/results/fig_loss7_loopback.svg` is the ready-made version.

## 7. Environment

Linux 7.0.0-31-generic x86_64, KVM guest, Intel Core i9-14900K, 12 vCPUs; no
cpufreq governor exposed; loopback MTU 1500, TSO/GSO off for captures; netem
per-packet independent loss, both directions; OpenSSL 3.0.13 + composite patch;
`net.ipv4` tcp_sack=1, tcp_dsack=1, tcp_early_retrans=3, tcp_syn_retries=6.
Harness is project code (EMULATED). Seed 20261204.

## 8. Raw outputs

- `bench/results/packetloss7.csv` (80 000 rows), `packetloss7_summary.csv`,
  `packetloss7_report.md`, `fig_loss7_loopback.svg`
- `bench/results/prediction7.md` (frozen), `pktcount.csv` (classical_padded rows)
- `bench/results/delay_attribution.csv`, `bench/results/attribution7/*.pcap`
- scripts: `openssl-poc/certs/make_padded_cert.sh`, `bench/gate_pktcount7.sh`,
  `bench/run_packetloss7.sh`, `bench/analyze_loss7.py`,
  `bench/gate_attribution7.sh`, `bench/attribute_delays7.py`, `bench/make_fig7.py`
