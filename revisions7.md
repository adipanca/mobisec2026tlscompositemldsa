# revisions7.md — Task G: why is the ECDSA >=200 ms tail higher? Test the mechanism, do not tune it away

Instruction file for Claude CLI. Read `RESULTS6.md`, `revisions6.md` and `bench/results/prediction.md` first.
This file adds Task G. It changes no earlier verdict.

## 0. Rules (bind every step)

- The observation (classical P(>=200 ms) is 1.0-3.7 pp HIGHER than composite at 1-10 % loss,
  Holm p <= 0.006, n = 5000) is **not a defect to remove**. Task G only tests the proposed
  mechanism and, if it is confirmed, adds a control that makes the comparison apples-to-apples.
- Never edit a CSV/log by hand, never drop outliers, never choose n, seeds or conditions after
  seeing results. Write the prediction file BEFORE each timed run and freeze it.
- Report every outcome, including "mechanism not confirmed". Label components REAL/EMULATED.
- Keep ROTATE=1 (no config always accepted first) in every timed run (RESULTS6.md section 4).
- No LD_PRELOAD tracer in timed runs. Packet capture only in separate untimed gate runs.

## 1. Hypothesis to test (H1)

The composite server flight is 4 data segments (3998 B), the ECDSA flight is 2 segments (689 B).
With 4 segments, a loss of a non-final segment is repaired by SACK/fast retransmit (~1 RTT, far
below 200 ms). With 2 segments, a loss of the last segment leaves no later data to trigger duplicate
ACKs, so recovery waits for the RTO (>= 200 ms). So the tail difference comes from flight SIZE,
not from the signature algorithm. H1 predicts:

- P1: among delayed (>=200 ms) handshakes, the classical share caused by a lost TAIL segment is
  larger than the composite share.
- P2: a classical run with its server flight padded to the composite size (same 4 segments) loses the
  tail advantage: classical_padded ~ composite within the Wilson intervals.
- P3: with tail-loss recovery changed (section 4), the gap changes in the direction H1 gives.

## 2. Step A: attribute each delay to a cause (gate, untimed)

1. In the netns, loss 5 %, n = 500 handshakes per variant (classical, composite=fixed_prefix),
   capture with `oran/scripts/pcap_capture.py`, one pcap per handshake or tagged by port.
2. For each handshake with latency >= 200 ms, classify from the pcap: lost packet position
   (SYN, ClientHello, server-flight segment index, client Finished, ACK), and recovery type
   (RTO retransmission after >= 200 ms gap vs fast retransmit/SACK within 1-3 ms).
3. Write `bench/results/delay_attribution.csv` (variant,trial,latency_ms,lost_pkt,recovery) and a
   2x2 summary table. Report counts, not impressions.

## 3. Step B: padded-ECDSA control (the fair comparison)

1. Add variant `classical_padded`: ecdsa_secp256r1_sha256, same key and certificate, with the
   server flight padded by +3309 B (a dummy certificate-chain entry or a private extension that the
   client ignores), so it also takes 4 data segments. Record packet counts with the section 2 gate
   of revisions6.md; store them in `pktcount.csv`.
2. Pre-register in `bench/results/prediction7.md`: expected ordering under H1
   (classical > classical_padded ~ composite for >=200 ms; median still classical < composite).
3. Timed run: same protocol as `run_packetloss6.sh` (4-5 configs interleaved, ROTATE=1, loss
   {1,2,5,10} %, n = 5000 each). Same analysis script, Holm over loss rates.
4. Interpretation (fixed now):
   - classical_padded ~ composite and both < classical in the tail -> H1 confirmed: the tail
     difference is flight size, not ML-DSA. Report it as a transport effect.
   - classical_padded stays above composite -> H1 not sufficient; investigate (section 5).
   - classical_padded below composite -> report; the ML-DSA bytes/compute then do add tail cost.

## 4. Step C: change the recovery behaviour (sensitivity, optional)

In separate, labelled runs (do not pool with the main series), vary one kernel setting at a time
inside the netns and repeat classical vs composite at loss 5 % and 10 %, n = 5000:

- `net.ipv4.tcp_early_retrans = 0` (disables tail-loss probe; classical tail should get worse,
  since the 2-segment flight loses TLP protection);
- `ip route ... rto_min 50ms` and `rto_min 1000ms` (changes the cost of an RTO; the 200 ms threshold
  of the endpoint must then be restated as a multiple of rto_min).
Record the sysctl/route values in the environment block. Report the effect on the >=200 ms share.

## 5. Step D: realistic RTT (carry over from revisions6.md section 4)

Run `netem delay 20ms` (RTT 40 ms) and `delay 50ms` (RTT 100 ms), n = 2000 per cell, ROTATE=1,
classical vs composite vs classical_padded. Endpoint: handshake latency exceeding
`handshake_ms(0 % loss) + rto_min`. Report in separate rows; do not pool with loopback.
State the MDD for the achieved n.

## 6. Also report: the >=1 s tail at 10 % loss

RESULTS6.md reports composite higher at >=1 s (3.9 % vs 2.5 %, Wilson intervals disjoint) but does
not discuss it. Add one paragraph: which recovery pattern produces >=1 s (RTO backoff after repeated
loss) and whether classical_padded reproduces the composite value. Do not drop this result.

## 7. Paper/deck updates (only after A-D)

- Replace the mechanism sentence in `sec:loss` ("consistent with ...") with the measured attribution
  (section 2) and the padded-control result (section 3). If H1 is not confirmed, say so.
- Add one row/figure series for `classical_padded` to `fig_loss`; keep Wilson bands.
- Update slide 20 caption and, if needed, the Conclusion. Keep the honesty qualifiers.
- Add RESULTS7.md with raw numbers, predictions vs observations, and the environment record.

## 8. What NOT to do

Do not add random delay, change one scheme's server config, or drop trials to make ECDSA lower.
A higher ECDSA tail that survives the padded control is a result about this TCP/netem setup,
and is reported as such.