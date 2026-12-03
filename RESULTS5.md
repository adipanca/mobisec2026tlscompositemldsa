# RESULTS5.md — Task E: measurements on the NETCONF/TLS stack

Deliverable of `revisions5.md` (2026-10-01). Same honesty rules as
`RESULTS.md`–`RESULTS4.md`: every number below is printed by a script from a
raw CSV or capture file that is kept unedited, outliers and warm-up rows
included. A difference whose 95% interval includes zero, or that is no larger
than the noise-floor control, is reported as **not distinguishable**.

## 0. Summary

- On this stack (netopeer2 v2.8.7 / libnetconf2 v4.4.10 over a patched OpenSSL
  3.0.13, unmodified default build options), the **latency cost of the
  composite signature is not distinguishable** from run-to-run noise, both for
  the TLS handshake alone and for TCP+TLS+`<hello>`. Two identical
  `vulnerable` runs differ by up to 2.6 ms (handshake) and 0.52 ms (`<hello>`),
  as much as or more than any composite-minus-classical difference.
- The reason is the server, not the cryptography: netopeer2's worker loop
  sleeps `PS_BACKOFF_SLEEP` = 30 ms when it has no active session, and polls
  with `POLL_IO_TIMEOUT` = 10 ms (build defaults in netopeer2's
  `CMakeLists.txt`). A new connection waits for that loop, so the handshake
  latency spreads from p5 ≈ 3 ms to p95 ≈ 30 ms. The ~0.3 ms composite cost
  measured in the localhost PoC (§4.3) is far below this granularity.
- **Measured against an immediate-response server, the theoretical ordering
  holds (§4.4).** In theory classical ECDSA must be faster than composite
  (composite = ECDSA + ML-DSA). Re-measuring the handshake against an
  immediate `openssl s_server` (mutual TLS), with the four variants
  interleaved to cancel drift, gives classical 2.095 ms vs composite
  2.53–2.64 ms median: composite is **+0.43 to +0.54 ms** slower, every 95%
  interval excluding zero. S1 and S3 add no measurable cost (the three
  composite variants are indistinguishable). So Task E's "not distinguishable"
  is a limit of netopeer2's scheduling granularity, not of the crypto.
- The **bytes on the wire are the measurable cost**: the composite handshake
  carries exactly **+3309 B in each direction** at the TLS layer (one
  ML-DSA-65 signature per CertificateVerify), and, at MTU 1500, needs 11/7
  instead of 7/4 TCP segments (client→server / server→client).
- Every timed trial (5,500 per probe) negotiated the expected scheme and
  byte size; no trial fell back to classical ECDSA; no tracer or LD_PRELOAD
  was present in any timed process; every block's traced gates passed before
  and after.

## 1. RESULTS4.md cleanup (revisions5.md §1)

All five items were already done in `RESULTS4.md` before Task E ran, and were
checked against its text:

| Item | Status in RESULTS4.md |
|---|---|
| 1. stale "C3 S3 masih tertunda" | not present; "Status akhir" says C3 S1/S3 are available |
| 2. stale closing note of "Output mentah" | replaced by the final-status note |
| 3. first C1 run (scheme 0x0403) | section titled "Bukti run (historical, superseded)" |
| 4. S3 matrix note | rewritten: only `bare` (`tradVerify failed`) isolates key separation; `prefix-guard` and `ctx-aware` (`ctx length mismatch`) reject before/without ECDSA verification and would also reject with a shared key |
| 5. provisioning `TRIALS=1` | re-run with `TRIALS=100` (§6 below) |

The "Status akhir" sentence "Fase E belum diukur" is updated to point here.

## 2. Components and variants

| Component | Label | Version |
|---|---|---|
| netopeer2-server (managed-element role) | REAL | v2.8.7 (`5be28a93e783`), default build options |
| libnetconf2 / libyang / sysrepo / libssh | REAL | v4.4.10 / v5.8.6 / v5.1.0 / 0.12.2 |
| OpenSSL 3.0.13 + composite patch, ML-DSA-65 sidecar keys | REAL upstream + project patch | `openssl-3.0.13-composite.patch`, liboqs ML-DSA-65 |
| `tls_probe` (handshake only) | EMULATED (measurement client) | `oran/scripts/tls_probe.c` |
| `nc_probe` (time to `<hello>`, libnetconf2 client API) | EMULATED (measurement client) | `oran/scripts/nc_probe.c` |
| `pcap_capture.py` (§5) | EMULATED (capture tool) | `oran/scripts/pcap_capture.py` |

| Variant | TLS configuration | Identical on the TLS path to |
|---|---|---|
| `classical` | `ecdsa_secp256r1_sha256` (0x0403), same certificates and ECDSA keys | — |
| `vulnerable` | composite 0x0908, `ctx=""` | `fixed-prefix` (its guard sits in Context B, not in TLS) |
| `fixed-ctx` (S1) | composite 0x0908, `COMPOSITE_TLS_CTX_MODE=session` | — |
| `fixed-keysep` (S3) | composite 0x0908, dedicated TLS key/certificate (`keysep-server.*`) | `vulnerable` except for the key |

`vulnerable` was measured twice per order (`run1`, `run2`, separate blocks)
as the noise-floor control.

## 3. Method and guards

Per order, one block per variant (`oran/scripts/e_run.sh`):
config (`e_setup.sh`) → **traced gate before** (`run_gates.sh`) → server
started **without tracer** (`e_setup.sh start`, `env -u LD_PRELOAD`, pinned to
core 2) → `tls_probe`, then `nc_probe` (pinned to core 4), each 50 warm-up +
500 timed trials → stop → **traced gate after** → restore base keystore
(`fixed-keysep` only, README four-step import).

Orders: forward (classical, vulnerable, fixed-ctx, fixed-keysep, vulnerable
run2) and reversed (fixed-keysep, fixed-ctx, vulnerable, classical, vulnerable
run2).

| Guard (revisions5.md §3) | Evidence | Result |
|---|---|---|
| No tracer / LD_PRELOAD in timed runs | `server_maps.txt`, `client_maps_*.txt` per block | `LD_PRELOAD in environ: 0` in all 30 processes; no `hs_trace` mapping |
| Patched libssl mapped (`/proc/<pid>/maps`) | same files | `~/oran-stack/ossl/lib/libssl.so.3` in all 30; never `/lib/x86_64-linux-gnu` |
| Gate before/after every block | `oran/results/e/<variant>_<run>_<order>/gate_{before,after}/gates.txt` | 5/5 LULUS in all 20 gate runs (0x0908 3387–3389 B, or 0x0403 78–80 B for classical) |
| Per-trial scheme | `peer_md`, `own_md` columns | SHA512 (0x0908) for every composite trial, SHA256 (0x0403) for every classical trial |
| Per-trial bytes | `bytes_rd`, `bytes_wr` columns | every trial on the expected side of the classical/composite gap; 0 flagged |

Environment (`oran/results/e/env_{fwd,rev}.txt`): Linux 7.0.0-31-generic
x86_64, KVM guest, Intel Core i9-14900K, 12 vCPUs; CPU governor not exposed
(no cpufreq in the guest); loopback MTU 65536; load average 0.33–1.25 at the
start of the blocks (`loadavg.txt` per block); OpenSSL 3.0.13 30 Jan 2024 +
composite patch; repo commit `52ce0da`.

## 4. Latency (revisions5.md §5)

Raw data: `oran/results/e/e_tls.csv`, `oran/results/e/e_hello.csv`
(columns `variant, run_id, order, trial, warmup, t_tcp_ns, t_tls_ns,
t_hello_ns, bytes_rd, bytes_wr, ok, peer_md, own_md`; 5,500 rows each).
Summary: `oran/scripts/e_summarize.py` → `oran/results/e/summary.md`
(timed rows only; warm-up rows kept in the CSV; 10,000-resample percentile
bootstrap, fixed seed). Every block: 500 timed trials, `ok=0`: 0,
flagged: 0.

### 4.1 TLS handshake (`tls_probe`, `SSL_connect` duration), ms

| variant | run | order | median [95% CI] | p5 | p95 | spread |
|---|---|---|---|---:|---:|---:|
| classical | run1 | fwd | 11.516 [9.815, 13.471] | 2.781 | 28.286 | 2.21 |
| classical | run1 | rev | 10.415 [9.340, 12.625] | 2.917 | 30.330 | 2.63 |
| vulnerable | run1 | fwd | 11.412 [10.264, 12.530] | 3.452 | 27.937 | 2.15 |
| vulnerable | run1 | rev | 11.797 [10.466, 12.936] | 3.521 | 28.512 | 2.12 |
| vulnerable | run2 | fwd | 9.971 [8.835, 12.221] | 3.157 | 30.349 | 2.73 |
| vulnerable | run2 | rev | 9.197 [7.512, 10.740] | 3.399 | 30.844 | 2.98 |
| fixed-ctx | run1 | fwd | 11.038 [10.104, 13.150] | 3.048 | 31.858 | 2.61 |
| fixed-ctx | run1 | rev | 11.164 [9.690, 13.605] | 3.422 | 32.121 | 2.57 |
| fixed-keysep | run1 | fwd | 12.072 [11.295, 12.800] | 3.424 | 30.004 | 2.20 |
| fixed-keysep | run1 | rev | 12.899 [11.515, 14.722] | 3.177 | 32.901 | 2.30 |

Differences of medians, ms [95% CI]:

| | fwd | rev |
|---|---|---|
| vulnerable − classical | −0.103 [−2.477, 1.819] | 1.382 [−1.264, 2.856] |
| fixed-ctx − classical | −0.477 [−2.833, 2.198] | 0.749 [−1.845, 3.383] |
| fixed-keysep − classical | 0.556 [−1.534, 2.347] | 2.484 [−0.103, 4.673] |
| **noise floor: vulnerable run2 − run1** | −1.441 [−3.023, 1.122] | **−2.600 [−4.544, −0.552]** |

Drift (same variant, rev − fwd): classical −1.101 [−3.268, 1.619];
vulnerable 0.385 [−1.411, 1.961]; fixed-ctx 0.126 [−2.436, 2.759];
fixed-keysep 0.827 [−0.779, 2.856].

**Reading.** Every composite-minus-classical interval includes zero, and the
noise-floor control — two runs of the *identical* configuration — differs by
−2.6 ms with an interval excluding zero (rev). The composite handshake cost is
**not distinguishable** on this stack. The relative spread (p95−p5)/median of
2.1–3.0 reflects the server's 30 ms idle back-off (§0), not the client.

TCP connect (`t_tcp_ns`) is 0.019–0.023 ms in every block. `classical` is
0.003–0.005 ms slower than the composite blocks in both orders, with intervals
excluding zero; `connect()` completes before any TLS byte is exchanged, so
this cannot be a signature-scheme effect and is reported only as observed.

### 4.2 Time to NETCONF `<hello>` (`nc_probe`, `nc_connect_tls`), ms

| variant | run | order | median [95% CI] | p5 | p95 | spread |
|---|---|---|---|---:|---:|---:|
| classical | run1 | fwd | 5.590 [5.441, 5.783] | 3.874 | 14.972 | 1.99 |
| classical | run1 | rev | 6.253 [5.903, 6.347] | 4.064 | 14.516 | 1.67 |
| vulnerable | run1 | fwd | 5.762 [5.625, 5.909] | 4.406 | 15.077 | 1.85 |
| vulnerable | run1 | rev | 6.396 [6.259, 6.541] | 4.602 | 17.229 | 1.97 |
| vulnerable | run2 | fwd | 6.278 [5.877, 6.405] | 4.462 | 15.998 | 1.84 |
| vulnerable | run2 | rev | 6.760 [6.494, 7.043] | 4.552 | 18.111 | 2.01 |
| fixed-ctx | run1 | fwd | 5.913 [5.823, 6.204] | 4.407 | 15.963 | 1.95 |
| fixed-ctx | run1 | rev | 5.840 [5.743, 6.041] | 4.352 | 13.845 | 1.63 |
| fixed-keysep | run1 | fwd | 6.055 [5.828, 6.350] | 4.417 | 14.701 | 1.70 |
| fixed-keysep | run1 | rev | 6.111 [5.851, 6.326] | 4.480 | 15.294 | 1.77 |

Differences of medians, ms [95% CI]:

| | fwd | rev |
|---|---|---|
| vulnerable − classical | 0.172 [−0.063, 0.377] | 0.143 [−0.025, 0.511] |
| fixed-ctx − classical | 0.323 [0.090, 0.654] | −0.414 [−0.552, −0.023] |
| fixed-keysep − classical | 0.465 [0.131, 0.840] | −0.142 [−0.433, 0.291] |
| **noise floor: vulnerable run2 − run1** | **0.516 [0.122, 0.699]** | **0.364 [0.057, 0.686]** |

Drift (rev − fwd): classical 0.663 [0.255, 0.851]; vulnerable 0.633
[0.437, 0.818]; fixed-ctx −0.074 [−0.382, 0.166]; fixed-keysep 0.055
[−0.400, 0.422].

**Reading.** Some composite-minus-classical intervals exclude zero, but in
*both* directions (fixed-ctx: +0.32 fwd, −0.41 rev), and the noise floor
(+0.52 / +0.36 ms) and the same-variant drift (+0.66 ms) are as large. The
composite cost through `<hello>` is **not distinguishable** from run-to-run
noise on this stack.

`nc_probe` medians (5.6–6.8 ms, TCP+TLS+`<hello>`) are lower than
`tls_probe` medians (9–13 ms, TLS only). The two probes interact differently
with the server loop: `tls_probe` closes after the handshake without
`<hello>`, so the server's session ends in an error (`Communication socket
unexpectedly closed`) and the worker returns to its idle back-off; this was
not isolated further and is reported as observed. The two probes are
therefore compared only within themselves.

### 4.3 Comparison with the localhost PoC (labelled "localhost PoC")

| Setup | composite vs classical handshake |
|---|---|
| localhost PoC (`tls_server`/`tls_client`, RESULTS.md §5.4, 0% loss) | handshake median 1.208 vs 0.898 ms: about +0.3 ms (the 95% intervals given there, for total time, do not overlap: 1.532 [1.488, 1.557] vs 1.160 [1.127, 1.186] ms) |
| this stack, `tls_probe` (§4.1) | not distinguishable; differences −0.48 to +2.48 ms, all intervals include 0; noise floor −2.6 ms |
| this stack, `nc_probe` (§4.2) | not distinguishable; differences −0.41 to +0.47 ms in both directions; noise floor +0.36 to +0.52 ms |

The PoC server answers immediately; netopeer2's worker loop adds
millisecond-scale waiting that hides the ~0.3 ms signature cost.

### 4.4 Why §4 cannot show "classical faster", and the crypto-isolated measurement

In theory classical ECDSA must be faster than composite, because the
composite scheme computes **ECDSA + ML-DSA** (one extra ML-DSA-65
sign on each side and one extra ML-DSA-65 verify on each side). §4 does
not show this: all composite-minus-classical intervals include zero. That
is a property of the **instrument**, not of ECDSA.

**Diagnosis.** The §4 latency is wall-clock `SSL_connect` against
netopeer2, whose worker loop (`src/main.c`) runs
`server_accept_session()` then `nc_ps_poll(..., POLL_IO_TIMEOUT)` and, when
idle, `np_sleep(PS_BACKOFF_SLEEP)` — build defaults `POLL_IO_TIMEOUT`
= 10 ms, `PS_BACKOFF_SLEEP` = 30 ms (netopeer2 `CMakeLists.txt`). A new
connection therefore waits a random fraction of ~30 ms before the server
even calls `accept()`. That random wait (tens of ms) dwarfs the ~0.5 ms
crypto difference. The ordering is in fact already present in the §4 data,
in the lower tail where the server happened to be ready (from
`oran/results/e/e_tls.csv`, pooled over orders):

| variant | min | p1 | p5 | median |
|---|---:|---:|---:|---:|
| classical | 1.514 | 2.145 | 2.860 | 11.013 |
| vulnerable | 2.032 | 2.463 | 3.371 | 10.679 |
| fixed-ctx | 1.819 | 2.257 | 3.326 | 11.093 |
| fixed-keysep | 1.953 | 2.447 | 3.360 | 12.360 |

At p1/p5 classical is the fastest by ~0.4–0.5 ms; by the median the 30 ms
server back-off has scrambled the order. So the §4 median is the wrong
statistic for a crypto comparison on this server, not evidence that
ECDSA is slow.

**Corrected measurement** (`oran/scripts/e_crypto.sh`,
`oran/results/e_crypto/`). Same patched OpenSSL, same certificates, same
`tls_probe` client, but the peer is an **immediate-response**
`openssl s_server` (mutual TLS, `-Verify`) instead of netopeer2, and the
four variants are **interleaved** round by round (all four servers stay
up; the client rotates) so slow machine drift hits them equally. This
removes both confounders — the server scheduling wait and the ~0.5 ms
run-order drift seen as the §4 noise floor. 20 rounds × 50 trials = 1000
timed trials per variant, 100 warm-up each; all 4,000 trials negotiated
the expected scheme (SHA256 / SHA512) and succeeded.

| variant | n | p5 (ms) | median [95% CI] (ms) | vs classical (ms) [95% CI] |
|---|---:|---:|---|---|
| classical | 1000 | 1.449 | 2.095 [2.045, 2.164] | — |
| vulnerable (composite, `ctx=""`) | 1000 | 1.791 | 2.635 [2.561, 2.698] | **+0.540 [+0.436, +0.624]** |
| fixed-ctx (S1) | 1000 | 1.772 | 2.529 [2.466, 2.593] | **+0.434 [+0.340, +0.517]** |
| fixed-keysep (S3) | 1000 | 1.798 | 2.615 [2.567, 2.700] | **+0.521 [+0.431, +0.619]** |

Now the result is as theory predicts: **classical is distinguishably
fastest**, each composite variant is +0.43 to +0.54 ms slower, and every
difference interval excludes zero — this is the per-handshake cost of the
added ML-DSA-65 sign+verify (one each side), consistent with the ~0.3 ms
seen in the localhost PoC (§4.3) and with the µs-scale sign/verify costs
of RESULTS.md §5.2 (here the two directions and the two components add
up). The three composite variants are indistinguishable from one another
(medians within 0.11 ms, intervals overlapping): **S1 (session ctx) and
S3 (key separation) add no measurable handshake cost**, as expected, since
they change which bytes/keys are used, not the number of signature
operations.

Scope of this correction: it isolates the TLS handshake crypto cost; it
does **not** change the §4 finding that *end-to-end on netopeer2* the
signature cost is below the server's scheduling granularity. Both are
true — the composite signature costs ~0.5 ms of CPU per handshake, and on
this particular server that is invisible next to a 30 ms idle back-off.

## 5. Bytes on the wire (revisions5.md §6)

### 5.1 TLS layer (per-trial BIO counters, all timed trials)

| Probe | classical read / written | composite read / written (all three variants) | difference |
|---|---|---|---|
| `tls_probe` (handshake) | 702 / 729 B | 4011 / 4038 B | +3309 / +3309 B |
| `nc_probe` (through `<hello>`) | 4826 / 987 B | 8135 / 4296 B | +3309 / +3309 B |

The +3309 B in each direction is exactly one ML-DSA-65 signature per
CertificateVerify (the ECDSA part, ~71 B, is present in both schemes).

### 5.2 TCP segments and bytes (packet capture)

`tcpdump` cannot run here: in the host namespace it needs privileges that
are not available, and inside an unprivileged network namespace it aborts
when switching to its `tcpdump` user (`Couldn't change to 'tcpdump' uid=109`)
and segfaults with `-Z root`. The captures were therefore made with
`oran/scripts/pcap_capture.py` (EMULATED capture tool: `AF_PACKET` socket in
the namespace, standard pcap, readable with `tcpdump -r`) by
`oran/scripts/e_pcap.sh`, which runs the whole stack inside
`unshare -rn`, **untimed**, 20 connections per capture, `classical` vs
`vulnerable`. Loopback TSO/GSO were turned off in the namespace
(`ethtool -K lo tso off gso off`; logged in `pcap_run.log`): with them on,
the server flight appeared as one 4010-byte packet even at MTU 1500.

Median per connection (`oran/scripts/e_pcap_summary.py` →
`oran/results/e/pcap/pcap_summary.md`; segments include pure ACKs):

| Probe | MTU | classical: segments c→s / s→c, frame bytes | composite: segments c→s / s→c, frame bytes |
|---|---|---|---|
| handshake (`tls_probe`) | 65536 | 7 / 4, 2,704 B | 7 / 5, 9,388 B |
| handshake (`tls_probe`) | 1500 | 7 / 4, 2,704 B | 11 / 7, 9,784 B |
| through `<hello>` (`nc_probe`) | 65536 | 11 / 9, 7,172 B | 12 / 9, 13,857 B |
| through `<hello>` (`nc_probe`) | 1500 | 12 / 11, 7,371 B | 16 / 13, 14,384 B |

The timed runs (§4) used the host loopback with MTU 65536. The server→client
TCP payload in the handshake capture (1,245 vs 4,554 B) is larger than the
`tls_probe` read counter (702 vs 4,011 B) because the server sends two
NewSessionTicket messages after the handshake, which the probe does not read
before closing.

## 6. S3 provisioning cost (revisions5.md §7)

Measured by `openssl-poc/certs/make_keysep_tls_key.sh` with `TRIALS=100`
(2026-10-01 17:25; `oran/results/c3_s3_provisioning_100.log`,
`bench/results/keysep_overhead.csv`), the same run RESULTS4.md cites. Not
re-run for Task E: re-running regenerates the dedicated TLS key that the
`fixed-keysep` blocks used.

| Item | Measured |
|---|---|
| extra ECDSA P-256 private key (DER) | 121 B |
| extra TLS certificate (DER) | 294 B |
| ECDSA keygen (`openssl genpkey` CLI), median / p95, n=100 | 3.810 / 6.751 ms |
| certificate issuance (`openssl req -x509` CLI), median / p95, n=100 | 4.780 / 8.503 ms |

Per handshake, S3 adds nothing: `fixed-keysep` carries the same bytes as the
other composite variants (§5.1) and its latency is not distinguishable (§4).

## 7. Packet loss (revisions5.md §8, optional)

**Not re-run.** The earlier loopback packet-loss study (RESULTS.md §5.4) used
the PoC server, so its numbers do not describe this stack. Re-running the
same netem design here was not done in this pass: with the server's 30 ms
idle back-off dominating latency (§4), loss-induced retransmission delays
would need a separate analysis to be separated from server scheduling. The
capture setup of §5.2 (stack inside `unshare -rn`) is the basis on which it
could be added.

## 8. Deviations

1. **Server back-off dominates latency.** netopeer2's default
   `PS_BACKOFF_SLEEP` = 30 ms and `POLL_IO_TIMEOUT` = 10 ms were kept (the
   stack is measured as built); they make the composite signature cost not
   distinguishable. Rebuilding with smaller values would change the stack
   under test and was not done.
2. **`fixed-keysep` certificate validity.** The dedicated TLS certificate from
   `make_keysep_tls_key.sh` is valid for 3650 days, not ≤ 397 days as
   ETSI TS 104 107 cl. 4.2.3 requires (the base certificates in `oran/certs/`
   are 397 days).
3. **Tracked S3 key files changed.** The `TRIALS=100` provisioning run
   regenerated `openssl-poc/certs/keysep-*` (tracked); the dedicated ECDSA key
   is now `8147518d…`, while RESULTS3.md cites `7371a546…`.
4. **`nc_probe` SSL pointer.** To read the TLS byte counters, `nc_probe`
   defines `SSL_new()` in its own binary (linked with `-rdynamic`); this is
   symbol interposition inside the measurement client, not an LD_PRELOAD,
   and it only stores the pointer.
5. **`nc_probe` libyang search path.** libyang v5 loads `ietf-inet-types`
   from disk; `nc_probe` passes the installed module directories via
   `NC_PROBE_YANG_DIR`.
6. **Hostname.** `nc_probe` connects to `localhost` (libnetconf2 checks the
   server certificate's name); `tls_probe` connects to `127.0.0.1` and sets
   SNI `localhost` without a name check.
7. **Server errors per trial.** Both probes close without
   `<close-session>`, so netopeer2 logs `Communication socket unexpectedly
   closed` once per trial (after the timed interval).
8. **Capture tool.** TCP segments were captured with a project tool
   (`pcap_capture.py`), not tcpdump/tshark (§5.2), with loopback offloads off.
9. **Capture run shutdown.** After the last capture block, `reset.sh`
   reported the netopeer2-server (in the namespace) still alive after its
   10 s wait; a second `reset.sh` stopped it. All captures had completed.
10. **No CPU governor control.** The guest exposes no cpufreq; the governor
    could not be recorded or fixed.

## 9. Scope

- **Real:** netopeer2/libnetconf2/libyang/sysrepo/libssh at pinned upstream
  tags, as the NETCONF server and client library. **Not a production SMO**
  and not a production managed element; no operator network.
- **Patched:** OpenSSL 3.0.13 with the composite signature scheme
  (`0x0908`, an unassigned test codepoint) in libssl; the ML-DSA-65 key is a
  **sidecar** per process, not part of the X.509 certificate.
- **EMULATED:** the two measurement clients, the capture tool, and Context B
  (RESULTS4.md).
- Everything runs on one host over loopback (KVM guest); these numbers
  describe this stack on this machine, not any O-RAN deployment.

## 10. Raw outputs

- `oran/results/e/e_tls.csv`, `oran/results/e/e_hello.csv` — all trials
- `oran/results/e/summary.md` — output of `e_summarize.py`
- `oran/results/e/e_run.log`, `oran/results/e/env_{fwd,rev}.txt`
- `oran/results/e/<variant>_<run>_<order>/` — `gate_before/`, `gate_after/`,
  `server.log`, `server_maps.txt`, `client_maps_*.txt`, `loadavg.txt`,
  `probe_*.log`, `config.txt`, `restore.txt` (fixed-keysep)
- `oran/results/e/pcap/` — `*.pcap`, `pcap_run.log`, `pcap_summary.md`,
  per-block `server.log`, `*_probe.csv`
- `oran/results/e_crypto/` (§4.4) — `e_crypto.csv` (4,000 timed trials,
  interleaved, immediate server), `summary.md`, `env.txt`, per-variant
  `*_server.log` / `*_probe.log`; scripts `e_crypto.sh`, `e_crypto_summary.py`
- Scripts: `oran/scripts/{e_env.sh,e_setup.sh,e_run.sh,e_summarize.py,
  e_pcap.sh,pcap_capture.py,e_pcap_summary.py,tls_probe.c,nc_probe.c,
  run_gates.sh,reset.sh,make_keystore_xml.sh}`
