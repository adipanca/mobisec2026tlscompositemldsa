# revisions5.md — Task E: measurements on the real NETCONF/TLS stack

Instruction file for Claude CLI. Read `revisions4.md` and `RESULTS4.md` first. This
file only adds Task E and a short RESULTS4.md cleanup. It changes no earlier verdict.

## 0. Rules (bind every step)

- Report what the tools output. Never edit a CSV/log by hand, never drop outliers,
  never round toward an expected result. A difference inside the noise is reported as
  "not distinguishable", not as a win.
- Label every component `REAL` / `EMULATED` as in RESULTS4.md. The two measurement
  clients below are project code: label them `EMULATED (measurement client)`; the
  server is the real netopeer2 build.
- **No `hs_trace.so` (and no other LD_PRELOAD) in any timed run.** The tracer writes hex
  per handshake message and would contaminate latency. The tracer is used only in the
  separate gate runs of section 3.
- The stack silently falls back to classical ECDSA when the composite config is not
  applied (fail-open). Every timed block must therefore be guarded (section 3).
- Record: kernel, `lscpu`, CPU governor, load average before each block, OpenSSL build
  string, git/tag versions (as in RESULTS4.md), loopback MTU.

## 1. RESULTS4.md cleanup (do first, small)

1. Line "C3 S3 masih tertunda" in "Status akhir" is stale: S3 was run. Fix it.
2. The closing note of "Output mentah" ("keaslian skema composite tidak tercapai ...")
   is stale. Replace it with the final status.
3. Mark the "Bukti run" block (first C1 run, scheme 0x0403) as "historical, superseded".
4. Matrix note under the S3 row is wrong for ctx-aware: the observed message is
   `ctx length mismatch`, a ctx check before any ECDSA verification. Only `bare`
   (`tradVerify failed`) shows the effect of key separation. Rewrite the note: prefix-guard
   and ctx-aware rejections in the S3 row do not isolate S3; they would also reject with a
   shared key. Say that explicitly.
5. Provisioning was run with `TRIALS=1`; a single value is not a median. Re-run with
   `TRIALS>=100` and report median/p95 (see section 7), or relabel it "single measurement".

## 2. Variants and per-variant state

Variants: `classical` (0x0403, same certificate), `vulnerable`, `fixed-ctx` (S1),
`fixed-keysep` (S3). `fixed-prefix` is a Context-B-side guard, so its TLS path is
identical to `vulnerable`: say so in the results. Run `vulnerable` twice (separate runs)
and use the difference as a noise-floor control.

Write `oran/scripts/e_setup.sh <variant>` that, from a verified-clean state
(`reset.sh`, preflight), starts `netopeer2-server` WITHOUT tracer for that variant and
restores the base keystore/trust afterwards (use the four README import steps for
`fixed-keysep`; never delete `var/shm`). One variant at a time; never two servers on
the same sysrepo state.

## 3. Guards against silent fallback

- Before and after every block, run one traced session with the existing
  `run_gates.sh` for that variant and require the expected gate (0x0908 3387-3389 B for
  composite; 0x0403 78-80 B for classical). Store these gate files with the block.
- In the timed run, check without the tracer that the patched libssl is mapped in the
  server and in the client: `grep libssl /proc/<pid>/maps` must show the
  `oran-stack/ossl/lib` path, never `/lib/x86_64-linux-gnu`.
- Per trial, record the bytes the client read/wrote on the socket BIO
  (`BIO_number_read/written` on `SSL_get_rbio/wbio`). A composite handshake is about
  3.4 KB larger than classical; a trial whose bytes match the wrong scheme is flagged.

## 4. Two measurement clients (do not use `netopeer2-cli` per trial)

Process start-up of the CLI dominates and ruins the numbers.

1. **tls_probe (handshake only)**: C program linked against the patched libssl.
   Config via env like the real client (`OPENSSL_CONF`, per-process sidecar keys). One
   `SSL_CTX`, new socket + new `SSL` per trial, no session reuse. Timestamps with
   `clock_gettime(CLOCK_MONOTONIC_RAW)`: `t_tcp` (connect), `t_tls` (`SSL_connect`
   duration), then close. mTLS: present the client certificate.
2. **nc_probe (time to NETCONF hello)**: C program using the libnetconf2 v4.4.10 API
   (`nc_connect_tls`), measuring the whole call (TCP + TLS + `<hello>` exchange), then
   `nc_session_free`. Take the API names from the installed headers; do not guess.

Both write one CSV row per trial: `variant, run_id, order, trial, t_tcp_ns, t_tls_ns,
t_hello_ns, bytes_rd, bytes_wr, ok`. Failed trials stay in the CSV with `ok=0`.

## 5. Protocol

- n >= 500 timed trials per variant, per order. Warm-up of 50 trials per block is
  recorded in the CSV with a `warmup=1` flag and excluded only from the summary table,
  never deleted.
- Two orders: forward (classical, vulnerable, fixed-ctx, fixed-keysep) and reversed.
  Compare the same variant across orders to expose drift.
- Pin server and client to different cores (`taskset`), idle machine, same governor.
- Summary per variant and metric: median, p95, p5, relative spread ((p95-p5)/median),
  percentile-bootstrap 95% CI of the median (10,000 resamples), count of `ok=0`.
- Report the overhead of composite over classical on this stack and compare it with the
  earlier localhost PoC numbers, keeping those labelled "localhost PoC".

## 6. Bytes on the wire (E2)

- TLS-layer bytes: from the per-trial BIO counters (section 3), handshake only and
  through `<hello>`.
- TCP bytes and segments: `tcpdump -i lo -w x.pcap 'tcp port 6513'` then
  `tshark -r x.pcap -q -z conv,tcp`, composite vs classical, if privileges exist. If
  not, write "TCP segments not measured" and say why. State the loopback MTU used.

## 7. S3 provisioning cost (E4)

Re-run `openssl-poc/certs/make_keysep_tls_key.sh` with `TRIALS>=100`. Report key and
certificate sizes in bytes and median/p95 keygen and issuance time. Do not estimate.

## 8. Packet loss (optional)

The server is a real netopeer2 build, so the code path changed relative to the localhost
study. If time permits, re-run the same netem design (loopback MTU 1500, loss
{0,1,2,5,10}%, n=200 per cell, rotated, Wilson 95% intervals) with the same failure
definition as the earlier script. If skipped, write that the earlier loopback study was
not re-run and why.

## 9. Deliverables and acceptance

Write `RESULTS5.md` (or a new section of RESULTS4.md) with: variant table (which are
identical on the TLS path), the CSV paths, gate files per block, the summary tables of
section 5, bytes of section 6, provisioning of section 7, deviations, and a scope note
(no production SMO, ML-DSA key is a sidecar in a patched OpenSSL 3.0.13, Context B is
EMULATED, measurement clients are project code).

- [ ] No tracer in any timed run; libssl-path check recorded.
- [ ] Gate files before/after every block pass for the expected scheme.
- [ ] n >= 500 per variant per order, raw CSV kept, outliers kept.
- [ ] Noise-floor control (`vulnerable` run twice) reported.
- [ ] RESULTS4.md cleanup items of section 1 done.