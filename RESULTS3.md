# Results 3 — S3 (key separation) and re-verification

Status: deliverable of `revisions3.md` (2026-09-30). All numbers are from
the full `./run_all.sh` run of 2026-09-30, 07:31–07:43 UTC (log:
`run_all.log`), the same run as RESULTS.md §5 and §9. Same structure and
honesty rules as `RESULTS.md`: every TRUE/FALSE below is quoted verbatim
from a saved ProVerif log, and every number traces to a saved CSV or log.
Everything here is a symbolic model plus a localhost PoC on patched
OpenSSL 3.0.13 with a sidecar ML-DSA key; no O-RAN or deployment claim is
made (§6).

**S3 — key separation.** The classical component of each TLS composite key
is generated fresh for TLS and is never one of the keys a second verifier
("Context B") trusts:

```
S3 (provisioning, server):  (pk_{s,T}, sk_{s,T}) <- Trad.KeyGen()  fresh, TLS-only;
                            require pk_{s,T} not in K_B
S3 (provisioning, client):  (pk_{c,T}, sk_{c,T}) <- Trad.KeyGen()  fresh, TLS-only;
                            require pk_{c,T} not in K_B
```

It is a provisioning-time rule, not a per-handshake step. Added to
`diagram.md` as §5 "S3 — key separation" and to its §7 variants table.

---

## 1. What the `fixed_*.log` files are (Task A)

Task A was done first and changed nothing until its outcome was clear.

**The files differ from how `revisions3.md` describes them.** Checked in
`proverif/results/` before any change:

- `fixed_prefix.log`, `fixed_ctx.log`, `fixed_ctx_bare.log`, `vuln.log`
  each contain **three** queries (Q1–Q3). `fixed_prefix.log` and
  `fixed_ctx.log` show Q2/Q3 **true**; `fixed_ctx_bare.log` and
  `vuln.log` show them false. These are the real variant models.
- The files with a **fourth** query `not event(ContextBAccepts(m_2,s_2))`
  and Q2/Q3 false were the four `sanity_<variant>.log` files
  (`sanity_vuln`, `sanity_fixed_prefix`, `sanity_fixed_ctx`,
  `sanity_fixed_ctx_bare`), not `fixed_*.log`.
- There is no `prefix.log` or `ctx.log`.

**What each file models (from the sources).**

| Log | Produced by | Model | Mitigation on | Toggled |
|---|---|---|---|---|
| `vuln.log` | `check_models.sh` | `tls13_certverify_vuln.pv` | none (`ctx=""`, bare Context B) | — |
| `fixed_prefix.log` | `check_models.sh` | `tls13_certverify_fixed_prefix.pv` | S2 prefix-guard at Context B | Context B only |
| `fixed_ctx.log` | `check_models.sh` | `tls13_certverify_fixed_ctx.pv` | S1 `ctx = h(r_c, r_s)`, ctx-aware Context B | `ctxFor` and Context B |
| `fixed_ctx_bare.log` | `check_models.sh` | `tls13_certverify_fixed_ctx_bare.pv` | S1, bare Context B | `ctxFor` only |
| `sanity_<variant>.log` (old) | `check_models.sh`, temporary copy | the variant model **with its guard/ctx check unchanged**, plus one honest legacy signer that signs a message legitimately meant for Context B, plus a reachability query | same as the variant | adds a legitimate signer; removes nothing |

**Decision: (a), non-vacuity probes, with one correction.** The probes
were *not* runs with the guard or ctx check disabled: they are the fixed
models plus a legitimate signer. Their Q2/Q3 read "false" because that
signer's own message is not flagged as intended for Context B, so its
acceptance counts as a violation by construction. The traces confirm
this: in `sanity_fixed_prefix.log` the event that falsifies Q2 is
`ContextBAccepts(legacyMsg[],tradSign(trskS[],legacyMsg[]))`, and in
`sanity_fixed_ctx.log` it is Context B accepting its own
`buildMprime(prefixConst[],labelConst[],ctxOtherConst[],PH(legacyMsg[]))`
— in neither case a spliced TLS `M'`. So there is no contradiction with
`fixed_prefix.log` / `fixed_ctx.log`, and Task B could proceed.

**Renaming (Task A step 4).** `revisions3.md` itself now uses `sanity_`
for a real model (`sanity_keysep_shared`), so the probes were renamed to
`proverif/results/probe_nonvacuity_<variant>.log`, and the probe copies
now carry **only** the reachability query (the Q1–Q3 lines that were
false by construction are dropped from them). No verdict of any variant
model changed; re-run results:

```
probe_vuln:           RESULT not event(ContextBAccepts(m_2,s_2)) is false.
probe_fixed_prefix:   RESULT not event(ContextBAccepts(m_2,s_2)) is false.
probe_fixed_ctx:      RESULT not event(ContextBAccepts(m_2,s_2)) is false.
probe_fixed_ctx_bare: RESULT not event(ContextBAccepts(m_2,s_2)) is false.
```

## 2. Verdict table, all variants (ProVerif 2.05)

Run with `proverif/check_models.sh` (`proverif -lib proverif/lib_composite
<model>.pv`); logs in `proverif/results/<variant>.log`. Exact log lines:

| Variant | TLS key vs Context B key | Context B | ctx | Q1 | Q2 | Q3 | Non-vacuity |
|---|---|---|---|---|---|---|---|
| `vuln` | shared | bare | `""` | `event(PeerAcceptsTLS(c)) ==> event(SignedTLS(c)) is true.` | `event(ContextBAccepts(m_2,s_2)) ==> event(IntendedForContextB(m_2,s_2)) is false.` | `event(AuthenticatedViaContextB(id_2)) ==> event(IntendedAuthContextB(id_2)) is false.` | probe: `not event(ContextBAccepts(m_2,s_2)) is false.` |
| `fixed_prefix` | shared | prefix-guard (S2) | `""` | `event(PeerAcceptsTLS(c_2)) ==> event(SignedTLS(c_2)) is true.` | `… is true.` | `… is true.` | probe: `… is false.` |
| `fixed_ctx` | shared | ctx-aware | `h(r_c,r_s)` (S1) | `… is true.` | `… is true.` | `… is true.` | probe: `… is false.` |
| `fixed_ctx_bare` | shared | bare | `h(r_c,r_s)` (S1) | `… is true.` | `… is false.` | `… is false.` | probe: `… is false.` |
| **`fixed_keysep`** | **separate (S3)** | ctx-aware | `""` | `event(PeerAcceptsTLS(c)) ==> event(SignedTLS(c)) is true.` | `event(ContextBAccepts(m_2,s_2)) ==> event(IntendedForContextB(m_2,s_2)) is true.` | `event(AuthenticatedViaContextB(id_4,m_2)) ==> event(IntendedAuthContextB(id_4,m_2)) is true.` | inline: `not event(ContextBAccepts(m_2,s_2)) is false.` |
| **`fixed_keysep_bare`** | **separate (S3)** | bare | `""` | `… is true.` | `… is true.` | `… is true.` | inline: `… is false.` |
| **`sanity_keysep_shared`** | **shared** (control) | bare | `""` | `… is true.` | `event(ContextBAccepts(m_2,s_2)) ==> event(IntendedForContextB(m_2,s_2)) is false.` | `event(AuthenticatedViaContextB(id_4,m_2)) ==> event(IntendedAuthContextB(id_4,m_2)) is false.` | inline: `… is false.` |
| **`fixed_all`** | **separate (S3)** | prefix-guard (S2) | `h(r_c,r_s)` (S1) | `event(PeerAcceptsTLS(c_2)) ==> event(SignedTLS(c_2)) is true.` | `… is true.` | `… is true.` | inline: `… is false.` |
| `negative_control` | — | — | — | — | — | — | `not attacker(secretCanary[]) is false.` |

(`…` abbreviates the same query text as the row above it; the full lines
are in the logs.)

**S3 findings.**

1. **S3 closes the gap for a bare, unmodifiable Context B** —
   `fixed_keysep_bare` Q2/Q3 true — the case S1 cannot cover
   (`fixed_ctx_bare` false).
2. **The control reproduces the attack.** `sanity_keysep_shared`, which
   differs from `fixed_keysep_bare` *only* in the key relationship
   (`let skBS = trskS` instead of `new skBS: tradsk`, same for the client
   side), gives Q2/Q3 false. Its trace is the V1/V2 splice: Context B
   accepts `buildMprime(prefixConst[],labelConst[],emptyCtx[],
   PH(cvContent(clientRole[],…)))`, obtained with `projT`. So it is the key
   separation, not another change, that closes the gap.
3. **Every S3 model is non-vacuous**: each contains a genuine Context B
   signer and its inline `not event(ContextBAccepts(m_2,s_2))` is false
   (Context B does accept legitimate input).
4. **Attacker unchanged**: same network channel and Dolev-Yao capabilities
   as `vuln.pv`; the only additional public data are Context B's public
   keys and the genuine Context B signer's signatures, present in the
   shared control too. `check_models.sh` confirms no derivation in any
   model gives the attacker a secret key (`mlsk*`, `trsk*`, `skB*`).
5. **Close to definitional, as expected.** With distinct keys, a
   signature under `sk_{s,T}` cannot verify under `pk_B` in the symbolic
   model, so the true verdicts follow almost directly from the key
   separation. The value is coverage — S3 protects the bare Context B
   without touching it — not a new cryptographic finding.

## 3. PoC accept/reject matrix (Task C1)

`openssl-poc/attacker/splice_replay_keysep.sh` (log:
`openssl-poc/logs/splice_replay_keysep.log`): the same splice with the
same `composite_demo` primitives as `splice_replay.sh` (real liboqs
ML-DSA-65 + OpenSSL ECDSA-P256), once with Context B trusting the TLS
party's own ECDSA key (**shared**) and once with Context B trusting only
its own key (**separate**, S3).

| Key relation | bare ← `ctx=""` material (vuln) | prefix_guard ← `ctx=""` (S2) | ctx_aware ← session ctx (S1) | bare ← session ctx (S1 vs bare) | Genuine Context B signer accepted (bare / prefix_guard / ctx_aware) |
|---|---|---|---|---|---|
| shared | **accept** | reject | reject | **accept** | accept / accept / accept |
| separate (S3) | reject | reject | reject | reject | accept / accept / accept |

- The shared row reproduces `splice_replay.sh` (RESULTS.md §4).
- With S3 every splice is rejected, including both bare cells.
- The genuine-signer column is the non-vacuity check: a message legitimately
  signed with Context B's key is accepted by every flavor in both rows.
- In the separate row the prefix_guard and ctx_aware cells reject at
  their structural check *before* ECDSA verification (`input starts with
  composite Prefix (SS9.4 guard)`, `ctx value mismatch`); S3's own effect
  is what the two bare cells show (`REJECT (tradVerify failed)`).

**Genuine TLS handshake with the dedicated key (Task C2).** A dedicated,
TLS-only ECDSA key and composite key set were provisioned with
`openssl-poc/certs/make_keysep_tls_key.sh` (`certs/keysep-*`), which
`run_all.sh` runs every time, so each run provisions a new TLS-only key
(this run: ECDSA public key SHA-256 prefix `7371a546bfd0097f`, vs
`bae3bb2e6ab616e3` for the shared key). With it:

- **Gate 2:** 6/6 (`openssl-poc/logs/tls_handshake_keysep.log`: the three
  variants complete; the three negative controls abort with
  `tls_process_cert_verify:bad signature`).
- **SignatureScheme:** the client offers only `mldsa65_ecdsa_p256_sha512`
  (`0x0908`) and the handshakes complete, so `0x0908` is what was
  negotiated.
- **Negotiated group and CertificateVerify size**
  (`openssl-poc/logs/cv_length_keysep.log`, 30 handshakes per key):

| TLS key | Group (`Server Temp Key`) | CertificateVerify message bytes | Verify |
|---|---|---|---|
| shared | X25519, 253 bits (30/30) | 3387 ×10, 3388 ×14, 3389 ×6 | 0 (ok) 30/30 |
| dedicated (S3) | X25519, 253 bits (30/30) | 3387 ×2, 3388 ×21, 3389 ×7 | 0 (ok) 30/30 |

The CertificateVerify length is unchanged by S3; it varies by 1–2 bytes
per handshake with either key because the ECDSA component is
DER-encoded (see §5).

## 4. Benchmarks and S3 overhead (Tasks C3–C5)

**Handshake latency** (`bench/run_handshake_bench.sh`, same harness as
RESULTS.md §5.3: `tls_server` + `tls_client`, ClientHello → server
Finished, n=500 per variant). `fixed_keysep` is the VULNERABLE TLS
configuration (`ctx=""`) with the dedicated key and certificate. Run in
both orders because run order was the main noise source in RESULTS.md §9:

| Run | VULNERABLE | FIXED-prefix | FIXED-ctx | **FIXED-keysep** | Median spread |
|---|---|---|---|---|---|
| forward (`handshake_bench_keysep_n500.csv`) — median / mean / p95 (ms) | 1.093 / 1.145 / 1.385 | 1.071 / 1.133 / 1.364 | 1.094 / 1.142 / 1.375 | **1.091 / 1.197 / 1.829** | 2.2% (1.071–1.094) |
| reversed (`handshake_bench_keysep_n500_reversed.csv`) | 1.092 / 1.126 / 1.334 | 1.137 / 1.206 / 1.665 | 1.155 / 1.257 / 1.579 | **1.128 / 1.184 / 1.486** | 5.8% (1.092–1.155) |

S3 adds no per-handshake operation, and the measured `fixed_keysep`
median lies inside the range of the other three variants in both orders
(second-fastest of the four in both: 1.091 ms forward, 1.128 ms reversed).
The reversed run's 5.8% median spread is wider than in the other runs
and is driven by FIXED-ctx (1.155 ms) versus VULNERABLE (1.092 ms), two
configurations that differ only by a nanosecond-scale ctx derivation
(RESULTS.md §5.2), so it is run noise rather than a variant cost. These
CSVs come from the same run as RESULTS.md §5.3 but are separate files, so
their medians differ slightly from §5.3's.

**S3 provisioning overhead** (`bench/results/keysep_overhead.csv`,
measured by `make_keysep_tls_key.sh`):

| Item | Measured |
|---|---|
| Extra ECDSA P-256 private key (DER) | 121 bytes |
| Extra TLS certificate (DER) | 293 bytes (294 in an earlier provisioning run: the ECDSA signature in the certificate is DER-encoded, ±1 byte) |
| ECDSA P-256 keygen, `openssl genpkey` CLI, median / p95 (n=50) | 3.652 / 4.414 ms |
| Certificate issuance, `openssl req -x509` CLI, median / p95 (n=50) | 4.843 / 5.838 ms |
| ML-DSA-65 sidecar key (1952 B public, 4032 B secret) | unchanged — every composite key needs one, with or without S3 |

The timings are per CLI invocation (they include process start-up) and
cover local self-signed issuance, not a CA round-trip. On the wire S3
changes nothing: the Certificate message carries a key of the same type
and size, and CertificateVerify is unchanged (§3).

**Packet loss (Task C5).** S3 adds no per-handshake operation and does not
change the handshake code path (the only runner changes make the
certificate/key paths configurable, defaults unchanged), so the packet-loss
benchmark was not extended with an S3 configuration. It did run again as
part of the full `run_all.sh` pass; the refreshed results and their
interpretation are in RESULTS.md §5.4.

## 5. Deviations from the expectations in `revisions3.md`

1. **Task A premise.** The four-query, Q2/Q3-false logs were the
   `sanity_*.log` probes, not `fixed_*.log`; `prefix.log`/`ctx.log` do not
   exist; and the probes did *not* disable the guard/ctx check (§1).
   Outcome (a); probes renamed to `probe_nonvacuity_*.log` (not
   `sanity_*`, to avoid clashing with the new `sanity_keysep_shared`
   model) and reduced to their reachability query.
2. **Q3 events carry the message in the S3 models.** Rule 3 asks to keep
   the same events. The event *names* are unchanged, but in the four S3
   models Q3 is `event(AuthenticatedViaContextB(id, m)) ==>
   event(IntendedAuthContextB(id, m))`, not the id-only form: with the
   genuine Context B signer required by rule 1, an id-only Q3 is
   satisfied by any genuine intent for the same id, so even the
   shared-key control could not show the attack on Q3. The four original
   models (no genuine signer) keep the id-only Q3, where the two forms
   coincide.
3. **`fixed_keysep` Context B flavor.** `revisions3.md` does not name it;
   ctx-aware was chosen by analogy with `fixed_ctx` / `fixed_ctx_bare`,
   so that `fixed_keysep` / `fixed_keysep_bare` mirror that pair.
4. **CertificateVerify size.** Expected 3388 bytes; measured 3387–3389
   bytes with *both* the shared and the dedicated key (§3), because the
   ECDSA component is DER-encoded (70–72 bytes). 3388 is the most common
   value but not constant; S3 does not change it.
5. **Negotiated group is X25519**, as in all earlier runs (patched
   OpenSSL 3.0.13 has no hybrid KEM group); reported as observed.
6. **S2 in the PoC vs the model.** The PoC's `prefix_guard` checks
   `Prefix` alone (SIGS §9.4's wording, `composite_demo.c`, unchanged per
   `revisions3.md` §"no change to the splice/replay logic"); the ProVerif
   S2 checks `Prefix ‖ Label` (`diagram.md` §5). For the composite `M'`
   used here both reject.
7. **Syntax fix during Task B.** The first run of `fixed_keysep.pv`
   failed with `ctxOtherConst not declared` (used by the genuine signer
   before its declaration); the declaration was moved up. No query,
   assumption or process changed.
8. **Overhead timings** are CLI-process timings of local, self-signed
   issuance (§4), not in-library or CA-issuance costs.
9. **Everything was re-run in one full `run_all.sh` pass** (2026-09-30,
   07:31–07:43 UTC) after the S3 changes, and both RESULTS.md and this file
   were updated from it; the earlier per-component S3 runs were
   superseded. The packet-loss benchmark was part of that full run (it is
   in `run_all.sh`), although the handshake code path did not change.

No expectation in `revisions3.md` failed: Q2/Q3 true in `fixed_keysep`,
`fixed_keysep_bare` and `fixed_all`; false in `sanity_keysep_shared`;
every non-vacuity query false (reachable); PoC shared row accepts the
splice at bare Context B and the separate row rejects it everywhere.

## 6. Scope

- Symbolic results: ProVerif 2.05, Tier-0 Dolev-Yao attacker, no key
  compromise; models cover only the composite CertificateVerify and its
  reuse at Context B (`diagram.md` §1).
- PoC: localhost only, patched OpenSSL 3.0.13 (`0x0908` in libssl, an
  unassigned codepoint used as a test value), ML-DSA-65 as a sidecar key
  next to an ECDSA-only X.509 certificate, liboqs ML-DSA-65, classical
  X25519 key exchange.
- Context B in the PoC is `composite_demo context_b`, an emulated verifier,
  not a real legacy application.
- No O-RAN component is involved, and nothing here is a claim about any
  O-RAN deployment.
