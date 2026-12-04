# Results

Status: README §7 Phase 8 deliverable. Written for direct reuse in the
paper's Evaluation section. Framing follows the Honesty rule (README §0):
non-separability of hybrid signatures is **not** this project's discovery
(Bindel & Hale, eprint 2023/423, defined WNS/SNS; the IETF drafts already
discuss it in §9.2.3/§9.3/§9.4). This project's contribution is (1) the
first symbolic, protocol-level analysis of **composite-signature
non-separability specifically inside TLS 1.3's `CertificateVerify`
domain separation** (`ctx=""` interacting with TLS's own context string)
— distinct from prior formal work on post-quantum TLS, which has so far
analyzed hybrid **key exchange** (KEMTLS via Tamarin [CHSW22]; AWS-style
hybrid PQ TLS 1.2 via Maude-NPA [TDEO23] and further symbolic analysis
[SAV-HPQ12]) rather than
hybrid **signatures** (see Related Work below); (2) a real-implementation
reproduction on current ML-DSA-65 + ECDSA-P256 primitives, including a
measured, negotiated TLS 1.3 handshake on a locally patched OpenSSL
3.0.13 (§4, §9); (3) O-RAN/AI-RAN contextualization (§1.1). Every numeric
or TRUE/FALSE claim below is backed by a saved log or CSV under
`proverif/results/`, `openssl-poc/logs/`, or `bench/results/`.

**Related Work (for the paper).** Formal analysis of post-quantum TLS
exists, but it targets hybrid *key exchange*, not hybrid *signatures*:
Celi, Hoyland, Stebila & Wiggers [CHSW22] verify KEMTLS — which replaces
handshake signatures with KEM-based authentication — in Tamarin; Tran,
Do, Escobar & Ogata [TDEO23] and [SAV-HPQ12] analyze hybrid (ECDH + PQ
KEM) key exchange in TLS **1.2**. None models a composite/hybrid
signature scheme or its interaction with TLS 1.3 `CertificateVerify`
domain separation. The non-separability notions this project checks
symbolically come from Bindel & Hale [BH23], who define them
computationally; this project's scope is the protocol-level instantiation
of that gap, not the notion itself.

- [CHSW22] S. Celi, J. Hoyland, D. Stebila, T. Wiggers, *A tale of two
  models: formal verification of KEMTLS via Tamarin*, IACR ePrint
  2022/1111 — https://eprint.iacr.org/2022/1111
- [TDEO23] D. D. Tran, C. M. Do, S. Escobar, K. Ogata, *Hybrid
  post-quantum Transport Layer Security formal analysis in Maude-NPA and
  its parallel version*, PeerJ Computer Science 9:e1556, 2023 —
  https://peerj.com/articles/cs-1556/
- [SAV-HPQ12] *Symbolic Analysis and Verification of Hybrid Post-Quantum
  TLS 1.2*, IEEE (journal) — https://ieeexplore.ieee.org/document/11496652/
  (title and TLS 1.2 key-exchange scope confirmed via search; authors and
  volume not retrievable from IEEE Xplore at time of writing — fill in
  before submission)
- [BH23] N. Bindel, B. Hale, IACR ePrint 2023/423 (already cited above)

---

## 1. Headline finding

Under a **pure Dolev-Yao network attacker with no cryptographic
compromise** (docs/threat-model.md §2, "Tier-0"), the combination of (a)
Weak Non-Separability of the composite combiner (`draft-ietf-lamps-pq-composite-sigs-19`
§9.2.3) and (b) the TLS draft's `ctx=""` mandate
(`draft-reddy-tls-composite-mldsa-10` lines 305-311) is sufficient to let
an attacker extract the traditional (ECDSA) component from a genuine,
honestly-produced composite `CertificateVerify` signature and have it
accepted by a second, honest-but-separate verifier trusting the same
traditional key (a realistic, if spec-forbidden — SIGS §9.3 — key-reuse
scenario). **No cryptographic assumption is broken to achieve this** —
not even the classical (ECDSA) component. This is confirmed independently
by:

1. **ProVerif** (symbolic, `proverif/tls13_certverify_vuln.pv`): Q2/Q3
   FALSE with a concrete derivation trace, built entirely from public
   projection/reconstruction operations — no secret key term appears in
   the trace (`proverif/results/vuln.log`).
2. **Real cryptography** (`openssl-poc/composite/composite_demo`, real
   liboqs ML-DSA-65 + real OpenSSL 3.0.13 ECDSA-P256): the identical
   splice/replay succeeds against a bare Context B
   (`openssl-poc/logs/splice_replay.log`, check 1).

The two substrates agree exactly — no reconciliation was needed (README
Phase 6 hard gate satisfied on the first real-implementation run).

**Why a spec-forbidden configuration still matters (defense in depth).**
The key-reuse scenario above is prohibited by the specification (SIGS
§9.3: "key reuse MUST be avoided"), but `ctx=""` removes the one
**enforced, protocol-level** barrier that would otherwise still block
reuse when an operational misconfiguration, a key-rollover overlap, or a
legacy consumer causes reuse to happen anyway. The threat model here is
not "an attacker defeats a compliant deployment" — it is "a single common
misconfiguration (key reuse across a composite and a non-composite
verifier) escalates from a policy violation into an exploitable
impersonation, because TLS's chosen encoding (`ctx=""`) provides zero
cryptographic backstop once the policy is violated." The specification
itself does not treat its prohibition as sufficient: §9.3 names the exact
temptation ("it might be tempting for an operator to take an
already-deployed RSA key pair and combine it with an ML-DSA key pair")
and then adds revocation guidance "because the possibility of key reuse
exists even though forbidden in this specification"; §9.4 then offers
the Prefix-guard to "cautious implementers" as "an extra protection
against taking a composite signature and splitting it back into
components" — i.e. a backstop that exists precisely for the case the
prohibition fails to prevent. This project quantifies what is lost when
that backstop is also absent.

### 1.1 A concrete Context B: legacy O1/A1 consumers during PQC migration

*Confidence: plausible transitional deployment pattern — not a pattern
any O-RAN/ETSI specification is shown here to prescribe.* During a phased
PQC migration, an O-RAN SMO's O1 NETCONF/TLS interface (TLS requirements
for NETCONF on O1: ETSI TS 104 107 V9.0.0 = O-RAN.WG11 Security Protocols
Specification v09, clause 4.2) may be upgraded to composite ML-DSA
authentication while a legacy O1/A1 consumer — an older rApp, an
unpatched near-RT RIC component, or a third-party xApp not yet able to
parse the composite bundle — continues to verify only a traditional
(ECDSA) certificate for the same operator identity. If the operator
builds the composite key by reusing the already-deployed ECDSA key (the
exact shortcut SIGS §9.3 describes and forbids), that legacy consumer is
precisely the bare "Context B" of §1 and §2: a format-oblivious verifier
of the same traditional key. Running traditional and PQ/hybrid
credentials side by side during migration is an anticipated
coexistence state in migration guidance (e.g. ETSI TR 103 619's staged
migration with parallel classical and quantum-safe certificate chains;
`draft-reddy-pquip-pqc-signature-migration-00` §5/§8.1 on dual
certificates and mixed-trust clients), although that guidance uses
**separate** keys — the key sharing is the misconfiguration this
section's threat model assumes, not something the guidance recommends.

What the spot-check did **not** find: ETSI TS 104 107 V9.0.0 contains no
text on post-quantum cryptography, hybrid/composite certificates, or
migration phasing (checked by full-text search of the published PDF), so
it is cited only for the O1 NETCONF/TLS interface, not for any PQC
mandate. O-RAN WG11 has PQC study work under way, but no published WG11
guardrail against composite/traditional key sharing was found. That
absence is the gap this section points at, stated as an observation from
a spot-check, not a full literature review.

## 2. Secondary finding: prefix-guard and ctx-binding are not interchangeable

`draft-ietf-lamps-pq-composite-sigs-19` offers two candidate mitigations:
Prefix-guard (§9.4) and ctx-binding (§2.2/§9.3, hedged: "This
specification does not endorse such uses, and per-application security
analysis is needed to determine the extent to which this provides
mitigation, if any"). This project provides that per-application
analysis and finds the two mitigations defend against **different**
adversary classes, confirmed both symbolically and with real crypto:

| Mitigation | Defends against a **bare**, format-oblivious "other verifier" (a legacy consumer that never parses Prefix/Label/ctx) | Defends against a **ctx-aware** "other verifier" (a fellow Composite-ML-DSA consumer of the same key, expecting its own distinct `ctx`) |
|---|---|---|
| Prefix-guard | **Yes** | Yes (guard runs regardless of ctx-awareness) |
| ctx-binding alone (TLS-side change only, no coordination with the other verifier) | **No** | Yes |

Concretely: `tls13_certverify_fixed_ctx_bare.pv` — literally the
FIXED-ctx TLS-side change, replayed against the SAME bare Context B used
in the vulnerable/prefix-guard files — reproduces Q2/Q3 **FALSE**,
identical to the fully vulnerable variant
(`proverif/results/fixed_ctx_bare.log`). The real-crypto PoC confirms
this with actual signature bytes (`splice_replay.log`, check 4: material
signed under a fresh session-bound `ctx` is still accepted by a bare
Context B). **Practical implication for implementers**: re-introducing a
non-empty `ctx` on the TLS side alone is not a safe substitute for
Prefix-guard unless every other consumer of the same traditional key is
independently upgraded to check that `ctx` — a much stronger,
cross-organizational coordination requirement than a local Prefix-guard
patch (SIGS §9.4), which needs no coordination with the TLS side at all.

## 3. ProVerif results (Phases 2-4)

Built ProVerif 2.05 from source (CLI only, `-nointeract`, no GTK
dependency — see `openssl-poc/setup/README.md`). Run by
`proverif/check_models.sh` (`proverif -lib proverif/lib_composite
<model>.pv`); full logs in `proverif/results/*.log`.

**Models aligned to `diagram.md` (2026-09-30).** The models now follow the
protocol spec in `diagram.md` exactly; the earlier versions (commit
`6e7c804`) gave the same verdicts. What the aligned models contain:

- **Signed object (§2):** `content = cvContent(role, H(r_c, r_s,
  Certificate…))`, the RFC 8446 §4.4.3 CertificateVerify input with the
  role string, and `M' = buildMprime(Prefix, Label, ctx, PH(content))`,
  signed as `σ = compose(ML-DSA.Sign(sk_ML, M', ctx=Label),
  Trad.Sign(sk_T, M'))` and verified in AND-mode.
- **V1 (§3):** `compose` with public destructors `projML`/`projT` — the
  traditional component is extractable from σ with no secret.
- **V2 (§4):** `ctx = ""` makes `M'` publicly reconstructible.
- **S1 (§5):** `ctx = h(r_c, r_s)` (`ctxHash`, modeling
  `trunc16(SHA-256("COMPOSITE-TLS-CTX" ‖ r_c ‖ r_s))`), computed *before*
  `M'` is built, so `M'` is built over the S1 ctx (§8.2).
- **S2 (§5):** Context B rejects any `m` beginning with `Prefix ‖ Label`
  before `Trad.Verify`. SIGS §9.4's own guard checks `Prefix` alone; in
  this single-algorithm model the two are equivalent, since every
  composite `M'` carries the one Label.
- **mTLS (§8.4):** both the server's and the client's CertificateVerify
  are modeled, and a Context B runs for *each* side's traditional key.
- **Scope (§1):** no KEM/ECDHE, key schedule, Finished or record layer —
  they do not affect the non-separability result.

| File | Context B | ctx | Q1 (composite auth) | Q2 (cross-context non-separability) | Q3 (impersonation at Context B) |
|---|---|---|---|---|---|
| `tls13_certverify_vuln.pv` | bare | `""` (V2) | TRUE | **FALSE (trace)** | **FALSE (trace)** |
| `tls13_certverify_fixed_prefix.pv` | prefix-guard (S2) | `""` | TRUE | TRUE | TRUE |
| `tls13_certverify_fixed_ctx.pv` | ctx-aware | `h(r_c, r_s)` (S1) | TRUE | TRUE | TRUE |
| `tls13_certverify_fixed_ctx_bare.pv` | bare | `h(r_c, r_s)` (S1) | TRUE | **FALSE (trace)** | **FALSE (trace)** |
| `tls13_certverify_fixed_keysep.pv` (S3) | ctx-aware, trusts only its own `pk_B` | `""` | TRUE | TRUE | TRUE |
| `tls13_certverify_fixed_keysep_bare.pv` (S3) | bare, trusts only its own `pk_B` | `""` | TRUE | TRUE | TRUE |
| `tls13_certverify_sanity_keysep_shared.pv` (S3 control) | bare, trusts the TLS key | `""` | TRUE | **FALSE (trace)** | **FALSE (trace)** |
| `tls13_certverify_fixed_all.pv` (S1+S2+S3) | prefix-guard, trusts only its own `pk_B` | `h(r_c, r_s)` | TRUE | TRUE | TRUE |

Every observed verdict equals the expected verdict in `diagram.md` §7.
The four S3 rows (**key separation**, `revisions3.md`: the TLS composite
key's classical component is fresh and TLS-only, never in the key set
`K_B` a second verifier trusts) each contain a genuine Context B signer
and an inline non-vacuity query, which is FALSE (reachable) in all four;
their Q3 is stated per accepted message
(`AuthenticatedViaContextB(id, m) ==> IntendedAuthContextB(id, m)`). S3
closes the gap even for a bare, unmodifiable Context B
(`fixed_keysep_bare`), which S1 cannot (`fixed_ctx_bare`); the control
`sanity_keysep_shared`, which differs only in the key relationship,
reproduces the attack. Full S3 results — models, PoC matrix, handshake
and overhead numbers — are in `RESULTS3.md`.
`negative_control.pv`: `not attacker(secretCanary)` is **FALSE** as
required (we deliberately publish the value) — confirms the query engine
is discriminating.

**Attack traces (diagram.md §9).** For each FALSE query the attacker
takes an honestly produced composite σ from the network, applies `projT`
to obtain σ_T (V1), rebuilds the public `M'` from Prefix, Label, the
public ctx (`""`, or `h(r_c, r_s)` from the observed nonces) and
`PH(content)`, and presents `(M', σ_T)` to Context B. The secret keys
appear only inside signatures produced by the honest parties;
`check_models.sh` confirms no derivation gives the attacker a secret key.
In both FALSE variants ProVerif's shortest attack uses the *client's*
CertificateVerify, i.e. the gap is symmetric under mutual TLS.

**Non-vacuity check.** In the fixed variants no honest party ever signs
for Context B, so a TRUE Q2 could in principle come from an unreachable
accept path rather than a blocked attack. `check_models.sh` therefore
also runs a copy of each model with one honest legacy signer producing a
message legitimately meant for Context B (a plain message; for the
ctx-aware Context B, a composite-shaped message with its own ctx_B) and
checks that `ContextBAccepts` is reachable: it is, in all four variants
(`proverif/results/probe_nonvacuity_*.log`, which contain only that
reachability query). The fixed variants' TRUE results therefore mean the
splice is rejected, not that Context B is dead code. The S3 key-separation
variants and their control are reported in `RESULTS3.md`.

Q1 holding TRUE in every variant, including the two FALSE-with-trace
ones, confirms the finding is precisely scoped: the composite AND-mode
verifier at the TLS peer is never fooled (ML-DSA remains unbreakable
throughout, per the project's non-goals); the entire vulnerability lives
in cross-context reuse at a second, separate verifier.

## 4. Real-implementation validation (Phases 5-6)

**Finding that reshaped this phase**: `oqs-provider`'s current release
removed composite signature support entirely (PR #687); its last
composite implementation tracked `draft-ietf-lamps-pq-composite-sigs`
version 02, far behind the version 19 this project is grounded in.
Per README §10's Honesty Exits clause, this project used a **controlled
reproduction** instead of oqs-provider's (unavailable) native composite
TLS integration: a purpose-built combiner
(`openssl-poc/composite/composite_demo.c`) implementing
`id-MLDSA65-ECDSA-P256-SHA512` (SIGS lines 1841-1864: PH=SHA-512,
Label=`COMPSIG-MLDSA65-ECDSA-P256-SHA512`, traditional algorithm
ecdsa-with-SHA256/secp256r1) directly against **real** liboqs ML-DSA-65
and **real** OpenSSL 3.0.13 ECDSA-P256 primitives. This is explicitly
**not** a claim of "production TLS stack" validation — it validates that
the combiner-level vulnerability reproduces against genuine signature
bytes and genuine EVP verification calls, one layer below where a full
negotiated TLS 1.3 handshake would sit. Full setup/versions/commit pins:
`openssl-poc/setup/README.md`.

`openssl-poc/attacker/splice_replay.sh` — 5/5 checks pass
(`openssl-poc/logs/splice_replay.log`):

| Check | Expected | Got |
|---|---|---|
| VULNERABLE splice/replay vs bare Context B | accept | accept |
| FIXED-prefix splice/replay vs prefix_guard Context B | reject | reject |
| FIXED-ctx splice/replay vs ctx_aware Context B, wrong ctx | reject | reject |
| FIXED-ctx vs ctx_aware Context B, correct ctx (sanity: guard isn't just rejecting everything) | accept | accept |
| FIXED-ctx material vs a **bare** Context B (asymmetry finding, §2) | accept | accept |

**Handshake latency was measured with the local patched libssl path.**
OpenSSL 3.0.13 was rebuilt with `0x0908` in `sigalg_lookup_tbl` and a
CertificateVerify adapter calling real liboqs ML-DSA-65 and OpenSSL
ECDSA-P256 primitives (`openssl-poc/setup/openssl-3.0.13-composite.patch`;
why a patch rather than a provider: `openssl-poc/setup/README.md`, Option C
section). The X.509 certificate carries the ECDSA key; the ML-DSA component
is supplied as a local sidecar key for this controlled PoC. The timing
runner (`openssl-poc/tls_runner/tls_client.c`) records from the outgoing
ClientHello callback to the incoming server Finished callback.

Two measurement setups exist, both kept:

- **v1** (original Option C run and its n=500 re-run for revision Task 4):
  one `openssl s_server` process spawned per trial, FIXED-ctx with a fixed
  17-byte ctx. Files: `bench/results/handshake_bench_n100.csv`,
  `bench/results/handshake_bench_n500.csv`.
- **v2** (primary): `openssl-poc/tls_runner/tls_server.c` serving all N
  trials of a variant from one process, FIXED-ctx with a **session-bound**
  ctx = SHA-256("COMPOSITE-TLS-CTX" || client_random || server_random),
  first 16 bytes. File: `bench/results/handshake_bench_v2_n500.csv`.

Gate 2 evidence: `openssl-poc/tls_runner/run_tls_handshake.sh`, 6/6 checks
(`openssl-poc/logs/tls_handshake.log`). All three variants complete a
handshake, and three negative controls abort with
`tls_process_cert_verify:bad signature`: a random ML-DSA public key at the
client, server session ctx vs client `ctx=""`, and the reverse. This
confirms the composite AND-mode verifier, and the session ctx, are really
on the TLS path.

Scope note on what the three handshake variants actually exercise:

- **FIXED-prefix is byte-identical to VULNERABLE on the TLS path.** The
  Prefix-guard is a check inside Context B's *traditional* verifier
  (§2, SIGS §9.4), which is not part of a TLS handshake; both variants sign
  and verify with `ctx=""`. `bench/run_handshake_bench.sh` therefore runs
  the same configuration for both, and any difference between those two
  rows is measurement noise by construction (the same argument §5.2 makes
  for the CPU benchmark).

## 5. Benchmarks (Phase 7)

All numbers in §5 and §9 come from a clean rebuild and re-run of the
whole pipeline on 2026-09-30, 07:31–07:43 UTC, after the revisions3.md
(S3) changes (`./run_all.sh`, log in `run_all.log`):
ProVerif 2.05, liboqs, patched OpenSSL 3.0.13, `composite_demo` and the
TLS runner were rebuilt from the sources in this repository, then every
model, PoC and benchmark was re-run. The ProVerif logs came out
byte-identical to the originals; the splice/replay PoC again passed 5/5
and the TLS Gate 2 checks 6/6 with both the shared and the S3 dedicated
key (negative controls now pass only on the
composite `bad signature` rejection, not on any other error). p95 is
nearest-rank throughout; median is the standard two-middle average.
**Exception:** §5.4 (packet loss) was re-run on 2026-12-04 at n=500 per
configuration (equal n per scheme); that CSV replaces the 2026-09-30 n=200
one. The
previous full re-run (2026-09-29) is preserved in commit `6e7c804`; its
numbers are quoted below where they matter for the noise discussion.

### 5.1 Signature/component size (`bench/results/sig_size_bench.csv`, n=200/variant)

| Metric | VULNERABLE | FIXED (prefix) | FIXED (ctx-bind) |
|---|---|---|---|
| ML-DSA-65 signature (B) | 3309 (constant) | 3309 (constant) | 3309 (constant) |
| ECDSA-P256 signature (B) | mean 70.87, median 71 | mean 70.91, median 71 | mean 71.01, median 71 (DER encoding varies ±1–2 B trial-to-trial regardless of variant — normal integer-encoding variance, not a fix-related effect) |
| Composite total (B) | ~3380 | ~3380 | ~3380 |

Confirms README §8's expectation exactly: **no measurable signature-size
overhead** from either mitigation — both are verifier-side logic changes
(Prefix-guard) or changes to bytes already budgeted for inside `M'`
(ctx-binding: ctx max 255 B per SIGS §2.2; this project used 16 B),
never a change to `SerializeSignatureValue`'s structure.

### 5.2 CertificateVerify CPU cost (`bench/results/certverify_bench.csv`, n=10,000/variant)

| Metric (µs) | VULNERABLE | FIXED (prefix) | FIXED (ctx-bind) |
|---|---|---|---|
| Sign (ML-DSA-65 + ECDSA-P256) | mean 101.6, median 81.6, p95 213.9 | mean 98.8, median 80.8, p95 200.4 | mean 95.8, median 79.2, p95 194.6 |
| Verify (both components, AND-mode) | mean 79.4, median 71.0, p95 129.3 | mean 77.3, median 71.1, p95 120.1 | mean 75.4, median 71.0, p95 90.1 |
| Context-B guard check alone | mean 0.033, median 0.024, p95 0.074 | mean 0.040, median 0.025, p95 0.088 | mean 0.034, median 0.029, p95 0.058 |

The guard-check cost (a `memcmp` over ≤33 bytes, or a one-byte length
compare plus a 16-byte `memcmp`) is **three to four orders of magnitude
smaller** than the ML-DSA-65 sign/verify cost it sits next to — confirms
README §8's "negligible cost" expectation for both mitigations directly.
The sign/verify differences between variants are small in this run
(means within 5.8 µs, medians within 2.4 µs) and are consistent with
system scheduling noise on a shared VM, not a real effect (the first run
of this benchmark, before the rebuild, showed larger swings, e.g. 103 vs
127 µs sign mean, for the same reason): VULNERABLE and FIXED-prefix sign the *identical* bytes
(`ctx=""` in both), so any difference between those two rows in
particular is noise, not signal.

### 5.3 Summary table (README §8 shape, filled)

| Metric | VULNERABLE (`ctx=""`) | FIXED (prefix) | FIXED (ctx-bind) |
|---|---|---|---|
| CertVerify sign+verify (µs, median) | 81.6 + 71.0 = 152.6 | 80.8 + 71.1 = 151.9 | 79.2 + 71.0 = 150.2 |
| **Handshake median latency (ms, n=500/variant, v2)** | **1.122** | **1.106** | **1.099** |
| Composite signature size (B) | ~3380 | ~3380 | ~3380 |
| Handshakes delayed ≥200 ms at 10% packet loss (§5.4, n=500; classical ECDSA: 38.0%) | 33.2% | 25.6% | 32.2% |
| Q2 cross-context result (ProVerif) | FALSE (attack) | TRUE | TRUE (against ctx-aware Context B only — FALSE against a bare one, §2) |
| OpenSSL PoC: extracted-sig accepted? | yes | no | no (against ctx-aware Context B) / **yes** (against a bare Context B, §2) |

Median is the primary handshake-latency figure for the overhead claim:
it is far less sensitive than the mean or p95 to shared-VM scheduling
spikes at this sample size. Means, p95, the run-order control and the v1
runs are in §9. The three v2 medians are within 2.1% of each other
(1.099–1.122 ms),
consistent with §5.2's finding that the guard/ctx cost is negligible;
FIXED-ctx's session-ctx derivation (one SHA-256 over 81 bytes per side)
is not visible at this resolution. Recall that the VULNERABLE and
FIXED-prefix handshakes are the same configuration (§4), so their
0.016 ms gap is a direct measure of run-to-run noise — the same order as
the 0.007–0.023 ms gaps to FIXED-ctx. (In the 2026-09-29 run the medians
were 1.136 / 1.114 / 1.138 ms, i.e. a different ordering with the same
~2% spread.)

### 5.4 TLS 1.3 handshake under packet loss (`bench/results/packetloss_bench.csv`, n=500 per configuration per loss rate)

> **Update (powered re-run, see RESULTS6.md and RESULTS7.md).** This n=500
> section could not resolve the few-pp tail difference (its Wilson intervals
> overlap). A pre-registered, powered re-run (**n=5000** per variant per loss
> rate, `bench/results/packetloss6.csv`) resolves it: the composite
> P(handshake ≥ 200 ms) is **significantly lower** than classical at every loss
> rate (−1.0 to −3.7 pp, Holm p ≤ 0.006), and the median gap is a flat +0.33 ms
> (the ML-DSA crypto cost). **RESULTS7.md** then shows, with an ECDSA server
> padded to the composite 4-segment flight (`classical_padded`), that the tail
> difference is a TCP flight-**size** / fast-retransmit effect, not the
> signature: classical_padded's tail equals composite's (Newcombe 95% CI ∋ 0 at
> every loss rate) while its median stays at the cheap ECDSA level. Finding 2
> below ("no penalty distinguishable") is superseded by the powered result;
> findings 1 and 3 stand. The n=5000 runs also fixed a first-accepted-server
> timeout artifact in the old concurrent-server harness (RESULTS6.md §4).

**Setup** (`bench/run_packetloss_bench.sh`). The benchmark runs inside an
unprivileged user + network namespace (`unshare -rn`, no root needed),
whose own loopback gets a real kernel `netem` qdisc:
`tc qdisc replace dev lo root netem loss <p>%`. netem drops each packet
independently with probability p (no correlation); each packet crosses
the loopback once, so both directions see p. The loopback MTU is set to
1500 (Ethernet): at the default loopback MTU (65536) the whole server
flight would fit in one segment, which would hide the composite
signature's larger loss exposure. Four configurations run as concurrent
servers and trials rotate across them, so run order cannot bias any of
them:

- the three composite variants (SignatureScheme `0x0908`, §4), and
- a **classical baseline**: `ecdsa_secp256r1_sha256` with the same
  certificate and ECDSA key (79-byte CertificateVerify message vs 3388
  bytes for the composite).

Two times are recorded per handshake: *handshake* (outgoing ClientHello →
incoming server Finished, as in §5.3) and *total* (`connect()` start →
server Finished, i.e. including the TCP handshake and any SYN
retransmission, which is what a client actually waits). All 10,000
handshakes completed (100% success at every loss rate; per-handshake
timeout 60 s).

Classical and the plain composite variant (`vulnerable`) are compared at
**equal n=500** (this re-run replaces an earlier n=200 run; see finding 2).
95% intervals are bootstrap (median) and Wilson (proportions):

| Loss | Scheme | Handshake median (ms) | Total median (ms) | Total mean (ms) | Total p95 (ms) | Total ≥ 200 ms [95% CI] | Total ≥ 1 s |
|---:|---|---:|---:|---:|---:|---:|---:|
| 0% | classical | 0.963 | 1.255 | 1.4 | 2.30 | 0.0% [0.0, 0.8] | 0.0% |
| 0% | composite | 1.297 | 1.580 | 1.8 | 2.77 | 0.0% [0.0, 0.8] | 0.0% |
| 1% | classical | 0.944 | 1.227 | 27.5 | 3.16 | 4.8% [3.2, 7.0] | 2.0% |
| 1% | composite | 1.279 | 1.561 | 19.6 | 2.86 | 2.2% [1.2, 3.9] | 1.6% |
| 2% | classical | 0.955 | 1.223 | 38.1 | 206.0 | 6.0% [4.2, 8.4] | 2.6% |
| 2% | composite | 1.257 | 1.547 | 51.4 | 206.6 | 6.2% [4.4, 8.7] | 4.0% |
| 5% | classical | 0.955 | 1.217 | 156.8 | 1045.0 | 18.2% [15.1, 21.8] | 10.6% |
| 5% | composite | 1.255 | 1.539 | 164.9 | 1052.4 | 17.6% [14.5, 21.2] | 12.2% |
| 10% | classical | 1.011 | 1.361 | 401.3 | 2031.8 | 38.0% [33.9, 42.3] | 24.8% |
| 10% | composite | 1.341 | 1.692 | 446.2 | 1968.7 | 33.2% [29.2, 37.4] | 22.6% |

Findings:

1. **Crypto cost (theory: classical is cheaper).** The composite handshake
   is ~0.3 ms slower than classical ECDSA at every loss rate — handshake
   median 1.26–1.34 vs 0.94–1.01 ms, total median 1.54–1.69 vs 1.22–1.36 ms,
   classical faster in **every** cell. This is the ML-DSA-65 sign/verify
   cost of §5.2 (composite = ECDSA + ML-DSA), not a loss effect, and it does
   not grow with loss. ECDSA is never the more expensive scheme by any
   robust (median) measure.
2. **No loss penalty from the larger signature is distinguishable.** The
   share of handshakes delayed by a retransmission (≥ 200 ms, Linux's
   minimum TCP RTO) tracks the loss rate for both schemes, and the composite
   and classical 95% Wilson intervals **overlap at every loss rate**
   (5%: 18.2% [15.1, 21.8] vs 17.6% [14.5, 21.2]; 10%: 38.0% [33.9, 42.3] vs
   33.2% [29.2, 37.4]). An earlier n=200 run showed a non-overlap at 5%
   (classical 24.5% vs composite 14.7%); it did **not** reproduce at n=500
   and was sampling noise in a few multi-second RTO events, not an effect.
   At MTU 1500 the composite server flight (~3.9 KB) needs ~3 TCP segments
   where the classical one (~0.6 KB) needs one, so composite is slightly
   *more* exposed to loss, not less — consistent with the overlapping-or-
   higher composite tails, and the opposite of "ECDSA is more expensive".
3. **Under loss, delay is dominated by TCP recovery, not the signature.**
   Delayed handshakes cluster at ~200 ms (data-segment RTO) and ~1–3 s
   (initial SYN RTO of 1 s and its backoff): at 10% loss 61.8% (classical)
   and 66.6% (composite) finish under 10 ms and only 0.2% / 0.2% fall
   between 10 and 200 ms. The **mean** is therefore driven by a handful of
   multi-second RTO events and swings both ways between schemes (classical
   higher at 1%, composite higher at 2/5/10%); it is a transport artifact,
   not a crypto signal, and must not be read as a per-scheme cost. The
   medians and the ≥ 200 ms shares are the stable quantities.
4. **Mitigations.** The three composite variants behave alike under loss
   (≥ 200 ms at 10%: vulnerable 33.2%, fixed-prefix 25.6%, fixed-ctx 32.2%;
   overlapping Wilson intervals), as expected from §5.2 (the guard/ctx cost
   is nanoseconds): no mitigation adds loss sensitivity.

Scope: loopback within one host, random (uncorrelated) loss only, no
added delay/RTT, one TLS connection at a time. Real links add RTT (which
scales every retransmission timer) and often bursty loss; this benchmark
isolates the effect of the larger signature on loss exposure, not
end-to-end WAN latency.

## 6. Acceptance criteria (README §9) — status

- [x] `property-map.md` + `threat-model.md` written, each query tied to a draft section
- [x] Baseline Q1 TRUE; negative control discriminating
- [x] VULNERABLE: Q2/Q3 FALSE with saved attack trace
- [x] FIXED-prefix and FIXED-ctx: Q2/Q3 TRUE (FIXED-ctx: against a ctx-aware Context B — see §2's documented, empirically-confirmed scope caveat)
- [x] OpenSSL: baseline composite-ML-DSA signing/verification works — **as a controlled reproduction** (composite_demo), not a native oqs-provider TLS handshake (§4)
- [x] OpenSSL: stripping/cross-context PoC accepted in VULNERABLE, rejected in FIXED, with logs — consistent with the ProVerif finding (§4)
- [x] All three benchmarks produce results/ CSVs, including TLS 1.3 handshake latency (`bench/results/handshake_bench_v2_n500.csv`, n=500/variant; v1 runs kept as `handshake_bench_n100.csv` / `handshake_bench_n500.csv`) — on a locally patched libssl, see §7 item 2; plus handshake latency under 0–10% packet loss vs a classical ECDSA baseline (`bench/results/packetloss_bench.csv`, §5.4)
- [x] `RESULTS.md` written, framing the contribution honestly (this document): symbolic + real-impl + O-RAN context still to be added in the paper's intro/motivation (README Non-Goal: framing-only, no RAN stack modeled here); Bindel-Hale cited above; `ctx=""` assumption named as the tested hypothesis throughout §1-§2.

## 7. Deviations from the original plan (README), reported per the Honesty rule

1. **oqs-provider does not expose composite ML-DSA** in any form
   tracking the current draft version — narrowed to a controlled
   reproduction (§4, `openssl-poc/setup/README.md`).
2. **Native oqs-provider composite TLS was unavailable**, so the full-stack
   measurement uses a local OpenSSL 3.0.13 libssl patch and ML-DSA sidecar
   keys. This is a negotiated TLS 1.3 handshake measurement, but not a claim
   that upstream oqs-provider currently ships the composite implementation.
   Relative to the Option C brief specifically: no standalone
   `composite_provider.so` (EVP_KEYMGMT/EVP_SIGNATURE) was built, because
   OpenSSL 3.0.x cannot accept a TLS `SignatureScheme` from a provider
   (the `TLS-SIGALG` provider capability first shipped in OpenSSL 3.2).
   The combiner is compiled into libssl and dispatched on SignatureScheme
   `0x0908`, so Gate 1's `openssl list -signature-algorithms -provider
   composite_provider` check does not apply. The X.509 certificate carries
   only the ECDSA public key (ML-DSA public key read from a sidecar file,
   per handshake, on both sides). `tls_server.c`,
   `run_tls_handshake.sh` and a session-bound FIXED-ctx were added after
   the first run (v2 setup, §4); the v1 measurements used `openssl
   s_server` and a fixed ctx.
3. **An additional model file** (`tls13_certverify_fixed_ctx_bare.pv`),
   not in README §4's original file list, was added to empirically
   verify the prefix-guard/ctx-binding asymmetry (§2) rather than leave
   it as an unverified claim in a comment.
4. **The FIXED-ctx variant's expected result (Q2/Q3 TRUE) required an
   explicit, narrower assumption** than the vulnerable/prefix-guard
   files (Context B must itself be ctx-aware) — stated in
   `tls13_certverify_fixed_ctx.pv`'s header and `docs/property-map.md`
   §3.1 before the query was ever run, not adjusted after seeing the
   result.

## 8. Suggested next steps (not done here — flagging for the paper, not implementing speculatively)

- Tier-1 (quantum-broken classical component) escalation query (Q2-ext,
  `docs/property-map.md` §4) — designed but not modeled as a separate
  `.pv` file; would need one more file if the paper wants it verified
  rather than argued.
- O-RAN/AI-RAN interface budget contextualization (README §8, "framing
  only") — a paragraph for the paper's motivation, not an experiment.
- A negotiated handshake now exists (§4, §9), but only on a locally
  patched libssl with a sidecar ML-DSA key. A deployment-grade version
  would need either (a) an oqs-provider fork (or a standalone OpenSSL 3.x
  provider, as Option C originally specified) exposing a
  version-19-conformant composite scheme with a real composite X.509
  public key, or (b) upstream OpenSSL/liboqs composite support — both
  remain follow-on engineering, scoped out here.

## 9. Option C execution audit (2026-09-28, revised; re-run 2026-09-29)

Option C was completed against a locally patched OpenSSL 3.0.13 build
rather than the separate provider the brief specified (§7 item 2):

| Gate | Result | Evidence |
|---|---|---|
| Phase 1: composite provider/signature registration | **SUBSTITUTED (libssl patch, not a provider)** | OpenSSL 3.0.x has no provider hook for TLS signature schemes (`TLS-SIGALG` capability: 3.2+). `0x0908` / `mldsa65_ecdsa_p256_sha512` added to `sigalg_lookup_tbl`; CertificateVerify sign/verify dispatch to `composite_tls_sign`/`composite_tls_verify` (real liboqs ML-DSA-65 + OpenSSL ECDSA-P256). Patch: `openssl-poc/setup/openssl-3.0.13-composite.patch` (applies cleanly to the release tarball). No `composite_provider.so`, so the provider-listing gate is not applicable. |
| Phase 2: negotiated composite TLS 1.3 handshake | **PASS (controlled PoC)** | `run_tls_handshake.sh`: 6/6 checks, `openssl-poc/logs/tls_handshake.log` — `tls_server` + `tls_client`/`s_client` complete TLS 1.3 with the client restricted to `mldsa65_ecdsa_p256_sha512` (3388-byte CertificateVerify message); three negative controls abort with `bad signature` (§4). |
| Phase 3: 100+ handshake trials per variant | **PASS** | v2: n=100 and n=500 (`handshake_bench_v2_n100.csv`, `handshake_bench_v2_n500.csv`, session-bound FIXED-ctx) plus a reversed-order n=500 control (`handshake_bench_v2_n500_reversed.csv`). v1: n=100 and n=500 (`handshake_bench_n100.csv`, `handshake_bench_n500.csv`). FIXED-prefix = VULNERABLE configuration on the TLS path (§4). |
| Phase 4: measured latency update | **PASS** | §5.3 reports v2 n=500 medians; full statistics below. |

Handshake statistics (ClientHello sent → server Finished received,
localhost, shared VM; median = standard two-middle average; p95 =
nearest-rank). v2 rows are from the final re-run (2026-09-30, 07:31 UTC,
the same `run_all.sh` run as every other number in §5); v1 rows are the
original Option C runs (2026-09-28). The S3 `fixed_keysep` handshake rows
from the same run are in `RESULTS3.md` §4:

| Setup | Variant | n | Mean (ms) | Median (ms) | p95 (ms) |
|---|---|---:|---:|---:|---:|
| **v2** | VULNERABLE (`ctx=""`) | 500 | 1.152 | 1.122 | 1.416 |
| **v2** | FIXED (prefix) | 500 | 1.140 | 1.106 | 1.370 |
| **v2** | FIXED (ctx-bind, session) | 500 | 1.137 | 1.099 | 1.408 |
| v2, reversed order | FIXED (ctx-bind, session) — run 1st | 500 | 1.166 | 1.134 | 1.400 |
| v2, reversed order | FIXED (prefix) — run 2nd | 500 | 1.385 | 1.160 | 2.589 |
| v2, reversed order | VULNERABLE (`ctx=""`) — run 3rd | 500 | 1.172 | 1.134 | 1.472 |
| v2 | VULNERABLE (`ctx=""`) | 100 | 1.190 | 1.104 | 1.702 |
| v2 | FIXED (prefix) | 100 | 1.158 | 1.124 | 1.397 |
| v2 | FIXED (ctx-bind, session) | 100 | 1.183 | 1.147 | 1.612 |
| v1 | VULNERABLE (`ctx=""`) | 500 | 1.572 | 1.399 | 2.387 |
| v1 | FIXED (prefix) | 500 | 1.572 | 1.386 | 2.431 |
| v1 | FIXED (ctx-bind) | 500 | 1.569 | 1.373 | 2.536 |
| v1 | VULNERABLE (`ctx=""`) | 100 | 1.832 | 1.537 | 2.519 |
| v1 | FIXED (prefix) | 100 | 1.933 | 1.554 | 3.539 |
| v1 | FIXED (ctx-bind) | 100 | 1.709 | 1.507 | 2.971 |

v2 is faster than v1 overall (≈1.1 vs ≈1.4 ms median). The likely cause
is the harness — v1 started a fresh `s_server` process (and re-read its
certificate and key) for every trial, while v2 serves all trials from one
warm process — but this was not isolated experimentally. v1 and v2 should
therefore not be compared with each other as a cryptographic cost; each
is compared only across its own three variants.

**p95 stability across sample sizes (v1, same harness at n=100 and
n=500).** At n=100, FIXED-prefix had the
worst tail (p95 3.539 ms vs 2.519 ms VULNERABLE and 2.971 ms FIXED-ctx),
which would contradict §5.2's negligible-cost finding if it were real.
It did not persist: at n=500 the three p95 values lie close to each
other (2.387–2.536 ms, a spread of about 6%) and the ordering changed (FIXED-ctx >
FIXED-prefix > VULNERABLE, versus FIXED-prefix > FIXED-ctx > VULNERABLE
at n=100). So the p95 ordering is **not** stable across the two sample
sizes, and the n=100 FIXED-prefix tail is attributed to shared-VM
scheduling noise, not a per-variant cost. This is also the only possible
reading for that pair: the FIXED-prefix and VULNERABLE handshakes run
the identical code path (§4). The remaining n=500 p95 spread (0.15 ms)
is of the same size as the n=100→n=500 shift within a single variant, so
it is not read as a real effect either. Means dropped from the n=100 to
the n=500 run for all three variants (≈1.7–1.9 → ≈1.57 ms), which is
also consistent with run-level VM load variation rather than anything
variant-specific.

**p95 ordering in v2, a run-order control, and a correction.** In the
2026-09-29 re-run (commit `6e7c804`) the v2 p95 ordering was the same at
n=100 and n=500 (VULNERABLE > FIXED-prefix > FIXED-ctx), which is also
the order the variants run in; a reversed-order n=500 run then put the
worst tail on whichever variant ran first. That run was read as a
warm-up/run-order effect. **The later re-runs do not reproduce it**, so
that attribution is withdrawn. (Two intermediate 2026-09-30 runs, at
02:50 and earlier, also contradicted it; their CSVs were overwritten by
later runs before being committed, so only the committed 09-29 run and
the final run are tabulated.)

| v2 run (p95, ms) | VULNERABLE | FIXED-prefix | FIXED-ctx | worst tail |
|---|---:|---:|---:|---|
| 09-29, n=500, forward | 1.779 | 1.660 | 1.483 | VULNERABLE (ran 1st) |
| 09-29, n=500, reversed | 1.721 | 1.744 | 1.814 | FIXED-ctx (ran 1st) |
| 09-30 final, n=500, forward | 1.416 | 1.370 | 1.408 | VULNERABLE (ran 1st) |
| 09-30 final, n=500, reversed | 1.472 | 2.589 | 1.400 | FIXED-prefix (ran 2nd) |
| 09-30 final, n=100, forward | 1.702 | 1.397 | 1.612 | VULNERABLE (ran 1st) |

Neither the variant nor its run position predicts the worst tail across
runs. A large gap separates VULNERABLE and FIXED-prefix — identical
code on the TLS path (§4) — in the final reversed run (1.472 vs
2.589 ms), which no per-variant cost can explain; a single configuration
also moves by 1.2 ms between the two final runs (FIXED-prefix: 1.370
forward vs 2.589 reversed). The tail differences are therefore VM
scheduling noise, and neither mitigation shows a measurable tail-latency
cost. The medians in §5.3 are what the overhead claim rests on; in the
final run they stay within 2.1% (forward, 1.099–1.122 ms), 2.4%
(reversed, 1.134–1.160 ms) and 3.9% (n=100, 1.104–1.147 ms) of each
other.

These numbers measure the patched local TLS PoC with sidecar ML-DSA keys
(read from disk on each CertificateVerify, so a small file-I/O cost is
included in every variant); they do not represent an unmodified upstream
oqs-provider deployment.
