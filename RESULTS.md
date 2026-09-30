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
dependency — see `openssl-poc/setup/README.md`). Full logs in
`proverif/results/*.log`.

| Variant | Q1 (composite auth, sanity) | Q2 (cross-context non-separability) | Q3 (impersonation reachability) |
|---|---|---|---|
| `vuln` (VULNERABLE) | TRUE | **FALSE (trace)** | **FALSE (trace)** |
| `fixed_prefix` | TRUE | TRUE | TRUE |
| `fixed_ctx` (ctx-aware Context B) | TRUE | TRUE | TRUE |
| `fixed_ctx_bare` (bare Context B, extra variant — §2 above) | TRUE | **FALSE (trace)** | **FALSE (trace)** |

`negative_control.pv`: `not attacker(secretCanary)` is **FALSE** as
required (we deliberately publish the value) — confirms the query engine
in this project's models is discriminating, not vacuously true.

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
whole pipeline on 2026-09-29 (`./run_all.sh`, log in `run_all.log`):
ProVerif 2.05, liboqs, patched OpenSSL 3.0.13, `composite_demo` and the
TLS runner were rebuilt from the sources in this repository, then every
model, PoC and benchmark was re-run. The ProVerif logs came out
byte-identical to the originals; the splice/replay PoC again passed 5/5
and the TLS Gate 2 checks 6/6. p95 is nearest-rank throughout; median is
the standard two-middle average.

### 5.1 Signature/component size (`bench/results/sig_size_bench.csv`, n=200/variant)

| Metric | VULNERABLE | FIXED (prefix) | FIXED (ctx-bind) |
|---|---|---|---|
| ML-DSA-65 signature (B) | 3309 (constant) | 3309 (constant) | 3309 (constant) |
| ECDSA-P256 signature (B) | mean 71.00, median 71 | mean 70.92, median 71 | mean 70.99, median 71 (DER encoding varies ±1–2 B trial-to-trial regardless of variant — normal integer-encoding variance, not a fix-related effect) |
| Composite total (B) | ~3380 | ~3380 | ~3380 |

Confirms README §8's expectation exactly: **no measurable signature-size
overhead** from either mitigation — both are verifier-side logic changes
(Prefix-guard) or changes to bytes already budgeted for inside `M'`
(ctx-binding: ctx max 255 B per SIGS §2.2; this project used 16 B),
never a change to `SerializeSignatureValue`'s structure.

### 5.2 CertificateVerify CPU cost (`bench/results/certverify_bench.csv`, n=10,000/variant)

| Metric (µs) | VULNERABLE | FIXED (prefix) | FIXED (ctx-bind) |
|---|---|---|---|
| Sign (ML-DSA-65 + ECDSA-P256) | mean 102.0, median 81.1, p95 220.0 | mean 102.3, median 83.1, p95 215.1 | mean 101.7, median 81.3, p95 212.8 |
| Verify (both components, AND-mode) | mean 80.1, median 71.1, p95 130.0 | mean 79.8, median 71.3, p95 128.5 | mean 79.2, median 71.1, p95 126.1 |
| Context-B guard check alone | mean 0.035, median 0.024, p95 0.078 | mean 0.037, median 0.025, p95 0.095 | mean 0.032, median 0.025, p95 0.067 |

The guard-check cost (a `memcmp` over ≤33 bytes, or a one-byte length
compare plus a 16-byte `memcmp`) is **three to four orders of magnitude
smaller** than the ML-DSA-65 sign/verify cost it sits next to — confirms
README §8's "negligible cost" expectation for both mitigations directly.
The sign/verify differences between variants are small in this run
(means within 0.6 µs, medians within 2 µs) and are consistent with
system scheduling noise on a shared VM, not a real effect (the first run
of this benchmark, before the rebuild, showed larger swings, e.g. 103 vs
127 µs sign mean, for the same reason): VULNERABLE and FIXED-prefix sign the *identical* bytes
(`ctx=""` in both), so any difference between those two rows in
particular is noise, not signal.

### 5.3 Summary table (README §8 shape, filled)

| Metric | VULNERABLE (`ctx=""`) | FIXED (prefix) | FIXED (ctx-bind) |
|---|---|---|---|
| CertVerify sign+verify (µs, median) | 81.1 + 71.1 = 152.2 | 83.1 + 71.3 = 154.4 | 81.3 + 71.1 = 152.3 |
| **Handshake median latency (ms, n=500/variant, v2)** | **1.136** | **1.114** | **1.138** |
| Composite signature size (B) | ~3380 | ~3380 | ~3380 |
| Q2 cross-context result (ProVerif) | FALSE (attack) | TRUE | TRUE (against ctx-aware Context B only — FALSE against a bare one, §2) |
| OpenSSL PoC: extracted-sig accepted? | yes | no | no (against ctx-aware Context B) / **yes** (against a bare Context B, §2) |

Median is the primary handshake-latency figure for the overhead claim:
it is far less sensitive than the mean or p95 to shared-VM scheduling
spikes at this sample size. Means, p95, the run-order control and the v1
runs are in §9. The three v2 medians are within 2.2% of each other
(1.114–1.138 ms),
consistent with §5.2's finding that the guard/ctx cost is negligible;
FIXED-ctx's session-ctx derivation (one SHA-256 over 81 bytes per side)
is not visible at this resolution. Recall that the VULNERABLE and
FIXED-prefix handshakes are the same configuration (§4), so their
0.022 ms gap is a direct measure of run-to-run noise — as large as the
0.002–0.024 ms gaps to FIXED-ctx.

## 6. Acceptance criteria (README §9) — status

- [x] `property-map.md` + `threat-model.md` written, each query tied to a draft section
- [x] Baseline Q1 TRUE; negative control discriminating
- [x] VULNERABLE: Q2/Q3 FALSE with saved attack trace
- [x] FIXED-prefix and FIXED-ctx: Q2/Q3 TRUE (FIXED-ctx: against a ctx-aware Context B — see §2's documented, empirically-confirmed scope caveat)
- [x] OpenSSL: baseline composite-ML-DSA signing/verification works — **as a controlled reproduction** (composite_demo), not a native oqs-provider TLS handshake (§4)
- [x] OpenSSL: stripping/cross-context PoC accepted in VULNERABLE, rejected in FIXED, with logs — consistent with the ProVerif finding (§4)
- [x] All three benchmarks produce results/ CSVs, including TLS 1.3 handshake latency (`bench/results/handshake_bench_v2_n500.csv`, n=500/variant; v1 runs kept as `handshake_bench_n100.csv` / `handshake_bench_n500.csv`) — on a locally patched libssl, see §7 item 2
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
nearest-rank):

| Setup | Variant | n | Mean (ms) | Median (ms) | p95 (ms) |
|---|---|---:|---:|---:|---:|
| **v2** | VULNERABLE (`ctx=""`) | 500 | 1.230 | 1.136 | 1.779 |
| **v2** | FIXED (prefix) | 500 | 1.197 | 1.114 | 1.660 |
| **v2** | FIXED (ctx-bind, session) | 500 | 1.194 | 1.138 | 1.483 |
| v2, reversed order | FIXED (ctx-bind, session) — run 1st | 500 | 1.302 | 1.181 | 1.814 |
| v2, reversed order | FIXED (prefix) — run 2nd | 500 | 1.251 | 1.167 | 1.744 |
| v2, reversed order | VULNERABLE (`ctx=""`) — run 3rd | 500 | 1.255 | 1.184 | 1.721 |
| v2 | VULNERABLE (`ctx=""`) | 100 | 1.123 | 1.073 | 1.430 |
| v2 | FIXED (prefix) | 100 | 1.082 | 1.058 | 1.309 |
| v2 | FIXED (ctx-bind, session) | 100 | 1.081 | 1.068 | 1.268 |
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

**p95 ordering in v2, and a run-order control.** With the v2 harness the
p95 ordering *is* the same at n=100 and n=500 (VULNERABLE > FIXED-prefix
> FIXED-ctx). That order is also the order the variants are run in, and
VULNERABLE vs FIXED-prefix — identical code on the TLS path (§4) —
differ by 0.12 ms at both sizes, which no per-variant cost can explain.
To test this, the n=500 run was repeated with the variant order reversed
(`VARIANTS="fixed_ctx fixed_prefix vulnerable"`). The tail follows run
position, not variant: FIXED-ctx, now run first, has the worst p95
(1.814 ms) and VULNERABLE, now last, the best (1.721 ms). The stable v2
ordering is therefore a warm-up/run-order effect of the harness, and
neither mitigation shows a measurable tail-latency cost. The medians in
§5.3 are what the overhead claim rests on; they stay within 2.2% of each
other in the forward run and within 1.5% in the reversed run.

These numbers measure the patched local TLS PoC with sidecar ML-DSA keys
(read from disk on each CertificateVerify, so a small file-I/O cost is
included in every variant); they do not represent an unmodified upstream
oqs-provider deployment.
