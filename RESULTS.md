# Results

Status: README §7 Phase 8 deliverable. Written for direct reuse in the
paper's Evaluation section. Framing follows the Honesty rule (README §0):
non-separability of hybrid signatures is **not** this project's discovery
(Bindel & Hale, eprint 2023/423, defined WNS/SNS; the IETF drafts already
discuss it in §9.2.3/§9.3/§9.4). This project's contribution is (1) the
first symbolic (ProVerif) protocol-level analysis of composite ML-DSA
*inside the TLS 1.3 handshake*, specifically `ctx=""` interacting with
TLS's own domain separation; (2) a real-implementation reproduction on
current ML-DSA-65 + ECDSA-P256 primitives; (3) O-RAN/AI-RAN
contextualization. Every numeric or TRUE/FALSE claim below is backed by a
saved log or CSV under `proverif/results/`, `openssl-poc/logs/`, or
`bench/results/`.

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

**Handshake latency (README §8 row 2) was not measured** — a full,
negotiated composite-ML-DSA TLS 1.3 handshake would require either an
oqs-provider composite `SignatureScheme` (unavailable, see above) or
reimplementing composite signature-scheme negotiation inside a TLS 1.3
stack, which is out of proportion to a controlled reproduction and was
not attempted. This is a real, acknowledged gap relative to the original
plan, not a result — reported explicitly rather than omitted silently or
estimated.

## 5. Benchmarks (Phase 7)

### 5.1 Signature/component size (`bench/results/sig_size_bench.csv`, n=200/variant)

| Metric | VULNERABLE | FIXED (prefix) | FIXED (ctx-bind) |
|---|---|---|---|
| ML-DSA-65 signature (B) | 3309 (constant) | 3309 (constant) | 3309 (constant) |
| ECDSA-P256 signature (B) | mean 71.16, median 71 | mean 71.01, median 71 | mean 70.96, median 71 (DER encoding varies ±1B trial-to-trial regardless of variant — normal integer-encoding variance, not a fix-related effect) |
| Composite total (B) | ~3380 | ~3380 | ~3380 |

Confirms README §8's expectation exactly: **no measurable signature-size
overhead** from either mitigation — both are verifier-side logic changes
(Prefix-guard) or changes to bytes already budgeted for inside `M'`
(ctx-binding: ctx max 255 B per SIGS §2.2; this project used 16 B),
never a change to `SerializeSignatureValue`'s structure.

### 5.2 CertificateVerify CPU cost (`bench/results/certverify_bench.csv`, n=10,000/variant)

| Metric (µs) | VULNERABLE | FIXED (prefix) | FIXED (ctx-bind) |
|---|---|---|---|
| Sign (ML-DSA-65 + ECDSA-P256) | mean 127.2, median 82.8, p95 299.6 | mean 103.4, median 77.4, p95 217.3 | mean 131.3, median 85.4, p95 305.9 |
| Verify (both components, AND-mode) | mean 97.3, median 69.3, p95 174.9 | mean 81.5, median 68.2, p95 121.7 | mean 101.0, median 69.4, p95 199.2 |
| Context-B guard check alone | mean 0.05, median 0.03, p95 0.11 | mean 0.05, median 0.03, p95 0.11 | mean 0.04, median 0.03, p95 0.12 |

The guard-check cost (a `memcmp` over ≤33 bytes, or a one-byte length
compare plus a 16-byte `memcmp`) is **three to four orders of magnitude
smaller** than the ML-DSA-65 sign/verify cost it sits next to — confirms
README §8's "negligible cost" expectation for both mitigations directly.
The small sign/verify differences between variants (e.g. 103 vs 127 µs
mean) are consistent with system scheduling noise on a shared VM, not a
real effect: VULNERABLE and FIXED-prefix sign the *identical* bytes
(`ctx=""` in both), so any difference between those two rows in
particular is noise, not signal.

### 5.3 Summary table (README §8 shape, filled)

| Metric | VULNERABLE (`ctx=""`) | FIXED (prefix) | FIXED (ctx-bind) |
|---|---|---|---|
| CertVerify sign+verify (µs, median) | 82.8 + 69.3 = 152.1 | 77.4 + 68.2 = 145.6 | 85.4 + 69.4 = 154.8 |
| Handshake median latency (ms) | not measured (§4) | not measured (§4) | not measured (§4) |
| Composite signature size (B) | ~3380 | ~3380 | ~3380 |
| Q2 cross-context result (ProVerif) | FALSE (attack) | TRUE | TRUE (against ctx-aware Context B only — FALSE against a bare one, §2) |
| OpenSSL PoC: extracted-sig accepted? | yes | no | no (against ctx-aware Context B) / **yes** (against a bare Context B, §2) |

## 6. Acceptance criteria (README §9) — status

- [x] `property-map.md` + `threat-model.md` written, each query tied to a draft section
- [x] Baseline Q1 TRUE; negative control discriminating
- [x] VULNERABLE: Q2/Q3 FALSE with saved attack trace
- [x] FIXED-prefix and FIXED-ctx: Q2/Q3 TRUE (FIXED-ctx: against a ctx-aware Context B — see §2's documented, empirically-confirmed scope caveat)
- [x] OpenSSL: baseline composite-ML-DSA signing/verification works — **as a controlled reproduction** (composite_demo), not a native oqs-provider TLS handshake (§4)
- [x] OpenSSL: stripping/cross-context PoC accepted in VULNERABLE, rejected in FIXED, with logs — consistent with the ProVerif finding (§4)
- [x] All three benchmarks produce results/ CSVs (signature size, CertVerify CPU cost; handshake latency explicitly not measured, §4/§5)
- [x] `RESULTS.md` written, framing the contribution honestly (this document): symbolic + real-impl + O-RAN context still to be added in the paper's intro/motivation (README Non-Goal: framing-only, no RAN stack modeled here); Bindel-Hale cited above; `ctx=""` assumption named as the tested hypothesis throughout §1-§2.

## 7. Deviations from the original plan (README), reported per the Honesty rule

1. **oqs-provider does not expose composite ML-DSA** in any form
   tracking the current draft version — narrowed to a controlled
   reproduction (§4, `openssl-poc/setup/README.md`).
2. **Full TLS 1.3 handshake latency was not measured** — a consequence
   of (1); reported as an open gap, not estimated or omitted.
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
- If reviewers want a real negotiated handshake despite §4's honesty
  exit: would require either (a) waiting on/patching an oqs-provider
  fork to reintroduce a version-19-conformant composite scheme, or (b)
  a minimal custom TLS 1.3 record/handshake layer wired to
  `composite_demo`'s combiner — both are substantial follow-on
  engineering efforts, scoped out here deliberately (README's own
  scope-discipline non-goals).
