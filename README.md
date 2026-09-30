# Composite ML-DSA in TLS 1.3: Non-Separability & Empty-Context Security Analysis

Formal verification (ProVerif) + real-implementation validation (OpenSSL/oqs) of two
security gaps in Composite ML-DSA authentication for TLS 1.3, with proposed and
verified mitigations. Target context: quantum-safe O-RAN / AI-RAN.

---

## 0. How to Use This Document

Read the whole file before starting. This is a **research project brief** for a
conference paper. Work proceeds in phases with hard gates (Section 7). The two
substrates are complementary and neither alone is the contribution:

- **ProVerif (symbolic)** proves the *logical* attack exists / is closed — it answers
  "is this possible in principle, under a Dolev-Yao (+quantum-component) attacker?"
- **OpenSSL + oqs-provider (real)** proves the attack/fix *manifests on production code* —
  it answers "does a real composite-ML-DSA TLS stack actually behave this way?"

**Honesty rule (must be reflected in the paper's framing):** Non-separability of hybrid
signatures has ALREADY been analyzed *computationally* (Bindel-Hale 2023; eprint
2025/2059) and defined in IETF drafts. This project's novelty is **NOT** "discovering
non-separability." It is:
1. the **first symbolic (ProVerif) protocol-level analysis of composite-signature
   non-separability specifically inside TLS 1.3's `CertificateVerify` domain
   separation** (the draft-mandated `ctx=""` interacting with TLS's own context
   string) — prior formal work on post-quantum TLS analyzes hybrid *key exchange*
   (KEMTLS, hybrid PQ TLS 1.2), not hybrid *signatures*; see RESULTS.md Related Work;
2. **real-implementation validation** on OpenSSL/oqs; and
3. **contextualization for O-RAN/AI-RAN** (multi-vendor, quantum-migration setting).
State this explicitly and cite Bindel-Hale everywhere the property is discussed. Do not
overclaim.

---

## 1. Background & The Two Gaps

Composite ML-DSA is a PQ/T hybrid signature: one classical component (ECDSA/RSA/EdDSA)
AND one post-quantum component (ML-DSA), combined into a single algorithm. In TLS 1.3 it
is used in the `CertificateVerify` message for authentication. Verification is **AND-mode**:
a composite signature is valid **iff both** component signatures verify.

Ground-truth specifications (treat as authoritative; the code must match them):
- `draft-reddy-tls-composite-mldsa-10` — Use of Composite ML-DSA in TLS 1.3
  (mandates `ctx=""`; this is the TLS-specific object under study)
- `draft-ietf-lamps-pq-composite-sigs-19` — Composite ML-DSA for X.509 PKI
  (defines the combiner, Prefix/Label/ctx, and the security properties in Section 9)

### Gap 1 — Weak Non-Separability (stripping / cross-context misuse)

The two component signatures are produced **independently** and simply concatenated
(`mldsaSig || tradSig`). The draft (§9.2.3) admits this achieves only **Weak
Non-Separability (WNS)**, not Strong Non-Separability (SNS): an attacker can **extract**
the classical component (e.g. ECDSA) and present it, on its own, to a *different* verifier
or protocol that accepts a single ECDSA signature. The only thing "left behind" is a
static `Prefix` — evidence that is useless unless the other verifier actively checks for
it (it will not, by default). If ECDSA is later broken by a quantum computer, the extracted
/ forgeable classical component becomes an authentication liability in those other contexts.

Precise statement (avoid overclaiming): the AND-mode composite verifier itself is not
fooled by half a signature. The danger is **cross-context misuse of an extracted
component** combined with **key reuse** — i.e. impersonation *in another context*, not
forging a full composite.

### Gap 2 — Empty Context (`ctx=""`) mandated by the TLS draft

The PKI parent draft provides a `ctx` (application context string) as one mitigation
that binds a signature to its intended context, hindering cross-context reuse. The TLS
draft, however, mandates `ctx=""` (empty), arguing *"TLS already provides protocol-level
domain separation by signing a protocol-specific context string together with the handshake
transcript."* This **removes** the context binding and makes TLS **rely entirely** on an
assumption that has **never been symbolically verified**: that TLS transcript domain
separation is a sufficient substitute for `ctx`. Gap 2 *amplifies* Gap 1.

### Impact under study

Whether Gap 1 + Gap 2 together enable **impersonation / cross-context authentication
misuse** in TLS 1.3 CertificateVerify (and, via impersonation, MITM) — **especially** once
a quantum adversary can break the classical component. NB: this is about
**authentication / non-separability**, NOT TLS *version* downgrade (TLS 1.3 has its own
`ServerHello.random` downgrade sentinel; that is a different, out-of-scope topic).

### Proposed mitigations (to be modeled and verified as FIXED)

- **Prefix-guard** (§9.4 of the PKI draft): component verifiers reject any message
  beginning with the composite `Prefix`, so an extracted component cannot be reused —
  raising WNS toward SNS.
- **Context-binding**: re-introduce a meaningful, TLS-session-bound `ctx` (instead of
  empty) so the signature cannot be lifted out of its session/context.

---

## 2. Goal

Build two ProVerif models — **VULNERABLE** (composite ML-DSA with `ctx=""`, plain WNS)
and **FIXED** (with prefix-guard and/or context-binding) — and show:
(a) VULNERABLE admits a stripping / cross-context impersonation trace;
(b) FIXED closes it.
Then reproduce the same VULNERABLE→FIXED distinction on **real OpenSSL + oqs-provider**
composite-ML-DSA TLS handshakes, and measure the performance cost of the fix.

---

## 3. Non-Goals (Scope Discipline)

- **NOT** claiming first discovery of non-separability (Bindel-Hale did the computational
  work). We do symbolic-protocol-level + real-impl + O-RAN context. Cite them.
- **NOT** TLS version downgrade (1.3→1.2). Different mechanism, out of scope.
- **NOT** modeling real quantum math. A quantum-broken classical component is modeled
  abstractly via an attacker reduction rule (see 5.3), exactly as `combineWeak` was used
  in prior IKEv2 work.
- **NOT** a full srsRAN/FlexRIC RAN stack. O-RAN is the *contextual framing* (which
  interfaces use composite certs, why it matters for AI-RAN); the object under test is the
  TLS handshake + composite signature, run on localhost/containers.
- **NOT** re-deriving ML-DSA/ECDSA internals — treat component primitives as black-box
  `sign`/`verify` symbols in ProVerif, and as library calls in OpenSSL.

---

## 4. Repository Structure to Create

```
composite-mldsa-tls-analysis/
├── README.md                         (this file)
├── docs/
│   ├── drafts/                       (save the two IETF drafts + Bindel-Hale here)
│   ├── property-map.md               (map each ProVerif query -> spec section it tests)
│   └── threat-model.md               (Dolev-Yao + quantum-classical-component attacker)
├── proverif/
│   ├── lib_composite.pvl             (shared primitives: composite combiner, PH, labels)
│   ├── tls13_certverify_vuln.pv      (VULNERABLE: ctx="", plain concat, WNS only)
│   ├── tls13_certverify_fixed_prefix.pv   (FIXED via prefix-guard)
│   ├── tls13_certverify_fixed_ctx.pv      (FIXED via meaningful ctx-binding)
│   ├── negative_control.pv           (sanity: a query that SHOULD fail, to prove
│   │                                   queries are meaningful, not trivially true)
│   └── results/                      (proverif stdout logs per file)
├── openssl-poc/
│   ├── setup/                        (build OpenSSL 3.x + oqs-provider notes/scripts)
│   ├── certs/                        (generate composite ML-DSA certs, e.g.
│   │                                  id-MLDSA65-ECDSA-P256 / p384-mldsa65)
│   ├── composite/                    (composite combiner, also compiled into patched libssl)
│   ├── tls_runner/                   (tls_server.c / tls_client.c / run_tls_handshake.sh:
│   │                                  composite-ML-DSA TLS 1.3 handshake, SignatureScheme 0x0908)
│   ├── attacker/                     (stripping / cross-context reuse PoC scripts)
│   └── logs/
├── bench/
│   ├── run_handshake_bench.sh        (latency/throughput: VULNERABLE vs FIXED)
│   ├── run_sig_size_bench.sh         (signature/cert size overhead)
│   └── results/
├── analysis/
│   └── summarize.py                  (tables/plots from proverif + bench results)
└── RESULTS.md                        (final write-up, ready for the paper Evaluation)
```

---

## 5. Protocol Specification (Must Match the Drafts)

### 5.1 Composite combiner (from lamps-pq-composite-sigs §2.2, §3.2–3.3)

The signed message representative:
```
M' = Prefix || Label || len(ctx) || ctx || PH(M)
mldsaSig = ML-DSA.Sign(mldsaSK, M', mldsa_ctx = Label)
tradSig  = Trad.Sign(tradSK, M')
compositeSig = mldsaSig || tradSig     # simple concatenation
```
- `Prefix` = ASCII "CompositeAlgorithmSignatures2025" (fixed).
- `Label`  = per-algorithm string (e.g. `COMPSIG-MLDSA65-ECDSA-P256-SHA512`).
- `PH`     = the composite pre-hash (e.g. SHA-512 for ML-DSA-65 pairings).
- Verify is AND-mode: valid iff BOTH `ML-DSA.Verify(...,ctx=Label)` and `Trad.Verify(...)`
  succeed over `M'`.

### 5.2 TLS 1.3 usage (from reddy-tls-composite-mldsa)

- In CertificateVerify, the signed input is the RFC 8446 §4.4.3 construction (transcript +
  fixed context string), signed with the composite scheme.
- **`ctx` MUST be empty (`ctx=""`)** — this is the mandate under study. `M` = the TLS
  CertificateVerify signing input.

### 5.3 Attacker model (ProVerif)

Standard Dolev-Yao network attacker, PLUS a switchable capability representing a
**quantum-broken classical component**: give the attacker an equational rule that lets it
produce a valid `Trad.Sign` on arbitrary messages under a compromised classical key
(model as leaking the classical secret key, or a `forgeTrad(pk, m) -> sig` reduction —
mirror the `combineWeak` pattern used previously for IKEv2). Keep ML-DSA unbreakable
(that is the whole point of hybrids). Also model an **honest-but-separate** second
verifier / context that accepts a bare `Trad` signature (this is where cross-context
misuse lands).

### 5.4 VULNERABLE vs FIXED (single small diff, mirror the .pv discipline)

- VULNERABLE: `ctx=""`, component verifiers do NOT check `Prefix`.
- FIXED-prefix: the standalone `Trad.Verify` used by the *other* context rejects any `M'`
  starting with `Prefix`.
- FIXED-ctx: composite uses a non-empty, session-bound `ctx`, so an extracted component
  cannot verify in another context.

---

## 6. Security Queries (ProVerif)

Write correspondence/authentication queries, not just secrecy. Suggested:

- **Q1 — Composite authentication (baseline sanity):** whatever CertificateVerify a peer
  accepts as composite-valid corresponds to a genuine signer event. Expected TRUE in all
  variants (the AND-mode composite is not the weak point).
- **Q2 — Cross-context non-separability (the core query):** the attacker cannot cause the
  *other* context's `Trad`-verifier to accept a signature that was only ever produced as
  part of a composite for the TLS context.
  - Expected **FALSE (attack trace)** in VULNERABLE once the classical component is
    quantum-broken and `ctx=""`.
  - Expected **TRUE** in FIXED-prefix and FIXED-ctx.
- **Q3 — Impersonation reachability:** an event `PeerAuthenticatedAs(id)` cannot be reached
  for an identity the attacker does not legitimately control. Ties Q2 to a concrete impact.
- **Negative control:** include one query you KNOW should be false (e.g. secrecy of a value
  you deliberately publish) so reviewers see the queries are discriminating, not vacuous.

For each query, record the ProVerif result and, on FALSE, capture the attack trace.

---

## 7. Phased Plan (Hard Gates — Do Not Skip Ahead)

1. **Property map first.** Fill `docs/property-map.md` and `docs/threat-model.md` mapping
   each planned query to the exact draft section it tests. (Prevents modeling something the
   spec doesn't actually claim.)
2. **ProVerif baseline.** Model the composite combiner + TLS CertificateVerify honestly;
   confirm Q1 TRUE with no attacker. Confirm the negative control behaves as expected.
3. **ProVerif VULNERABLE.** Add the quantum-broken-classical capability + the separate
   context. Show Q2 (and Q3) FALSE with a concrete trace. **Hard gate: if no trace
   appears, stop and debug the model before touching OpenSSL — the whole paper rests on
   this trace being real, not an artifact.**
4. **ProVerif FIXED.** Add prefix-guard, then ctx-binding (two files). Show Q2/Q3 TRUE.
   Keep the diff from VULNERABLE minimal and auditable.
5. **OpenSSL setup.** Build OpenSSL 3.x + oqs-provider; generate composite ML-DSA certs
   (start with a pairing oqs-provider actually supports — verify the exact algorithm
   name/OID it exposes before assuming; report back what is available). Get a plain
   composite-ML-DSA TLS 1.3 handshake working server<->client on localhost.
6. **OpenSSL attack PoC.** Script the stripping / cross-context reuse: extract the
   classical component from a captured composite CertificateVerify and present it to a
   second service/verifier that accepts bare ECDSA. Show it is accepted in the VULNERABLE
   configuration and rejected once the prefix-guard/ctx mitigation is applied. **Hard gate:
   this real-world reproduction must match the ProVerif finding; if they disagree,
   reconcile before benchmarking (and honestly report which one was wrong).**
7. **Benchmarks.** Only after 2–6 pass. See Section 8.
8. **Write RESULTS.md.**

---

## 8. Benchmark Methodology

Compare VULNERABLE (baseline composite, `ctx=""`) vs FIXED (prefix-guard / ctx-binding):

- **Handshake latency** — wall-clock ClientHello→Finished for composite-ML-DSA TLS 1.3,
  100+ trials, mean/median/p95. The fix (prefix check / ctx bytes) should add negligible
  cost; quantify it so the paper can argue the mitigation is cheap.
- **CPU overhead** — sign+verify cost of the composite CertificateVerify, isolated from
  network, 10k iterations; report the extra cost of the prefix-guard/ctx step.
- **Size overhead** — composite signature/cert sizes (ML-DSA-65 + ECDSA ≈ 3309 + ~64
  bytes, etc.), and any change under the fix (expected ~0).
- Optionally, contextualize against O-RAN interface budgets (A1/O1/O2 use mTLS; note where
  larger PQC certs stress control-plane latency) — framing only, no RAN stack needed.

Summary table shape (fill with measured numbers):

| Metric | VULNERABLE (ctx="") | FIXED (prefix) | FIXED (ctx-bind) |
|---|---|---|---|
| CertVerify sign+verify (µs) | ? | ? | ? |
| Handshake median latency (ms) | ? | ? | ? |
| Composite signature size (B) | ? | ? | ? |
| Q2 cross-context result | FALSE (attack) | TRUE | TRUE |
| OpenSSL PoC: extracted-sig accepted? | yes | no | no |

---

## 9. Acceptance Criteria (Definition of Done)

- [ ] `property-map.md` + `threat-model.md` written, each query tied to a draft section
- [ ] Baseline Q1 TRUE; negative control discriminating
- [ ] VULNERABLE: Q2/Q3 FALSE with saved attack trace
- [ ] FIXED-prefix and FIXED-ctx: Q2/Q3 TRUE
- [ ] OpenSSL: baseline composite-ML-DSA TLS 1.3 handshake works
- [ ] OpenSSL: stripping/cross-context PoC accepted in VULNERABLE, rejected in FIXED,
      with logs — and consistent with the ProVerif finding
- [ ] All three benchmarks produce results/ CSVs
- [ ] `RESULTS.md` written, framing the contribution honestly (symbolic + real-impl +
      O-RAN context; Bindel-Hale cited; no overclaim; `ctx=""` assumption named as the
      tested hypothesis)

---

## 10. If Something Turns Out Not to Hold (Honesty Exits)

- If ProVerif shows the `ctx=""` mandate is actually **safe** (Q2 TRUE even in VULNERABLE
  because TLS transcript separation genuinely suffices) — that is still a **publishable,
  useful result**: a machine-checked justification of a draft design decision that was only
  argued informally. Report it as such; do not force a nonexistent attack.
- If oqs-provider does not (yet) expose composite ML-DSA in a usable form, narrow the
  OpenSSL phase to a controlled reproduction (custom composite wrapper over pure ML-DSA +
  ECDSA via the library) and document it as such — do not claim production-stack validation
  you did not do.

---

## 11. References

- `draft-reddy-tls-composite-mldsa-10` (Use of Composite ML-DSA in TLS 1.3), work in
  progress, 2026 — https://datatracker.ietf.org/doc/draft-reddy-tls-composite-mldsa/
- `draft-ietf-lamps-pq-composite-sigs-19` (Composite ML-DSA for X.509 PKI), work in
  progress, 2026 — §9.2.3 (Non-separability), §9.3 (Key Reuse), §9.4 (Prefix mitigation),
  §2.2 (Prefix/Label/ctx) — https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-sigs/
- N. Bindel, B. Hale, "A Note on Hybrid Signature Schemes," eprint 2023/423 — the
  foundational WNS/SNS definitions. **Cite wherever non-separability is discussed.**
- `draft-ietf-pquip-hybrid-signature-spectrums` — non-separability spectrum.
- RFC 8446 (TLS 1.3, CertificateVerify §4.4.3); FIPS 204 (ML-DSA).
- OpenSSL 3.x + Open Quantum Safe `oqs-provider` — for the real-implementation phase.
- Prior symbolic TLS 1.3 work to cite and differentiate from: Cremers et al. (Tamarin);
  Bhargavan/Blanchet/Kobeissi (ProVerif, miTLS) — note they did NOT cover composite
  signatures / the `ctx=""` question.