# Property Map — ProVerif Queries to Specification Sections

Purpose: prevent modeling something the specs don't actually claim. Every planned
ProVerif query below is tied to the exact section of the ground-truth drafts it tests.
Ground-truth copies are saved verbatim in `docs/drafts/` (fetched 2026-09-28):

- `draft-reddy-tls-composite-mldsa-10.txt` — TLS usage, `ctx=""` mandate
- `draft-ietf-lamps-pq-composite-sigs-19.txt` — combiner, Prefix/Label/ctx, §9 security
- `rfc8446.txt` — §4.4.3 CertificateVerify signing input construction
- `draft-ietf-pquip-hybrid-signature-spectrums-07.txt` — WNS/SNS definitions (referenced by §9.2.3)
- `bindel-hale-2023-423.pdf`, `eprint-2025-2059.pdf` — foundational non-separability analysis (cite, do not re-derive)

---

## 1. Ground-truth object under test

### 1.1 Composite combiner (lamps-pq-composite-sigs-19 §2.1–2.2, §3.2–3.3)

```
M'       = Prefix || Label || len(ctx) || ctx || PH(M)
mldsaSig = ML-DSA.Sign(mldsaSK, M', mldsa_ctx = Label)      # Label reused as ML-DSA's OWN ctx
tradSig  = Trad.Sign(tradSK, M')                             # no ctx parameter for Trad
s        = mldsaSig || tradSig                                # simple concatenation (§3.2 step 6)

Verify(pk, M, s, ctx):
  M' = Prefix || Label || len(ctx) || ctx || PH(M)
  valid iff ML-DSA.Verify(mldsaPK, M', mldsaSig, mldsa_ctx=Label)
        AND Trad.Verify(tradPK, M', tradSig)                  # §3.3 steps 3-4, AND-mode
```

- `Prefix` = ASCII `"CompositeAlgorithmSignatures2025"` — fixed constant (§2.2).
- `Label` — per-algorithm fixed string, ALSO passed as the ML-DSA component's own `ctx`
  (§2.2 ¶"Additionally, the composite label is passed into the underlying ML-DSA
  primitive as the ctx"; §3.2 step 4). This is the mechanism behind the asymmetric
  non-separability result in §9.2.3 (see 2.2 below) — **the ML-DSA component signature
  is internally bound to Label; the traditional component signature is not bound to
  anything except by appearing inside M' with Prefix prepended**.
- `ctx` here is the **outer/application** context (TLS-supplied), independent from the
  inner `mldsa_ctx=Label`. This is the object TLS forces to `""`.

### 1.2 TLS usage (reddy-tls-composite-mldsa-10, lines 305–322)

> "Sections 3.2 and 3.3 of [I-D.ietf-lamps-pq-composite-sigs] define a context string
> parameter for signing and verification using Composite ML-DSA. When Composite ML-DSA
> signature algorithms are used in TLS, both signing and verification MUST use an empty
> context string. TLS already provides protocol-level domain separation by signing a
> protocol-specific context string together with the handshake transcript (Section 4.4.3
> of [RFC8446])."

So in TLS: `ctx = ""` always (outer context). `M` = the RFC 8446 §4.4.3 signing input:

```
M = (0x20 * 64) || context_string || 0x00 || Transcript-Hash(Handshake Context, Certificate)
```

where `context_string` is `"TLS 1.3, server CertificateVerify"` or
`"TLS 1.3, client CertificateVerify"` (RFC 8446 §4.4.3). This is the "TLS-level domain
separation" the draft's argument relies on — it is a fixed, public string plus a
transcript hash, NOT a secret and NOT bound to any single other protocol context.

### 1.3 Non-separability result, as stated by the spec itself (lamps-pq-composite-sigs-19 §9.2.3)

> "Consider an adversary that takes a composite signature (M, (mldsaSig, tradSig)) and
> splits it into the component signatures (M', mldsaSig) and (M', tradSig). On the
> traditional side, (M', tradSig) will verify correctly, **but the static Prefix ...
> remains as evidence** of the original composite. On the ML-DSA side, (M', mldsaSig) is
> signed with ML-DSA's context value equal to the composite algorithm's Label so **will
> fail to verify** under ML-DSA.Verify(M', ctx=""). Consequently, Composite ML-DSA will
> provide WNS for both components and a **limited form of SNS for the ML-DSA component**."

Read precisely: this is an X.509/generic-verifier statement about the *component
verifiers as specified* (which by default do not check `Prefix`, per §9.4's phrasing
"allows for **cautious implementers** to wrap ... with a guard" — i.e. it is optional,
not mandatory). It says nothing TLS-specific and nothing about what happens once the
traditional key is later usable by a quantum adversary. That gap is what this project's
ProVerif models close: **is "TLS transcript domain separation substitutes for ctx" a
correct symbolic claim, specifically for the traditional component, under a
quantum-broken-classical attacker?**

### 1.4 Prefix mitigation (lamps-pq-composite-sigs-19 §9.4)

> "The Prefix value ... allows for cautious implementers to wrap their existing
> Traditional Verify() implementations with a guard that looks for messages starting
> with this string and fail with an error ... However, an implementation that does this
> will be unable to perform a Traditional signature and verification on a message which
> happens to start with this string."

This is explicitly **optional** ("allows for cautious implementers") and explicitly
**not mandated** by either draft for TLS use. That gap between "available mitigation"
and "mandated behavior" is Gap 1/Gap 2 as stated in the README.

### 1.5 Key reuse (lamps-pq-composite-sigs-19 §9.3)

> "The risks of key reuse can be somewhat mitigated, but not eliminated, by using an
> appropriate ctx value ... This specification does not endorse such uses, and
> per-application security analysis is needed to determine the extent to which this
> provides mitigation, if any."

Confirms `ctx`-binding is a spec-acknowledged (if hedged) mitigation route — this is
the FIXED-ctx variant.

---

## 2. Query-to-spec map

| Query | Tests | Spec anchor | Expected result |
|---|---|---|---|
| **Q1** — Composite authentication (baseline sanity) | The AND-mode composite verifier (§3.3 steps 3–4) is itself sound: any accepted composite CertificateVerify corresponds to a genuine signer. | lamps §3.2–3.3 (Sign/Verify), §9.2.1 (EUF-CMA: composite secure if ≥1 component secure) | **TRUE** in ALL variants (VULNERABLE, FIXED-prefix, FIXED-ctx) — the AND-mode combiner is not the weak point; only cross-context reuse is. |
| **Q2** — Cross-context non-separability (core query) | Whether an extracted traditional component `(M', tradSig)`, produced only as part of a TLS composite CertificateVerify, can be replayed to accept in an *other*, honest-but-separate `Trad`-only verifier. | lamps §9.2.3 (WNS definition + the specific "(M', tradSig) will verify correctly" statement), §9.4 (Prefix-guard as the counter), reddy §ctx="" mandate (lines 305–311), RFC 8446 §4.4.3 (what "TLS domain separation" actually is: public string + transcript hash, not a secret binding to the *other* context) | **FALSE (attack trace)** in VULNERABLE, once: (a) `ctx=""`, (b) the traditional key is quantum-broken (attacker can now forge/extract-and-reuse `Trad.Sign` under the compromised classical key), (c) the other verifier does not check `Prefix`. **TRUE** in FIXED-prefix (§9.4 guard closes it) and FIXED-ctx (§9.3 non-empty session-bound ctx closes it). |
| **Q3** — Impersonation reachability | Ties Q2 to concrete impact: attacker cannot cause `PeerAuthenticatedAs(id)` for an id it doesn't control. | Same anchors as Q2, plus the README's framing of "impersonation via cross-context reuse" as the concrete impact (not TLS version downgrade — explicitly out of scope per README §3 / RFC 8446's OWN downgrade sentinel, ServerHello.random, which is a different mechanism). | Same pattern as Q2: FALSE in VULNERABLE with trace, TRUE in both FIXED variants. |
| **Negative control** | Discriminates real proofs from vacuous ones — a query the model MUST report FALSE (e.g., secrecy of a value the process deliberately outputs on a public channel). | N/A — modeling-hygiene check, not a spec claim. | **FALSE** in every variant. If it ever reports TRUE, the model has a bug (e.g. an unreachable process branch) and all other results are suspect. |

---

## 3. Explicit non-goals reflected in the model (README §3 cross-check)

- No TLS version downgrade modeling (RFC 8446's `ServerHello.random` sentinel is a
  distinct mechanism; out of scope).
- No real lattice/quantum math: the "quantum-broken classical component" is modeled as
  an equational attacker capability (`forgeTrad`/leaked classical SK), mirroring the
  `combineWeak` pattern from prior IKEv2 hybrid-KEM symbolic work — see
  `docs/threat-model.md` §2.
- ML-DSA is kept unconditionally unbreakable in the symbolic model — that is the stated
  value proposition of the hybrid (lamps §9.2.1), and is not what Gap 1/2 are about.
- Component primitives (`ML-DSA.Sign/Verify`, `Trad.Sign/Verify`) are opaque symbols; we
  do not model their internals.
- No O-RAN protocol stack; O-RAN is contextual framing only (README §1/§3).

---

## 4. Honesty checkpoints tied to this map

Per README §10: if Q2 comes back **TRUE even in VULNERABLE**, that is a valid,
publishable result — a machine-checked confirmation that RFC 8446 §4.4.3's
transcript-domain-separation string genuinely substitutes for `ctx` at the symbolic
level. The map above is written so that outcome is still meaningful: Q2's FALSE
expectation is conditioned explicitly on the quantum-broken-classical-component
capability being active; if it is not reachable even then, the finding is that the
mandate is safe under this threat model, not that the model is broken. Do not adjust
the query or the attacker capability post-hoc to force a FALSE result.
