# Property Map

Status: Phase 1 deliverable (README §7 step 1). Maps every planned ProVerif
query, and every mechanism the `.pv` models will encode, to the exact
specification section that motivates it. Purpose: prevent modeling something
the specs don't actually claim, and let a reviewer audit "is this really in
the draft, or did the authors invent it?" line by line.

Source documents (verbatim copies in `docs/drafts/`):
- `[TLS]` = `draft-reddy-tls-composite-mldsa-10.txt`
- `[SIGS]` = `draft-ietf-lamps-pq-composite-sigs-19.txt`
- `[SPEC]` = `draft-ietf-pquip-hybrid-signature-spectrums-07.txt`
- `[BH23]` = Bindel & Hale, eprint 2023/423
- `[8446]` = RFC 8446

---

## 1. Combiner mechanics modeled in `lib_composite.pvl`

| Model element | Spec section | Exact text / mechanism |
|---|---|---|
| `M' = Prefix \|\| Label \|\| len(ctx) \|\| ctx \|\| PH(M)` | `[SIGS]` §2.1–2.2, §3.2 step 2, §3.3 step 3 (lines 521, 541, 813, 967) | Identical formula appears 4× verbatim in the draft; modeled as a single ProVerif constructor `buildMprime(prefix, label, ctx, ph_m)`. |
| `Prefix` = fixed ASCII `"CompositeAlgorithmSignatures2025"` | `[SIGS]` §2.2 (line 543–545) | Modeled as a public `free` constant, not secret — the draft publishes its hex encoding. |
| `Label` per-algorithm, fixed (not runtime-variable) | `[SIGS]` §2.2 (lines 548–551, 575–576) | Modeled as a public constant per `.pv` file (one composite algorithm is in scope; multi-algorithm negotiation is out of scope). |
| `mldsaSig = ML-DSA.Sign(mldsaSK, M', mldsa_ctx=Label)` | `[SIGS]` §3.2 step 4 (line 825), and the "two different ctx" clarification (lines 857–866) | Modeled as `mldsaSign(mldsaSK, Mprime, label)` — the Label is passed as the ML-DSA-internal ctx, distinct from the composite's own `ctx` field. This is the mechanism behind the "limited SNS for the ML-DSA component" claim (§9.2.3, line 2872–2876) and is why our model never needs to attack the ML-DSA side. |
| `tradSig = Trad.Sign(tradSK, M')` — **no ctx parameter at all** | `[SIGS]` §3.2 step 4 (line 826) | Modeled as plain `tradSign(tradSK, Mprime)` with no context input — this asymmetry (ML-DSA gets a ctx-like binding via Label-as-mldsa_ctx, Trad gets none) is *the* structural reason Gap 1 exists and is modeled precisely, not simplified away. |
| Composite `Verify` is AND-mode; "Valid" iff both components validate | `[SIGS]` §3.3 (lines 883–885, 973–978) | Modeled as `compositeVerify` succeeding only if both `mldsaVerify` and `tradVerify` return true — this is what Q1 checks is never fooled. |
| Component signatures produced **independently** (no cross-binding beyond sharing `M'`) | `[SIGS]` §3.2 step 4 intro (line 821) | Modeled as two separate equational `Sign` applications on the same `M'`, not a joint/nested signature — matches the draft precisely (no "sign the other signature" step exists). |

## 2. Gap 1 — Weak Non-Separability

| Claim | Spec section | Model encoding |
|---|---|---|
| WNS definition: adversary cannot remove a component "without evidence left behind" | `[SPEC]` §1.3.3 (cited by `[SIGS]` line 2846–2847) | Modeled as: splitting is always *possible* in the equational theory (nothing prevents an attacker from projecting `tradSig` out of a known composite signature — no encryption hides it), but the static `Prefix` is provably present at the start of `M'` (an attacker-visible/checkable fact) — i.e. WNS ⇔ "splitting works, but leaves a public marker," which is exactly what `lib_composite.pvl` exposes. |
| "(M', tradSig) will verify correctly [under Trad.Verify]" — the Trad component alone is a valid standalone signature | `[SIGS]` §9.2.3 (lines 2869–2871) | This is the crux fact enabling Q2's VULNERABLE trace: `tradVerify(tradPK, Mprime, tradSig) = true` is a theorem of the equational theory itself (Trad.Sign/Verify correctness), independent of any attacker capability — the attacker doesn't need to break anything to get this; it needs only to *possess* `(Mprime, tradSig)`, which Tier-0 network interception provides. |
| "(M', mldsaSig) ... will fail to verify under ML-DSA.Verify(M', ctx="")" — SNS holds for the ML-DSA side | `[SIGS]` §9.2.3 (lines 2872–2875) | Modeled explicitly as a *negative* fact we can state as a query and expect TRUE in all variants: the ML-DSA component alone never verifies against `ctx=""` because it was signed with `mldsa_ctx=Label≠""`. This is why the project's attacker never targets the ML-DSA side — it is already SNS by construction. Included as a discriminating check, not the headline query. |
| Cross-context misuse requires key reuse | `[SIGS]` §9.3 (lines 2917–2921, "stripping attacks... key reuse MUST be avoided") | Modeled by construction: Context A and Context B share one `tradPK`/`tradSK` pair in the process macro that instantiates the threat model (`docs/threat-model.md` §1) — this is a deliberate, cited violation of a MUST, not an oversight; stated explicitly in every `.pv` file's header comment. |
| Prefix mitigation raises WNS toward SNS | `[SIGS]` §9.4 (lines 2944–2953) | Modeled in `tls13_certverify_fixed_prefix.pv`: Context B's `tradVerify` wrapper is extended with the S2 guard of `diagram.md` §5, `PrefixGuard(m) := prefix_ℓ(m) ≠ Prefix ‖ Label` (reject any input beginning with `Prefix ‖ Label`). §9.4's own wording checks `Prefix` alone; the diagram's Prefix‖Label form is equivalent in this single-algorithm model, since every composite `M'` here carries that one Label (it would be narrower against composites of other algorithms, which this model does not contain). |

## 3. Gap 2 — Empty context (`ctx=""`)

| Claim | Spec section | Model encoding |
|---|---|---|
| TLS composite usage MUST use `ctx=""` | `[TLS]` §2 (lines 305–311, exact text: *"both signing and verification MUST use an empty context string. TLS already provides protocol-level domain separation..."*) | Modeled as a literal empty-bitstring constant passed as `ctx` in `tls13_certverify_vuln.pv` and `tls13_certverify_fixed_prefix.pv`; this is the object under test, taken verbatim from the draft, not an approximation. |
| The "TLS already provides domain separation" claim being tested | `[TLS]` §2 (lines 308–311) + `[8446]` §4.4.3 (CertificateVerify signing input = padding \|\| context-string \|\| transcript-hash) | Modeled by including the RFC 8446 signing-input structure inside `M` (before `PH(M)` is even computed) — so the model does NOT strawman the draft's argument: TLS's own transcript-binding is present in the model exactly as the draft claims, and Q2's FALSE result in VULNERABLE shows this transcript-binding is *not*, by itself, sufficient to stop the Context-B splice — because Context B never sees or checks the transcript-derived `M`; it only sees the opaque bytes `M'` it's handed. This is the paper's core claim: "this assumption has never been symbolically verified" (README §1, Gap 2) — Q2 is the verification. |
| ctx as a mitigation mechanism (re-introducing binding) | `[SIGS]` §2.2 (line 555–556, "ctx: allows for applications to bind the signature to an application context") and §9.3 (lines 2936–2942, the `ctx=Foobar-dual-cert-sig` example) | Modeled in `tls13_certverify_fixed_ctx.pv` (and `_bare`): `ctx` is the S1 value of `diagram.md` §5, `ctx = h(r_c, r_s)` (= `trunc16(SHA-256("COMPOSITE-TLS-CTX" ‖ r_c ‖ r_s))`, `ctxHash` in `lib_composite.pvl`), computed before `M'` is built, instead of the empty string — directly the draft's own suggested (if hedged, "this specification does not endorse... per-application analysis is needed") mitigation, which is precisely why this project's contribution is to actually perform that per-application analysis. |

### 3.1. Note on Context B's shape across the three fix variants (added during modeling, not originally in README §4's file list)

`tls13_certverify_fixed_ctx.pv` models Context B as itself a ctx-aware
Composite-ML-DSA consumer (matching the `[SIGS]` §9.3 Foobar example,
lines 2936–2942, where the "other context" is presumed to itself check a
`ctx` value). `tls13_certverify_fixed_prefix.pv` (and `..._vuln.pv`) model
Context B as a bare, format-oblivious Trad-verifier (matching `[SIGS]`
§9.4's framing of "existing Traditional Verify() implementations", lines
2946–2947 — implementations that predate/ignore the composite wrapper
entirely). These are two different, both spec-grounded, readings of
"the other context", and the two fixes are **not** interchangeable:
Prefix-guard defends the bare case; ctx-binding defends only the
ctx-aware case. An extra file, `tls13_certverify_fixed_ctx_bare.pv` (not
in README §4's original list — added to empirically verify this claim
rather than leave it as an unverified comment), reruns the ctx-binding
fix against the bare Context B and is expected to reproduce Q2/Q3 FALSE,
identical to VULNERABLE. This asymmetry is reported as a secondary
finding in RESULTS.md, not silently smoothed over.

## 4. Queries

| Query | Draft section(s) tied to it | Expected result | Notes |
|---|---|---|---|
| **Q1 — Composite authentication (sanity)** | `[SIGS]` §3.3 (AND-mode correctness, lines 883–885, 973–978); ML-DSA unforgeability is an assumption, not a spec citation (README Non-Goal #5) | TRUE in VULNERABLE, FIXED-prefix, FIXED-ctx, and under both Tier-0 and Tier-1 attackers | Confirms the AND-mode composite verifier at Context A is never the weak point — isolates the finding to Context B, matching README §1 "Precise statement." |
| **Q2 — Cross-context non-separability (core)** | `[SIGS]` §9.2.3 (WNS/SNS, lines 2844–2879), §9.3 (key reuse precondition), §9.4 (Prefix fix); `[TLS]` §2 ctx="" mandate (lines 305–311) | **FALSE with trace** in VULNERABLE under Tier-0 attacker; **TRUE** in FIXED-prefix and FIXED-ctx under both tiers | The headline result. Must be reproduced with Tier-0 alone (no key compromise) per `docs/threat-model.md` §2 — if it only reproduces under Tier-1, stop and revisit the model before claiming this is a protocol-level (not crypto-level) finding. |
| **Q2-ext — Escalation under quantum-broken classical component** | `[SIGS]` §9.2.3 combined with README §1 Impact paragraph ("especially once a quantum adversary can break the classical component") | FALSE in VULNERABLE (Tier-1, on-demand forgery, no interception needed); TRUE in FIXED-prefix/FIXED-ctx (the format guard / ctx-binding blocks even a freshly forged message, since the forgery must still pass through `M'`'s structure to reach Context B in a shape it accepts) | Secondary query. Reported separately in RESULTS.md so it is never conflated with Q2's Tier-0 result (Honesty rule, README §0). |
| **Q3 — Impersonation reachability** | Consequence of Q2 within `[8446]`'s implicit authentication goal for CertificateVerify (§4.4.3) — not a `[SIGS]`/`[TLS]` citation, since impersonation-as-impact is a TLS-level, not PKI-level, concept | Same TRUE/FALSE pattern as Q2, tied to a concrete `event PeerAuthenticatedAs(id)` | Ties Q2 to impact: shows the Context-B acceptance actually lets the attacker be authenticated as `id` somewhere, not just that a signature verified in the abstract. |
| **Negative control** | None (methodology device, not spec-derived) | FALSE always (by construction: we `query attacker(secretValue)` after explicitly leaking `secretValue` on a public channel) | Proves the ProVerif query engine in this model is discriminating (can produce FALSE) rather than vacuously TRUE due to a modeling bug — required before trusting any TRUE result elsewhere in the same file. |
| **SNS-check (ML-DSA side)** | `[SIGS]` §9.2.3 (lines 2872–2875) | TRUE (attacker cannot make an extracted `mldsaSig` verify standalone under `ctx=""`) in all variants | Included per §2 table above; a discriminating sanity check that our model of `mldsa_ctx=Label` is doing real work, not a no-op. |

## 5. What is deliberately NOT modeled (cross-reference to README §3 Non-Goals)

- TLS 1.3→1.2 version downgrade — different mechanism (`ServerHello.random` sentinel), out of scope.
- ML-DSA internals (lattice math) — black-box `mldsaSign`/`mldsaVerify` symbols only.
- Real quantum algorithms — Tier-1's `forgeTrad`/leaked-`tradSK` is a capability abstraction, matching prior `combineWeak`-style IKEv2 symbolic modeling (README §3, §5.3).
- Full O-RAN stack — Context A/B are generic TLS-adjacent verifiers; O-RAN (A1/O1/O2 mTLS) is contextual framing for the paper's introduction/motivation only, not a modeled process.
