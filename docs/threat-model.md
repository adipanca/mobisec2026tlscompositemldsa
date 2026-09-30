# Threat Model

Status: Phase 1 deliverable (README §7 step 1). This document fixes the attacker
model *before* any ProVerif file is written, so that the `.pv` models are a
direct encoding of this document, not the other way around.

---

## 1. Setting

Two independent verifier contexts share **the same traditional (classical)
public key** `tradPK`, in violation of `draft-ietf-lamps-pq-composite-sigs-19`
§9.3 ("key reuse... MUST be avoided"), but consistent with the operational risk
that section itself flags as realistic ("it might be tempting for an operator
to take an already-deployed [key] and combine it"):

- **Context A — TLS 1.3.** A server authenticates in `CertificateVerify` using
  a Composite ML-DSA signature over `M'_TLS = Prefix || Label || len(ctx) ||
  ctx || PH(M_TLS)`, where `M_TLS` is the RFC 8446 §4.4.3 signing input
  (64×0x20 pad || context string || 0x00 || transcript hash) and, per
  `draft-reddy-tls-composite-mldsa-10` (ctx="" mandate, lines 305–311),
  `ctx = ""`.
- **Context B — "other verifier."** A second, honest-but-separate protocol
  that independently trusts the *same* `tradPK` and runs a plain
  `Trad.Verify(tradPK, X, sig)` over whatever bytes `X` it is handed, with no
  knowledge of the Composite ML-DSA `Prefix`/`Label`/`ctx` wrapper (it is not
  a composite-aware verifier — that is the point: it is "honest but
  separate"). This models any real external primitive that accepts bare
  ECDSA/RSA/EdDSA — an S/MIME signer, a legacy code-signing check, a raw JWS
  `ES256` verifier, etc. — the identity of Context B is deliberately left
  abstract because the danger is generic to "some other consumer of a bare
  Trad signature under this key," per README Gap 1.

Both contexts are modeled as ProVerif processes; Context B is *not* attacker
code — it is a correctly-implemented, non-malicious process that simply was
never designed to defend against receiving bytes that originated in a
composite signature (`lib_composite.pvl` §Non-Goals: we do not re-litigate
whether Context B "should" have validated its input more strictly — the
project's claim is narrower: *TLS's own choice of `ctx=""` plus the absence of
a Prefix-guard is what hands Context B a byte string it can be fooled by*).

---

## 2. Attacker capability tiers

We deliberately split the attacker into two tiers so the ProVerif result can
distinguish *which* mechanism is doing the work. This distinction matters for
the paper's honesty framing (README §0): if Tier-1 (crypto compromise) were
required to get a trace, the "finding" would collapse to the unsurprising
"broken crypto is bad." The interesting, TLS/protocol-level claim is that
Tier-0 alone — no cryptographic assumption broken — already suffices, given
`ctx=""` + no Prefix-guard + key reuse.

### Tier 0 — Standard Dolev-Yao network attacker (primary model)

- Full control of the network: intercept, block, replay, reorder, construct
  new messages from known values via the public equational theory (pairing,
  hashing, the public verify predicates, etc.).
- **No** classical or PQ secret key is compromised.
- Can trigger the honest TLS server process to run a full, legitimate
  handshake (so a genuine composite `CertificateVerify` is observable on the
  wire) — standard "attacker can talk to honest participants" assumption, not
  a special capability.
- Can trigger the honest Context-B process on attacker-chosen input bytes
  (models "attacker can present any bitstring to the other verifier," e.g.
  submit it as a document to be checked) — this is what makes Context B
  reachable by an extracted component at all.

This tier alone is expected to produce the Q2/Q3 attack trace in VULNERABLE
(§4 below): intercept the real composite signature, split off `tradSig`,
replay `(M'_TLS, tradSig)` to Context B verbatim. No forgery is involved —
`tradSig` is a genuinely-produced signature; the attack is pure splicing +
cross-context replay, which is exactly Weak Non-Separability
(`draft-ietf-lamps-pq-composite-sigs-19` §9.2.3, citing Bindel–Hale
eprint 2023/423 for the WNS/SNS definitions) made exploitable by `ctx=""`
removing the one context-binding field the parent draft provides.

### Tier 1 — + quantum-broken classical component (secondary / escalation model)

- Everything in Tier 0, **plus**: the attacker obtains `tradSK` for the
  identity under study (modeled as a straight secret-key leak, mirroring the
  `combineWeak` pattern used in prior IKEv2 symbolic work — see README §5.3),
  or equivalently an unrestricted `forgeTrad(pk, m) -> sig` reduction. This
  models "a quantum computer breaks the classical primitive," in line with
  README Non-Goal #3 (we do not model real quantum math; the break is an
  abstract attacker-capability rule).
- `ML-DSA` remains unbreakable in **both** tiers — that is the entire premise
  of the hybrid, and is what keeps Q1 TRUE throughout (see `property-map.md`).

Tier 1 is used for a **separate, clearly-labeled** query/discussion, not for
the headline VULNERABLE trace: it shows that once the classical component is
quantum-broken, the same `ctx=""`/no-Prefix gap turns "attacker must wait for
and intercept a real handshake" into "attacker can manufacture
composite-shaped forgeries for Context B at will," i.e. the WNS gap
*compounds* with quantum-breaking rather than *requiring* it. Framing this
correctly (Tier 0 = the novel protocol-level finding; Tier 1 = an amplifier,
already implicit in Bindel–Hale-style analysis) is required by the Honesty
rule in README §0 — do not present the Tier-1 result as if it were the
headline finding, and do not let Tier-1's presence be mistaken for "the
attack needs broken crypto."

---

## 3. What is explicitly OUT of the attacker's reach (assumptions)

- ML-DSA `Sign`/`Verify` are treated as black-box, unforgeable-without-the-key
  symbols in both tiers (README Non-Goal #5, §5.3).
- No TLS *version* downgrade capability is modeled (README Non-Goal #2) — the
  attacker never causes negotiation of TLS 1.2; `ServerHello.random` downgrade
  sentinel machinery is out of scope.
- No compromise of the ML-DSA secret key, ever — if this were allowed the
  composite AND-mode verifier itself would trivially fail, which is a
  different (uninteresting, already well-understood) claim than
  non-separability.
- The attacker cannot make Context A's TLS verifier accept anything other
  than a fully-valid composite signature (both components correct under
  `M'_TLS`) — Q1 exists to confirm this stays true; the interesting failure is
  entirely at Context B.
- Component key generation freshness (`draft-ietf-lamps-pq-composite-sigs-19`
  §3.1) is assumed to hold *within* the composite key pair itself — the
  violated assumption under study is specifically the **cross-protocol**
  reuse of `tradPK` between Context A and Context B (§9.3), not reuse between
  the two components of one composite key.

---

## 4. VULNERABLE vs FIXED, restated as capability differences

| | VULNERABLE | FIXED-prefix | FIXED-ctx |
|---|---|---|---|
| `ctx` used in `M'` | `""` | `""` | non-empty, TLS-session-bound (e.g. `H(transcript)` or a fixed `"tls13-certificate-verify"` label distinct per session) |
| Context B's `Trad.Verify` checks for leading `Prefix` | no | **yes — rejects** | no (not needed; see below) |
| Effect on Tier-0 splice-replay trace | succeeds (Q2/Q3 FALSE) | Context B rejects any `X` starting with `Prefix ‖ Label` (S2 in `diagram.md` §5), and every genuine `M'_TLS` starts with `Prefix ‖ Label` by construction (§2.2), so the spliced replay is rejected (Q2/Q3 TRUE) | the spliced `M'_TLS` still starts with `Prefix` but Context B doesn't check that; instead, `M'_TLS` now embeds the session-bound `ctx = h(r_c, r_s)` (S1) that a *different* session/context cannot regenerate, so replaying the exact bytes into Context B only succeeds if Context B happens to expect that literal (session-bound, hence effectively unique) `ctx` value — i.e. non-separability is regained via unforgeable context-binding rather than a format guard (Q2/Q3 TRUE) |

This table is the literal spec for the "single small diff" discipline
required by README §5.4 across the three `.pv` files.

---

## 5. Traceability

Every capability and every table cell above must be cited to a draft section
or explicitly marked "modeling choice, not spec-derived" — enforced in
`property-map.md`. No query may be written before its corresponding row here
has a citation.
