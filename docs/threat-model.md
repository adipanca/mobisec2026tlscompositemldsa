# Threat Model — Dolev-Yao + Quantum-Broken-Classical-Component Attacker

Companion to `docs/property-map.md`. Defines the actors, assets, attacker capabilities,
and out-of-scope items for the ProVerif models in `proverif/`.

---

## 1. Actors and roles

- **TLS Server (S)** — holds a composite ML-DSA key pair (`mldsaSK_S, tradSK_S`),
  presents a certificate binding its composite public key to identity `S`, sends
  `CertificateVerify` per RFC 8446 §4.4.3 using the composite scheme (reddy-tls-mldsa).
- **TLS Client (C)** — verifies the server's `CertificateVerify` (mutual-auth variants
  can add a client `CertificateVerify` symmetrically; not required to demonstrate Gap
  1/2, kept out of the minimal model unless needed to strengthen Q3).
- **Other Context Verifier (V_other)** — an *honest-but-separate* protocol/service that
  independently accepts a **bare traditional signature** (`Trad.Verify(tradPK, m,
  tradSig)`) over messages of its own choosing, using the **same traditional key pair**
  as the composite (this key reuse is exactly what lamps §9.3 says "MUST be avoided" but
  the whole point of Gap 1 is that nothing in the TLS-side protocol or the composite
  combiner *enforces* that avoidance — it is a deployment discipline, not a
  cryptographic guarantee). This models the concrete scenario named in the README: an
  extracted classical component being replayed elsewhere (e.g., another mTLS interface,
  or an O-RAN A1/O1/O2 endpoint reusing the same operator PKI issued classical key).
- **Attacker (A)** — network-active Dolev-Yao attacker, PLUS the switchable
  quantum-broken-classical-component capability (§2 below). Never gets ML-DSA secret
  keys and never gets an equation to forge ML-DSA signatures.

## 2. Attacker capabilities

### 2.1 Standard Dolev-Yao (always on)

Full control of the network: intercept, replay, reorder, inject, drop messages between
`S`, `C`, and `V_other`. Can compute any public function (hashing, concatenation,
`PH`, `Prefix`/`Label` constants are public) over known terms. Cannot invert one-way
functions or forge signatures without the corresponding secret key (standard ProVerif
symbolic crypto).

### 2.2 Quantum-broken traditional component (switchable — the Gap-1/2 enabler)

Modeled exactly as instructed in README §5.3, mirroring the `combineWeak` pattern used
in prior IKEv2 hybrid-KEM symbolic analyses:

- A dedicated process/event makes the attacker capable of producing valid
  `Trad.Sign(tradSK_S, m)` for **arbitrary attacker-chosen `m`**, without needing to
  extract a signature from a real handshake first. Implementation choice: either (a)
  leak `tradSK_S` on a public channel guarded by a `QuantumBreak()` event, or (b) add an
  explicit equational/reduction rule `forgeTrad(tradPK, m) -> tradSig` reachable only
  after a `QuantumBreak` event fires. Approach (a) is simpler and sufficient (leaking the
  secret key gives the attacker everything a real quantum break would, for this
  symbolic model) and is the default; document the choice actually used in
  `proverif/lib_composite.pvl`.
- **ML-DSA stays classically-and-quantumly unbreakable** in the model — no leak, no
  reduction rule for `mldsaSK`. This is deliberate: it is the entire value proposition
  of the hybrid (lamps §9.2.1) and isolates the finding to the *non-separability*
  mechanism, not to "the hybrid's PQ component also broke."
- This capability is what turns "attacker extracts `(M', tradSig)` from an observed
  composite CertificateVerify" from a merely-visible-but-useless action into a live
  impersonation primitive against `V_other`: without the quantum break, `V_other`
  accepting `(M', tradSig)` is not attacker-controlled (the attacker cannot have
  produced that signature itself, and mere replay of an honestly-produced one is exactly
  the WNS scenario the spec already documents as expected/non-catastrophic on its own —
  see property-map.md §1.3). The quantum-break capability is what makes replay turn into
  attacker-chosen-message forgery against `V_other`, which is the actual security claim
  under test (impersonation, not mere observation).

### 2.3 What the attacker is NOT given

- No ML-DSA secret key or forgery equation, ever (§2.2).
- No ability to break `PH` (collision-free, opaque hash function symbol).
- No compromise of `S`'s or `C`'s internal randomness/session state beyond standard
  Dolev-Yao network control.
- No TLS-version-downgrade capability (out of scope; RFC 8446's own
  `ServerHello.random` sentinel is a separate, already-analyzed mechanism — README §3).

## 3. Assets / security goals modeled as events and queries

- `Signed(S, M', mldsaSig, tradSig)` — event raised when `S` honestly produces a
  composite signature over `M'` inside the TLS flow.
- `AcceptedComposite(C, S, M)` — event raised when `C` accepts a composite
  `CertificateVerify` from `S` over TLS message `M`. Feeds **Q1**.
- `AcceptedOtherContext(V_other, tradPK, m)` — event raised when `V_other` accepts a
  bare traditional signature over some `m`. Feeds **Q2**: the query asks whether this
  event can be reached with an `m`/signature pair that was never an output of `S`'s own,
  intentional, `V_other`-context signing — i.e., it only ever existed as the traditional
  half of a *TLS* composite signature (or was outright forged post-quantum-break).
- `PeerAuthenticatedAs(entity, id)` — event raised when a verifier concludes it has
  authenticated `id`. Feeds **Q3**: reachable only for `id`s the attacker legitimately
  controls (i.e., ties Q2's cross-context acceptance to an actual impersonation
  conclusion, not just an abstract "signature accepted somewhere" fact).
- A deliberately-public deliberately-leaked value (e.g., `event(LeakedForNegativeControl)`
  / `out(pub, secretButPublished)`) whose secrecy query is the negative control — MUST
  be FALSE in every variant, or the model's queries are not discriminating
  (property-map.md §2, negative-control row).

## 4. VULNERABLE vs FIXED-prefix vs FIXED-ctx — precisely what differs

Single, minimal, auditable diff per README §5.4 / §7 gate 4:

| | VULNERABLE | FIXED-prefix | FIXED-ctx |
|---|---|---|---|
| Outer `ctx` used by `S` in TLS composite | `""` | `""` | non-empty, TLS-session-bound (e.g. bound to the transcript hash or a session nonce) |
| `V_other`'s `Trad.Verify` wrapper | accepts any `m` | **rejects** any `m` starting with `Prefix` (lamps §9.4 guard) | accepts any `m` (unchanged — irrelevant once ctx-binding closes the gap upstream) |
| Effect on `M'` seen by `V_other` | `M' = Prefix‖Label‖0‖""‖PH(M)` — starts with `Prefix`, no session binding | same `M'` shape, but now rejected at `V_other` before signature check | `M' = Prefix‖Label‖len(ctx)‖ctx‖PH(M)` with session-bound `ctx` — even if `V_other` accepts it, it cannot be *reused for a different session* because `ctx` differs per session |
| Quantum-break capability | ON | ON | ON |

Both FIXED variants must be tested with the SAME quantum-break capability enabled as
VULNERABLE — the fix must close the gap under the *strongest* attacker considered, not
merely remove the attacker's power. This is the discipline that makes Q2/Q3 TRUE in
FIXED variants meaningful rather than vacuous.

## 5. Explicitly out of scope (mirrors README §3)

- TLS 1.3→1.2 version downgrade.
- Real post-quantum/lattice mathematics — `mldsaSK` compromise is never modeled; the
  classical break is a symbolic capability switch, not a cryptanalytic derivation.
- Full O-RAN protocol stack (srsRAN/FlexRIC) — O-RAN motivates *why* `V_other` existing
  with a reused classical key is realistic (multi-vendor interfaces, shared PKI across
  A1/O1/O2), not something modeled mechanically.
- Re-deriving ML-DSA/ECDSA internals — both are opaque `sign`/`verify` symbols.
