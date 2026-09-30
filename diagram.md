# Protocol Spec for the ProVerif Models — Composite ML-DSA in TLS 1.3

**Purpose.** This file is the single source of truth for the *finalized*
protocol (as drawn in the sequence diagram `TLS_composite_mldsa.drawio`,
sheet "TLS 1.3 with composite mldsa", and specified in the paper's
Algorithms 1–6). Hand it to Claude CLI in the repository that contains the
ProVerif models and ask it to **align the `.pv` models to this spec**.

> **Honesty rule (do not violate).** The models exist to *test* whether the
> gap reproduces, not to produce a desired verdict. Never edit a query, an
> assumption, or the attacker model just to flip a result. If a model cannot
> reproduce the stated expected result after aligning it to this spec, report
> that plainly and stop — do not "fix" it by weakening the query. Keep the
> negative control discriminating (it must stay **false**). Every changed
> file must still produce a saved log under `proverif/results/`.

---

## 1. Scope of the symbolic model

ProVerif models **only** the `CertificateVerify` composite signature and its
reuse at a *second, separate verifier* ("Context B"). The following are
**out of scope** for the `.pv` files and must **not** be added to them:

- The hybrid KEM + ECDHE key exchange (`k_KEM ‖ X^y`), the HKDF key schedule
  (ES/HS/MS, `TK_shs`/`TK_chs`/`TK_capp`/`TK_sapp`), `Finished`/HMAC, AEAD
  record protection. These do not affect the non-separability result and
  only add noise. The diagram shows them for completeness; the proof does
  not need them.
- Certificate-chain / PKI validation beyond "the peer holds `pk_T`".

The attacker is a standard **Dolev–Yao** network attacker with **no
cryptographic compromise**: ML-DSA and ECDSA are both unbroken, no private
key leaks. The only non-standard capability is presenting derived material
to Context B (modeled as a separate verifier process).

---

## 2. The signed object (must match exactly)

Both the server (its `CertificateVerify_s`) and the client (its
`CertificateVerify_c`, sent under mTLS) sign the **same construction**. Model
it once and instantiate for each side.

```
content   = 0x20×64  ‖  "TLS 1.3, <role> CertificateVerify"  ‖  0x00  ‖  H(transcript)
              (role ∈ {server, client}; H = transcript hash; RFC 8446/9846 §4.4.3)

ctx       = ""                                    -- V2 baseline (see §4)
M'        = Prefix ‖ Label ‖ len(ctx) ‖ ctx ‖ PH(content)
              Prefix = "CompositeAlgorithmSignatures2025"
              Label  = domain separator of id-MLDSA65-ECDSA-P256-SHA512
              PH     = pre-hash (SHA-512)

σ_ML      = ML-DSA.Sign(sk_ML, M', ctx = Label)   -- ML-DSA's *own* ctx = Label (not the composite ctx)
σ_T       = Trad.Sign(sk_T, M')                   -- Trad = ECDSA P-256
σ         = σ_ML ‖ σ_T                             -- composite signature (V1's target)
```

**Verification (genuine TLS peer, AND-mode):** accept iff
`ML-DSA.Verify(pk_ML, M', σ_ML, ctx=Label) = 1` **AND**
`Trad.Verify(pk_T, M', σ_T) = 1`.

**Ordering that must hold (this was a bug we fixed — enforce it):** `ctx` is
fixed **before** `M'` is built, and `M'` is then built over that `ctx`. A
mitigation that changes `ctx` (S1, §5) therefore changes the bytes that are
actually signed. Do **not** build `M'` first and change `ctx` afterwards.

---

## 3. V1 — weak non-separability of the composite combiner

Model the combiner so the **traditional component is publicly extractable**
from the composite signature, with no secret:

```
σ = compose(σ_ML, σ_T)
projT(compose(a, b)) = b        -- attacker can recover σ_T from σ
projML(compose(a, b)) = a
```

`projT` is available to the Dolev–Yao attacker. This is Bindel & Hale's Weak
Non-Separability (eprint 2023/423) as a symbolic reduction — **not** a break
of ECDSA or ML-DSA. No secret-key term may appear in the resulting attack
trace; if one does, the model is wrong.

---

## 4. V2 — the empty composite context

In the baseline, `ctx = ""` (a public constant, e.g. `empty`). Because it is
constant across every session and every application, the message `M'` that a
genuine TLS `CertificateVerify` signs is **syntactically reconstructible by
the attacker** (Prefix, Label, empty ctx, and `PH(content)` are all public).
Combined with V1, the attacker can therefore present `(M', σ_T)` to a second
verifier of `pk_T`.

---

## 5. The two mitigations (model both, exactly)

### S1 — ctx-binding (TLS-side change)

Replace the empty composite context with a **session-bound** value derived
from the two handshake nonces, computed **before** `M'` is built:

```
ctx = trunc16( SHA-256( "COMPOSITE-TLS-CTX" ‖ r_c ‖ r_s ) )
```

Symbolically: `ctx = h(rc, rs)` where `h` is a hash function known to the
attacker but `rc, rs` are the session's fresh nonces. The point: a *different*
session (or a different verifier expecting its own ctx) computes a different
`ctx`, so `M'` no longer matches. S1 alone closes the gap **only** at a
verifier that recomputes/checks this ctx (a *ctx-aware* Context B, §6b). It
does **not** help against a *bare* Context B (§6a) that ignores ctx.

### S2 — prefix-guard (verifier-side change at Context B)

A predicate any standalone verifier of `pk_T` runs *before* accepting a bare
`Trad.Verify(pk_T, m, σ_T)`:

```
ℓ = |Prefix ‖ Label|
PrefixGuard(m) := ( prefix_ℓ(m) ≠ Prefix ‖ Label )     -- must hold to accept
```

i.e. reject any `m` that begins with `Prefix ‖ Label` (every genuine
composite `M'` does). S2 needs no coordination with the TLS side and closes
the gap **unilaterally**, against both bare and ctx-aware Context B. Model it
as a guard on Context B's accept path.

### S3 — key separation (provisioning rule)

S1 changes only the bytes the TLS side signs, and S2 needs a modifiable
verifier. S3 removes the precondition instead: the classical component of
each TLS composite key is generated fresh for TLS and is never one of the
keys a second verifier trusts.

```
S3 (provisioning, server):  (pk_{s,T}, sk_{s,T}) <- Trad.KeyGen()  fresh, TLS-only;
                            require pk_{s,T} not in K_B
S3 (provisioning, client):  (pk_{c,T}, sk_{c,T}) <- Trad.KeyGen()  fresh, TLS-only;
                            require pk_{c,T} not in K_B
K_B = set of classical public keys trusted by a second verifier ("Context B")
```

It is a provisioning-time rule, not a per-handshake step; in the flow it
sits before `content_s` / `content_c`. Symbolically: the TLS traditional
keys and Context B's key are distinct `new` names, and Context B verifies
only under its own `pk_B`. With distinct keys the Q2/Q3 result is close to
definitional (a signature under `sk_{s,T}` cannot verify under `pk_B`); the
value of modeling it is showing that S3 covers a bare, unmodifiable
Context B, which S1 cannot.

---

## 6. Context B — the second verifier (three flavors)

Context B is a separate process that verifies **the traditional signature
alone**, `Trad.Verify(pk_T, m, σ_T)`, on the *same* `pk_T` (the key-reuse
misconfiguration the threat model assumes; spec-forbidden but modeled). Three
flavors:

- **(a) bare** — format-oblivious: accepts on `Trad.Verify(pk_T, m, σ_T)=1`
  for any `m`. No prefix check, no ctx awareness.
- **(b) ctx-aware** — expects `m` to carry *its own* distinct `ctx_B ≠ h(rc,rs)`;
  accepts only if the ctx inside `m` equals what this context expects.
- **(c) prefix-guard** — bare + runs `PrefixGuard(m)` (S2) before accepting.

---

## 7. Model variants and their expected verdicts

Keep the existing file names if they already exist; otherwise create them.
Queries (keep these exact meanings):

- **Q1** — composite AND-mode authentication holds at the genuine TLS peer
  (sanity; ML-DSA/ECDSA not broken).
- **Q2** — cross-context non-separability: no derivation lets material from a
  genuine composite `CertificateVerify` satisfy a second, independent verifier
  of `pk_T` alone.
- **Q3** — impersonation reachability at the second verifier.
- **Negative control** — a deliberately published secret is provably *not*
  secret (`not attacker(secretCanary)` must be **false**), proving the query
  engine discriminates.

| File | Context B | ctx (§5) | Q1 | Q2 | Q3 |
|---|---|---|---|---|---|
| `tls13_certverify_vuln.pv` | bare (6a) | `""` (V2) | true | **false (trace)** | **false (trace)** |
| `tls13_certverify_fixed_prefix.pv` | prefix-guard (6c) | `""` | true | true | true |
| `tls13_certverify_fixed_ctx.pv` | ctx-aware (6b) | `h(rc,rs)` (S1) | true | true | true |
| `tls13_certverify_fixed_ctx_bare.pv` | bare (6a) | `h(rc,rs)` (S1) | true | **false (trace)** | **false (trace)** |
| `tls13_certverify_fixed_keysep.pv` | ctx-aware (6b), trusts only `pk_B` | `""` + S3 | true | true (expected) | true (expected) |
| `tls13_certverify_fixed_keysep_bare.pv` | bare (6a), trusts only `pk_B` | `""` + S3 | true | true (expected) | true (expected) |
| `tls13_certverify_sanity_keysep_shared.pv` | bare (6a), trusts the TLS key (sharing reintroduced) | `""` | true | **false (trace)** | **false (trace)** |
| `tls13_certverify_fixed_all.pv` | prefix-guard (6c), trusts only `pk_B` | `h(rc,rs)` + S2 + S3 | true | true (expected) | true (expected) |
| `negative_control.pv` | — | — | \_ | \_ | `not attacker(secretCanary)` = **false** |

The S3 rows (from `revisions3.md`) each contain a genuine Context B signer
and an extra query `not event(ContextBAccepts(m,s))`, which must be
**false** (Context B's accept path is reachable). In those files the Q3
events also carry the accepted message,
`AuthenticatedViaContextB(id, m) ==> IntendedAuthContextB(id, m)`: with a
genuine signer an id-only Q3 would be satisfied by any genuine intent for
the same id. `sanity_keysep_shared` differs from `fixed_keysep_bare` only
in the key relationship.

The row that carries the paper's headline is **`fixed_ctx_bare`**: S1 applied
on the TLS side but replayed against the *same bare* Context B as `vuln`
still fails Q2/Q3 — this is what proves S1 and S2 are **not interchangeable**.
Do not delete or weaken this variant.

---

## 8. What changed recently (the delta to apply)

If the existing `.pv` models predate these decisions, reconcile them:

1. **S1 is now concrete:** wherever `fixed_ctx` / `fixed_ctx_bare` used an
   abstract "session ctx", make it `ctx = h(rc, rs)` (hash of the two
   handshake nonces), matching `trunc16(SHA-256("COMPOSITE-TLS-CTX" ‖ r_c ‖ r_s))`.
2. **Ordering:** ensure `M'` is built over the *final* `ctx` (after S1), never
   over `""` with S1 applied afterwards. In a term-rewriting model this means
   the `Mprime(...)` term must take the S1 `ctx` as its argument.
3. **S2 as a predicate:** the prefix-guard must be modeled as a guard that
   rejects any `m` with `prefix_ℓ(m) = Prefix ‖ Label`, i.e. Context B accepts
   only when `PrefixGuard(m)` holds. Confirm `fixed_prefix.pv` matches.
4. **mTLS symmetry:** the same construction and the same Context-B reuse apply
   to the *client's* `CertificateVerify_c` (`pk_c,T`) as to the server's. If
   the models only cover the server side, note it; extending to the client is
   optional for the proof (the attack is symmetric) but should be stated.
5. **Scope:** if any model imported KEM/key-schedule machinery, it is
   unnecessary — leave it only if it already verifies and is not the source of
   the result; otherwise keep the model focused on the signature.

---

## 9. How to check (report back like this)

For each `.pv`, run ProVerif 2.05 CLI (`proverif -in pi <file>` or the repo's
existing invocation) and save the log to `proverif/results/<name>.log`. Then
report a table exactly like §7 with the **observed** Q1/Q2/Q3, and for every
`false` confirm the attack trace uses only public `projT`/reconstruction
operations (no secret-key term). If any observed verdict differs from §7,
report the difference and the reason — do **not** silently adjust the model.

---

## 10. Mermaid sequence diagram (renderable)

The full handshake, with the two mitigations shown at the exact steps
they modify (S1 applied **before** `M'` is built; S2 as a Context-B
guard). `||` denotes concatenation.

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant S as Server

    Note over C: Generate r_c (32 B)<br/>(sk_KEM, PK_KEM) = KEM.KeyGen(pp_KEM)<br/>(x, X) = ECDHE.KeyGen()<br/>ClientHello = (r_c, cipher_suites, X, PK_KEM)
    C->>S: ClientHello = {r_c, cipher_suites, X, PK_KEM}

    Note over S: Offline: (pk_s, sk_s) = CompositeMLDSA.KeyGen()<br/>pk_s = pk_s,ML || pk_s,T in Certificate_s<br/>(y, Y) = ECDHE.KeyGen()<br/>r_s (32 B)<br/>(k_KEM, C_KEM) = KEM.Enc(PK_KEM)<br/>ES = HKDF-Extract(0,0)<br/>HS = HKDF-Extract(Derive-Secret(ES,'derived',''), k_KEM || X^y)<br/>TK_shs = Derive-Secret(HS,'s hs traffic', CH||SH)<br/>TK_chs = Derive-Secret(HS,'c hs traffic', CH||SH)<br/>content_s = 0x20x64 || 'TLS 1.3, server CertificateVerify' || 0x00 || H(CH..Certificate_s)<br/>ctx = ''  [V2]<br/>[S1 ctx-binding] ctx = trunc16(SHA-256('COMPOSITE-TLS-CTX' || r_c || r_s))<br/>M'_s = Prefix || Label || len(ctx) || ctx || PH(content_s)<br/>sigma_s,ML = ML-DSA.Sign(sk_s,ML, M'_s, ctx=Label)<br/>sigma_s,T = Trad.Sign(sk_s,T, M'_s)<br/>CertificateVerify_s = (mldsa65_ecdsa_secp256r1_sha512, sigma_s,ML || sigma_s,T)<br/>[S2 prefix-guard] PrefixGuard(m) := prefix_len(m) != Prefix||Label (run by a standalone verifier of pk_s,T)<br/>MK_2 = HKDF-Expand-Label(TK_shs,'finished','',len)<br/>MAC_2 = HMAC(MK_2, H(CH..CertificateVerify_s))<br/>Finished_s = MAC_2<br/>msg_2 = (EncryptedExtensions, CertificateRequest, Certificate_s, CertificateVerify_s, Finished_s)<br/>ServerHello = (r_s, cipher_suite, Y, C_KEM, Enc_TKshs(msg_2))<br/>MS = HKDF-Extract(Derive-Secret(HS,'derived',''), 0)<br/>TK_capp = Derive-Secret(MS,'c ap traffic', CH..Finished_s)<br/>TK_sapp = Derive-Secret(MS,'s ap traffic', CH..Finished_s)
    S->>C: ServerHello = {r_s, cipher_suite, Y, C_KEM, Enc_TKshs(msg_2)}

    Note over C: k_KEM = KEM.Dec(sk_KEM, C_KEM)<br/>ES, HS = HKDF-Extract(Derive-Secret(ES,'derived',''), k_KEM || Y^x)<br/>TK_shs, TK_chs = Derive-Secret(HS, ..., CH||SH)<br/>msg_2 = Dec_TKshs(Enc_TKshs(msg_2))<br/>parse (EE, CertReq, Certificate_s, CertificateVerify_s, Finished_s)<br/>Verify certificate chain Certificate_s<br/>Rebuild content_s, M'_s as on the server (ctx = trunc16(SHA-256(...)))<br/>parse sigma_s,ML || sigma_s,T<br/>Verify ML-DSA.Verify(pk_s,ML, M'_s, sigma_s,ML, ctx=Label)=1 AND Trad.Verify(pk_s,T, M'_s, sigma_s,T)=1<br/>MK_2 = HKDF-Expand-Label(TK_shs,'finished','',len)<br/>Verify Finished_s = HMAC(MK_2, H(CH..CertificateVerify_s))<br/>MS, TK_capp, TK_sapp derived<br/>content_c = 0x20x64 || 'TLS 1.3, client CertificateVerify' || 0x00 || H(CH..Certificate_c)<br/>ctx = ''  [V2]<br/>[S1 ctx-binding] ctx = trunc16(SHA-256('COMPOSITE-TLS-CTX' || r_c || r_s))<br/>M'_c = Prefix || Label || len(ctx) || ctx || PH(content_c)<br/>sigma_c,ML = ML-DSA.Sign(sk_c,ML, M'_c, ctx=Label)<br/>sigma_c,T = Trad.Sign(sk_c,T, M'_c)<br/>CertificateVerify_c = (mldsa65_ecdsa_secp256r1_sha512, sigma_c,ML || sigma_c,T)<br/>[S2 prefix-guard] PrefixGuard(m) := prefix_len(m) != Prefix||Label (standalone verifier of pk_c,T)<br/>MK_3 = HKDF-Expand-Label(TK_chs,'finished','',len)<br/>MAC_3 = HMAC(MK_3, H(CH..CertificateVerify_c))<br/>Finished_c = MAC_3<br/>msg_3 = (Certificate_c, CertificateVerify_c, Finished_c)<br/>ClientFinished = Enc_TKchs(msg_3)
    C->>S: ClientFinished = {Enc_TKchs(msg_3)}

    Note over S: msg_3 = Dec_TKchs(Enc_TKchs(msg_3))<br/>parse (Certificate_c, CertificateVerify_c, Finished_c)<br/>Verify certificate chain Certificate_c<br/>Verify ML-DSA.Verify(pk_c,ML, M'_c, sigma_c,ML, ctx=Label)=1 AND Trad.Verify(pk_c,T, M'_c, sigma_c,T)=1<br/>MK_3 = HKDF-Expand-Label(TK_chs,'finished','',len)<br/>Verify Finished_c = HMAC(MK_3, H(CH..CertificateVerify_c))

    C-->>S: Application Data: Enc_TKcapp (C to S)
    S-->>C: Application Data: Enc_TKsapp (S to C)
```

**Attacker view modeled in ProVerif (not a message in the flow):** the
Dolev--Yao attacker observes `CertificateVerify_s` (or `_c`), applies
`projT` to recover `sigma_T` (V1), reconstructs the public `M'`, and
presents `(M', sigma_T)` to a second verifier of `pk_T` alone
("Context B"). With `ctx=""` (V2) and a bare Context B this is accepted
(attack). S1 defeats it only at a ctx-aware Context B; S2 defeats it
unilaterally. See §6--§7.

---

## 11. One-line brief for Claude CLI

> Read `diagram.md`. Align the ProVerif models under `proverif/` to the
> protocol it specifies — especially the concrete S1 `ctx = h(rc,rs)`, the
> `ctx`-before-`M'` ordering, and the S2 prefix-guard predicate. Re-run all
> variants, save logs, and report observed Q1/Q2/Q3 against the expected
> table. Follow the Honesty rule at the top: never change a query or
> assumption to force a verdict; if something doesn't reproduce, say so.