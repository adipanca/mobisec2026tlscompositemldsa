# revisions3.md — Add S3 (key separation) and re-verify

Instruction file for Claude CLI. Read `diagram.md` and `RESULTS.md` first.
This file only adds and changes what is listed here.

## 0. Honesty rules (unchanged, they bind every task)

- Report what the tools output. Never edit a `.log`/CSV by hand, never force a verdict, never round a result toward the expected one.
- If a result contradicts the expectation written below, keep the result and say so in `RESULTS3.md`.
- Everything is a model plus a localhost PoC on patched OpenSSL 3.0.13 with a sidecar ML-DSA key. No O-RAN or deployment claim.
- Do not invent bibliographic details.

## 1. Background: why S3

Existing results (ProVerif 2.05, Dolev–Yao):

| Variant | Q1 | Q2 | Q3 |
|---|---|---|---|
| vuln (`ctx=""`, bare Context B) | true | false | false |
| fixed_prefix (S2) | true | true | true |
| fixed_ctx (S1, ctx-aware Context B) | true | true | true |
| fixed_ctx_bare (S1, bare Context B) | true | false | false |

S1 changes only the bytes the TLS side signs. A bare Context B does not
inspect them, so S1 cannot help it. S2 fixes it at the verifier and needs a
modifiable verifier. **S3 (key separation)** removes the precondition: the
classical component of the TLS composite key is dedicated to TLS and is
never one of the keys Context B trusts.

Crypto-operation form (as in the paper, red):

```
S3 (provisioning, server):  (pk_{s,T}, sk_{s,T}) <- Trad.KeyGen()  fresh, TLS-only;
                            require pk_{s,T} not in K_B
S3 (provisioning, client):  (pk_{c,T}, sk_{c,T}) <- Trad.KeyGen()  fresh, TLS-only;
                            require pk_{c,T} not in K_B
K_B = set of classical public keys trusted by a second verifier ("Context B")
```

It is a provisioning-time rule, not a per-handshake step. In the flow it sits
before `content_s`/`content_c` (server/client CertificateVerify blocks).

## 2. Task A — Understand the `fixed_*.log` files (do this first, change nothing)

The logs `fixed_ctx.log`, `fixed_prefix.log`, `fixed_ctx_bare.log` and
`sanity_vuln.log` each contain a fourth query
`not event(ContextBAccepts(m_2,s_2))` and show Q2/Q3 = **false** even for
`fixed_prefix` and `fixed_ctx`, while `prefix.log` and `ctx.log` show true.

1. Read the `.pv` sources and the scripts that produce each log. State in
   `RESULTS3.md` exactly what each of these files models (which mitigation is
   on, what is toggled).
2. Decide, from the sources only: are the `fixed_*` runs (a) non-vacuity
   probes with the guard/ctx check deliberately disabled, or (b) real
   fixed-model runs whose false verdict contradicts `prefix.log`/`ctx.log`?
3. If (b): STOP. Do not proceed to Task B. Report the discrepancy with the
   two `.pv` diffs and the log lines. The paper's Table/Fig 3 cannot be
   trusted until it is resolved.
4. If (a): rename them to make the role explicit (e.g. `sanity_fixed_prefix.log`)
   in the run scripts and re-run, so the file name states what it is.
   Do not change any verdict.

## 3. Task B — Add the `fixed_keysep` model (only if Task A is (a))

Add to `diagram.md` a new §"S3 key separation" and to the variants table:

| Variant | TLS-side key | Context B trusts | Expected |
|---|---|---|---|
| `fixed_keysep` | fresh `sk_tls` (`new`), `pk_tls not in K_B` | `pk_B` only | Q1 true; Q2/Q3 to be reported |
| `fixed_keysep_bare` | as above, Context B is bare | `pk_B` only | to be reported |
| `sanity_keysep_shared` | TLS key = Context B key (reintroduce sharing) | same key | must reproduce false/false (shows S3 is what closes it) |
| `fixed_all` | S1 + S2 + S3 together | | to be reported |

Modeling rules:

1. The genuine Context B signer must still exist, so `ContextBAccepts` stays
   reachable. Include the query `not event(ContextBAccepts(m,s))` and require
   that it is **false** (reachable). If it is true, the result is vacuous:
   report it and fix the model, not the query.
2. Q2/Q3 must not become true only because Context B was removed or because
   the attacker was weakened. Compare the attacker capabilities line by line
   with `vuln.pv`; only the key relationship may differ.
3. Keep the same events as before:
   `PeerAcceptsTLS/SignedTLS` (Q1), `ContextBAccepts/IntendedForContextB` (Q2),
   `AuthenticatedViaContextB/IntendedAuthContextB` (Q3),
   `not attacker(secretCanary[])` (negative control).
4. Expectation to test, not to force: Q2/Q3 true in `fixed_keysep` and
   `fixed_keysep_bare`, false in `sanity_keysep_shared`. Note honestly that
   with distinct keys the result is close to definitional; the value is
   showing coverage of a bare, unmodifiable Context B, not a new finding.

Run all variants, save verbatim to `proverif/results/<variant>.log`, and
append them to `run_all`.

## 4. Task C — PoC on OpenSSL (same environment as RESULTS.md)

1. Reproduce the splice against Context B with a **shared** ECDSA key
   (existing PoC) and with a **separate** TLS key (S3). Record accept/reject
   for each, per Context B flavor (bare, ctx-aware, prefix-guard).
2. Confirm the genuine TLS handshake is unchanged with the dedicated key:
   negotiated group, `0x0908`, CertificateVerify size 3388 bytes.
3. Re-run the handshake benchmark n>=500 per variant (existing script,
   include an `fixed_keysep` row). Report medians and the relative spread as
   in §5.3; S3 adds no per-handshake operation, so report the number you get.
4. Report the certificate/key overhead of S3: extra certificate bytes and
   extra keygen/issuance step, measured, not estimated.
5. Do not re-run or re-interpret the packet-loss benchmark unless the code
   path changed; if it did, say so.

## 5. Task D — Deliverables

Write `RESULTS3.md` (same structure as `RESULTS.md`) with:

- §1 what `fixed_*.log` are (Task A outcome).
- §2 verdict table for all variants, including the new ones, with the exact
  log line for each query.
- §3 PoC accept/reject matrix (shared vs separate key × Context B flavor).
- §4 benchmark numbers (medians, spread) and S3 overhead.
- §5 deviations from the expectations in this file.
- §6 scope statement (patched OpenSSL 3.0.13, sidecar ML-DSA key, localhost;
  no O-RAN claim).

## 6. Acceptance criteria

- [ ] Task A outcome stated; if (b), work stopped and reported.
- [ ] Every new variant has a verbatim log and a non-vacuity check
      (`not event(ContextBAccepts)` false).
- [ ] `sanity_keysep_shared` reproduces false/false, otherwise the S3 claim is
      not supported and the paper must not state it.
- [ ] PoC matrix filled from actual runs.
- [ ] `RESULTS3.md` lists every deviation from the expectations above.

## 7. Paper edits this unlocks (done by the author after RESULTS3.md)

Already in `main.tex`: S3 algorithm steps, `\mathcal{K}_B` in the notation
table, S3 in the Mitigations paragraph. After results:

1. Table `tab:pv`: add `Fixed-keysep` (and `Fixed-keysep-bare`, `Fixed-all`) rows.
2. Figure `fig:proverif-fixed`: add verbatim `fixed_keysep` output.
3. Table `tab:mitigations`: add an S3 row (covers bare and ctx-aware verifiers;
   requires re-provisioning keys, not verifier changes).
4. §5: PoC matrix and S3 overhead; refresh Table `tab:bench` if numbers moved.
5. Discussion/Conclusion: state the recommendation order —
   S3 (key separation) first, S2 at every verifier that must share a key,
   S1 as defense in depth — with the scope caveat.
6. Only claim what the logs support. If `sanity_keysep_shared` or any
   expectation fails, rewrite the claim to match.