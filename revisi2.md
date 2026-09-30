# Task Brief 2: O-RAN Testbed Integration — Real Handshake and Closing the Single-Host Reproduction Gaps

## 0. Context & Objective

The paper currently proves V1/V2 **twice**: symbolically (ProVerif, four
model variants) and empirically as a **controlled single-host
reproduction** (patched OpenSSL 3.0.13 + liboqs ML-DSA-65 + ECDSA-P256,
a real negotiated TLS 1.3 handshake, n=500/variant). It is honest about
what it does **not** yet do — see the paper's own scoping in §5.1
(Testbed), §7 (deployment pattern), and §8 (Conclusion/Future Work). This
brief closes exactly those deferred gaps by adapting the implementation
to a **real O-RAN interface**.

**Objective.** Reproduce the whole result on a real O-RAN **O1**
interface (NETCONF/TLS between an SMO/NETCONF client and a managed
element / near-RT RIC), with a **real, negotiated hybrid-KEM + Composite
ML-DSA TLS 1.3 handshake**, then re-run the splice/replay and re-measure
both mitigations there. When done, the paper can move from *"controlled
reproduction on a single host"* to *"reproduced on a real O-RAN O1
interface"*, and §8's testbed item moves from future work to done.

**What specifically is "not yet perfect" in the current testbed** (the
targets of this brief), each tied to where the paper admits it:

1. It uses a **local `libssl` patch** (codepoint `0x0908` hard-wired into
   `sigalg_lookup_tbl`), not a version-conformant provider — §5.1.
2. Key exchange is **classical ECDHE**, not the **hybrid KEM** the
   algorithms and the draw.io diagram specify — §3.2 note, §5.1.
3. The X.509 certificate carries **only the ECDSA key**; the ML-DSA
   component is a **local sidecar** — not a real composite certificate
   end-to-end — §5.1 / RESULTS.md §4, deviation 2.
4. Everything runs on **localhost `s_server`/`s_client`**, against **no
   real O-RAN component** — §5.1, §7, §8.
5. "Context B" (the second, standalone verifier) is a **plausible**
   O1/A1 legacy consumer, not a **measured** one — §7.

**Honesty rule (carried over from README §0 / the earlier briefs).**
Every TRUE/FALSE and every number below must trace to a saved log, pcap,
keylog, or CSV. Report per-task pass/fail in a `RESULTS2.md` the same way
the Option C audit table did. Do **not** overclaim: an O1-simulator-based
managed element is a **real O1 NETCONF/TLS stack** but a **simulated**
managed element, and the brief says so wherever it is used — that is
still a large, honest step up from localhost, but it is not a production
RAN node.

> New baseline decision (verified, see References): build on **OpenSSL
> 3.5 LTS**, which ships **ML-DSA and ML-KEM natively** and the
> **`X25519MLKEM768`** hybrid group **by default**. This single change
> retires the `libssl` patch (Task 1) and delivers the hybrid KEM
> (Task 4) essentially for free; only the **composite** combiner
> (ML-DSA *and* ECDSA as one AND-mode scheme) still needs a provider,
> because composite is a separate LAMPS construction, not a primitive.

---

## Task 1 — Rebuild on OpenSSL 3.5 LTS and retire the `libssl` patch

**Problem.** The current handshake path depends on a hand-patched OpenSSL
3.0.13 (`0x0908` injected into `sigalg_lookup_tbl`) because 3.0.x had no
provider hook for TLS signature schemes (§5.1). That is not
version-conformant and cannot be reproduced against an unmodified stack.

**Fix.**
1. Move the testbed to **OpenSSL 3.5 LTS**. Confirm ML-DSA-65 and ML-KEM
   are available in the default provider (they are native in 3.5).
2. Delete the `sigalg_lookup_tbl` patch and any custom libssl build; the
   composite scheme will now be carried by a **provider** (Task 2), not a
   core patch.

**Acceptance.**
- `openssl version` reports ≥ 3.5.x; `openssl list -signature-algorithms`
  shows `ML-DSA-65`; `openssl list -kem-algorithms` shows `ML-KEM-768`.
- The repo no longer contains or builds the 3.0.13 libssl patch; a note
  in `RESULTS2.md` records the removal.

---

## Task 2 — Version-conformant composite provider (`id-MLDSA65-ECDSA-P256-SHA512`)

**Problem.** `oqs-provider` removed composite support (PR #687), so the
paper used a **purpose-built combiner** (`composite_demo.c`) that is
**not** exposed to TLS as a real `SignatureScheme` through a provider
(§5.1, §8). OpenSSL 3.5 gives the *primitives* but not the *composite*
scheme.

**Fix.** Implement (or port a pre-#687 `oqs-provider` fork to) an
**OpenSSL 3.5 provider** exposing the composite scheme end-to-end:
- `EVP_KEYMGMT`: a composite key holding the ML-DSA-65 and ECDSA-P256
  public/secret components.
- `EVP_SIGNATURE`: build `M' = Prefix ‖ Label ‖ len(ctx) ‖ ctx ‖
  PH(content)` per `draft-ietf-lamps-pq-composite-sigs-19`, with
  **composite `ctx = ""`** (V2) and **ML-DSA's own `ctx = Label`**;
  sign `σ = σ_ML ‖ σ_T`; verify **AND-mode** (`ML-DSA.Verify == 1 &&
  Trad.Verify == 1`). Keep the exact draft-19 constants
  (`Prefix = "CompositeAlgorithmSignatures2025"`, PH = SHA-512,
  Trad = ECDSA P-256), so the wire bytes match the paper's Algorithms 3/5.
- Register the TLS 1.3 `SignatureScheme` codepoint (`0x0908`, or the
  assigned value if it has changed by the time of implementation — check
  `draft-reddy-tls-composite-mldsa` at implementation time and record
  which codepoint was used).

**Acceptance (hard gates).**
- `openssl list -signature-algorithms -provider composite` lists the
  composite algorithm.
- A plain `s_server`/`s_client` (no O-RAN yet) complete a TLS 1.3
  handshake negotiating the composite scheme; debug/keylog shows a
  composite `CertificateVerify` **generated and AND-mode verified** by
  the provider (not a libssl patch).
- A tamper check (flip one byte of `σ_ML` or `σ_T`) makes the handshake
  abort with `bad signature` — proves both components are really checked.

---

## Task 3 — Real composite X.509 certificate, end-to-end

**Problem.** The paper's certificate carried **only the ECDSA key**; the
ML-DSA component was supplied as a **sidecar** (§5.1; RESULTS.md §4,
deviation 2). That is not a real composite credential.

**Fix.**
1. Issue a **real composite X.509 certificate**: composite algorithm OID,
   both public keys inside the `SubjectPublicKeyInfo`, per the LAMPS
   composite profile. Optionally make the issuing CA composite too (the
   paper already allows "the CA signature may also be composite").
2. Load the composite key/cert through the Task 2 provider — **no
   sidecar file**.

**Acceptance.**
- `openssl x509 -in cert.pem -text` shows the composite algorithm and
  both component public keys.
- The Task 2 handshake authenticates **from the certificate alone**;
  removing the (now non-existent) sidecar changes nothing.

---

## Task 4 — Hybrid KEM key exchange (match the algorithms and the diagram)

**Problem.** The testbed used classical ECDHE, while Algorithms 1–6 and
the draw.io diagram specify a **hybrid KEM + ECDHE** key exchange (§3.2
note, §5.1).

**Fix.** Enable the native **`X25519MLKEM768`** hybrid group in OpenSSL
3.5 so the handshake performs hybrid key exchange **and** composite
authentication together (this is the `k_KEM ‖ X^y` / `k_KEM ‖ Y^x`
combination in Algorithm 2/4).

**Acceptance.**
- A pcap + `SSLKEYLOGFILE` from one handshake shows **group =
  `X25519MLKEM768`** and **signature scheme = composite** in the same
  session.
- Update the paper's §3.2/§5.1 scoping note: the hybrid KEM is now
  **exercised**, not just specified.

---

## Task 5 — Stand up a real O-RAN O1 interface (SMO ↔ managed element / near-RT RIC)

**Problem.** No real O-RAN component is involved; everything is localhost
`s_server`/`s_client` (§5.1, §7, §8). O-RAN's O1 is the interface the
paper's Context B is built around (SMO ↔ managed element, mTLS).

**Fix.** Use the **O-RAN-SC O1 interface simulator** (`sim/o1-interface`,
a NETCONF/YANG managed-element simulator) as the O1 **server**, over
**netopeer2 / libnetconf2** (which use OpenSSL for NETCONF-over-TLS), and
an SMO or `netopeer2-cli` as the O1 **client**. Configure **both** ends
to load the Task 2 composite provider and the Task 3 composite
certificate for the O1 **mTLS** session. As a secondary interface, do the
same for **A1** (HTTP over mTLS) between a Non-RT RIC and the Near-RT RIC
if time permits.

**Acceptance.**
- A real **O1 NETCONF session** (`<hello>` + a `get`/`get-config`)
  establishes over **TLS 1.3 authenticated by Composite ML-DSA on both
  sides**; a pcap shows the composite `CertificateVerify` on the O1 wire.
- `RESULTS2.md` states plainly: real O1/NETCONF/TLS stack, **simulated**
  managed element (honesty rule) — not a production RAN node.

---

## Task 6 — Reproduce V1/V2 against the real O1 interface

**Problem.** The splice/replay was shown only at the primitive level on
one host (§5.2); Context B was described but not measured (§7).

**Fix.**
1. Instantiate **Context B as a real legacy O1/A1 consumer**: e.g. an
   older rApp, an unpatched near-RT RIC component, or a third-party xApp
   that verifies **only the ECDSA component standalone** and reuses the
   same ECDSA key (the exact misconfiguration the threat model assumes —
   §7).
2. Capture the composite `CertificateVerify` from the **real O1**
   session, **extract `σ_T`**, and present `(content, σ_T)` to Context B.
3. Run the five-check matrix from §5.2 on the real interface: VULNERABLE
   accepts; FIXED-prefix and FIXED-ctx reject; FIXED-ctx accepts correct
   ctx; FIXED-ctx-bare (bare Context B) still accepts.

**Acceptance.**
- The five-check accept/reject pattern reproduces on the real O1
  interface, with pcaps + logs saved. Any deviation from the single-host
  result is reported, not hidden.

---

## Task 7 — Re-measure handshake latency and both mitigations on the real interface

**Problem.** All latency numbers (§5.4) come from the single-host libssl
path with classical ECDHE.

**Fix.**
1. Run **n ≥ 500** real O1 handshakes per variant (VULNERABLE,
   FIXED-prefix, FIXED-ctx) with the **hybrid KEM on**; repeat for A1 if
   available. Keep the single-host CSVs for provenance; do not overwrite.
2. Recompute mean/median/p95; report **median** as the primary overhead
   figure (as in the paper) and keep mean/p95 for completeness.
3. State explicitly whether the paper's two headline empirical
   conclusions still hold on the real interface: (a) mitigation overhead
   is negligible relative to ML-DSA-65 sign/verify; (b) the three
   variants' medians stay within a few percent. If the hybrid KEM or the
   NETCONF/TLS stack changes the picture, say so and attribute it.

**Acceptance.**
- New CSVs (`handshake_bench_oran_o1.csv`, optionally `_a1.csv`) with
  n ≥ 500/variant; a short narrative in `RESULTS2.md` comparing them to
  the single-host Table and stating whether the conclusions hold.

---

## Task 8 — (Stretch) Tier-1 escalation ProVerif query

**Problem.** The Tier-1 query (classical component additionally assumed
quantum-broken) is designed in `docs/property-map.md §4` but not modeled
as a `.pv` file (§8, RESULTS.md §8).

**Fix.** Add `proverif/tls13_certverify_tier1.pv` with the Tier-1
attacker (ECDSA forgeable) and run Q2-ext; report TRUE/FALSE with a saved
log. This is the one item that stays symbolic — no testbed change needed.

**Acceptance.** A saved `tier1.log`; a one-row addition to the ProVerif
results table with the Tier-1 outcome.

---

## Task 9 — WG11 guardrail note (documentation, not code)

**Fix.** Draft the short O-RAN WG11 contribution the paper promises (§8):
an explicit guardrail against composite/classical key **sharing** during
phased PQC migration, grounded in the now-measured Context B result from
Task 6.

**Acceptance.** A `wg11-note.md` draft; nothing in the paper claims it
was accepted — only that it was prepared.

---

## Out of scope for this pass

- No changes to the existing four ProVerif models or their results
  (Task 8 only **adds** one file).
- No production RAN (O-RU/O-DU/O-CU radio/user-plane) stack — this brief
  is the **O1** (and optionally **A1**) control/management interface
  only, which is exactly where the paper's mTLS scope and Context B live.
- No change to the splice/replay logic itself — only its **target** moves
  from localhost to the real O1 interface.

---

## Deliverables

1. Updated implementation on OpenSSL 3.5 LTS: composite **provider**
   (Task 2), composite **X.509** (Task 3), hybrid **KEM** enabled
   (Task 4), wired into a real **O1** NETCONF/TLS session (Task 5).
2. Saved **pcaps, keylogs, and CSVs** for every measured claim.
3. A `RESULTS2.md` reporting **per-task pass/fail** in the Option C audit
   style, so acceptance is checkable line-by-line.
4. A patch to the paper turning the deferred language into results (next
   section).

---

## Paper edits this unlocks (do these only after the gates pass)

- **§5.1 (Testbed):** replace the "libssl patch + classical ECDHE +
  ML-DSA sidecar + controlled reproduction" caveats with "OpenSSL 3.5
  provider + real composite X.509 + hybrid `X25519MLKEM768` + real O1
  NETCONF/TLS session". Keep the honest "simulated managed element" note.
- **§7 (Deployment pattern):** Context B changes from a **plausible**
  legacy O1/A1 consumer to a **measured** one, with the splice/replay
  reproduced on the real interface.
- **§8 (Conclusion/Future Work):** move the O-RAN testbed from future
  work to **done**; the remaining future work is then just Tier-1 (Task 8,
  if not completed) and the WG11 engagement (Task 9).
- **Abstract:** the "describe the testbed extension needed... as the next
  phase" sentence can become "we reproduce this on a real O-RAN O1
  interface".

---

## References (verified 2026-09-30)

- OpenSSL 3.5 LTS ships PQC (ML-KEM/ML-DSA) and the `X25519MLKEM768`
  hybrid group by default — retires the libssl patch and provides the
  hybrid KEM.
- O-RAN-SC **O1 interface simulator** (`sim/o1-interface`) — a real
  NETCONF/YANG O1 managed-element stack usable as the O1 server.
- **netopeer2 / libnetconf2** (CESNET) — NETCONF-over-TLS over OpenSSL,
  the transport the O1 mTLS session runs on.
- `draft-ietf-lamps-pq-composite-sigs-19` (composite `M'` construction,
  `id-MLDSA65-ECDSA-P256-SHA512`) and `draft-reddy-tls-composite-mldsa`
  (TLS `ctx=""` mandate, codepoint) — check both for any codepoint/OID
  change at implementation time.