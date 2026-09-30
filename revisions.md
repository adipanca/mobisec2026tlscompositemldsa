# Task Brief: RESULTS.md Revision Pass — Framing, Novelty Scope, Statistical Robustness

## 0. Context & Objective

RESULTS.md (Phase 8 deliverable) and the Option C handshake-latency
extension are both methodologically sound and evidence-backed — every
TRUE/FALSE and numeric claim traces to a log or CSV, and the Honesty rule
(README §0) has been followed throughout. This brief is **not** about
redoing any experiment. It closes four framing/reporting gaps that a
paper reviewer would flag, none of which require new ProVerif models or
new crypto — only rewriting prose, adding one benchmark re-run, and
tightening two claims against related work found in literature search.

Do not touch: ProVerif models, `composite_demo.c`, the provider patch, or
any already-measured numeric result except where explicitly noted in
Task 3.

---

## Task 1 — Narrow the "first" novelty claim and add related-work citations

**Problem:** The opening framing (RESULTS.md lines 7–9) claims "the first
symbolic (ProVerif) protocol-level analysis of composite ML-DSA inside
the TLS 1.3 handshake." As worded, this reads as "first PQC-in-TLS-1.3
formal analysis," which is **false** and will be caught immediately —
formal analysis of post-quantum TLS already exists, just for **hybrid key
exchange (KEM)**, not **composite/hybrid signatures**:

- Fischlin et al., *A tale of two models: Formal verification of KEMTLS
  via Tamarin* — https://eprint.iacr.org/2022/1111.pdf
- *Symbolic Analysis and Verification of Hybrid Post-Quantum TLS 1.2*
  (IEEE) — https://ieeexplore.ieee.org/document/11496652/
- *Hybrid post-quantum Transport Layer Security formal analysis in
  Maude-NPA* — https://peerj.com/articles/cs-1556/

None of these three model composite/hybrid **signatures** or the
`CertificateVerify` domain-separation interaction — they are all KEM/key-
exchange analyses, and the IEEE one targets TLS 1.2, not 1.3. That gap is
what makes this project's claim defensible, but only if the claim is
scoped precisely.

**Fix (edit RESULTS.md lines 7–9 and the abstract/intro of the paper):**

Replace the current sentence with:

> This project's contribution is (1) the first symbolic, protocol-level
> analysis of **composite-signature non-separability specifically inside
> TLS 1.3's `CertificateVerify` domain separation** — distinct from prior
> formal work on post-quantum TLS, which has so far analyzed hybrid **key
> exchange** (KEMTLS via Tamarin [cite]; hybrid PQ TLS 1.2 via Maude-NPA
> [cite]) rather than hybrid **signatures**; (2) a real-implementation
> reproduction on current ML-DSA-65 + ECDSA-P256 primitives, including a
> measured full TLS 1.3 handshake; (3) O-RAN/AI-RAN contextualization.

Add a short "Related Work" paragraph (2–3 sentences) in the paper — not
necessarily in RESULTS.md — placing these three citations alongside
Bindel & Hale (already cited) so a reviewer sees the gap was checked, not
assumed.

**Acceptance:** the word "first" never appears unqualified by "composite-
signature" / "CertificateVerify domain separation" anywhere in RESULTS.md
or the paper draft.

---

## Task 2 — Fix the key-reuse premise framing (defense-in-depth, not a straw-man attack)

**Problem:** §1's headline finding depends on a second verifier trusting
the same traditional (ECDSA) key outside the composite context — and the
document itself admits this is "spec-forbidden — SIGS §9.3." As written,
a reviewer can dismiss the whole headline finding with: *"You're
attacking a configuration the spec already prohibits — where's the
vulnerability?"*

**Fix:** Add a short paragraph directly after the first paragraph of §1
(and mirror it near the top of the paper's motivation) making the
defense-in-depth argument explicit:

> This scenario is prohibited by the specification (SIGS §9.3), but
> `ctx=""` removes the one **enforced, protocol-level** barrier that
> would otherwise still block reuse even when an operational
> misconfiguration, key-rollover overlap, or a legacy consumer causes
> reuse to happen anyway. The threat model here is not "an attacker
> defeats a compliant deployment" — it is "a single common
> misconfiguration (key reuse across a composite and a non-composite
> verifier) escalates from a policy violation into an exploitable
> impersonation, because TLS's chosen encoding (`ctx=""`) provides zero
> cryptographic backstop once the policy is violated." This is a
> defense-in-depth argument: SIGS §9.4's Prefix-guard exists precisely
> because specification-level prohibition is not considered sufficient
> on its own (see SIGS §9.4's own rationale). This project quantifies
> what is lost when that backstop is also absent.

**Acceptance:** §1 no longer reads as "we attacked a forbidden
configuration" without immediately explaining *why that configuration
still matters* — cite SIGS §9.4's own rationale for Prefix-guard existing
despite §9.3's prohibition, since that is the spec's own admission that
prohibition alone isn't trusted.

---

## Task 3 — Give "Context B" one concrete, O-RAN-grounded instantiation

**Problem:** The whole impact of §1 rests on a second verifier ("Context
B") that trusts the same traditional key standalone. Right now Context B
is abstract ("a second, honest-but-separate verifier"). A reviewer
working in O-RAN will ask for a real interface where this could happen —
without one, the O-RAN/AI-RAN framing in the intro looks bolted on rather
than motivating the threat model.

**Fix:** Add a subsection "1.1 A concrete Context B: legacy O1/A1
consumers during PQC migration" to RESULTS.md (or the paper's threat
model section) describing one realistic instantiation, e.g.:

> During a phased PQC migration, an O-RAN SMO's O1 NETCONF/TLS interface
> may be upgraded to composite ML-DSA authentication while a legacy
> O1/A1 consumer (an older rApp, an unpatched near-RT RIC component, or
> a third-party xApp not yet updated to parse the composite bundle)
> continues to hold and verify only the traditional (ECDSA) component of
> the operator's certificate — a standalone `X.509` chain sharing the
> same public key, which is a supported coexistence pattern during
> migration windows precisely because it lets un-upgraded consumers keep
> functioning. This is exactly the "Context B" of §1: not a contrived
> verifier, but the transitional coexistence state that PQC migration
> guidance (e.g. NIST SP 1800-38, ETSI TS 104 107's phased mandates)
> explicitly anticipates and, in the O-RAN case, WG11 has not yet
> specified guardrails for.

Only write this if you can confirm (spot-check, not full literature
review) that O-RAN WG11 / ETSI TS 104 107 actually describe a phased/
coexistence PQC migration model roughly like this — if the search doesn't
support it cleanly, weaken the claim to "a plausible transitional
deployment pattern" rather than citing a spec that doesn't say it.

**Acceptance:** §1 has at least one named, concrete Context B example a
reviewer can picture, with an honest confidence level (grounded citation
if found, "plausible pattern" if not).

---

## Task 4 — Re-run the handshake benchmark at higher n and report the tail-latency caveat honestly

**Problem:** `bench/results/handshake_bench.csv` (n=100/variant) shows
FIXED-prefix p95 = 3.539 ms, nearly 2× VULNERABLE's p95 = 2.519 ms and
FIXED-ctx's p95 = 2.971 ms — while means and medians across all three
variants are within ~13% of each other, and §5.2's CPU micro-benchmark
already shows the guard-check cost is 3–4 orders of magnitude smaller
than sign/verify. This asymmetry is very likely VM scheduling noise
amplified by a small sample at the 95th percentile (a single slow trial
moves p95 substantially at n=100), but as currently written it
contradicts §5.2's own "negligible cost" claim and a reviewer will ask
why prefix-guard has the worst tail if it costs nothing.

**Fix (in this order):**

1. Re-run `bench/run_handshake_bench.sh` with n≥500 per variant (keep the
   existing n=100 CSV as `handshake_bench_n100.csv` for provenance —
   don't overwrite it).
2. Recompute mean/median/p95 from the larger sample and update RESULTS.md
   §5.3 and §9's table with the new numbers.
3. Whatever the new p95 ordering looks like, add one sentence in §9
   stating explicitly whether the FIXED-prefix/VULNERABLE/FIXED-ctx p95
   ordering is stable across the two sample sizes. If it's still
   inconsistent with the CPU-level "negligible cost" finding, say so
   plainly and attribute it to shared-VM scheduling noise rather than a
   real per-variant cost difference — don't silently drop the
   discrepancy.
4. In §5.3's summary table, report **median** as the primary handshake-
   latency number for the overhead claim (means and p95 stay in §9 for
   completeness) since median is far less sensitive to the scheduling
   noise than p95 at this sample size.

**Acceptance:** `bench/results/handshake_bench.csv` (or its renamed n=100
sibling) plus a new n≥500 CSV both exist; §9's narrative explicitly
addresses whether the p95 anomaly persisted or resolved at higher n.

---

## Out of scope for this pass

- No changes to any ProVerif `.pv` file or query result.
- No changes to `composite_demo.c`, the provider patch, or the splice/
  replay PoC — those results stand as validated.
- Tier-1 escalation query (Q2-ext) and a native oqs-provider composite
  scheme remain future work per RESULTS.md §8 — not part of this brief.

## Deliverable

Updated `RESULTS.md` with Tasks 1–4 applied, plus the new
`handshake_bench` CSV at higher n. Report back per-task pass/fail the
same way the Option C audit table (§9) did, so the acceptance criteria
above are checkable line-by-line rather than asserted in prose.