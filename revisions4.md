# revisions4.md — Re-run the study on a real O-RAN O1 NETCONF/TLS session

Instruction file for Claude CLI. Read `diagram.md`, `RESULTS.md`, `RESULTS3.md`
and `revisions3.md` first. This file only adds what is listed here and does not
change any earlier verdict.

## 0. Why this file exists

`RESULTS3.md` §6 states: *"No O-RAN component is involved, and nothing here is a
claim about any O-RAN deployment."* Every number so far comes from a symbolic
model plus a localhost PoC on patched OpenSSL 3.0.13 with a sidecar ML-DSA key
(`composite_demo`, `composite_server`/`composite_client`). The paper therefore
cannot say the result was obtained on an O-RAN interface. The goal here is to
make that statement true, or to report exactly how far the testbed got.

## 1. Honesty rules (they bind every task)

- Report what the tools output. Never edit a `.log`/CSV by hand, never force a
  verdict, never round a result toward the expected one.
- **Label every component `REAL`, `SIMULATED` or `EMULATED`** in `RESULTS4.md`.
  `REAL` = unmodified upstream O-RAN or NETCONF software that you built from a
  pinned commit or release. `SIMULATED` = an O-RAN community simulator. `EMULATED`
  = code written in this project (for example `composite_demo context_b`).
  Never write "O-RAN testbed" for a setup whose O-RAN parts are only emulated.
- Record exact versions: git commit hashes, tags, container image digests, OS,
  kernel, OpenSSL build string. Do not invent a version; if you cannot find it,
  write "not determined".
- If a decision point in §3 fails, STOP at that level, report it, and do not
  relabel the old localhost PoC as an O-RAN result.
- Do not invent bibliographic or specification details. Quote the spec section
  you rely on (ETSI TS 104 107 / O-RAN.WG11 for O1 NETCONF/TLS) only after
  reading it.

## 2. Target scope (in priority order)

| Level | Interface | What must be real |
|---|---|---|
| **L1 (required)** | **O1 NETCONF over TLS 1.3 (mTLS)**: management client in the SMO role, NETCONF server in the managed-element role | NETCONF client and server software (e.g. libnetconf2/netopeer2) with TLS, built against the patched OpenSSL |
| L2 (optional) | A1 (HTTPS/mTLS REST) between a Non-RT RIC and a near-RT RIC component | an O-RAN SC RIC component with TLS enabled |
| L3 (optional) | O-RAN SC O1 simulator/managed-element image in place of a hand-configured server | the simulator image |

Do L1 first and finish it completely. L2/L3 only if L1 is done and every
acceptance criterion in §8 holds for L1.

## 3. Task A — Inventory and decision (change nothing yet)

1. Search the public O-RAN Software Community and NETCONF projects for O1
   components that run with TLS (NETCONF server/client, O1 simulators, SMO
   adapters). Candidate families to check, **not assumed to fit**:
   `netopeer2` + `libnetconf2` + `libyang` (NETCONF over TLS, RFC 7589), and
   O-RAN SC O1/SMO simulators. For each candidate record: repo URL, release or
   commit, license, build system, how TLS is configured, which crypto library it
   links (must be OpenSSL, not mbedTLS/GnuTLS), and whether it can be pointed at
   a custom OpenSSL prefix.
2. Decide the stack for L1 from evidence only. Write the decision and the
   rejected candidates with the reason into `RESULTS4.md` §1.
3. Decision point **D1**: can the chosen NETCONF software be built against a
   custom OpenSSL 3.0.13 prefix and run a mutual-TLS session? If no, report why
   and STOP. Do not substitute `openssl s_server` and call it O-RAN.
4. Decision point **D2**: does the chosen server/client pick up the patched
   libssl signature-scheme table (codepoint `0x0908`) and the sidecar ML-DSA key
   without changing their source? If a source patch is needed, keep it minimal,
   store it as a `.patch`, and report it under "deviations".

## 4. Task B — Build and bring up the real session

1. Build the patched OpenSSL 3.0.13 into a dedicated prefix
   (for example `/opt/ossl-composite`), reusing the existing patch and
   `liboqs` sidecar setup from the PoC. Do not overwrite the system OpenSSL.
2. Build the NETCONF stack against that prefix (RPATH/`LD_LIBRARY_PATH`).
   Record `ldd` output proving the patched `libssl.so.3` is the one loaded.
3. Provision, per peer, an X.509 certificate whose key is the composite TLS key
   (ECDSA-P256 certificate key plus the sidecar ML-DSA-65 key), exactly as in the
   PoC, for both server and client (mTLS).
4. Bring up: NETCONF server (managed element) and NETCONF client (SMO role) on
   localhost or two network namespaces. Perform a real NETCONF exchange
   (`<hello>`, then `<get>` or `<get-config>` on a standard YANG module).
5. Gate checks (record each, pass/fail, with the command and the log line):
   - negotiated TLS version is 1.3;
   - the signature scheme is `mldsa65_ecdsa_secp256r1_sha512` (`0x0908`) for
     **both** the server and the client `CertificateVerify`;
   - `CertificateVerify` length (expect about 3388 B; record the real value);
   - a deliberately wrong ML-DSA key and a deliberately wrong ECDSA key each make
     the session fail (negative controls);
   - the NETCONF `<hello>` and one `<get>` succeed after the handshake.
6. Decision point **D3**: if the gates cannot pass, STOP and report the first
   failing gate with logs.

## 5. Task C — Reproduce V1 and V2 on the live O1 session

The signature bytes are encrypted under the TLS 1.3 handshake keys, so a purely
passive sniffer does not see them. Reproduce the attacker in one of these
documented ways and say which one was used:

- (a) the attacker is a **participant**: a malicious NETCONF client opens its own
  session to the server and receives the server `CertificateVerify` (needs only
  the public certificate); for the client signature, a malicious NETCONF server
  that the victim client connects to under mTLS;
- (b) endpoint instrumentation with `SSLKEYLOGFILE` plus a pcap, stated as a
  model assumption (attacker granted the bytes), not as a network attack.

Steps:

1. Capture the server and, under mTLS, the client composite `CertificateVerify`
   from the real session, with the pcap and the exact transcript hash inputs.
2. Rebuild `M'` from public data (`Prefix`, `Label`, `ctx = ""` for V2,
   `PH(content)`) and cut `sigma_T` out of the composite signature (V1), using
   the existing PoC code. Verify offline that the rebuilt `M'` and `sigma_T`
   verify under the classical public key in the certificate.
3. **Context B**: deploy a separate legacy verifier component in the testbed as
   its own process/namespace that trusts the same classical public key and
   verifies a raw ECDSA signature over an opaque message (bare), plus the
   ctx-aware and prefix-guard flavors. Label it honestly (`EMULATED` unless an
   upstream O-RAN component really exposes such a check). State in one sentence
   why a real O-RAN component with this behavior was or was not available.
4. Present `(M', sigma_T)` to each Context B flavor with a **shared** key and
   record accept/reject. Expected from the symbolic models, to be tested, not
   forced: bare accepts, prefix-guard rejects, ctx-aware rejects the wrong ctx.

## 6. Task D — Mitigations on the live session

Re-run §5 step 4 for each mitigation and write the full matrix
(Context B flavor x key relation), same layout as the existing PoC table:

| Cell | Setup |
|---|---|
| shared key, bare, `ctx=""` | baseline attack |
| shared key, prefix-guard (S2) | guard at Context B |
| shared key, ctx-aware, session ctx (S1) | S1 in the TLS side, ctx-aware Context B |
| shared key, bare, session ctx (S1) | S1 only, bare Context B |
| separate key (S3), each flavor | fresh TLS-only ECDSA key, `pk_T not in K_B`; provision it in the NETCONF server/client keystore |
| genuine signer at Context B | non-vacuity: Context B accepts its own signer in every flavor |

Also confirm the genuine O1 session still completes with the dedicated key (S3)
and with the session ctx (S1), and record the gate results again.

## 7. Task E — Measurements on the real session

Use the same methods as `RESULTS.md` §5 and `RESULTS3.md` §4 so numbers are
comparable, but measure the O1 stack:

1. **Session setup latency**, two metrics per trial: TLS handshake time and
   time to NETCONF `<hello>` completion. n >= 500 per variant
   (`Vulnerable`, `Fixed-prefix`, `Fixed-ctx`, `Fixed-keysep`) plus a classical
   baseline (`ecdsa_secp256r1_sha256`, same certificate). Run in both forward and
   reversed order; report medians, p95 and the relative spread. Say which
   variants are identical on the TLS path.
2. **Bytes on the wire** for the handshake and for the NETCONF `<hello>`, from
   pcap: total bytes and number of TCP segments, composite vs classical.
3. **Packet loss** (only if the code path changed relative to the localhost
   study): same netem design as before, loopback MTU 1500, loss
   {0,1,2,5,10}%, n=200 per cell, trials rotated across servers, Wilson 95%
   intervals. If you skip it, state that the earlier loopback study is not
   re-run and why.
4. **S3 provisioning cost** on this stack: extra key and certificate bytes and
   issuance time as measured by the tools used here, not estimated.
5. Keep raw CSVs. Do not drop outliers.

## 8. Acceptance criteria

- [ ] Task A decision and rejected candidates recorded; D1/D2 outcome stated.
- [ ] Every component labeled `REAL` / `SIMULATED` / `EMULATED` with versions.
- [ ] `ldd` proof that the patched libssl is loaded by the NETCONF server and
      client.
- [ ] Gate checks all recorded; both `CertificateVerify` signatures are
      `0x0908`; negative controls fail as required.
- [ ] How the attacker obtained the signature bytes is stated ((a) or (b)).
- [ ] The accept/reject matrix is filled from actual runs, with logs.
- [ ] Non-vacuity: Context B accepts its genuine signer in every flavor.
- [ ] Measurements: n >= 500 per variant, both run orders, raw CSV saved.
- [ ] `RESULTS4.md` lists every deviation from the expectations in this file.

## 9. Deliverables

Write `RESULTS4.md` with:

- §1 stack decision (Task A), component table with `REAL/SIMULATED/EMULATED`
  and versions;
- §2 build and gate results (Task B), including `ldd` and the handshake logs;
- §3 attack reproduction (Task C) with the attacker method and the Context B
  description;
- §4 accept/reject matrix (Task D);
- §5 measurements (Task E) with the same table layout as `RESULTS.md`;
- §6 deviations from expectations;
- §7 scope statement: say exactly which O-RAN software ran, which parts were
  emulated, that the ML-DSA key is a sidecar in a patched OpenSSL 3.0.13, and
  what is **not** claimed (no live operator network, no production SMO, and any
  interface other than the one tested).

Put raw logs under `oran/results/` and the scripts under `oran/scripts/`, and
add the run commands to `run_all`.

## 10. What the author may change in the paper afterwards

Decided only after `RESULTS4.md` exists, and only as far as it supports:

1. §5 Testbed: replace the "controlled reproduction, not an O-RAN interface"
   wording with the exact `REAL/SIMULATED/EMULATED` description from §7. If
   Context B stayed `EMULATED`, the paper must still say so.
2. Remove the Limitation "not an O-RAN interface" and the "future work" text in
   the Introduction and Conclusion only for what was actually tested.
3. Section "A Concrete Deployment Pattern in O-RAN/AI-RAN": remove it only if
   the real session replaced the hypothetical Context B; if Context B is
   emulated, keep the section as the motivation for it.
4. Update Table "Benchmark summary", the handshake figures and the abstract
   numbers to the new O1 measurements, keeping the old localhost numbers only if
   labeled as such.
5. If any gate fails or the matrix contradicts the symbolic models, rewrite the
   claim to match the logs.