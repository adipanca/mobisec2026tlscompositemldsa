# Task Brief: Option C — Full-Stack TLS 1.3 Handshake Latency Measurement via Custom OpenSSL 3.x Composite Provider

## 0. Context & Objective
Previous work completed formal verification (ProVerif), primitive-level cryptographic splicing (via `composite_demo.c`), CPU micro-benchmarks, and signature size benchmarks. However, **TLS 1.3 handshake wall-clock latency was not measured** due to the removal of composite signatures in upstream `oqs-provider` (PR #687).

**Objective:** Implement a minimal OpenSSL 3.x Provider (`composite-provider`) or patch `oqs-provider` to expose `id-MLDSA65-ECDSA-P256-SHA512` as a native TLS 1.3 `SignatureScheme`, run full Client-Server TLS 1.3 handshakes over localhost, measure wall-clock handshake latency ($n \ge 100$ trials per variant), and update `RESULTS.md` Section 4 & 5.3 to close Study Limitation #2.

---

## 1. Scope & Technical Architecture

### 1.1 The Composite Provider Design
Build a lightweight OpenSSL 3.x Provider (`openssl-poc/provider/composite_provider.c`) that registers:
1. **`EVP_KEYMGMT`**: Composite public/private key structure holding both an ML-DSA-65 key (via `liboqs`) and an ECDSA-P256 key (via OpenSSL `libcrypto`).
2. **`EVP_SIGNATURE`**:
   - Operates on `M' = Prefix || Label || len(ctx) || ctx || SHA512(M)` per `draft-ietf-lamps-pq-composite-sigs-19`.
   - Computes `compositeSig = ML-DSA.Sign(...) || Trad.Sign(...)`.
   - Verifies AND-mode (`ML-DSA.Verify(...) == 1 && Trad.Verify(...) == 1`).
3. **TLS 1.3 Negotiation**:
   - Map algorithm to TLS 1.3 `SignatureScheme` codepoint `0x0908` (or custom test range `0xFF01` via OpenSSL configuration/API).

### 1.2 Handshake Runner
Create a C-based or shell-based TLS 1.3 Client/Server test harness using OpenSSL's `SSL_CTX` API:
- `server.c`: Listens on TCP localhost port, configured with Composite Certificate & Key, requires/performs TLS 1.3 `CertificateVerify`.
- `client.c`: Connects to server, completes TLS 1.3 handshake, records precise wall-clock time from `ClientHello` sent to `Finished` received (`clock_gettime(CLOCK_MONOTONIC)`).

---

## 2. Directory & File Additions

Create/modify the following structure inside the repository:

```
openssl-poc/
├── provider/
│   ├── CMakeLists.txt                 # Build system for composite-provider.so
│   ├── composite_provider.c           # OpenSSL 3.x provider dispatch tables
│   ├── composite_keymgmt.c            # EVP_KEYMGMT for MLDSA65-ECDSA-P256
│   └── composite_signature.c          # EVP_SIGNATURE implementing draft-19 combiner
├── tls_runner/
│   ├── tls_server.c                   # TLS 1.3 test server with composite cert
│   ├── tls_client.c                   # TLS 1.3 test client measuring handshake RTT
│   └── run_tls_handshake.sh           # Test script running Client-Server pairs
bench/
├── run_handshake_bench.sh             # Benchmark orchestrator (100+ runs per variant)
└── results/
    └── handshake_bench.csv            # Output CSV for wall-clock latency
```

---

## 3. Implementation Phasing & Hard Gates

### Phase 1: Build the Composite Provider
1. Implement `composite_provider.c` wrapping `liboqs` ML-DSA-65 and OpenSSL ECDSA-P256.
2. Compile as shared library `composite_provider.so`.
3. Load provider into OpenSSL using `OSSL_PROVIDER_load()` or `openssl.cnf`.
4. **Gate 1:** Verify algorithm registration via `openssl list -signature-algorithms -provider composite_provider`.

### Phase 2: Certificate Generation & TLS Key Exchange
1. Generate composite keypair and X.509 certificate using `openssl req` with `composite_provider`.
2. Configure `tls_server.c` and `tls_client.c` to load the provider and enable TLS 1.3.
3. Force TLS 1.3 cipher suite and `SignatureScheme`.
4. **Gate 2:** Complete 1 successful TLS 1.3 handshake over TCP localhost without handshake errors. Verify via debug logs that `CertificateVerify` was generated and verified using the composite provider.

### Phase 3: Benchmark Execution
Run `bench/run_handshake_bench.sh` across three configurations:
1. **VULNERABLE (`ctx=""`)**: Baseline TLS 1.3 composite handshake.
2. **FIXED-prefix**: Verifier executes Prefix-guard check on `M'`.
3. **FIXED-ctx**: TLS `CertificateVerify` uses session-bound `ctx`.

Collect $n = 100$ runs per variant and record:
- Mean latency (ms)
- Median latency (ms)
- p95 latency (ms)

### Phase 4: Documentation & CSV Updates
1. Save output to `bench/results/handshake_bench.csv`.
2. Update `RESULTS.md`:
   - Fill Section 4 & 5.3 summary table row: `Handshake median latency (ms)`.
   - Update Section 7 (Deviations) and Section 9 (Acceptance Criteria) to reflect that full-stack TLS 1.3 handshake latency has now been measured.

---

## 4. Expected Output Format for `RESULTS.md`

Upon successful execution, the summary table in `RESULTS.md` Section 5.3 MUST be updated to:

| Metric | VULNERABLE (`ctx=""`) | FIXED (prefix) | FIXED (ctx-bind) |
|---|---|---|---|
| CertVerify sign+verify (µs, median) | 82.8 + 69.3 = 152.1 | 77.4 + 68.2 = 145.6 | 85.4 + 69.4 = 154.8 |
| **Handshake median latency (ms)** | **[MEASURED]** | **[MEASURED]** | **[MEASURED]** |
| Composite signature size (B) | ~3380 | ~3380 | ~3380 |
| Q2 cross-context result (ProVerif) | FALSE (attack) | TRUE | TRUE (against ctx-aware) |
| OpenSSL PoC: extracted-sig accepted? | yes | no | no (against ctx-aware) |

---

## 5. Acceptance Criteria
- [ ] `composite_provider.so` compiles without errors and loads cleanly in OpenSSL 3.x.
- [ ] `tls_client` and `tls_server` complete TLS 1.3 handshakes using composite ML-DSA-65 + ECDSA-P256.
- [ ] `bench/results/handshake_bench.csv` populated with 100+ trials per variant.
- [ ] `RESULTS.md` updated with measured latency numbers, eliminating Study Limitation #2.
