# OpenSSL / oqs-provider setup notes

Status: Phase 5 (README §7 step 5). Read this before touching
`openssl-poc/certs/` or `openssl-poc/tls_runner/` — it records a finding
that changes the shape of the rest of Phase 5/6, per README §10's Honesty
Exits clause.

## What's installed and how (reproducible)

All builds are local-prefix (no root/sudo available in this environment).

- **ProVerif 2.05**: built from source (`https://proverif.inria.fr/proverif2.05.tar.gz`),
  `./build -nointeract` (skips the optional GTK-based interactive simulator,
  which needs `libgtk2.0-dev` we don't have and don't need — the core
  `proverif` CLI has no GTK dependency). Installed to `~/bin/proverif`.
  OCaml toolchain via opam 2.2.1 (prebuilt binary, since the opam shell
  installer wants an interactive tty and/or `/usr/local/bin`), switch
  `default` = `ocaml-base-compiler.5.2.0`.
- **liboqs**: `git clone --depth 1 https://github.com/open-quantum-safe/liboqs.git`
  (shallow, so no fixed tag — pin: commit `b196b57aa615c84d62cbf6a59a8bfc294e6747dd`,
  fetched 2026-09-28). Built with
  `cmake -GNinja -DCMAKE_BUILD_TYPE=Release -DOQS_BUILD_ONLY_LIB=ON -DOQS_DIST_BUILD=ON`,
  installed to `openssl-poc/setup/oqs-install` (gitignored — rebuild via
  the commands above; the build tree itself is deleted after `ninja
  install` to save disk, since space is tight in this environment).
  ML-DSA-44/65/87 confirmed present (`sig_ml_dsa.h`, `OQS_SIG_alg_ml_dsa_65`
  etc.)
- **oqs-provider**: `git clone --depth 1 https://github.com/open-quantum-safe/oqs-provider.git`
  (pin: commit `36cafae022c15408e251b28cdcf0dba741f96709`, fetched
  2026-09-28, no tag on this exact commit — it's past `0.12.0-rc2`).
  System OpenSSL used throughout: 3.0.13 (Ubuntu 24.04 `libssl-dev`
  package) — no need to build our own OpenSSL, oqs-provider builds
  against system headers fine.

## Critical finding: oqs-provider no longer ships Composite ML-DSA

`oqs-provider`'s current `main` branch **does not expose any composite
signature algorithm** (no `mldsa*_ecdsa*`, `*_mldsa*` hybrid names, etc.
in `oqs-template/generate.yml` — only pure ML-DSA-44/65/87 and other
single-algorithm PQ schemes). Checked directly:

```
$ grep -n -iE "mldsa.*(ecdsa|rsa|ed25519|ed448)|composite" oqs-template/generate.yml
(no output)
```

`RELEASE.md` confirms this is a deliberate, recent removal, not an
oversight in our search:

> "This release of oqsprovider removes support for composite signatures."
> — PR #687, "Remove Composite Signature logic, templating, and
> documentation" (`baentsch`, `praveksharma`)

Digging into `RELEASE.md` history, oqs-provider *did* carry composite
signature support in older releases, but it tracked
`draft-ietf-lamps-pq-composite-sigs` **version 02** (per RELEASE.md:
"Updates the implementation of draft-ietf-lamps-pq-composite-sigs from
version 01 to version 02" — years behind the **version 19** this project
is grounded in, per `docs/property-map.md`). Building an old oqs-provider
release would not validate the current draft's Prefix/Label/ctx
combiner (`M' = Prefix || Label || len(ctx) || ctx || PH(M)` is a
version-19-era construction) — it would validate a different,
long-superseded wire format, which would misrepresent what was actually
tested.

### Decision (per README §10 Honesty Exits, applied as written)

> "If oqs-provider does not (yet) expose composite ML-DSA in a usable
> form, narrow the OpenSSL phase to a controlled reproduction (custom
> composite wrapper over pure ML-DSA + ECDSA via the library) and
> document it as such — do not claim production-stack validation you
> did not do."

This project takes exactly that path:

- **PQ component**: liboqs's `OQS_SIG_alg_ml_dsa_65` (real ML-DSA-65,
  current FIPS 204 implementation via liboqs — this part IS a real,
  current, standard library, not a simulation).
- **Classical component**: OpenSSL 3.0.13's `EVP_PKEY` ECDSA P-256
  (real, current OpenSSL — also not a simulation).
- **Composite combiner** (`M'` construction, AND-mode verify, the
  Prefix/Label/ctx wrapper, the Context-B prefix-guard/ctx-binding
  fixes): a small, purpose-built wrapper in `openssl-poc/composite/`
  implementing `draft-ietf-lamps-pq-composite-sigs-19` §3.2/§3.3
  directly against liboqs + OpenSSL's APIs. This is the part that is
  **not** "production oqs-provider code" and is reported as such
  everywhere in RESULTS.md — what's being validated at this phase is
  "does the combiner-level vulnerability reproduce against real
  ML-DSA-65 + real ECDSA-P256 signature bytes and real OpenSSL EVP
  verification calls", not "does an off-the-shelf, standards-track TLS
  stack ship this bug." The TLS handshake integration
  (`openssl-poc/tls_runner/`, Option C section below) drives this wrapper rather than a native
  oqs-provider composite `SignatureScheme` negotiation, for the same
  reason.
- Every script and RESULTS.md section touching this phase says
  "controlled reproduction" explicitly, per the Honesty rule (README §0).

This does **not** block Phase 5/6 — it changes what "OpenSSL phase" means
from "run oqs-provider's built-in composite mode" to "call real ML-DSA-65
+ real ECDSA-P256 primitives through a combiner we wrote and audited
against the same draft sections as the ProVerif model." The ProVerif
Q1/Q2/Q3 correspondence still gets a real-implementation counterpart;
it's just implemented one layer down from where README §5 originally
assumed it would be.

## Option C: patched OpenSSL 3.0.13 libssl (negotiated TLS 1.3 handshake)

`TASK_BRIEF_OPTION_C.md` asked for a standalone OpenSSL provider
(`composite_provider.so`) exposing the composite scheme as a TLS 1.3
`SignatureScheme`. That is not possible on OpenSSL 3.0.x: a provider can
contribute a TLS signature algorithm only through the `TLS-SIGALG`
capability, which first shipped in OpenSSL 3.2. On 3.0.13, libssl's
`sigalg_lookup_tbl` is a compiled-in table, so the scheme was added to
libssl directly instead.

- **Source**: `openssl-3.0.13.tar.gz` (upstream release tarball, kept
  here), unpacked to `openssl-3.0.13/`.
- **Patch**: `openssl-3.0.13-composite.patch` (apply with
  `patch -p1 -d openssl-3.0.13 < openssl-3.0.13-composite.patch`):
  - `ssl/ssl_local.h`, `ssl/t1_lib.c`: SignatureScheme `0x0908`,
    name `mldsa65_ecdsa_p256_sha512`, keyed to the certificate's
    ECDSA-P256 key.
  - `ssl/statem/statem_lib.c`: for `0x0908`, CertificateVerify is
    signed/verified by `composite_tls_sign`/`composite_tls_verify` over the
    RFC 8446 §4.4.3 signing input, with ctx from `composite_tls_ctx`
    (`COMPOSITE_TLS_CTX_MODE` = `empty` or `session`; session ctx =
    SHA-256("COMPOSITE-TLS-CTX" || client_random || server_random)[0..16)).
  - `ssl/build.info`: compiles `../composite/composite_demo.c` into libssl
    (`openssl-3.0.13/composite` is a symlink to `openssl-poc/composite`).
- **Build** (automated in `run_all.sh`):
  `CFLAGS="-I<oqs-install>/include -DCOMPOSITE_TLS_LIBRARY"
  LDFLAGS="-L<oqs-install>/lib -Wl,--no-as-needed -loqs -lpthread -Wl,--as-needed"
  LDLIBS="-L<oqs-install>/lib -loqs" ./Configure --prefix=$PWD/_install shared`,
  then `make -j$(nproc)`. `LDLIBS` is required: liboqs is a static
  library, so `-loqs` must also follow `libssl.a` on the test programs'
  link lines. Note that OpenSSL's `make clean` deletes every symlink in the
  tree, including `composite`; recreate it before building.
- **Keys**: the X.509 certificate (`openssl-poc/certs/composite-server.crt`)
  carries only the ECDSA-P256 public key; the ML-DSA-65 key pair is a
  sidecar (`openssl-poc/certs/composite-keydir/`, via
  `COMPOSITE_MLDSA_SK`/`COMPOSITE_MLDSA_PK`). These are throwaway test
  keys, committed deliberately for reproducibility.
- **Runner**: `openssl-poc/tls_runner/` (`tls_server.c`, `tls_client.c`,
  `run_tls_handshake.sh` for the Gate 2 checks,
  `bench/run_handshake_bench.sh` for latency).
