#!/usr/bin/env bash
# Option C handshake-latency benchmark: N full TLS 1.3 handshakes per
# variant (tls_server + tls_client on 127.0.0.1, composite SignatureScheme
# 0x0908 on the patched libssl). Latency = outgoing ClientHello to incoming
# server Finished, measured by tls_client with CLOCK_MONOTONIC.
set -euo pipefail
source "$(dirname -- "$0")/../openssl-poc/tls_runner/env.sh"
build_runner

N="${N:-500}"
DEFAULT_CERT="$SERVER_CERT"
DEFAULT_KEY="$SERVER_KEY"
DEFAULT_MLDSA_SK="$COMPOSITE_MLDSA_SK"
DEFAULT_MLDSA_PK="$COMPOSITE_MLDSA_PK"
OUT="${OUT:-$ROOT/bench/results/handshake_bench_v2_n$N.csv}"
PORT="${PORT:-19444}"
mkdir -p "$(dirname -- "$OUT")"
echo "variant,trial,latency_ms" >"$OUT"

for variant in ${VARIANTS:-vulnerable fixed_prefix fixed_ctx}; do
    # FIXED-prefix's guard lives in Context B's traditional verifier, not in
    # TLS, so its handshake is the VULNERABLE configuration (RESULTS.md §4).
    if [[ "$variant" == fixed_ctx ]]; then
        export COMPOSITE_TLS_CTX_MODE=session
    else
        export COMPOSITE_TLS_CTX_MODE=empty
    fi
    # fixed_keysep (S3, revisions3.md): the VULNERABLE TLS configuration
    # (ctx="") with the dedicated TLS-only key from
    # certs/make_keysep_tls_key.sh; S3 adds no per-handshake operation.
    if [[ "$variant" == fixed_keysep ]]; then
        SERVER_CERT="$CERT_DIR/keysep-server.crt"
        SERVER_KEY="$CERT_DIR/keysep-server.key"
        export COMPOSITE_MLDSA_SK="$CERT_DIR/keysep-keydir/mldsa_sk.bin"
        export COMPOSITE_MLDSA_PK="$CERT_DIR/keysep-keydir/mldsa_pk.bin"
    else
        SERVER_CERT="$DEFAULT_CERT"
        SERVER_KEY="$DEFAULT_KEY"
        export COMPOSITE_MLDSA_SK="$DEFAULT_MLDSA_SK"
        export COMPOSITE_MLDSA_PK="$DEFAULT_MLDSA_PK"
    fi
    PORT=$((PORT + 1))
    start_server "$PORT" "$N"
    for trial in $(seq 1 "$N"); do
        latency=$("$CLIENT" 127.0.0.1 "$PORT" "$SERVER_CERT") \
            || { echo "handshake failed: $variant/$trial" >&2; kill "$SERVER_PID"; exit 1; }
        printf '%s,%s,%s\n' "$variant" "$trial" "$latency" >>"$OUT"
    done
    wait "$SERVER_PID"
done
echo "Wrote $OUT ($(($(wc -l <"$OUT") - 1)) rows)"
