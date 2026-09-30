#!/usr/bin/env bash
# Gate 2 evidence for Option C: one composite TLS 1.3 handshake per variant
# plus negative controls, logged to openssl-poc/logs/tls_handshake.log.
set -euo pipefail
source "$(dirname -- "$0")/env.sh"
build_runner

LOG="${LOG:-$ROOT/openssl-poc/logs/tls_handshake.log}"
PORT="${PORT:-19700}"
BAD_PK=$(mktemp)
trap 'rm -f "$BAD_PK"' EXIT
head -c 1952 /dev/urandom >"$BAD_PK"   # ML-DSA-65 public key length
pass=0
fail=0

# check <name> <expect ok|badsig> <server ctx mode> <client ctx mode> <client mldsa pk>
# A negative control passes only if the handshake aborts with the composite
# CertificateVerify rejection ("bad signature"), not on any other error.
check() {
    local name=$1 expect=$2 got out verdict
    PORT=$((PORT + 1))
    start_server "$PORT" 1 "$3"
    if out=$(COMPOSITE_TLS_CTX_MODE="$4" COMPOSITE_MLDSA_PK="$5" \
             "$CLIENT" 127.0.0.1 "$PORT" "$SERVER_CERT" 2>&1); then
        got=ok
    elif grep -q "tls_process_cert_verify:bad signature" <<<"$out"; then
        got=badsig
    else
        got=error
    fi
    wait "$SERVER_PID" 2>/dev/null || true
    if [[ "$got" == "$expect" ]]; then
        pass=$((pass + 1)); verdict=PASS
    else
        fail=$((fail + 1)); verdict=FAIL
    fi
    printf '%-52s expect=%-6s got=%-6s %s | %s\n' "$name" "$expect" "$got" "$verdict" \
        "$(tr '\n' ' ' <<<"$out" | cut -c1-110)"
}

exec > >(tee "$LOG")
echo "# run_tls_handshake.sh -- $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "# $("$OPENSSL_ROOT/apps/openssl" version) + openssl-poc/setup/openssl-3.0.13-composite.patch"
echo "# server cert: ${SERVER_CERT#$ROOT/}, ECDSA pubkey sha256/16: $(openssl x509 -in "$SERVER_CERT" -noout -pubkey | sha256sum | cut -c1-16)"
echo "# ML-DSA sidecar: ${KEY_DIR#$ROOT/}"
echo
echo "## Negotiation trace (s_client -msg against tls_server, VULNERABLE ctx=\"\")"
PORT=$((PORT + 1))
start_server "$PORT" 1 ""
echo Q | "$OPENSSL_ROOT/apps/openssl" s_client -connect "127.0.0.1:$PORT" \
    -tls1_3 -sigalgs mldsa65_ecdsa_p256_sha512 -CAfile "$SERVER_CERT" -msg 2>&1 \
    | grep -E "^(<<<|>>>).*(Hello|Certificate|Finished)|^Protocol|Cipher is|Server Temp Key|Verify return" || true
wait "$SERVER_PID" 2>/dev/null || true
echo
echo "## Handshake checks (tls_server + tls_client; output = latency in ms on success)"
check "VULNERABLE: ctx=\"\" both sides"               ok   empty   empty   "$KEY_DIR/mldsa_pk.bin"
check "FIXED-prefix: TLS path identical to VULNERABLE" ok   empty   empty   "$KEY_DIR/mldsa_pk.bin"
check "FIXED-ctx: session-bound ctx both sides"      ok   session session "$KEY_DIR/mldsa_pk.bin"
check "NEG: random ML-DSA public key at client"      badsig empty   empty   "$BAD_PK"
check "NEG: server session ctx, client ctx=\"\""     badsig session empty   "$KEY_DIR/mldsa_pk.bin"
check "NEG: server ctx=\"\", client session ctx"     badsig empty   session "$KEY_DIR/mldsa_pk.bin"
echo
echo "RESULT: $pass passed, $fail failed"
[[ $fail -eq 0 ]]
