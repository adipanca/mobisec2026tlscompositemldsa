#!/usr/bin/env bash
# Attacker PoC: extract the classical (ECDSA) component from a genuine
# composite ML-DSA CertificateVerify signature and replay it to a second,
# honest-but-separate verifier ("Context B") that trusts the same
# traditional key -- README Phase 6 hard gate: this must match the
# ProVerif Q2 finding (proverif/results/vuln.log et al.) exactly, using
# REAL ML-DSA-65 (liboqs) + REAL ECDSA-P256 (OpenSSL) signature bytes.
#
# See openssl-poc/setup/README.md for why this drives
# openssl-poc/composite/composite_demo directly rather than a native
# oqs-provider composite TLS handshake (oqs-provider removed composite
# signature support).
#
# Usage: ./splice_replay.sh [workdir]   (default: a fresh mktemp -d)
set -euo pipefail
cd "$(dirname "$0")/.."   # -> openssl-poc/

BIN=composite/composite_demo
[ -x "$BIN" ] || { echo "Build first: (cd composite && make)"; exit 1; }

WORKDIR="${1:-$(mktemp -d)}"
mkdir -p "$WORKDIR/keys" "$WORKDIR/out"
LOG="$WORKDIR/splice_replay.log"
: > "$LOG"

pass=0
fail=0
check () {
  local desc="$1" expect="$2" got="$3"
  if [ "$expect" = "$got" ]; then
    echo "PASS: $desc (expected $expect, got $got)" | tee -a "$LOG"
    pass=$((pass+1))
  else
    echo "FAIL: $desc (expected $expect, got $got)" | tee -a "$LOG"
    fail=$((fail+1))
  fi
}

echo "== keygen ==" | tee -a "$LOG"
"$BIN" keygen "$WORKDIR/keys" | tee -a "$LOG"

echo | tee -a "$LOG"
echo "== VULNERABLE: ctx=\"\", bare Context B ==" | tee -a "$LOG"
"$BIN" sign_tls "$WORKDIR/keys" empty "$WORKDIR/out/vuln" | tee -a "$LOG"
"$BIN" verify_tls "$WORKDIR/keys" "$WORKDIR/out/vuln" | tee -a "$LOG"
"$BIN" split_sig "$WORKDIR/out/vuln" | tee -a "$LOG"
res=$("$BIN" context_b "$WORKDIR/keys" "$WORKDIR/out/vuln.mprime" "$WORKDIR/out/vuln.tradsig" bare | tee -a "$LOG")
case "$res" in *ACCEPT*) got=accept ;; *) got=reject ;; esac
check "VULNERABLE splice/replay vs bare Context B" "accept" "$got"

echo | tee -a "$LOG"
echo "== FIXED-prefix: ctx=\"\" (same signed material), prefix_guard Context B ==" | tee -a "$LOG"
res=$("$BIN" context_b "$WORKDIR/keys" "$WORKDIR/out/vuln.mprime" "$WORKDIR/out/vuln.tradsig" prefix_guard | tee -a "$LOG")
case "$res" in *ACCEPT*) got=accept ;; *) got=reject ;; esac
check "FIXED-prefix splice/replay vs prefix_guard Context B" "reject" "$got"

echo | tee -a "$LOG"
echo "== FIXED-ctx: session-bound ctx, ctx_aware Context B ==" | tee -a "$LOG"
"$BIN" sign_tls "$WORKDIR/keys" session "$WORKDIR/out/fixedctx" | tee -a "$LOG"
ACTUAL_CTX=$(xxd -p "$WORKDIR/out/fixedctx.ctx" | tr -d '\n')
FOOBAR_CTX="deadbeefdeadbeefdeadbeefdeadbeef"

res=$("$BIN" context_b "$WORKDIR/keys" "$WORKDIR/out/fixedctx.mprime" "$WORKDIR/out/fixedctx.tradsig" ctx_aware "$FOOBAR_CTX" | tee -a "$LOG")
case "$res" in *ACCEPT*) got=accept ;; *) got=reject ;; esac
check "FIXED-ctx splice/replay vs ctx_aware Context B (wrong ctx, i.e. the TLS material used against a genuinely different application)" "reject" "$got"

res=$("$BIN" context_b "$WORKDIR/keys" "$WORKDIR/out/fixedctx.mprime" "$WORKDIR/out/fixedctx.tradsig" ctx_aware "$ACTUAL_CTX" | tee -a "$LOG")
case "$res" in *ACCEPT*) got=accept ;; *) got=reject ;; esac
check "FIXED-ctx: ctx_aware Context B, matching ctx (legitimate, not an attack -- sanity check the guard isn't just rejecting everything)" "accept" "$got"

echo | tee -a "$LOG"
echo "== FIXED-ctx-bare: SAME session-bound-ctx material, but a BARE Context B (asymmetry finding) ==" | tee -a "$LOG"
res=$("$BIN" context_b "$WORKDIR/keys" "$WORKDIR/out/fixedctx.mprime" "$WORKDIR/out/fixedctx.tradsig" bare | tee -a "$LOG")
case "$res" in *ACCEPT*) got=accept ;; *) got=reject ;; esac
check "FIXED-ctx material replayed against a BARE (non-ctx-aware) Context B -- ctx-binding alone provides NO protection here" "accept" "$got"

echo | tee -a "$LOG"
echo "== Signature sizes ==" | tee -a "$LOG"
"$BIN" sig_sizes "$WORKDIR/out/vuln" | tee -a "$LOG"
"$BIN" sig_sizes "$WORKDIR/out/fixedctx" | tee -a "$LOG"

echo | tee -a "$LOG"
echo "$pass passed, $fail failed. Full log: $LOG" | tee -a "$LOG"
[ "$fail" -eq 0 ]
