#!/usr/bin/env bash
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
OUT="$ROOT/oran/results/c2"
BIN="$ROOT/openssl-poc/composite/composite_demo"
mkdir -p "$OUT" "$OUT/keys" "$OUT/out"

if [[ ! -x "$BIN" ]]; then
  echo "missing binary: $BIN" >&2
  exit 1
fi

rm -f "$OUT"/*.txt "$OUT"/*.log

"$BIN" keygen "$OUT/keys" > "$OUT/keygen.log" 2>&1
"$BIN" sign_tls "$OUT/keys" empty "$OUT/out/c1" > "$OUT/c1_sign.log" 2>&1

run_case() {
  local mode="$1"
  local expected="$2"
  local expected_ctx="${3:-}"
  local casefile="$OUT/${mode}.txt"
  local out status

  if [[ -n "$expected_ctx" ]]; then
    out=$("$BIN" context_b "$OUT/keys" "$OUT/out/c1.mprime" "$OUT/out/c1.tradsig" "$mode" "$expected_ctx" 2>&1 || true)
  else
    out=$("$BIN" context_b "$OUT/keys" "$OUT/out/c1.mprime" "$OUT/out/c1.tradsig" "$mode" 2>&1 || true)
  fi

  printf '%s\n' "$out" > "$casefile"
  if [[ "$out" == *"ACCEPT"* ]]; then
    status="accept"
  else
    status="reject"
  fi

  echo "CASE $mode: $status ($out)" | tee -a "$OUT/context_b.log"
  if [[ "$expected" == "$status" ]]; then
    echo "MATCH $mode: expected $expected, got $status" | tee -a "$OUT/context_b.log"
  else
    echo "MISMATCH $mode: expected $expected, got $status" | tee -a "$OUT/context_b.log"
  fi
}

: > "$OUT/context_b.log"

run_case bare accept "" || true
run_case prefix_guard reject "" || true
run_case ctx_aware reject "deadbeefdeadbeefdeadbeefdeadbeef" || true

# non-vacuity tests using genuine signatures from the same ECDSA key
# 1) bare accepts a valid signature on a genuine Context B message
printf '%s' 'ContextB-nonvacuity-check' > "$OUT/out/nonvacuity.msg"
openssl dgst -sha256 -sign "$OUT/keys/trad_sk.pem" -out "$OUT/out/nonvacuity.sig" "$OUT/out/nonvacuity.msg" >/dev/null 2>&1 || true
out=$("$BIN" context_b "$OUT/keys" "$OUT/out/nonvacuity.msg" "$OUT/out/nonvacuity.sig" bare 2>&1 || true)
printf '%s\n' "$out" > "$OUT/nonvacuity_bare.txt"

# 2) prefix_guard accepts a valid signature on a message that does not start with the composite Prefix
out=$("$BIN" context_b "$OUT/keys" "$OUT/out/nonvacuity.msg" "$OUT/out/nonvacuity.sig" prefix_guard 2>&1 || true)
printf '%s\n' "$out" > "$OUT/nonvacuity_prefix_guard.txt"

# 3) ctx_aware accepts a valid composite-shaped message with the matching ctx
"$BIN" sign_tls "$OUT/keys" session "$OUT/out/ctx_ok" > "$OUT/ctx_ok_sign.log" 2>&1
ACTUAL_CTX=$(xxd -p "$OUT/out/ctx_ok.ctx" | tr -d '\n')
out=$("$BIN" context_b "$OUT/keys" "$OUT/out/ctx_ok.mprime" "$OUT/out/ctx_ok.tradsig" ctx_aware "$ACTUAL_CTX" 2>&1 || true)
printf '%s\n' "$out" > "$OUT/nonvacuity_ctx_aware.txt"

printf '\n=== summary ===\n' >> "$OUT/context_b.log"
printf 'bare=%s\n' "$(cat "$OUT/bare.txt")" >> "$OUT/context_b.log"
printf 'prefix_guard=%s\n' "$(cat "$OUT/prefix_guard.txt")" >> "$OUT/context_b.log"
printf 'ctx_aware=%s\n' "$(cat "$OUT/ctx_aware.txt")" >> "$OUT/context_b.log"
printf 'nonvacuity_bare=%s\n' "$(cat "$OUT/nonvacuity_bare.txt")" >> "$OUT/context_b.log"
printf 'nonvacuity_prefix_guard=%s\n' "$(cat "$OUT/nonvacuity_prefix_guard.txt")" >> "$OUT/context_b.log"
printf 'nonvacuity_ctx_aware=%s\n' "$(cat "$OUT/nonvacuity_ctx_aware.txt")" >> "$OUT/context_b.log"

echo "context-b run written to $OUT"
