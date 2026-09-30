#!/usr/bin/env bash
# S3 (key separation) splice/replay matrix (revisions3.md Task C1).
#
# Same attack and the same composite_demo primitives as splice_replay.sh
# (real liboqs ML-DSA-65 + OpenSSL ECDSA-P256), run twice:
#   shared    -- Context B trusts the TLS party's own ECDSA key (key reuse)
#   separate  -- S3: Context B trusts only its own ECDSA key; the TLS key is
#                a fresh, TLS-only key that is not in K_B
# and, for each, against every Context B flavor:
#   bare          <- TLS material signed with ctx=""        (vuln)
#   prefix_guard  <- TLS material signed with ctx=""        (S2)
#   ctx_aware     <- TLS material signed with session ctx   (S1), Context B
#                    expecting its own ctx_B
#   bare          <- TLS material signed with session ctx   (S1 vs bare)
# Non-vacuity: a genuine Context B signer (holder of Context B's key) signs
# one message meant for each flavor with `openssl dgst -sha256 -sign`; every
# flavor must accept it, so a "reject" in the attack cells is the attack
# being blocked, not a Context B that rejects everything.
#
# Log: openssl-poc/logs/splice_replay_keysep.log
set -euo pipefail
cd "$(dirname "$0")/.."   # -> openssl-poc/
BIN=composite/composite_demo
[ -x "$BIN" ] || { echo "Build first: (cd composite && make)"; exit 1; }

W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
LOG=logs/splice_replay_keysep.log
: > "$LOG"
say() { echo "$*" | tee -a "$LOG"; }

PREFIX="CompositeAlgorithmSignatures2025"
LABEL="COMPSIG-MLDSA65-ECDSA-P256-SHA512"
CTX_B="deadbeefdeadbeefdeadbeefdeadbeef"   # Context B's own application ctx

cb() {   # cb <keydir> <mprime> <sig> <flavor> [ctx] -> accept|reject
    local out
    out=$("$BIN" context_b "$1" "$2" "$3" "$4" ${5:+"$5"})
    echo "    $out" >>"$LOG"
    case "$out" in *ACCEPT*) echo accept ;; *) echo reject ;; esac
}

say "== TLS signer keys (composite: ML-DSA-65 + ECDSA P-256) and Context B keys =="
mkdir -p "$W/tls" "$W/ctxb"
"$BIN" keygen "$W/tls" | tee -a "$LOG" >/dev/null
"$BIN" keygen "$W/ctxb" | tee -a "$LOG" >/dev/null
say "TLS ECDSA pk:       $(sha256sum <"$W/tls/trad_pk.pem" | cut -c1-16)"
say "Context B ECDSA pk: $(sha256sum <"$W/ctxb/trad_pk.pem" | cut -c1-16) (used only in the 'separate' rows)"

say ""
say "== TLS material (signed with the TLS key) =="
"$BIN" sign_tls "$W/tls" empty "$W/vuln" | tee -a "$LOG" >/dev/null
"$BIN" sign_tls "$W/tls" session "$W/sctx" | tee -a "$LOG" >/dev/null
"$BIN" verify_tls "$W/tls" "$W/vuln" | tee -a "$LOG"
"$BIN" verify_tls "$W/tls" "$W/sctx" | tee -a "$LOG"

say ""
say "== Genuine Context B messages (non-vacuity) =="
printf 'legitimate Context B message' >"$W/legit_plain"
python3 - "$W/legit_ctx" "$PREFIX" "$LABEL" "$CTX_B" <<'EOF'
import hashlib, sys
out, prefix, label, ctx = sys.argv[1:]
ctx = bytes.fromhex(ctx)
m = prefix.encode() + label.encode() + bytes([len(ctx)]) + ctx \
    + hashlib.sha512(b"legitimate Context B payload").digest()
open(out, "wb").write(m)
EOF

printf '%-9s | %-28s | %-28s | %-28s | %-28s | %s\n' "key" \
    "bare <- ctx=\"\" (vuln)" "prefix_guard <- ctx=\"\" (S2)" \
    "ctx_aware <- session (S1)" "bare <- session (S1, bare)" \
    "genuine signer accepted by bare/prefix/ctx_aware" | tee -a "$LOG"
for rel in shared separate; do
    if [[ $rel == shared ]]; then kb="$W/tls"; else kb="$W/ctxb"; fi
    # genuine Context B signer: holder of Context B's own key
    openssl dgst -sha256 -sign "$kb/trad_sk.pem" -out "$W/lp.sig" "$W/legit_plain"
    openssl dgst -sha256 -sign "$kb/trad_sk.pem" -out "$W/lc.sig" "$W/legit_ctx"
    echo "  [$rel] cells:" >>"$LOG"
    a1=$(cb "$kb" "$W/vuln.mprime" "$W/vuln.tradsig" bare)
    a2=$(cb "$kb" "$W/vuln.mprime" "$W/vuln.tradsig" prefix_guard)
    a3=$(cb "$kb" "$W/sctx.mprime" "$W/sctx.tradsig" ctx_aware "$CTX_B")
    a4=$(cb "$kb" "$W/sctx.mprime" "$W/sctx.tradsig" bare)
    echo "  [$rel] non-vacuity:" >>"$LOG"
    n1=$(cb "$kb" "$W/legit_plain" "$W/lp.sig" bare)
    n2=$(cb "$kb" "$W/legit_plain" "$W/lp.sig" prefix_guard)
    n3=$(cb "$kb" "$W/legit_ctx" "$W/lc.sig" ctx_aware "$CTX_B")
    printf '%-9s | %-28s | %-28s | %-28s | %-28s | %s\n' "$rel" "$a1" "$a2" "$a3" "$a4" \
        "$n1/$n2/$n3" | tee -a "$LOG"
done
