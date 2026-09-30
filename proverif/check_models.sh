#!/usr/bin/env bash
# Run every ProVerif model, save its log, and run two honesty checks
# (diagram.md §9):
#
#  1. Trace check: for every FALSE query, the attack derivation must never
#     give the attacker a secret key (mlskS, trskS, mlskC, trskC, skBS, skBC). Keys may
#     appear only inside signatures that honest parties produced.
#  2. Non-vacuity check: a "true" Q2/Q3 must mean the attack is blocked,
#     not that Context B's accept path is unreachable. For each variant a
#     temporary copy adds an honest legacy signer that signs one message
#     legitimately meant for Context B (bare/prefix-guard: a plain message;
#     ctx-aware: a composite-shaped message carrying Context B's own ctx_B)
#     and asks whether event ContextBAccepts is reachable. It must be
#     (ProVerif: "not event(ContextBAccepts(...)) is false"). The probe copy
#     keeps ONLY that reachability query: the model's Q1-Q3 are dropped
#     from it, because the probe's own legitimate message is not flagged as
#     intended for Context B and would make Q2/Q3 read "false" by
#     construction. The committed models and their queries are not modified.
#
# Logs: proverif/results/<variant>.log,
#       proverif/results/probe_nonvacuity_<variant>.log
set -euo pipefail
cd "$(dirname -- "$0")"
PROVERIF="${PROVERIF:-$HOME/bin/proverif}"
fail=0

# S3 family (revisions3.md): these models contain a genuine Context B signer
# and their own non-vacuity query, which must be FALSE (= reachable).
S3_MODELS="fixed_keysep fixed_keysep_bare sanity_keysep_shared fixed_all"

for v in vuln fixed_prefix fixed_ctx fixed_ctx_bare $S3_MODELS; do
    "$PROVERIF" -lib lib_composite "tls13_certverify_$v.pv" > "results/$v.log"
    echo "$v:"; grep '^RESULT' "results/$v.log" | sed 's/^/  /'
    if [[ " $S3_MODELS " == *" $v "* ]]; then
        if grep -q '^RESULT not event(ContextBAccepts(m_[0-9]*,s_[0-9]*)) is false\.' "results/$v.log"; then
            echo "  non-vacuity: Context B accept path reachable (inline query)"
        else
            echo "  non-vacuity FAILED: Context B accept path not shown reachable"; fail=1
        fi
    fi
    if grep -qE '^attacker\((mlsk|trsk|skB)[SC]*\[\]\)\.' "results/$v.log"; then
        echo "  TRACE CHECK FAILED: attacker derives a secret key"; fail=1
    else
        echo "  trace check: no secret key derivable by the attacker"
    fi
done
"$PROVERIF" negative_control.pv > results/negative_control.log
echo "negative_control:"; grep '^RESULT' results/negative_control.log | sed 's/^/  /'

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
for v in vuln fixed_prefix fixed_ctx fixed_ctx_bare; do
    if [[ "$v" == fixed_ctx ]]; then
        legit='buildMprime(prefixConst, labelConst, ctxOtherConst, PH(legacyMsg))'
    else
        legit='legacyMsg'
    fi
    python3 - "tls13_certverify_$v.pv" "$tmp/probe_$v.pv" "$legit" <<'EOF'
import re, sys
src, dst, legit = sys.argv[1:]
t = open(src).read()
# drop the model's own queries (Q1-Q3); only the reachability query stays
t = re.sub(r"\nquery [^.]*\.", "\n", t)
cut = t.index("\nprocess\n")
extra = f"""
(* sanity-only additions: an honest legacy signer for Context B *)
free legacyMsg: bitstring.
query m: bitstring, s: bitstring; event(ContextBAccepts(m, s)).
let legacySigner(trsk: tradsk) =
  out(net, ({legit}, tradSign(trsk, {legit}))).
"""
t = t[:cut] + extra + t[cut:]
t = t.replace("  | !contextB(tradPk(trskS), idS)",
              "  | legacySigner(trskS)\n  | !contextB(tradPk(trskS), idS)")
open(dst, "w").write(t)
EOF
    "$PROVERIF" -lib lib_composite "$tmp/probe_$v.pv" > "results/probe_nonvacuity_$v.log"
    if [[ $(grep -c '^RESULT' "results/probe_nonvacuity_$v.log") -eq 1 ]] \
       && grep -q '^RESULT not event(ContextBAccepts(m_[0-9]*,s_[0-9]*)) is false\.' "results/probe_nonvacuity_$v.log"; then
        echo "probe $v: Context B accept path reachable for legitimate input (non-vacuous)"
    else
        echo "probe $v: FAILED -- Context B accept path not shown reachable"; fail=1
    fi
done
exit $fail
