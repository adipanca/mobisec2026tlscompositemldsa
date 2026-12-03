#!/usr/bin/env bash
# One NETCONF/TLS session on ~/oran-stack with the same commands as
# oran/results/b4/{composite,classical}/commands.txt, then gate checks from the
# handshake traces and cli.log (the netopeer2-cli exit code is not used).
#
# Usage: oran/scripts/run_gates.sh composite|classical <outdir>
set -euo pipefail
MODE=${1:?composite|classical}
OUT=${2:?output directory}
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
P=${ORAN_PREFIX:-$HOME/oran-stack}
cd "$ROOT"
case $MODE in
    composite) CNF=$ROOT/oran/scripts/openssl-composite.cnf; SCHEME=0x0908; MIN=3387; MAX=3389 ;;
    classical) CNF=$ROOT/oran/scripts/openssl-classical.cnf; SCHEME=0x0403; MIN=78; MAX=80 ;;
    *) echo "mode must be composite or classical" >&2; exit 2 ;;
esac
export PATH=$P/stack/bin:$P/stack/sbin:$PATH
if pgrep -f '[n]etopeer2-server' >/dev/null \
    || pgrep -f '[s]ysrepo-plugind' >/dev/null \
    || pgrep -f '[s]ysrepod' >/dev/null; then
    echo "preflight failed: leftover netopeer2/sysrepo process" >&2
    pgrep -af 'netopeer2|sysrepo' >&2 || true
    exit 1
fi
if ss -ltn 2>/dev/null | grep -q ':6513 '; then
    echo "preflight failed: port 6513 is already in use" >&2
    ss -ltnp 2>/dev/null | grep ':6513 ' >&2 || true
    exit 1
fi
if ! ldd "$P/hs_trace.so" 2>/dev/null \
    | grep -q "libssl.so.3 => $P/ossl/lib/libssl.so.3"; then
    echo "preflight failed: $P/hs_trace.so is not linked to patched libssl" >&2
    ldd "$P/hs_trace.so" >&2 || true
    exit 1
fi
mkdir -p "$OUT"
OUT=$(CDPATH= cd -- "$OUT" && pwd)
rm -f "$OUT"/trace_server.txt "$OUT"/trace_client.txt

SSK=$ROOT/openssl-poc/certs/composite-keydir/mldsa_sk.bin
SPK=$ROOT/openssl-poc/certs/composite-keydir/mldsa_pk.bin
CSK=$ROOT/oran/certs/client/mldsa_sk.bin
CPK=$ROOT/oran/certs/client/mldsa_pk.bin
SSK=${ORAN_TLS_MLDSA_SK:-$SSK}
SPK=${ORAN_TLS_MLDSA_PK:-$SPK}
TRUST=${ORAN_SERVER_TRUST:-$P/var/server-trust.pem}
CTX_ENV="${COMPOSITE_TLS_CTX_MODE:+COMPOSITE_TLS_CTX_MODE=$COMPOSITE_TLS_CTX_MODE}"
SRV_ENV="OPENSSL_CONF=$CNF COMPOSITE_MLDSA_SK=$SSK COMPOSITE_MLDSA_PK=$CPK $CTX_ENV LD_PRELOAD=$P/hs_trace.so HS_TRACE_FILE=$OUT/trace_server.txt"
CLI_ENV="OPENSSL_CONF=$CNF COMPOSITE_MLDSA_SK=$CSK COMPOSITE_MLDSA_PK=$SPK $CTX_ENV LD_PRELOAD=$P/hs_trace.so HS_TRACE_FILE=$OUT/trace_client.txt"
CLI_CMDS="connect --tls --host localhost --port 6513 --cert $ROOT/oran/certs/client.crt --key $ROOT/oran/certs/client/client.key --trusted $TRUST
status
get --filter-xpath /ietf-yang-library:yang-library/content-id
disconnect"
{
    echo "# run_gates.sh $MODE on $P, $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "env $SRV_ENV netopeer2-server -d -v2 > server.log 2>&1 &"
    echo "printf '<commands below>' | env $CLI_ENV netopeer2-cli > cli.log 2>&1"
    echo "$CLI_CMDS"
    echo "cwd=$ROOT"
} >"$OUT/commands.txt"

env $SRV_ENV netopeer2-server -d -v2 >"$OUT/server.log" 2>&1 &
SP=$!
for _ in $(seq 1 50); do grep -q "Listening on" "$OUT/server.log" && break; sleep 0.2; done
printf '%s\n' "$CLI_CMDS" | env $CLI_ENV timeout 60 netopeer2-cli >"$OUT/cli.log" 2>&1 || true
sleep 0.5
kill $SP 2>/dev/null || true
wait $SP 2>/dev/null || true

# ---- gates ----
fail=0
gate() {  # gate <name> <condition result 0/1> <evidence>
    if [[ $2 -eq 0 ]]; then echo "LULUS  $1  | $3"; else echo "GAGAL  $1  | $3"; fail=1; fi
}
cv() {  # cv <trace> <dir> -> "msg_len scheme" of the CertificateVerify line
    grep -h "dir=$2 .*hs_type=15 " "$1" 2>/dev/null | head -1 | sed -E 's/.*msg_len=([0-9]+).*scheme=(0x[0-9a-f]+).*/\1 \2/'
}
ok_cv() {  # ok_cv "<len> <scheme>"
    local l s; read -r l s <<<"$1"
    [[ -n "${l:-}" && "$s" == "$SCHEME" && $l -ge $MIN && $l -le $MAX ]]
}
{
    v=$(cat "$OUT"/trace_*.txt 2>/dev/null | grep -c . || true)
    nv=$(cat "$OUT"/trace_*.txt 2>/dev/null | grep -vc "version=0x0304" || true)
    gate "TLS 1.3" $([[ $v -gt 0 && $nv -eq 0 ]]; echo $?) "$v trace lines, $nv not version=0x0304"
    s1=$(cv "$OUT/trace_server.txt" sent || true); s2=$(cv "$OUT/trace_client.txt" recv || true)
    gate "CertificateVerify server $SCHEME $MIN-$MAX B" $(ok_cv "$s1" && [[ "$s1" == "$s2" ]]; echo $?) "server sent [$s1], client recv [$s2]"
    c1=$(cv "$OUT/trace_client.txt" sent || true); c2=$(cv "$OUT/trace_server.txt" recv || true)
    gate "CertificateVerify client $SCHEME $MIN-$MAX B" $(ok_cv "$c1" && [[ "$c1" == "$c2" ]]; echo $?) "client sent [$c1], server recv [$c2]"
    h=$(grep -m1 -E "Transport +: TLS" "$OUT/cli.log" || true)
    gate "<hello> (NETCONF session over TLS)" $([[ -n "$h" ]]; echo $?) "${h:-no session line}"
    g=$(grep -m1 "<content-id>" "$OUT/cli.log" || true)
    gate "<get> returns data" $([[ -n "$g" ]] && grep -q "^DATA" "$OUT/cli.log"; echo $?) "${g:-no <get> data}"
} | tee "$OUT/gates.txt"
grep -q "^GAGAL" "$OUT/gates.txt" && exit 1
exit 0
