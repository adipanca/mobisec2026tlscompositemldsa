#!/usr/bin/env bash
# S3 (key separation) provisioning for the TLS PoC (revisions3.md Task C).
#
# Generates a fresh, TLS-only composite key pair -- ML-DSA-65 sidecar +
# ECDSA P-256 (composite_demo keygen) -- in certs/keysep-keydir/ and issues
# its self-signed server certificate certs/keysep-server.crt (same shape as
# make_server_cert.sh: CN=localhost, no extensions). The ECDSA key here is
# never given to any Context B, so pk_{s,T} is not in K_B.
#
# Also measures what S3 costs at provisioning time (Task C4), and writes
# bench/results/keysep_overhead.csv:
#   - bytes: the extra ECDSA private key (DER), the extra certificate (DER)
#   - time:  ECDSA P-256 keygen (openssl genpkey) and certificate issuance
#            (openssl req -x509), each as a separate CLI invocation, median
#            over TRIALS runs. These are process-level timings (they include
#            process start-up), i.e. what an operator's provisioning script
#            pays, not in-library crypto cost.
set -euo pipefail
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
CERTS="$ROOT/openssl-poc/certs"
KD="$CERTS/keysep-keydir"
DEMO="$ROOT/openssl-poc/composite/composite_demo"
TRIALS="${TRIALS:-50}"
OUT="$ROOT/bench/results/keysep_overhead.csv"
export LD_LIBRARY_PATH="$ROOT/openssl-poc/setup/oqs-install/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"

mkdir -p "$KD"
"$DEMO" keygen "$KD" >/dev/null
cp "$KD/trad_sk.pem" "$CERTS/keysep-server.key"
cnf=$(mktemp)
tmp=$(mktemp -d)
trap 'rm -rf "$cnf" "$tmp"' EXIT
printf '[req]\ndistinguished_name = dn\nprompt = no\n[dn]\nCN = localhost\n' >"$cnf"
openssl req -x509 -new -key "$CERTS/keysep-server.key" -config "$cnf" -sha256 \
    -days 3650 -out "$CERTS/keysep-server.crt" 2>/dev/null

# The dedicated key must really differ from the shared one.
shared=$(openssl pkey -in "$CERTS/composite-server.key" -pubout | sha256sum | cut -c1-16)
dedicated=$(openssl pkey -in "$CERTS/keysep-server.key" -pubout | sha256sum | cut -c1-16)
[[ "$shared" != "$dedicated" ]] || { echo "dedicated key equals shared key" >&2; exit 1; }
echo "shared ECDSA pubkey sha256/16:    $shared"
echo "dedicated ECDSA pubkey sha256/16: $dedicated"

key_der=$(openssl pkey -in "$CERTS/keysep-server.key" -outform DER | wc -c)
crt_der=$(openssl x509 -in "$CERTS/keysep-server.crt" -outform DER | wc -c)
mldsa_pk=$(stat -c%s "$KD/mldsa_pk.bin")
mldsa_sk=$(stat -c%s "$KD/mldsa_sk.bin")

python3 - "$TRIALS" "$cnf" "$tmp" "$OUT" "$key_der" "$crt_der" "$mldsa_pk" "$mldsa_sk" <<'EOF'
import statistics, subprocess, sys, time
trials, cnf, tmp, out, key_der, crt_der, mlpk, mlsk = sys.argv[1:]
trials = int(trials)
def t(cmd):
    s = time.perf_counter()
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return (time.perf_counter() - s) * 1000
key = f"{tmp}/k.pem"
keygen = [t(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt",
             "ec_paramgen_curve:P-256", "-out", key]) for _ in range(trials)]
issue = [t(["openssl", "req", "-x509", "-new", "-key", key, "-config", cnf,
            "-sha256", "-days", "3650", "-out", f"{tmp}/c.pem"]) for _ in range(trials)]
rows = [("ecdsa_p256_private_key_der_bytes", key_der, ""),
        ("tls_certificate_der_bytes", crt_der, ""),
        ("mldsa65_sidecar_public_key_bytes", mlpk, "unchanged by S3 (composite keys always need one)"),
        ("mldsa65_sidecar_secret_key_bytes", mlsk, "unchanged by S3 (composite keys always need one)"),
        ("ecdsa_p256_keygen_cli_ms_median", f"{statistics.median(keygen):.3f}", f"n={trials}"),
        ("ecdsa_p256_keygen_cli_ms_p95", f"{sorted(keygen)[int(0.95*trials+0.999)-1]:.3f}", f"n={trials}"),
        ("cert_issuance_cli_ms_median", f"{statistics.median(issue):.3f}", f"n={trials}"),
        ("cert_issuance_cli_ms_p95", f"{sorted(issue)[int(0.95*trials+0.999)-1]:.3f}", f"n={trials}")]
with open(out, "w") as f:
    f.write("metric,value,note\n")
    for r in rows:
        f.write(",".join(r) + "\n")
for r in rows:
    print(f"{r[0]}: {r[1]} {r[2]}")
EOF
echo "Wrote $OUT"
