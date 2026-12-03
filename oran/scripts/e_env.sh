# e_env.sh -- per-variant settings for Task E (revisions5.md §2). Sourced.
# Sets, for variant $1:
#   GATE_MODE  composite|classical (run_gates.sh mode)
#   CNF        OPENSSL_CONF for both peers
#   SRV_SK     server ML-DSA-65 sidecar secret key   CLI_PK  its public key
#   CLI_SK     client ML-DSA-65 sidecar secret key   SRV_PK  its public key
#   TRUST      server certificate the client trusts
#   CTX_MODE   COMPOSITE_TLS_CTX_MODE ("" = unset)
#   KEYSTORE   ietf-keystore input to apply before the block ("" = base)
#   EXP_MD     expected CertificateVerify hash per trial (sha512 = 0x0908,
#              sha256 = 0x0403)
# fixed-prefix is not a variant here: its guard sits in Context B, so its TLS
# path is identical to vulnerable.
ROOT=${ROOT:-$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)}
P=${ORAN_PREFIX:-$HOME/oran-stack}
EVAR=$P/var/e                       # outside the repo (holds a private key)
BASE_KEYSTORE=$ROOT/oran/results/b3/in_keystore.xml
BASE_TRUSTSTORE=$ROOT/oran/results/b3/in_truststore.xml
BASE_LISTEN=$ROOT/oran/results/b3/in_listen.xml
KEYSEP_KEYSTORE=$EVAR/in_keystore_keysep.xml
KEYSEP_TRUST=$EVAR/server-trust-keysep.pem
SRV_CORE=${SRV_CORE:-2}
CLI_CORE=${CLI_CORE:-4}
CLIENT_CRT=$ROOT/oran/certs/client.crt
CLIENT_KEY=$ROOT/oran/certs/client/client.key
CLI_SK=$ROOT/oran/certs/client/mldsa_sk.bin
CLI_PK=$ROOT/oran/certs/client/mldsa_pk.bin
SRV_SK=$ROOT/openssl-poc/certs/composite-keydir/mldsa_sk.bin
SRV_PK=$ROOT/openssl-poc/certs/composite-keydir/mldsa_pk.bin
TRUST=$P/var/server-trust.pem
CTX_MODE=
KEYSTORE=
case ${1:?variant} in
    classical)    GATE_MODE=classical; EXP_MD=sha256 ;;
    vulnerable)   GATE_MODE=composite; EXP_MD=sha512 ;;
    fixed-ctx)    GATE_MODE=composite; EXP_MD=sha512; CTX_MODE=session ;;
    fixed-keysep) GATE_MODE=composite; EXP_MD=sha512
                  SRV_SK=$ROOT/openssl-poc/certs/keysep-keydir/mldsa_sk.bin
                  SRV_PK=$ROOT/openssl-poc/certs/keysep-keydir/mldsa_pk.bin
                  TRUST=$KEYSEP_TRUST; KEYSTORE=$KEYSEP_KEYSTORE ;;
    *) echo "unknown variant: $1" >&2; return 2 ;;
esac
CNF=$ROOT/oran/scripts/openssl-$GATE_MODE.cnf
SRV_ENV=(OPENSSL_CONF=$CNF COMPOSITE_MLDSA_SK=$SRV_SK COMPOSITE_MLDSA_PK=$CLI_PK)
CLI_ENV=(OPENSSL_CONF=$CNF COMPOSITE_MLDSA_SK=$CLI_SK COMPOSITE_MLDSA_PK=$SRV_PK)
if [[ -n $CTX_MODE ]]; then
    SRV_ENV+=(COMPOSITE_TLS_CTX_MODE=$CTX_MODE)
    CLI_ENV+=(COMPOSITE_TLS_CTX_MODE=$CTX_MODE)
fi
