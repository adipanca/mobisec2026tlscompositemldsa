# Sourced by run_tls_handshake.sh and bench/run_handshake_bench.sh.
# Sets up the patched OpenSSL 3.0.13 + liboqs runtime and (re)builds the
# TLS runner binaries when their sources or libssl are newer.
ROOT=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
OPENSSL_ROOT="$ROOT/openssl-poc/setup/openssl-3.0.13"
OQS_ROOT="$ROOT/openssl-poc/setup/oqs-install"
CERT_DIR="$ROOT/openssl-poc/certs"
# KEY_DIR / SERVER_CERT / SERVER_KEY may be overridden, e.g. with the S3
# dedicated TLS key from certs/make_keysep_tls_key.sh.
KEY_DIR="${KEY_DIR:-$CERT_DIR/composite-keydir}"
RUNNER_DIR="$ROOT/openssl-poc/tls_runner"
CLIENT="$RUNNER_DIR/tls_client"
SERVER="$RUNNER_DIR/tls_server"
SERVER_CERT="${SERVER_CERT:-$CERT_DIR/composite-server.crt}"
SERVER_KEY="${SERVER_KEY:-$CERT_DIR/composite-server.key}"

export LD_LIBRARY_PATH="$OPENSSL_ROOT:$OQS_ROOT/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export OPENSSL_CONF=/dev/null
export COMPOSITE_MLDSA_SK="$KEY_DIR/mldsa_sk.bin"
export COMPOSITE_MLDSA_PK="$KEY_DIR/mldsa_pk.bin"

build_runner() {
    local name
    for name in tls_client tls_server; do
        if [[ ! -x "$RUNNER_DIR/$name" || "$RUNNER_DIR/$name.c" -nt "$RUNNER_DIR/$name"
              || "$OPENSSL_ROOT/libssl.so.3" -nt "$RUNNER_DIR/$name" ]]; then
            cc -O2 -Wall -Wextra \
                -I"$OPENSSL_ROOT/include" \
                -o "$RUNNER_DIR/$name" "$RUNNER_DIR/$name.c" \
                -L"$OPENSSL_ROOT" -Wl,-rpath,"$OPENSSL_ROOT" \
                -L"$OQS_ROOT/lib" -Wl,-rpath,"$OQS_ROOT/lib" \
                -lssl -lcrypto -loqs -lpthread
        fi
    done
    [[ -f "$KEY_DIR/mldsa_sk.bin" && -f "$KEY_DIR/mldsa_pk.bin" ]]
    [[ -f "$SERVER_CERT" && -f "$SERVER_KEY" ]]
}

# start_server <port> <accept_count> [server ctx mode]: runs tls_server in
# the background (SERVER_PID) and returns once it prints READY.
start_server() {
    local fifo
    fifo=$(mktemp -u)
    mkfifo "$fifo"
    COMPOSITE_TLS_CTX_MODE="${3-${COMPOSITE_TLS_CTX_MODE:-}}" \
        "$SERVER" "$1" "$SERVER_CERT" "$SERVER_KEY" "$2" >"$fifo" 2>>"${SERVER_ERR:-/dev/null}" &
    SERVER_PID=$!
    read -r _ <"$fifo"
    rm -f "$fifo"
}
