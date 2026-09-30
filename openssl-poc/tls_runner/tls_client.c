#include <arpa/inet.h>
#include <netinet/in.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

typedef struct {
    struct timespec client_hello;
    struct timespec finished;
    int saw_client_hello;
    int saw_finished;
} timing_state;

static double elapsed_ms(const struct timespec *start, const struct timespec *end) {
    return (end->tv_sec - start->tv_sec) * 1000.0
           + (end->tv_nsec - start->tv_nsec) / 1000000.0;
}

static void message_callback(int write_p, int version, int content_type,
                             const void *buf, size_t len, SSL *ssl, void *arg) {
    const unsigned char *message = buf;
    timing_state *state = arg;
    (void)version;
    (void)ssl;
    if (content_type != SSL3_RT_HANDSHAKE || len < 4)
        return;
    if (write_p && message[0] == SSL3_MT_CLIENT_HELLO
        && !state->saw_client_hello) {
        clock_gettime(CLOCK_MONOTONIC, &state->client_hello);
        state->saw_client_hello = 1;
    } else if (!write_p && message[0] == SSL3_MT_FINISHED
               && !state->saw_finished) {
        clock_gettime(CLOCK_MONOTONIC, &state->finished);
        state->saw_finished = 1;
    }
}

int main(int argc, char **argv) {
    const char *host = argc > 1 ? argv[1] : "127.0.0.1";
    int port = argc > 2 ? atoi(argv[2]) : 9444;
    const char *ca = argc > 3 ? argv[3] : NULL;
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
    timing_state timing = {0};
    struct sockaddr_in address = {0};
    int fd = -1;
    double latency;
    struct timespec connect_start;
    int result = 1;
    const char *sigalgs = "mldsa65_ecdsa_p256_sha512";

    /* TLS_SIGALGS overrides the offered signature schemes, e.g.
     * ecdsa_secp256r1_sha256 for the classical baseline. */
    if (getenv("TLS_SIGALGS") != NULL && *getenv("TLS_SIGALGS") != '\0')
        sigalgs = getenv("TLS_SIGALGS");
    ctx = SSL_CTX_new(TLS_client_method());
    if (ctx == NULL || !SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION)
        || !SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION)
        || !SSL_CTX_set1_sigalgs_list(ctx, sigalgs))
        goto out;
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    if (ca == NULL || !SSL_CTX_load_verify_locations(ctx, ca, NULL))
        goto out;

    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        goto out;
    address.sin_family = AF_INET;
    address.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, host, &address.sin_addr) != 1)
        goto out;
    clock_gettime(CLOCK_MONOTONIC, &connect_start);
    if (connect(fd, (struct sockaddr *)&address, sizeof(address)) != 0)
        goto out;

    ssl = SSL_new(ctx);
    if (ssl == NULL || !SSL_set_fd(ssl, fd))
        goto out;
    SSL_set_tlsext_host_name(ssl, host);
    SSL_set_msg_callback(ssl, message_callback);
    SSL_set_msg_callback_arg(ssl, &timing);
    if (SSL_connect(ssl) != 1 || !timing.saw_client_hello
        || !timing.saw_finished)
        goto out;
    latency = elapsed_ms(&timing.client_hello, &timing.finished);
    /* TLS_CLIENT_TOTAL=1: also print connect() start -> Finished, which
     * includes the TCP handshake (and any SYN retransmission). */
    if (getenv("TLS_CLIENT_TOTAL") != NULL)
        printf("%.6f,%.6f\n", latency, elapsed_ms(&connect_start, &timing.finished));
    else
        printf("%.6f\n", latency);
    result = 0;
out:
    if (result != 0)
        ERR_print_errors_fp(stderr);
    SSL_free(ssl);
    close(fd);
    SSL_CTX_free(ctx);
    return result;
}