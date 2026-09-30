/* tls_server.c -- TLS 1.3 test server for the composite ML-DSA-65 +
 * ECDSA-P256 SignatureScheme (0x0908, "mldsa65_ecdsa_p256_sha512").
 *
 * Must run against the patched OpenSSL 3.0.13 libssl
 * (openssl-poc/setup/openssl-3.0.13-composite.patch). The composite
 * CertificateVerify is produced inside libssl by composite_tls_sign();
 * the ML-DSA secret key comes from $COMPOSITE_MLDSA_SK and the ctx mode
 * from $COMPOSITE_TLS_CTX_MODE (see composite_demo.c).
 *
 * Usage: tls_server <port> <cert.pem> <key.pem> [accept_count]
 * Accepts accept_count connections sequentially (default 1), completes
 * one TLS 1.3 handshake on each, then exits. Prints "READY" on stdout
 * once listening, so drivers can start clients without polling.
 */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int main(int argc, char **argv) {
    SSL_CTX *ctx = NULL;
    struct sockaddr_in address = {0};
    int listen_fd = -1, one = 1, result = 1;
    long accept_count, failures = 0;
    const char *sigalgs = "mldsa65_ecdsa_p256_sha512";

    if (argc < 4) {
        fprintf(stderr, "usage: %s <port> <cert.pem> <key.pem> [accept_count]\n",
                argv[0]);
        return 2;
    }
    accept_count = argc > 4 ? atol(argv[4]) : 1;
    /* TLS_SIGALGS overrides the offered/accepted signature schemes, e.g.
     * ecdsa_secp256r1_sha256 for the classical baseline. */
    if (getenv("TLS_SIGALGS") != NULL && *getenv("TLS_SIGALGS") != '\0')
        sigalgs = getenv("TLS_SIGALGS");

    ctx = SSL_CTX_new(TLS_server_method());
    if (ctx == NULL || !SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION)
        || !SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION)
        || !SSL_CTX_set1_sigalgs_list(ctx, sigalgs)
        || SSL_CTX_use_certificate_file(ctx, argv[2], SSL_FILETYPE_PEM) != 1
        || SSL_CTX_use_PrivateKey_file(ctx, argv[3], SSL_FILETYPE_PEM) != 1
        || SSL_CTX_check_private_key(ctx) != 1)
        goto out;
    /* No session tickets: every trial is a full handshake with a fresh
     * CertificateVerify, never a resumption. */
    SSL_CTX_set_num_tickets(ctx, 0);

    listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd < 0
        || setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) != 0)
        goto out;
    address.sin_family = AF_INET;
    address.sin_port = htons((uint16_t)atoi(argv[1]));
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(listen_fd, (struct sockaddr *)&address, sizeof(address)) != 0
        || listen(listen_fd, 16) != 0)
        goto out;
    printf("READY\n");
    fflush(stdout);

    for (long i = 0; i < accept_count; i++) {
        int fd = accept(listen_fd, NULL, NULL);
        SSL *ssl;

        if (fd < 0)
            goto out;
        ssl = SSL_new(ctx);
        if (ssl == NULL || !SSL_set_fd(ssl, fd) || SSL_accept(ssl) != 1) {
            ERR_print_errors_fp(stderr);
            failures++;
        } else {
            SSL_shutdown(ssl);
        }
        SSL_free(ssl);
        close(fd);
    }
    result = failures == 0 ? 0 : 1;
out:
    if (result != 0)
        ERR_print_errors_fp(stderr);
    if (listen_fd >= 0)
        close(listen_fd);
    SSL_CTX_free(ctx);
    return result;
}
