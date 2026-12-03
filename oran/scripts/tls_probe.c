/* tls_probe.c -- handshake-only measurement client (revisions5.md §4.1).
 * EMULATED (measurement client): project code, not part of the O-RAN stack.
 *
 * One SSL_CTX; per trial a new TCP socket and a new SSL (no session reuse),
 * mutual TLS 1.3 against netopeer2-server. Configuration comes from the
 * environment exactly as for netopeer2-cli: OPENSSL_CONF (sigalg list),
 * COMPOSITE_MLDSA_SK/PK (per-process sidecar keys), COMPOSITE_TLS_CTX_MODE.
 * No tracer and no message callback is installed.
 *
 * Per trial (CLOCK_MONOTONIC_RAW):
 *   t_tcp_ns  connect() duration
 *   t_tls_ns  SSL_connect() duration
 *   bytes_rd/bytes_wr  BIO_number_read/written on SSL_get_rbio/wbio after
 *             SSL_connect (TLS bytes on the socket, handshake only)
 *   peer_md/own_md  hash of the peer's / own CertificateVerify signature
 *             scheme (SSL_get_peer_signature_nid / SSL_get_signature_nid):
 *             sha512 for 0x0908, sha256 for 0x0403.
 * then SSL_free + close (no close_notify wait).
 *
 * Usage: tls_probe <host> <port> <cert> <key> <cafile> <n> <warmup>
 *                  <variant> <run_id> <order> <csv-out (appended)>
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/err.h>
#include <openssl/objects.h>
#include <openssl/ssl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static uint64_t now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static const char *md_name(int ok, int nid)
{
    return ok ? OBJ_nid2sn(nid) : "none";
}

int main(int argc, char **argv)
{
    if (argc != 12) {
        fprintf(stderr, "usage: %s host port cert key cafile n warmup variant run_id order csv\n", argv[0]);
        return 2;
    }
    const char *host = argv[1], *cert = argv[3], *key = argv[4], *ca = argv[5];
    int port = atoi(argv[2]), n = atoi(argv[6]), warm = atoi(argv[7]);
    const char *variant = argv[8], *run_id = argv[9], *order = argv[10];
    FILE *out = fopen(argv[11], "a");
    if (out == NULL) { perror("csv"); return 2; }

    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (ctx == NULL
        || !SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION)
        || SSL_CTX_use_certificate_file(ctx, cert, SSL_FILETYPE_PEM) != 1
        || SSL_CTX_use_PrivateKey_file(ctx, key, SSL_FILETYPE_PEM) != 1
        || SSL_CTX_load_verify_locations(ctx, ca, NULL) != 1) {
        ERR_print_errors_fp(stderr);
        return 2;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);

    struct sockaddr_in sa = { .sin_family = AF_INET, .sin_port = htons((uint16_t)port) };
    inet_pton(AF_INET, host, &sa.sin_addr);

    int fails = 0;
    for (int i = 0; i < warm + n; ++i) {
        int is_warm = i < warm, trial = is_warm ? i + 1 : i - warm + 1;
        uint64_t t_tcp = 0, t_tls = 0;
        unsigned long rd = 0, wr = 0;
        int ok = 0, pnid = 0, onid = 0, pok = 0, ook = 0;

        int fd = socket(AF_INET, SOCK_STREAM, 0);
        int one = 1;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        uint64_t t0 = now_ns();
        int c = connect(fd, (struct sockaddr *)&sa, sizeof(sa));
        uint64_t t1 = now_ns();
        t_tcp = t1 - t0;
        if (c == 0) {
            SSL *ssl = SSL_new(ctx);
            SSL_set_fd(ssl, fd);
            SSL_set_tlsext_host_name(ssl, "localhost");
            uint64_t t2 = now_ns();
            int r = SSL_connect(ssl);
            uint64_t t3 = now_ns();
            t_tls = t3 - t2;
            rd = BIO_number_read(SSL_get_rbio(ssl));
            wr = BIO_number_written(SSL_get_wbio(ssl));
            pok = SSL_get_peer_signature_nid(ssl, &pnid);
            ook = SSL_get_signature_nid(ssl, &onid);
            ok = r == 1 && SSL_version(ssl) == TLS1_3_VERSION;
            if (!ok)
                ERR_print_errors_fp(stderr);
            SSL_free(ssl);
        } else {
            fprintf(stderr, "connect: %s\n", strerror(errno));
        }
        close(fd);
        fails += !ok;
        fprintf(out, "%s,%s,%s,%d,%d,%llu,%llu,,%lu,%lu,%d,%s,%s\n", variant, run_id, order,
                trial, is_warm, (unsigned long long)t_tcp, (unsigned long long)t_tls,
                rd, wr, ok, md_name(pok, pnid), md_name(ook, onid));
    }
    fclose(out);
    SSL_CTX_free(ctx);
    fprintf(stderr, "tls_probe %s run=%s order=%s: %d trials, %d failed\n",
            variant, run_id, order, warm + n, fails);
    return 0;
}
