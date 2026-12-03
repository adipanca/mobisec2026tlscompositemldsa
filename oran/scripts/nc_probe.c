/* nc_probe.c -- time to NETCONF <hello> (revisions5.md §4.2).
 * EMULATED (measurement client): project code using the real libnetconf2
 * v4.4.10 client API (installed headers: nc_client.h).
 *
 * Per trial: nc_connect_tls() = TCP connect + TLS 1.3 mutual handshake +
 * <hello> exchange, then nc_session_free(). Context autofill is disabled
 * and one libyang context is reused, so the call does not fetch the
 * server's YANG library (no <get-schema>/<get> after <hello>).
 * Configuration from the environment as for netopeer2-cli (OPENSSL_CONF,
 * COMPOSITE_MLDSA_SK/PK, COMPOSITE_TLS_CTX_MODE). No tracer.
 *
 * TLS byte counters: libnetconf2 does not expose its SSL object, so this
 * binary defines SSL_new() itself (exported to the dynamic symbol table,
 * no LD_PRELOAD); the wrapper only stores the returned pointer. After
 * nc_connect_tls() returns, BIO_number_read/written on SSL_get_rbio/wbio
 * give the TLS bytes on the socket through <hello> (read before
 * nc_session_free()). peer_md/own_md as in tls_probe.c.
 *
 * Usage: nc_probe <host> <port> <cert> <key> <cafile> <n> <warmup>
 *                 <variant> <run_id> <order> <csv-out (appended)>
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <nc_client.h>
#include <libyang/libyang.h>
#include <openssl/objects.h>
#include <openssl/ssl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

static SSL *last_ssl;

SSL *SSL_new(SSL_CTX *ctx)
{
    static SSL *(*real)(SSL_CTX *);
    if (real == NULL)
        real = (SSL *(*)(SSL_CTX *))dlsym(RTLD_NEXT, "SSL_new");
    last_ssl = real(ctx);
    return last_ssl;
}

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
    uint16_t port = (uint16_t)atoi(argv[2]);
    int n = atoi(argv[6]), warm = atoi(argv[7]);
    const char *variant = argv[8], *run_id = argv[9], *order = argv[10];
    FILE *out = fopen(argv[11], "a");
    if (out == NULL) { perror("csv"); return 2; }

    struct ly_ctx *ly = NULL;
    /* libyang v5 loads ietf-inet-types etc. from disk, so the context needs
     * the installed module directories (colon-separated search path). */
    const char *yang_dir = getenv("NC_PROBE_YANG_DIR");
    nc_verbosity(NC_VERB_ERROR);
    if (nc_client_init() != 0
        || ly_ctx_new(yang_dir, 0, &ly) != LY_SUCCESS
        || nc_client_tls_set_cert_key_paths(cert, key) != 0
        || nc_client_tls_set_trusted_ca_paths(ca, NULL) != 0) {
        fprintf(stderr, "nc_probe: client setup failed\n");
        return 2;
    }
    nc_client_set_new_session_context_autofill(0);

    int fails = 0;
    for (int i = 0; i < warm + n; ++i) {
        int is_warm = i < warm, trial = is_warm ? i + 1 : i - warm + 1;
        unsigned long rd = 0, wr = 0;
        int ok = 0, pnid = 0, onid = 0, pok = 0, ook = 0;

        last_ssl = NULL;
        uint64_t t0 = now_ns();
        struct nc_session *s = nc_connect_tls(host, port, ly);
        uint64_t t1 = now_ns();
        if (s != NULL && last_ssl != NULL) {
            rd = BIO_number_read(SSL_get_rbio(last_ssl));
            wr = BIO_number_written(SSL_get_wbio(last_ssl));
            pok = SSL_get_peer_signature_nid(last_ssl, &pnid);
            ook = SSL_get_signature_nid(last_ssl, &onid);
            ok = SSL_version(last_ssl) == TLS1_3_VERSION;
        }
        if (s != NULL)
            nc_session_free(s, NULL);
        fails += !ok;
        fprintf(out, "%s,%s,%s,%d,%d,,,%llu,%lu,%lu,%d,%s,%s\n", variant, run_id, order,
                trial, is_warm, (unsigned long long)(t1 - t0), rd, wr, ok,
                md_name(pok, pnid), md_name(ook, onid));
    }
    fclose(out);
    nc_client_destroy();
    ly_ctx_destroy(ly);
    fprintf(stderr, "nc_probe %s run=%s order=%s: %d trials, %d failed\n",
            variant, run_id, order, warm + n, fails);
    return 0;
}
