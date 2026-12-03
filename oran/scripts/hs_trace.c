/* hs_trace.c -- LD_PRELOAD handshake tracer for the NETCONF/TLS gates
 * (revisions4.md Task B). Instrumentation only: no netopeer2, libnetconf2 or
 * OpenSSL source is changed.
 *
 * Wraps SSL_new() and installs OpenSSL's standard message callback
 * (SSL_set_msg_callback) on every SSL object the process creates, then
 * appends one line per TLS handshake message to $HS_TRACE_FILE:
 *   pid=<pid> dir=sent|recv version=0x0304 hs_type=<n> msg_len=<bytes>
 *     [scheme=0x0908 sig_len=<bytes>]          (CertificateVerify only)
 * msg_len is the whole handshake message including its 4-byte header, the
 * same length that `openssl s_client -msg` prints ([length 0d3d] = 3389).
 * scheme is the SignatureScheme field of CertificateVerify (RFC 8446
 * §4.4.3), read from the plaintext message inside the TLS library.
 *
 * Build: cc -shared -fPIC -o hs_trace.so hs_trace.c -I<ossl>/include \
 *          -L<ossl>/lib -Wl,-rpath,<ossl>/lib -lssl -ldl
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <openssl/ssl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static const char *trace_hash_name(const SSL *ssl)
{
    const SSL_CIPHER *cipher = SSL_get_current_cipher(ssl);
    const char *name;

    if (cipher == NULL)
        return "unknown";
    name = SSL_CIPHER_get_name(cipher);
    if (name == NULL)
        return "unknown";
    if (strstr(name, "SHA384") != NULL)
        return "sha384";
    if (strstr(name, "SHA256") != NULL || strstr(name, "SHA224") != NULL)
        return "sha256";
    return "unknown";
}

static void trace_hex(FILE *f, const unsigned char *b, size_t len)
{
    size_t i;
    for (i = 0; i < len; ++i)
        fprintf(f, "%02x", b[i]);
}

static void trace_cb(int write_p, int version, int content_type,
                     const void *buf, size_t len, SSL *ssl, void *arg)
{
    const unsigned char *b = buf;
    const char *path = getenv("HS_TRACE_FILE");
    const char *cipher_name = NULL;
    const SSL_CIPHER *cipher = NULL;
    FILE *f;
    unsigned int hs_type;

    (void)version;
    (void)arg;
    if (path == NULL || content_type != SSL3_RT_HANDSHAKE || len < 4)
        return;
    hs_type = (unsigned int)b[0];
    cipher = SSL_get_current_cipher(ssl);
    if (cipher != NULL)
        cipher_name = SSL_CIPHER_get_name(cipher);

    if ((f = fopen(path, "a")) == NULL)
        return;
    fprintf(f, "pid=%d dir=%s version=0x%04x hs_type=%u msg_len=%zu",
            (int)getpid(), write_p ? "sent" : "recv",
            (unsigned)SSL_version(ssl), hs_type, len);
    if (cipher_name != NULL)
        fprintf(f, " cipher=%s hash=%s", cipher_name, trace_hash_name(ssl));
    if (hs_type == SSL3_MT_CERTIFICATE_VERIFY && len >= 8)
        fprintf(f, " scheme=0x%02x%02x sig_len=%u", b[4], b[5],
                (unsigned)((b[6] << 8) | b[7]));
    if (hs_type == SSL3_MT_CLIENT_HELLO || hs_type == SSL3_MT_SERVER_HELLO ||
        hs_type == SSL3_MT_ENCRYPTED_EXTENSIONS ||
        hs_type == SSL3_MT_CERTIFICATE_REQUEST ||
        hs_type == SSL3_MT_CERTIFICATE || hs_type == SSL3_MT_CERTIFICATE_VERIFY) {
        fprintf(f, " rawhex=");
        trace_hex(f, b, len);
    }
    fputc('\n', f);
    fclose(f);
}

SSL *SSL_new(SSL_CTX *ctx)
{
    static SSL *(*real_ssl_new)(SSL_CTX *);
    SSL *s;

    if (real_ssl_new == NULL)
        real_ssl_new = (SSL *(*)(SSL_CTX *))dlsym(RTLD_NEXT, "SSL_new");
    s = real_ssl_new(ctx);
    if (s != NULL)
        SSL_set_msg_callback(s, trace_cb);
    return s;
}
