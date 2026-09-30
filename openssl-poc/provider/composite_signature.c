/* composite_signature.c -- EVP_SIGNATURE for id-MLDSA65-ECDSA-P256-SHA512.
 *
 * draft-ietf-lamps-pq-composite-sigs-19 §3.2/§3.3:
 *   M'       = Prefix || Label || len(ctx) || ctx || PH(M),  PH = SHA-512
 *   mldsaSig = ML-DSA-65.Sign(mldsaSK, M', ctx=Label)
 *   tradSig  = ECDSA-P256-SHA256.Sign(tradSK, M')
 *   sig      = mldsaSig || tradSig
 *   Verify   = ML-DSA.Verify(...) AND ECDSA.Verify(...)
 *
 * Composite ctx selection, per signature:
 *   - an explicit OSSL_SIGNATURE_PARAM_CONTEXT_STRING always wins;
 *   - otherwise ctx = "" (draft-reddy-tls-composite-mldsa: VULNERABLE and
 *     FIXED-prefix), except that when COMPOSITE_CTX_MODE=session and the
 *     message is a TLS 1.3 CertificateVerify input (RFC 8446 §4.4.3),
 *     ctx = SHA-256("COMPOSITE-TLS-CTX" || M)[0..16) -- the FIXED-ctx
 *     mitigation, bound to the handshake transcript contained in M.
 *
 * Test hooks (environment, TLS CertificateVerify signatures only):
 *   COMPOSITE_TAMPER=mldsa|trad  flip one byte of that component after
 *                                signing (tamper gate, Task 2)
 *   COMPOSITE_TRACE=<file>       append one line per sign/verify
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/evp.h>
#include <openssl/err.h>
#include "composite.h"

/* AlgorithmIdentifier { id-MLDSA65-ECDSA-P256-SHA512 }, parameters absent */
static const unsigned char comp_aid[] = {
    0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x2d
};

typedef struct {
    COMP_PROVCTX *provctx;
    COMP_KEY *key;
    unsigned char ctxstr[255];
    size_t ctxlen;
    int ctx_explicit;
    unsigned char *msg;        /* buffered message for update/final */
    size_t msglen;
} SIG_CTX;

enum msg_kind { MSG_OTHER, MSG_TLS_CV };

static enum msg_kind classify(const unsigned char *m, size_t len)
{
    static const char srv[] = "TLS 1.3, server CertificateVerify";
    static const char cli[] = "TLS 1.3, client CertificateVerify";
    size_t i;

    if (len < 64 + sizeof(srv))
        return MSG_OTHER;
    for (i = 0; i < 64; i++)
        if (m[i] != 0x20)
            return MSG_OTHER;
    if (memcmp(m + 64, srv, sizeof(srv)) == 0 || memcmp(m + 64, cli, sizeof(cli)) == 0)
        return MSG_TLS_CV;
    return MSG_OTHER;
}

static void trace(const char *op, enum msg_kind kind, size_t ctxlen,
                  int mldsa_ok, int trad_ok, const char *tamper)
{
    const char *path = getenv("COMPOSITE_TRACE");
    FILE *f;

    if (path == NULL || *path == '\0' || (f = fopen(path, "a")) == NULL)
        return;
    fprintf(f, "provider=composite op=%s msg=%s ctxlen=%zu mldsa=%s trad=%s%s%s\n",
            op, kind == MSG_TLS_CV ? "tls13-certificateverify" : "other", ctxlen,
            mldsa_ok ? "ok" : "FAIL", trad_ok ? "ok" : "FAIL",
            tamper != NULL ? " tamper=" : "", tamper != NULL ? tamper : "");
    fclose(f);
}

/* Choose the composite ctx for this message (see header comment). */
static int select_ctx(SIG_CTX *sc, const unsigned char *m, size_t len,
                      enum msg_kind kind, unsigned char ctx[255], size_t *ctxlen)
{
    const char *mode = getenv("COMPOSITE_CTX_MODE");
    static const char tag[] = "COMPOSITE-TLS-CTX";
    unsigned char digest[32];
    EVP_MD *sha256;
    EVP_MD_CTX *md;
    int ok;

    if (sc->ctx_explicit) {
        memcpy(ctx, sc->ctxstr, sc->ctxlen);
        *ctxlen = sc->ctxlen;
        return 1;
    }
    *ctxlen = 0;
    if (kind != MSG_TLS_CV || mode == NULL || strcmp(mode, "session") != 0)
        return 1;
    sha256 = EVP_MD_fetch(sc->provctx->libctx, "SHA256", NULL);
    md = EVP_MD_CTX_new();
    ok = sha256 != NULL && md != NULL
         && EVP_DigestInit_ex2(md, sha256, NULL)
         && EVP_DigestUpdate(md, tag, sizeof(tag) - 1)
         && EVP_DigestUpdate(md, m, len)
         && EVP_DigestFinal_ex(md, digest, NULL);
    EVP_MD_CTX_free(md);
    EVP_MD_free(sha256);
    if (!ok)
        return 0;
    memcpy(ctx, digest, 16);
    *ctxlen = 16;
    return 1;
}

/* M' = Prefix || Label || len(ctx) || ctx || SHA-512(M) */
static unsigned char *build_mprime(OSSL_LIB_CTX *libctx,
                                   const unsigned char *m, size_t mlen,
                                   const unsigned char *ctx, size_t ctxlen,
                                   size_t *outlen)
{
    size_t plen = strlen(COMP_PREFIX), llen = strlen(COMP_LABEL);
    size_t total = plen + llen + 1 + ctxlen + 64, off = 0;
    unsigned char *out = OPENSSL_malloc(total);
    EVP_MD *sha512 = EVP_MD_fetch(libctx, "SHA512", NULL);

    if (out == NULL || sha512 == NULL)
        goto err;
    memcpy(out + off, COMP_PREFIX, plen); off += plen;
    memcpy(out + off, COMP_LABEL, llen); off += llen;
    out[off++] = (unsigned char)ctxlen;
    memcpy(out + off, ctx, ctxlen); off += ctxlen;
    if (!EVP_Digest(m, mlen, out + off, NULL, sha512, NULL))
        goto err;
    EVP_MD_free(sha512);
    *outlen = total;
    return out;
 err:
    EVP_MD_free(sha512);
    OPENSSL_free(out);
    return NULL;
}

static int mldsa_op(OSSL_LIB_CTX *libctx, EVP_PKEY *pk, int sign,
                    unsigned char *sig, size_t *siglen,
                    const unsigned char *m, size_t mlen)
{
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_from_pkey(libctx, pk, NULL);
    EVP_SIGNATURE *alg = EVP_SIGNATURE_fetch(libctx, "ML-DSA-65", NULL);
    OSSL_PARAM p[2];
    int ok;

    p[0] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
                                             (void *)COMP_LABEL, strlen(COMP_LABEL));
    p[1] = OSSL_PARAM_construct_end();
    if (sign)
        ok = pctx != NULL && alg != NULL
             && EVP_PKEY_sign_message_init(pctx, alg, p) == 1
             && EVP_PKEY_sign(pctx, sig, siglen, m, mlen) == 1;
    else
        ok = pctx != NULL && alg != NULL
             && EVP_PKEY_verify_message_init(pctx, alg, p) == 1
             && EVP_PKEY_verify(pctx, sig, *siglen, m, mlen) == 1;
    EVP_SIGNATURE_free(alg);
    EVP_PKEY_CTX_free(pctx);
    return ok;
}

static int ecdsa_op(OSSL_LIB_CTX *libctx, EVP_PKEY *pk, int sign,
                    unsigned char *sig, size_t *siglen,
                    const unsigned char *m, size_t mlen)
{
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    int ok;

    if (sign)
        ok = md != NULL
             && EVP_DigestSignInit_ex(md, NULL, "SHA256", libctx, NULL, pk, NULL) == 1
             && EVP_DigestSign(md, sig, siglen, m, mlen) == 1;
    else
        ok = md != NULL
             && EVP_DigestVerifyInit_ex(md, NULL, "SHA256", libctx, NULL, pk, NULL) == 1
             && EVP_DigestVerify(md, sig, *siglen, m, mlen) == 1;
    EVP_MD_CTX_free(md);
    return ok;
}

static int comp_sign(SIG_CTX *sc, unsigned char *sig, size_t *siglen,
                     size_t sigsize, const unsigned char *m, size_t mlen)
{
    OSSL_LIB_CTX *libctx = sc->provctx->libctx;
    enum msg_kind kind = classify(m, mlen);
    unsigned char ctx[255], *mp = NULL;
    size_t ctxlen, mplen, mlsig = MLDSA_SIG_LEN, trsig = ECDSA_SIG_MAX;
    const char *tamper = kind == MSG_TLS_CV ? getenv("COMPOSITE_TAMPER") : NULL;
    int ok = 0;

    if (sig == NULL) {
        *siglen = COMP_SIG_MAX;
        return 1;
    }
    if (sc->key == NULL || !sc->key->has_priv || sigsize < COMP_SIG_MAX)
        return 0;
    if (!select_ctx(sc, m, mlen, kind, ctx, &ctxlen)
        || (mp = build_mprime(libctx, m, mlen, ctx, ctxlen, &mplen)) == NULL)
        goto end;
    if (!mldsa_op(libctx, sc->key->mldsa, 1, sig, &mlsig, mp, mplen)
        || mlsig != MLDSA_SIG_LEN
        || !ecdsa_op(libctx, sc->key->ec, 1, sig + MLDSA_SIG_LEN, &trsig, mp, mplen))
        goto end;
    if (tamper != NULL && strcmp(tamper, "mldsa") == 0)
        sig[100] ^= 0x01;
    else if (tamper != NULL && strcmp(tamper, "trad") == 0)
        sig[MLDSA_SIG_LEN + trsig - 1] ^= 0x01;
    else
        tamper = NULL;
    *siglen = MLDSA_SIG_LEN + trsig;
    ok = 1;
 end:
    trace("sign", kind, ctxlen, ok, ok, tamper);
    OPENSSL_free(mp);
    return ok;
}

static int comp_verify(SIG_CTX *sc, const unsigned char *sig, size_t siglen,
                       const unsigned char *m, size_t mlen)
{
    OSSL_LIB_CTX *libctx = sc->provctx->libctx;
    enum msg_kind kind = classify(m, mlen);
    unsigned char ctx[255], *mp = NULL;
    size_t ctxlen = 0, mplen, mlsig = MLDSA_SIG_LEN, trsig;
    int mldsa_ok = 0, trad_ok = 0;

    if (sc->key == NULL || siglen <= MLDSA_SIG_LEN || siglen > COMP_SIG_MAX)
        goto end;
    trsig = siglen - MLDSA_SIG_LEN;
    if (!select_ctx(sc, m, mlen, kind, ctx, &ctxlen)
        || (mp = build_mprime(libctx, m, mlen, ctx, ctxlen, &mplen)) == NULL)
        goto end;
    /* AND-mode: both components are always evaluated and both must pass. */
    mldsa_ok = mldsa_op(libctx, sc->key->mldsa, 0, (unsigned char *)sig, &mlsig, mp, mplen);
    trad_ok = ecdsa_op(libctx, sc->key->ec, 0, (unsigned char *)sig + MLDSA_SIG_LEN,
                       &trsig, mp, mplen);
 end:
    trace("verify", kind, ctxlen, mldsa_ok, trad_ok, NULL);
    OPENSSL_free(mp);
    if (!(mldsa_ok && trad_ok))
        ERR_clear_error();   /* report a plain signature failure to the caller */
    return mldsa_ok && trad_ok;
}

/* ---------------- OSSL_FUNC_signature_* ---------------- */

static void *sig_newctx(void *provctx, const char *propq)
{
    SIG_CTX *sc = OPENSSL_zalloc(sizeof(*sc));

    (void)propq;
    if (sc != NULL)
        sc->provctx = provctx;
    return sc;
}

static void sig_freectx(void *vsc)
{
    SIG_CTX *sc = vsc;

    if (sc == NULL)
        return;
    comp_key_free(sc->key);
    OPENSSL_free(sc->msg);
    OPENSSL_free(sc);
}

static void *sig_dupctx(void *vsc)
{
    SIG_CTX *src = vsc, *sc = OPENSSL_memdup(src, sizeof(*src));

    if (sc == NULL)
        return NULL;
    sc->msg = NULL;
    if (src->msglen > 0 && (sc->msg = OPENSSL_memdup(src->msg, src->msglen)) == NULL) {
        OPENSSL_free(sc);
        return NULL;
    }
    if (sc->key != NULL)
        comp_key_up_ref(sc->key);
    return sc;
}

static int sig_set_ctx_params(void *vsc, const OSSL_PARAM params[]);

static int sig_init(void *vsc, void *vkey, const OSSL_PARAM params[])
{
    SIG_CTX *sc = vsc;

    if (vkey != NULL) {
        comp_key_free(sc->key);
        sc->key = vkey;
        comp_key_up_ref(sc->key);
    }
    if (sc->key == NULL)
        return 0;
    OPENSSL_free(sc->msg);
    sc->msg = NULL;
    sc->msglen = 0;
    return sig_set_ctx_params(sc, params);
}

static int sig_sign(void *vsc, unsigned char *sig, size_t *siglen, size_t sigsize,
                    const unsigned char *tbs, size_t tbslen)
{
    return comp_sign(vsc, sig, siglen, sigsize, tbs, tbslen);
}

static int sig_verify(void *vsc, const unsigned char *sig, size_t siglen,
                      const unsigned char *tbs, size_t tbslen)
{
    return comp_verify(vsc, sig, siglen, tbs, tbslen);
}

static int sig_digest_init(void *vsc, const char *mdname, void *vkey,
                           const OSSL_PARAM params[])
{
    /* PH (SHA-512) is part of the combiner; no external digest allowed. */
    if (mdname != NULL && *mdname != '\0')
        return 0;
    return sig_init(vsc, vkey, params);
}

static int sig_digest_update(void *vsc, const unsigned char *data, size_t len)
{
    SIG_CTX *sc = vsc;
    unsigned char *n = OPENSSL_realloc(sc->msg, sc->msglen + len);

    if (n == NULL)
        return 0;
    memcpy(n + sc->msglen, data, len);
    sc->msg = n;
    sc->msglen += len;
    return 1;
}

static int sig_digest_sign_final(void *vsc, unsigned char *sig, size_t *siglen,
                                 size_t sigsize)
{
    SIG_CTX *sc = vsc;

    return comp_sign(sc, sig, siglen, sigsize, sc->msg, sc->msglen);
}

static int sig_digest_verify_final(void *vsc, const unsigned char *sig, size_t siglen)
{
    SIG_CTX *sc = vsc;

    return comp_verify(sc, sig, siglen, sc->msg, sc->msglen);
}

static int sig_digest_sign(void *vsc, unsigned char *sig, size_t *siglen,
                           size_t sigsize, const unsigned char *tbs, size_t tbslen)
{
    return comp_sign(vsc, sig, siglen, sigsize, tbs, tbslen);
}

static int sig_digest_verify(void *vsc, const unsigned char *sig, size_t siglen,
                             const unsigned char *tbs, size_t tbslen)
{
    return comp_verify(vsc, sig, siglen, tbs, tbslen);
}

static int sig_get_ctx_params(void *vsc, OSSL_PARAM params[])
{
    OSSL_PARAM *p = OSSL_PARAM_locate(params, OSSL_SIGNATURE_PARAM_ALGORITHM_ID);

    (void)vsc;
    return p == NULL || OSSL_PARAM_set_octet_string(p, comp_aid, sizeof(comp_aid));
}

static const OSSL_PARAM *sig_gettable_ctx_params(void *vsc, void *provctx)
{
    static const OSSL_PARAM gettable[] = {
        OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_ALGORITHM_ID, NULL, 0),
        OSSL_PARAM_END
    };
    (void)vsc;
    (void)provctx;
    return gettable;
}

static int sig_set_ctx_params(void *vsc, const OSSL_PARAM params[])
{
    SIG_CTX *sc = vsc;
    const OSSL_PARAM *p;
    void *buf;

    if (params == NULL)
        return 1;
    p = OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_CONTEXT_STRING);
    if (p != NULL) {
        buf = sc->ctxstr;
        if (!OSSL_PARAM_get_octet_string(p, &buf, sizeof(sc->ctxstr), &sc->ctxlen))
            return 0;
        sc->ctx_explicit = 1;
    }
    return 1;
}

static const OSSL_PARAM *sig_settable_ctx_params(void *vsc, void *provctx)
{
    static const OSSL_PARAM settable[] = {
        OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, NULL, 0),
        OSSL_PARAM_END
    };
    (void)vsc;
    (void)provctx;
    return settable;
}

const OSSL_DISPATCH comp_signature_functions[] = {
    { OSSL_FUNC_SIGNATURE_NEWCTX, (void (*)(void))sig_newctx },
    { OSSL_FUNC_SIGNATURE_FREECTX, (void (*)(void))sig_freectx },
    { OSSL_FUNC_SIGNATURE_DUPCTX, (void (*)(void))sig_dupctx },
    { OSSL_FUNC_SIGNATURE_SIGN_INIT, (void (*)(void))sig_init },
    { OSSL_FUNC_SIGNATURE_SIGN, (void (*)(void))sig_sign },
    { OSSL_FUNC_SIGNATURE_VERIFY_INIT, (void (*)(void))sig_init },
    { OSSL_FUNC_SIGNATURE_VERIFY, (void (*)(void))sig_verify },
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_INIT, (void (*)(void))sig_digest_init },
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_UPDATE, (void (*)(void))sig_digest_update },
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_FINAL, (void (*)(void))sig_digest_sign_final },
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN, (void (*)(void))sig_digest_sign },
    { OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_INIT, (void (*)(void))sig_digest_init },
    { OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_UPDATE, (void (*)(void))sig_digest_update },
    { OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_FINAL, (void (*)(void))sig_digest_verify_final },
    { OSSL_FUNC_SIGNATURE_DIGEST_VERIFY, (void (*)(void))sig_digest_verify },
    { OSSL_FUNC_SIGNATURE_GET_CTX_PARAMS, (void (*)(void))sig_get_ctx_params },
    { OSSL_FUNC_SIGNATURE_GETTABLE_CTX_PARAMS, (void (*)(void))sig_gettable_ctx_params },
    { OSSL_FUNC_SIGNATURE_SET_CTX_PARAMS, (void (*)(void))sig_set_ctx_params },
    { OSSL_FUNC_SIGNATURE_SETTABLE_CTX_PARAMS, (void (*)(void))sig_settable_ctx_params },
    OSSL_DISPATCH_END
};
