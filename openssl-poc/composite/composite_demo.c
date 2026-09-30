/* composite_demo.c -- controlled reproduction of the Composite ML-DSA
 * combiner (draft-ietf-lamps-pq-composite-sigs-19 SS2.1-2.2, SS3.2-3.3)
 * over REAL primitives: liboqs ML-DSA-65 + OpenSSL 3.0 ECDSA P-256.
 *
 * Why this exists instead of a native oqs-provider composite TLS
 * handshake: see openssl-poc/setup/README.md -- oqs-provider's current
 * release removed composite signature support entirely, and its last
 * composite implementation tracked draft version 02 (this project is
 * grounded in version 19). This is a controlled reproduction, not a
 * production-stack validation -- reported as such throughout RESULTS.md.
 *
 * Algorithm identifier reproduced: id-MLDSA65-ECDSA-P256-SHA512
 *   (draft-ietf-lamps-pq-composite-sigs-19 lines 1841-1864):
 *     Label = "COMPSIG-MLDSA65-ECDSA-P256-SHA512"
 *     PH = SHA-512
 *     Traditional Signature Algorithm = ecdsa-with-SHA256 over secp256r1
 *
 * Mirrors proverif/lib_composite.pvl 1:1: buildMprime, mldsaSign/Verify
 * (with mldsa_ctx=Label per SIGS SS3.2 step 4), tradSign/Verify (no ctx
 * parameter at all -- SIGS SS3.2 step 4, line 826).
 *
 * Modes (see openssl-poc/attacker/splice_replay.sh for the full PoC
 * pipeline and bench/ for the benchmark drivers):
 *   keygen        <keydir>
 *   sign_tls      <keydir> <empty|session> <out_prefix>
 *   verify_tls    <keydir> <out_prefix>
 *   split_sig     <out_prefix>                          (attacker step: extract tradSig + M')
 *   context_b     <keydir> <mprime_file> <tradsig_file> <bare|prefix_guard|ctx_aware> [expected_ctx_hex]
 *   sig_sizes     <out_prefix>                           (print component + total sizes)
 *   bench         <keydir> <vulnerable|fixed_prefix|fixed_ctx> <iterations>
 *                 (prints CSV rows: variant,trial,sign_us,verify_us,guard_us)
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>

#include <openssl/evp.h>
#include <openssl/ec.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/err.h>

#include <oqs/oqs.h>
#include "composite_tls.h"

#define OQS_ALG OQS_SIG_alg_ml_dsa_65
static const char *PREFIX = "CompositeAlgorithmSignatures2025"; /* SIGS SS2.2 */
static const char *LABEL  = "COMPSIG-MLDSA65-ECDSA-P256-SHA512"; /* SIGS line 1853 */

/* ---------------- small helpers ---------------- */

static void die(const char *msg) {
    fprintf(stderr, "FATAL: %s\n", msg);
    ERR_print_errors_fp(stderr);
    exit(1);
}

static void write_file(const char *path, const uint8_t *buf, size_t len) {
    FILE *f = fopen(path, "wb");
    if (!f) die("fopen (write) failed");
    if (fwrite(buf, 1, len, f) != len) die("fwrite failed");
    fclose(f);
}

static uint8_t *read_file(const char *path, size_t *len_out) {
    FILE *f = fopen(path, "rb");
    if (!f) die("fopen (read) failed");
    fseek(f, 0, SEEK_END);
    long len = ftell(f);
    fseek(f, 0, SEEK_SET);
    uint8_t *buf = malloc(len);
    if (fread(buf, 1, len, f) != (size_t)len) die("fread failed");
    fclose(f);
    *len_out = (size_t)len;
    return buf;
}

/* Note: mldsaSig and tradSig are persisted as separate files
 * (<prefix>.mldsasig / <prefix>.tradsig) rather than concatenated into
 * one on-disk container -- simpler for this PoC's purposes, and the
 * on-wire encoding of SerializeSignatureValue (SIGS SS3.2 step 6) is
 * not itself part of what this study is testing (README Non-Goal: we
 * do not re-derive component primitive internals or byte-level wire
 * formats; buildMprime's ctx argument makes the analogous point for
 * the symbolic model in lib_composite.pvl). */

/* buildMprime: M' = Prefix || Label || len(ctx) || ctx || PH(M)
 * [SIGS SS2.1-2.2/SS3.2 step2/SS3.3 step3]. len(ctx) is a single
 * unsigned byte per the draft (ctx max length 255). */
static uint8_t *build_mprime(const uint8_t *ctx, uint8_t ctx_len,
                              const uint8_t *ph_m, size_t ph_len, size_t *out_len) {
    size_t prefix_len = strlen(PREFIX);
    size_t label_len = strlen(LABEL);
    size_t total = prefix_len + label_len + 1 + ctx_len + ph_len;
    uint8_t *out = malloc(total);
    size_t off = 0;
    memcpy(out + off, PREFIX, prefix_len); off += prefix_len;
    memcpy(out + off, LABEL, label_len); off += label_len;
    out[off++] = ctx_len;
    memcpy(out + off, ctx, ctx_len); off += ctx_len;
    memcpy(out + off, ph_m, ph_len); off += ph_len;
    *out_len = off;
    return out;
}

/* PH = SHA-512 (id-MLDSA65-ECDSA-P256-SHA512, draft line 1855) */
static void ph_sha512(const uint8_t *m, size_t mlen, uint8_t out[64]) {
    unsigned int outlen;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!EVP_DigestInit_ex(ctx, EVP_sha512(), NULL)) die("sha512 init");
    if (!EVP_DigestUpdate(ctx, m, mlen)) die("sha512 update");
    if (!EVP_DigestFinal_ex(ctx, out, &outlen)) die("sha512 final");
    EVP_MD_CTX_free(ctx);
}

/* TLS-path ctx for the patched libssl CertificateVerify adapter.
 * COMPOSITE_TLS_CTX_MODE unset/"empty" -> ctx="" (VULNERABLE, FIXED-prefix);
 * "session" -> 16-byte session-bound ctx (FIXED-ctx), same length as the
 * splice/replay PoC's ctx:
 *   ctx = SHA-256("COMPOSITE-TLS-CTX" || client_random || server_random)[0..16)
 * Both randoms are in the transcript, so each peer derives it independently. */
int composite_tls_ctx(const uint8_t client_random[32],
                      const uint8_t server_random[32],
                      uint8_t ctx[255], uint8_t *ctx_len) {
    static const char tag[] = "COMPOSITE-TLS-CTX";
    const char *mode = getenv("COMPOSITE_TLS_CTX_MODE");
    uint8_t digest[32];
    EVP_MD_CTX *md;
    int ok;

    if (mode == NULL || *mode == '\0' || strcmp(mode, "empty") == 0) {
        *ctx_len = 0;
        return 1;
    }
    if (strcmp(mode, "session") != 0)
        return 0;
    md = EVP_MD_CTX_new();
    ok = md != NULL
         && EVP_DigestInit_ex(md, EVP_sha256(), NULL) == 1
         && EVP_DigestUpdate(md, tag, strlen(tag)) == 1
         && EVP_DigestUpdate(md, client_random, 32) == 1
         && EVP_DigestUpdate(md, server_random, 32) == 1
         && EVP_DigestFinal_ex(md, digest, NULL) == 1;
    EVP_MD_CTX_free(md);
    if (!ok)
        return 0;
    memcpy(ctx, digest, 16);
    *ctx_len = 16;
    return 1;
}

/* RFC 8446 SS4.4.3 CertificateVerify signing input:
 *   64 x 0x20  || context_string || 0x00 || Hash(Handshake Context)
 * We use the literal server context string and a fresh random 32-byte
 * value standing in for the transcript hash (a real transcript hash
 * would require running an actual handshake; the byte-level structure
 * that matters for this study -- the thing Context B never gets to see
 * broken into pieces -- is faithfully reproduced). */
static uint8_t *build_m_tls(size_t *out_len) {
    static const char *ctxstr = "TLS 1.3, server CertificateVerify";
    size_t pad = 64, ctxlen = strlen(ctxstr), seplen = 1, hashlen = 32;
    size_t total = pad + ctxlen + seplen + hashlen;
    uint8_t *out = malloc(total);
    memset(out, 0x20, pad);
    memcpy(out + pad, ctxstr, ctxlen);
    out[pad + ctxlen] = 0x00;
    if (RAND_bytes(out + pad + ctxlen + seplen, (int)hashlen) != 1) die("RAND_bytes failed");
    *out_len = total;
    return out;
}

/* ---------------- ECDSA (traditional component) ---------------- */

static EVP_PKEY *ecdsa_keygen(void) {
    EVP_PKEY *pkey = EVP_EC_gen("P-256");
    if (!pkey) die("EVP_EC_gen P-256 failed");
    return pkey;
}

static uint8_t *ecdsa_sign(EVP_PKEY *sk, const uint8_t *msg, size_t mlen, size_t *siglen_out) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    size_t siglen = 0;
    if (EVP_DigestSignInit(ctx, NULL, EVP_sha256(), NULL, sk) != 1) die("DigestSignInit");
    if (EVP_DigestSign(ctx, NULL, &siglen, msg, mlen) != 1) die("DigestSign (size query)");
    uint8_t *sig = malloc(siglen);
    if (EVP_DigestSign(ctx, sig, &siglen, msg, mlen) != 1) die("DigestSign");
    EVP_MD_CTX_free(ctx);
    *siglen_out = siglen;
    return sig;
}

static int ecdsa_verify(EVP_PKEY *pk, const uint8_t *msg, size_t mlen,
                         const uint8_t *sig, size_t siglen) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (EVP_DigestVerifyInit(ctx, NULL, EVP_sha256(), NULL, pk) != 1) die("DigestVerifyInit");
    int rc = EVP_DigestVerify(ctx, sig, siglen, msg, mlen);
    EVP_MD_CTX_free(ctx);
    return rc == 1;
}

int composite_tls_sign(EVP_PKEY *trad_sk, const char *mldsa_sk_path,
                       const uint8_t *ctx, uint8_t ctx_len,
                       const uint8_t *message, size_t message_len,
                       uint8_t **signature, size_t *signature_len) {
    size_t mldsa_sk_len, mldsa_sig_len, trad_sig_len;
    uint8_t ph[64];
    size_t mprime_len;
    uint8_t *mldsa_sk = NULL, *mprime = NULL;
    uint8_t *mldsa_sig = NULL, *trad_sig = NULL, *combined = NULL;
    OQS_SIG *sig = NULL;

    mldsa_sk = read_file(mldsa_sk_path, &mldsa_sk_len);
    sig = OQS_SIG_new(OQS_ALG);
    if (sig == NULL || mldsa_sk_len != sig->length_secret_key)
        goto err;
    ph_sha512(message, message_len, ph);
    mprime = build_mprime(ctx, ctx_len, ph, sizeof(ph), &mprime_len);
    mldsa_sig = malloc(sig->length_signature);
    if (mldsa_sig == NULL
        || OQS_SIG_sign_with_ctx_str(sig, mldsa_sig, &mldsa_sig_len,
                                     mprime, mprime_len,
                                     (const uint8_t *)LABEL, strlen(LABEL),
                                     mldsa_sk) != OQS_SUCCESS)
        goto err;
    trad_sig = ecdsa_sign(trad_sk, mprime, mprime_len, &trad_sig_len);
    combined = OPENSSL_malloc(mldsa_sig_len + trad_sig_len);
    if (combined == NULL)
        goto err;
    memcpy(combined, mldsa_sig, mldsa_sig_len);
    memcpy(combined + mldsa_sig_len, trad_sig, trad_sig_len);
    *signature = combined;
    *signature_len = mldsa_sig_len + trad_sig_len;
    OQS_SIG_free(sig);
    free(mldsa_sk); free(mprime); free(mldsa_sig); free(trad_sig);
    return 1;
err:
    OQS_SIG_free(sig);
    OPENSSL_free(combined);
    free(mldsa_sk); free(mprime); free(mldsa_sig); free(trad_sig);
    return 0;
}

int composite_tls_verify(EVP_PKEY *trad_pk, const char *mldsa_pk_path,
                         const uint8_t *ctx, uint8_t ctx_len,
                         const uint8_t *message, size_t message_len,
                         const uint8_t *signature, size_t signature_len) {
    size_t mldsa_pk_len, mldsa_sig_len, trad_sig_len, mprime_len;
    uint8_t ph[64];
    uint8_t *mldsa_pk = NULL, *mprime = NULL;
    OQS_SIG *sig = NULL;
    int result = 0;

    mldsa_pk = read_file(mldsa_pk_path, &mldsa_pk_len);
    sig = OQS_SIG_new(OQS_ALG);
    if (sig == NULL || mldsa_pk_len != sig->length_public_key
        || signature_len <= sig->length_signature)
        goto out;
    mldsa_sig_len = sig->length_signature;
    trad_sig_len = signature_len - mldsa_sig_len;
    ph_sha512(message, message_len, ph);
    mprime = build_mprime(ctx, ctx_len, ph, sizeof(ph), &mprime_len);
    result = OQS_SIG_verify_with_ctx_str(sig, mprime, mprime_len,
                                         signature, mldsa_sig_len,
                                         (const uint8_t *)LABEL, strlen(LABEL),
                                         mldsa_pk) == OQS_SUCCESS
             && ecdsa_verify(trad_pk, mprime, mprime_len,
                             signature + mldsa_sig_len, trad_sig_len);
out:
    OQS_SIG_free(sig);
    free(mldsa_pk); free(mprime);
    return result;
}

/* ---------------- key I/O ---------------- */

#ifndef COMPOSITE_TLS_LIBRARY

static void ecdsa_save(EVP_PKEY *pkey, const char *pub_path, const char *priv_path) {
    FILE *f;
    if (priv_path) {
        f = fopen(priv_path, "wb");
        if (!f || !PEM_write_PrivateKey(f, pkey, NULL, NULL, 0, NULL, NULL)) die("save ec priv");
        fclose(f);
    }
    if (pub_path) {
        f = fopen(pub_path, "wb");
        if (!f || !PEM_write_PUBKEY(f, pkey)) die("save ec pub");
        fclose(f);
    }
}

static EVP_PKEY *ecdsa_load_priv(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) die("open ec priv");
    EVP_PKEY *pkey = PEM_read_PrivateKey(f, NULL, NULL, NULL);
    if (!pkey) die("read ec priv");
    fclose(f);
    return pkey;
}

static EVP_PKEY *ecdsa_load_pub(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) die("open ec pub");
    EVP_PKEY *pkey = PEM_read_PUBKEY(f, NULL, NULL, NULL);
    if (!pkey) die("read ec pub");
    fclose(f);
    return pkey;
}

/* ---------------- commands ---------------- */

static void cmd_keygen(const char *keydir) {
    char path[1024];

    /* ECDSA P-256 component */
    EVP_PKEY *ec = ecdsa_keygen();
    snprintf(path, sizeof(path), "%s/trad_sk.pem", keydir);
    char pubpath[1024];
    snprintf(pubpath, sizeof(pubpath), "%s/trad_pk.pem", keydir);
    ecdsa_save(ec, pubpath, path);
    EVP_PKEY_free(ec);

    /* ML-DSA-65 component */
    OQS_SIG *sig = OQS_SIG_new(OQS_ALG);
    if (!sig) die("OQS_SIG_new ML-DSA-65 failed");
    uint8_t *pk = malloc(sig->length_public_key);
    uint8_t *sk = malloc(sig->length_secret_key);
    if (OQS_SIG_keypair(sig, pk, sk) != OQS_SUCCESS) die("OQS_SIG_keypair failed");
    snprintf(path, sizeof(path), "%s/mldsa_pk.bin", keydir);
    write_file(path, pk, sig->length_public_key);
    snprintf(path, sizeof(path), "%s/mldsa_sk.bin", keydir);
    write_file(path, sk, sig->length_secret_key);

    printf("keygen OK: ECDSA P-256 + ML-DSA-65 (pk=%zuB sk=%zuB) written to %s\n",
           sig->length_public_key, sig->length_secret_key, keydir);

    OQS_SIG_free(sig);
    free(pk); free(sk);
}

static void cmd_sign_tls(const char *keydir, const char *ctx_mode, const char *out_prefix) {
    char path[1024];

    /* load keys */
    snprintf(path, sizeof(path), "%s/trad_sk.pem", keydir);
    EVP_PKEY *tradSK = ecdsa_load_priv(path);
    size_t mldsa_sk_len;
    snprintf(path, sizeof(path), "%s/mldsa_sk.bin", keydir);
    uint8_t *mldsaSK = read_file(path, &mldsa_sk_len);

    OQS_SIG *sig = OQS_SIG_new(OQS_ALG);
    if (!sig) die("OQS_SIG_new failed");

    /* ctx: "" for VULNERABLE, fresh random 16 bytes for FIXED-ctx */
    uint8_t ctx[255]; uint8_t ctx_len;
    if (strcmp(ctx_mode, "empty") == 0) {
        ctx_len = 0;
    } else if (strcmp(ctx_mode, "session") == 0) {
        ctx_len = 16;
        if (RAND_bytes(ctx, ctx_len) != 1) die("RAND_bytes ctx");
    } else die("ctx_mode must be 'empty' or 'session'");

    /* M_tls: RFC 8446 SS4.4.3-shaped signing input */
    size_t mtls_len;
    uint8_t *mtls = build_m_tls(&mtls_len);

    /* M' = Prefix || Label || len(ctx) || ctx || PH(M) */
    uint8_t ph[64];
    ph_sha512(mtls, mtls_len, ph);
    size_t mprime_len;
    uint8_t *mprime = build_mprime(ctx, ctx_len, ph, 64, &mprime_len);

    /* mldsaSig = ML-DSA.Sign(mldsaSK, M', mldsa_ctx=Label) */
    uint8_t *mldsaSig = malloc(sig->length_signature);
    size_t mldsaSig_len;
    if (OQS_SIG_sign_with_ctx_str(sig, mldsaSig, &mldsaSig_len, mprime, mprime_len,
                                  (const uint8_t *)LABEL, strlen(LABEL), mldsaSK) != OQS_SUCCESS)
        die("OQS_SIG_sign_with_ctx_str failed");

    /* tradSig = Trad.Sign(tradSK, M')  -- no ctx parameter at all */
    size_t tradSig_len;
    uint8_t *tradSig = ecdsa_sign(tradSK, mprime, mprime_len, &tradSig_len);

    /* persist everything the verifier / attacker will need */
    snprintf(path, sizeof(path), "%s.mtls", out_prefix); write_file(path, mtls, mtls_len);
    snprintf(path, sizeof(path), "%s.ctx", out_prefix); write_file(path, ctx, ctx_len);
    snprintf(path, sizeof(path), "%s.mprime", out_prefix); write_file(path, mprime, mprime_len);
    snprintf(path, sizeof(path), "%s.mldsasig", out_prefix); write_file(path, mldsaSig, mldsaSig_len);
    snprintf(path, sizeof(path), "%s.tradsig", out_prefix); write_file(path, tradSig, tradSig_len);

    printf("sign_tls (%s) OK: |M_tls|=%zu |ctx|=%u |M'|=%zu |mldsaSig|=%zu |tradSig|=%zu\n",
           ctx_mode, mtls_len, ctx_len, mprime_len, mldsaSig_len, tradSig_len);

    OQS_SIG_free(sig);
    EVP_PKEY_free(tradSK);
    free(mldsaSK); free(mtls); free(mprime); free(mldsaSig); free(tradSig);
}

static void cmd_verify_tls(const char *keydir, const char *out_prefix) {
    char path[1024];
    size_t len;

    snprintf(path, sizeof(path), "%s/trad_pk.pem", keydir);
    EVP_PKEY *tradPK = ecdsa_load_pub(path);
    size_t mldsa_pk_len;
    snprintf(path, sizeof(path), "%s/mldsa_pk.bin", keydir);
    uint8_t *mldsaPK = read_file(path, &mldsa_pk_len);

    snprintf(path, sizeof(path), "%s.mprime", out_prefix);
    uint8_t *mprime = read_file(path, &len); size_t mprime_len = len;
    snprintf(path, sizeof(path), "%s.mldsasig", out_prefix);
    uint8_t *mldsaSig = read_file(path, &len); size_t mldsaSig_len = len;
    snprintf(path, sizeof(path), "%s.tradsig", out_prefix);
    uint8_t *tradSig = read_file(path, &len); size_t tradSig_len = len;

    OQS_SIG *sig = OQS_SIG_new(OQS_ALG);
    OQS_STATUS mldsa_ok = OQS_SIG_verify_with_ctx_str(sig, mprime, mprime_len, mldsaSig, mldsaSig_len,
                                                       (const uint8_t *)LABEL, strlen(LABEL), mldsaPK);
    int trad_ok = ecdsa_verify(tradPK, mprime, mprime_len, tradSig, tradSig_len);

    int composite_ok = (mldsa_ok == OQS_SUCCESS) && trad_ok;
    printf("verify_tls: mldsaVerify=%s tradVerify=%s => composite AND-mode: %s\n",
           mldsa_ok == OQS_SUCCESS ? "OK" : "FAIL",
           trad_ok ? "OK" : "FAIL",
           composite_ok ? "ACCEPT" : "REJECT");

    OQS_SIG_free(sig);
    EVP_PKEY_free(tradPK);
    free(mldsaPK); free(mprime); free(mldsaSig); free(tradSig);
}

/* attacker step: this IS the splice -- no crypto operation at all, just
 * exposing the fields the network attacker already received in the
 * clear (M' and tradSig are sent as part of sign_tls's output, exactly
 * as an intercepted TLS CertificateVerify would expose them). */
static void cmd_split_sig(const char *out_prefix) {
    printf("split_sig: %s.mprime and %s.tradsig ARE the extracted (X, sig) pair -- "
           "no operation needed, an eavesdropper already has both in plaintext.\n",
           out_prefix, out_prefix);
}

static void cmd_context_b(const char *keydir, const char *mprime_path, const char *tradsig_path,
                           const char *mode, const char *expected_ctx_hex) {
    char path[1024];
    snprintf(path, sizeof(path), "%s/trad_pk.pem", keydir);
    EVP_PKEY *tradPK = ecdsa_load_pub(path);

    size_t xlen, siglen;
    uint8_t *x = read_file(mprime_path, &xlen);
    uint8_t *sigbuf = read_file(tradsig_path, &siglen);

    int reject = 0;
    const char *reject_reason = "";

    size_t prefix_len = strlen(PREFIX);
    size_t label_len = strlen(LABEL);

    if (strcmp(mode, "bare") == 0) {
        /* no structural check at all */
    } else if (strcmp(mode, "prefix_guard") == 0) {
        /* SIGS SS9.4: reject any input starting with our composite Prefix */
        if (xlen >= prefix_len && memcmp(x, PREFIX, prefix_len) == 0) {
            reject = 1; reject_reason = "input starts with composite Prefix (SS9.4 guard)";
        }
    } else if (strcmp(mode, "ctx_aware") == 0) {
        /* parse Prefix || Label || len(ctx) || ctx || PH(M) and require
         * ctx == expected_ctx_hex (Context B's own fixed application ctx) */
        if (xlen < prefix_len + label_len + 1 ||
            memcmp(x, PREFIX, prefix_len) != 0 ||
            memcmp(x + prefix_len, LABEL, label_len) != 0) {
            reject = 1; reject_reason = "input is not composite-shaped for our Label";
        } else {
            uint8_t ctx_len = x[prefix_len + label_len];
            size_t ctx_off = prefix_len + label_len + 1;
            if (xlen < ctx_off + ctx_len) { reject = 1; reject_reason = "truncated ctx field"; }
            else {
                size_t exp_len = strlen(expected_ctx_hex) / 2;
                if (ctx_len != exp_len) { reject = 1; reject_reason = "ctx length mismatch"; }
                else {
                    for (size_t i = 0; i < exp_len && !reject; i++) {
                        unsigned int b;
                        sscanf(expected_ctx_hex + 2*i, "%2x", &b);
                        if (x[ctx_off + i] != (uint8_t)b) { reject = 1; reject_reason = "ctx value mismatch"; }
                    }
                }
            }
        }
    } else die("mode must be bare|prefix_guard|ctx_aware");

    int accept = 0;
    if (!reject) {
        accept = ecdsa_verify(tradPK, x, xlen, sigbuf, siglen);
    }

    printf("context_b[%s]: %s\n", mode,
           reject ? reject_reason : (accept ? "ACCEPT (tradVerify succeeded)" : "REJECT (tradVerify failed)"));

    EVP_PKEY_free(tradPK);
    free(x); free(sigbuf);
}

/* README SS8 "CPU overhead": sign+verify cost of CertificateVerify,
 * isolated from network, N iterations; plus the isolated extra cost of
 * the prefix-guard / ctx structural check at Context B (expected
 * negligible -- this quantifies that expectation rather than assuming
 * it). variant in {vulnerable, fixed_prefix, fixed_ctx}. Prints CSV
 * rows to stdout: variant,trial,sign_us,verify_us,guard_us */
static double now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1e6 + ts.tv_nsec / 1e3;
}

static void cmd_bench(const char *keydir, const char *variant, int iters) {
    char path[1024];
    snprintf(path, sizeof(path), "%s/trad_sk.pem", keydir);
    EVP_PKEY *tradSK = ecdsa_load_priv(path);
    snprintf(path, sizeof(path), "%s/trad_pk.pem", keydir);
    EVP_PKEY *tradPK = ecdsa_load_pub(path);
    size_t mldsa_sk_len, mldsa_pk_len;
    snprintf(path, sizeof(path), "%s/mldsa_sk.bin", keydir);
    uint8_t *mldsaSK = read_file(path, &mldsa_sk_len);
    snprintf(path, sizeof(path), "%s/mldsa_pk.bin", keydir);
    uint8_t *mldsaPK = read_file(path, &mldsa_pk_len);
    OQS_SIG *sig = OQS_SIG_new(OQS_ALG);

    const char *ctx_mode = "empty";
    const char *guard_mode = "bare";
    if (strcmp(variant, "vulnerable") == 0) { ctx_mode = "empty"; guard_mode = "bare"; }
    else if (strcmp(variant, "fixed_prefix") == 0) { ctx_mode = "empty"; guard_mode = "prefix_guard"; }
    else if (strcmp(variant, "fixed_ctx") == 0) { ctx_mode = "session"; guard_mode = "ctx_aware"; }
    else die("variant must be vulnerable|fixed_prefix|fixed_ctx");

    size_t prefix_len = strlen(PREFIX);
    size_t label_len = strlen(LABEL);
    uint8_t expected_ctx[16] = {0}; /* fixed_ctx's ctx_aware guard: any fixed value works for timing */

    for (int i = 0; i < iters; i++) {
        uint8_t ctx[255]; uint8_t ctx_len;
        if (strcmp(ctx_mode, "empty") == 0) ctx_len = 0;
        else { ctx_len = 16; if (RAND_bytes(ctx, ctx_len) != 1) die("RAND_bytes"); }

        size_t mtls_len; uint8_t *mtls = build_m_tls(&mtls_len);
        uint8_t ph[64]; ph_sha512(mtls, mtls_len, ph);
        size_t mprime_len; uint8_t *mprime = build_mprime(ctx, ctx_len, ph, 64, &mprime_len);

        double t0 = now_us();
        uint8_t *mldsaSig = malloc(sig->length_signature);
        size_t mldsaSig_len;
        OQS_SIG_sign_with_ctx_str(sig, mldsaSig, &mldsaSig_len, mprime, mprime_len,
                                   (const uint8_t *)LABEL, strlen(LABEL), mldsaSK);
        size_t tradSig_len;
        uint8_t *tradSig = ecdsa_sign(tradSK, mprime, mprime_len, &tradSig_len);
        double t1 = now_us();

        OQS_SIG_verify_with_ctx_str(sig, mprime, mprime_len, mldsaSig, mldsaSig_len,
                                     (const uint8_t *)LABEL, strlen(LABEL), mldsaPK);
        ecdsa_verify(tradPK, mprime, mprime_len, tradSig, tradSig_len);
        double t2 = now_us();

        /* isolated guard cost: structural check only, matching
         * cmd_context_b's logic exactly, timed on its own without the
         * tradVerify call that follows it in the real flow. */
        volatile int reject = 0;
        if (strcmp(guard_mode, "prefix_guard") == 0) {
            reject = (mprime_len >= prefix_len && memcmp(mprime, PREFIX, prefix_len) == 0);
        } else if (strcmp(guard_mode, "ctx_aware") == 0) {
            if (mprime_len >= prefix_len + label_len + 1) {
                uint8_t got_ctx_len = mprime[prefix_len + label_len];
                reject = !(got_ctx_len == sizeof(expected_ctx) &&
                           memcmp(mprime + prefix_len + label_len + 1, expected_ctx, sizeof(expected_ctx)) == 0);
            } else reject = 1;
        }
        double t3 = now_us();
        (void)reject;

        printf("%s,%d,%.3f,%.3f,%.3f\n", variant, i, t1 - t0, t2 - t1, t3 - t2);

        free(mtls); free(mprime); free(mldsaSig); free(tradSig);
    }

    OQS_SIG_free(sig);
    EVP_PKEY_free(tradSK); EVP_PKEY_free(tradPK);
    free(mldsaSK); free(mldsaPK);
}

static void cmd_sig_sizes(const char *out_prefix) {
    char path[1024]; size_t len;
    snprintf(path, sizeof(path), "%s.mldsasig", out_prefix);
    uint8_t *m = read_file(path, &len); size_t mldsa_len = len; free(m);
    snprintf(path, sizeof(path), "%s.tradsig", out_prefix);
    uint8_t *t = read_file(path, &len); size_t trad_len = len; free(t);
    printf("mldsaSig=%zu tradSig=%zu composite_total=%zu\n", mldsa_len, trad_len, mldsa_len + trad_len);
}

int main(int argc, char **argv) {
    if (argc < 2) die("usage: composite_demo <keygen|sign_tls|verify_tls|split_sig|context_b|sig_sizes|bench> ...");
    OQS_init();

    if (strcmp(argv[1], "keygen") == 0 && argc == 3) {
        cmd_keygen(argv[2]);
    } else if (strcmp(argv[1], "sign_tls") == 0 && argc == 5) {
        cmd_sign_tls(argv[2], argv[3], argv[4]);
    } else if (strcmp(argv[1], "verify_tls") == 0 && argc == 4) {
        cmd_verify_tls(argv[2], argv[3]);
    } else if (strcmp(argv[1], "split_sig") == 0 && argc == 3) {
        cmd_split_sig(argv[2]);
    } else if (strcmp(argv[1], "context_b") == 0 && (argc == 6 || argc == 7)) {
        cmd_context_b(argv[2], argv[3], argv[4], argv[5], argc == 7 ? argv[6] : NULL);
    } else if (strcmp(argv[1], "sig_sizes") == 0 && argc == 3) {
        cmd_sig_sizes(argv[2]);
    } else if (strcmp(argv[1], "bench") == 0 && argc == 5) {
        cmd_bench(argv[2], argv[3], atoi(argv[4]));
    } else {
        die("bad arguments");
    }

    OQS_destroy();
    return 0;
}
#endif
