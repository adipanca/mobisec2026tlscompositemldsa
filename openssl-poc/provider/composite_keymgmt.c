/* composite_keymgmt.c -- EVP_KEYMGMT for id-MLDSA65-ECDSA-P256-SHA512.
 *
 * A composite key holds an ML-DSA-65 key and an ECDSA P-256 key, both
 * owned by the default provider (through the child libctx). Encodings
 * follow draft-ietf-lamps-pq-composite-sigs-19 §4:
 *   public  = mldsaPK (1952 B) || tradPK (uncompressed EC point, 65 B)
 *   private = mldsaSeed (32 B) || ECPrivateKey (RFC 5915, DER)
 * Import/export use OSSL_PKEY_PARAM_PUB_KEY / OSSL_PKEY_PARAM_PRIV_KEY
 * carrying exactly those serializations.
 */
#include <string.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/param_build.h>
#include <openssl/evp.h>
#include <openssl/err.h>
#include "composite.h"

COMP_KEY *comp_key_new(COMP_PROVCTX *provctx)
{
    COMP_KEY *key = OPENSSL_zalloc(sizeof(*key));

    if (key != NULL) {
        key->provctx = provctx;
        key->refcnt = 1;
    }
    return key;
}

void comp_key_free(COMP_KEY *key)
{
    if (key == NULL || --key->refcnt > 0)
        return;
    EVP_PKEY_free(key->mldsa);
    EVP_PKEY_free(key->ec);
    OPENSSL_free(key);
}

int comp_key_up_ref(COMP_KEY *key)
{
    key->refcnt++;
    return 1;
}

/* Fill key->pub from the two component keys. */
static int comp_key_cache_pub(COMP_KEY *key)
{
    size_t len = 0;

    if (EVP_PKEY_get_octet_string_param(key->mldsa, OSSL_PKEY_PARAM_PUB_KEY,
                                        key->pub, MLDSA_PK_LEN, &len) != 1
        || len != MLDSA_PK_LEN)
        return 0;
    if (EVP_PKEY_get_octet_string_param(key->ec, OSSL_PKEY_PARAM_PUB_KEY,
                                        key->pub + MLDSA_PK_LEN, EC_POINT_LEN,
                                        &len) != 1
        || len != EC_POINT_LEN)
        return 0;
    return 1;
}

static EVP_PKEY *pkey_fromdata(OSSL_LIB_CTX *libctx, const char *alg,
                               int selection, OSSL_PARAM *params)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(libctx, alg, NULL);
    EVP_PKEY *pkey = NULL;

    if (ctx == NULL || EVP_PKEY_fromdata_init(ctx) != 1
        || EVP_PKEY_fromdata(ctx, &pkey, selection, params) != 1)
        pkey = NULL;
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

COMP_KEY *comp_key_from_pub(COMP_PROVCTX *provctx,
                            const unsigned char *pub, size_t publen)
{
    COMP_KEY *key;
    OSSL_PARAM p[3];

    if (publen != COMP_PK_LEN || pub[MLDSA_PK_LEN] != 0x04)
        return NULL;
    if ((key = comp_key_new(provctx)) == NULL)
        return NULL;
    p[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
                                             (void *)pub, MLDSA_PK_LEN);
    p[1] = OSSL_PARAM_construct_end();
    key->mldsa = pkey_fromdata(provctx->libctx, "ML-DSA-65",
                               EVP_PKEY_PUBLIC_KEY, p);
    p[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME,
                                            "P-256", 0);
    p[1] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
                                             (void *)(pub + MLDSA_PK_LEN),
                                             EC_POINT_LEN);
    p[2] = OSSL_PARAM_construct_end();
    key->ec = pkey_fromdata(provctx->libctx, "EC", EVP_PKEY_PUBLIC_KEY, p);
    if (key->mldsa == NULL || key->ec == NULL || !comp_key_cache_pub(key)) {
        comp_key_free(key);
        return NULL;
    }
    return key;
}

COMP_KEY *comp_key_from_priv(COMP_PROVCTX *provctx,
                             const unsigned char *priv, size_t privlen)
{
    COMP_KEY *key;
    OSSL_PARAM p[2];
    const unsigned char *der = priv + MLDSA_SEED_LEN;

    if (privlen <= MLDSA_SEED_LEN || (key = comp_key_new(provctx)) == NULL)
        return NULL;
    p[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_DSA_SEED,
                                             (void *)priv, MLDSA_SEED_LEN);
    p[1] = OSSL_PARAM_construct_end();
    key->mldsa = pkey_fromdata(provctx->libctx, "ML-DSA-65",
                               EVP_PKEY_KEYPAIR, p);
    key->ec = d2i_PrivateKey_ex(EVP_PKEY_EC, NULL, &der,
                                (long)(privlen - MLDSA_SEED_LEN),
                                provctx->libctx, NULL);
    key->has_priv = 1;
    if (key->mldsa == NULL || key->ec == NULL
        || !EVP_PKEY_is_a(key->ec, "EC") || !comp_key_cache_pub(key)) {
        comp_key_free(key);
        return NULL;
    }
    return key;
}

int comp_key_priv_encode(const COMP_KEY *key, unsigned char **out, size_t *outlen)
{
    unsigned char seed[MLDSA_SEED_LEN], *der = NULL, *buf;
    size_t seedlen = 0;
    int derlen;

    if (!key->has_priv
        || EVP_PKEY_get_octet_string_param(key->mldsa, OSSL_PKEY_PARAM_ML_DSA_SEED,
                                           seed, sizeof(seed), &seedlen) != 1
        || seedlen != MLDSA_SEED_LEN
        || (derlen = i2d_PrivateKey(key->ec, &der)) <= 0)
        return 0;
    buf = OPENSSL_malloc(MLDSA_SEED_LEN + (size_t)derlen);
    if (buf != NULL) {
        memcpy(buf, seed, MLDSA_SEED_LEN);
        memcpy(buf + MLDSA_SEED_LEN, der, (size_t)derlen);
        *out = buf;
        *outlen = MLDSA_SEED_LEN + (size_t)derlen;
    }
    OPENSSL_cleanse(seed, sizeof(seed));
    OPENSSL_clear_free(der, (size_t)derlen);
    return buf != NULL;
}

/* ---------------- OSSL_FUNC_keymgmt_* ---------------- */

static void *km_new(void *provctx)
{
    return comp_key_new(provctx);
}

static void km_free(void *key)
{
    comp_key_free(key);
}

static int km_has(const void *vkey, int selection)
{
    const COMP_KEY *key = vkey;

    if (key == NULL)
        return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0)
        return 1;
    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0 && !key->has_priv)
        return 0;
    return key->mldsa != NULL && key->ec != NULL;
}

static int km_match(const void *va, const void *vb, int selection)
{
    const COMP_KEY *a = va, *b = vb;

    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0)
        return 1;
    return a->mldsa != NULL && b->mldsa != NULL
           && memcmp(a->pub, b->pub, COMP_PK_LEN) == 0;
}

int comp_key_import(void *vkey, int selection, const OSSL_PARAM params[])
{
    COMP_KEY *key = vkey, *tmp = NULL;
    const OSSL_PARAM *p;
    const void *data;
    size_t len;

    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0
        && (p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_PRIV_KEY)) != NULL) {
        if (!OSSL_PARAM_get_octet_string_ptr(p, &data, &len))
            return 0;
        tmp = comp_key_from_priv(key->provctx, data, len);
    } else if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0
               && (p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_PUB_KEY)) != NULL) {
        if (!OSSL_PARAM_get_octet_string_ptr(p, &data, &len))
            return 0;
        tmp = comp_key_from_pub(key->provctx, data, len);
    }
    if (tmp == NULL)
        return 0;
    EVP_PKEY_free(key->mldsa);
    EVP_PKEY_free(key->ec);
    key->mldsa = tmp->mldsa;
    key->ec = tmp->ec;
    key->has_priv = tmp->has_priv;
    memcpy(key->pub, tmp->pub, COMP_PK_LEN);
    tmp->mldsa = tmp->ec = NULL;
    comp_key_free(tmp);
    return 1;
}

int comp_key_export(void *vkey, int selection, OSSL_CALLBACK *cb, void *cbarg)
{
    COMP_KEY *key = vkey;
    OSSL_PARAM p[3];
    unsigned char *priv = NULL;
    size_t privlen = 0;
    int n = 0, ret;

    if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0)
        p[n++] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
                                                   key->pub, COMP_PK_LEN);
    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0 && key->has_priv) {
        if (!comp_key_priv_encode(key, &priv, &privlen))
            return 0;
        p[n++] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PRIV_KEY,
                                                   priv, privlen);
    }
    p[n] = OSSL_PARAM_construct_end();
    ret = cb(p, cbarg);
    OPENSSL_clear_free(priv, privlen);
    return ret;
}

static const OSSL_PARAM km_key_types[] = {
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, NULL, 0),
    OSSL_PARAM_END
};

static const OSSL_PARAM *km_key_types_fn(int selection)
{
    (void)selection;
    return km_key_types;
}

static int km_get_params(void *vkey, OSSL_PARAM params[])
{
    COMP_KEY *key = vkey;
    OSSL_PARAM *p;

    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_BITS)) != NULL
        && !OSSL_PARAM_set_int(p, COMP_PK_LEN * 8))
        return 0;
    /* ML-DSA-65 is NIST category 3 (192-bit); the composite is no weaker. */
    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_SECURITY_BITS)) != NULL
        && !OSSL_PARAM_set_int(p, 192))
        return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_MAX_SIZE)) != NULL
        && !OSSL_PARAM_set_int(p, COMP_SIG_MAX))
        return 0;
    /* PH is internal (SHA-512), so no external digest: like ML-DSA. */
    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_MANDATORY_DIGEST)) != NULL
        && !OSSL_PARAM_set_utf8_string(p, ""))
        return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_PUB_KEY)) != NULL
        && !OSSL_PARAM_set_octet_string(p, key->pub, COMP_PK_LEN))
        return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY)) != NULL
        && !OSSL_PARAM_set_octet_string(p, key->pub, COMP_PK_LEN))
        return 0;
    return 1;
}

static const OSSL_PARAM *km_gettable_params(void *provctx)
{
    static const OSSL_PARAM gettable[] = {
        OSSL_PARAM_int(OSSL_PKEY_PARAM_BITS, NULL),
        OSSL_PARAM_int(OSSL_PKEY_PARAM_SECURITY_BITS, NULL),
        OSSL_PARAM_int(OSSL_PKEY_PARAM_MAX_SIZE, NULL),
        OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_MANDATORY_DIGEST, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, NULL, 0),
        OSSL_PARAM_END
    };
    (void)provctx;
    return gettable;
}

static void *km_gen_init(void *provctx, int selection, const OSSL_PARAM params[])
{
    (void)params;
    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0)
        return NULL;
    return provctx;  /* nothing to configure: the parameter set is fixed */
}

static void *km_gen(void *genctx, OSSL_CALLBACK *cb, void *cbarg)
{
    COMP_PROVCTX *provctx = genctx;
    COMP_KEY *key = comp_key_new(provctx);

    (void)cb;
    (void)cbarg;
    if (key == NULL)
        return NULL;
    key->mldsa = EVP_PKEY_Q_keygen(provctx->libctx, NULL, "ML-DSA-65");
    key->ec = EVP_PKEY_Q_keygen(provctx->libctx, NULL, "EC", "P-256");
    key->has_priv = 1;
    if (key->mldsa == NULL || key->ec == NULL || !comp_key_cache_pub(key)) {
        comp_key_free(key);
        return NULL;
    }
    return key;
}

static void km_gen_cleanup(void *genctx)
{
    (void)genctx;
}

static int km_gen_set_params(void *genctx, const OSSL_PARAM params[])
{
    (void)genctx;
    (void)params;
    return 1;
}

static const OSSL_PARAM *km_gen_settable_params(void *genctx, void *provctx)
{
    static const OSSL_PARAM settable[] = { OSSL_PARAM_END };
    (void)genctx;
    (void)provctx;
    return settable;
}

/* Decoders hand keys over by reference (address of a COMP_KEY). */
static void *km_load(const void *reference, size_t reference_sz)
{
    COMP_KEY *key;

    if (reference_sz != sizeof(key))
        return NULL;
    key = *(COMP_KEY **)reference;
    *(COMP_KEY **)reference = NULL;
    return key;
}

static void *km_dup(const void *vkey, int selection)
{
    COMP_KEY *src = (COMP_KEY *)vkey, *key = comp_key_new(src->provctx);

    (void)selection;
    if (key == NULL)
        return NULL;
    if ((src->mldsa != NULL && (key->mldsa = EVP_PKEY_dup(src->mldsa)) == NULL)
        || (src->ec != NULL && (key->ec = EVP_PKEY_dup(src->ec)) == NULL)) {
        comp_key_free(key);
        return NULL;
    }
    key->has_priv = src->has_priv;
    memcpy(key->pub, src->pub, COMP_PK_LEN);
    return key;
}

static const char *km_query_operation_name(int operation_id)
{
    return operation_id == OSSL_OP_SIGNATURE ? COMP_SN : NULL;
}

const OSSL_DISPATCH comp_keymgmt_functions[] = {
    { OSSL_FUNC_KEYMGMT_NEW, (void (*)(void))km_new },
    { OSSL_FUNC_KEYMGMT_FREE, (void (*)(void))km_free },
    { OSSL_FUNC_KEYMGMT_HAS, (void (*)(void))km_has },
    { OSSL_FUNC_KEYMGMT_MATCH, (void (*)(void))km_match },
    { OSSL_FUNC_KEYMGMT_IMPORT, (void (*)(void))comp_key_import },
    { OSSL_FUNC_KEYMGMT_IMPORT_TYPES, (void (*)(void))km_key_types_fn },
    { OSSL_FUNC_KEYMGMT_EXPORT, (void (*)(void))comp_key_export },
    { OSSL_FUNC_KEYMGMT_EXPORT_TYPES, (void (*)(void))km_key_types_fn },
    { OSSL_FUNC_KEYMGMT_GET_PARAMS, (void (*)(void))km_get_params },
    { OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS, (void (*)(void))km_gettable_params },
    { OSSL_FUNC_KEYMGMT_GEN_INIT, (void (*)(void))km_gen_init },
    { OSSL_FUNC_KEYMGMT_GEN_SET_PARAMS, (void (*)(void))km_gen_set_params },
    { OSSL_FUNC_KEYMGMT_GEN_SETTABLE_PARAMS, (void (*)(void))km_gen_settable_params },
    { OSSL_FUNC_KEYMGMT_GEN, (void (*)(void))km_gen },
    { OSSL_FUNC_KEYMGMT_GEN_CLEANUP, (void (*)(void))km_gen_cleanup },
    { OSSL_FUNC_KEYMGMT_LOAD, (void (*)(void))km_load },
    { OSSL_FUNC_KEYMGMT_DUP, (void (*)(void))km_dup },
    { OSSL_FUNC_KEYMGMT_QUERY_OPERATION_NAME, (void (*)(void))km_query_operation_name },
    OSSL_DISPATCH_END
};
