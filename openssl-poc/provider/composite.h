/* composite.h -- OpenSSL 3.5 provider for id-MLDSA65-ECDSA-P256-SHA512
 * (draft-ietf-lamps-pq-composite-sigs-19), exposed to TLS 1.3 through the
 * TLS-SIGALG capability. Component primitives (ML-DSA-65, ECDSA P-256,
 * SHA-256/512) come from the default provider via a child library context;
 * this provider only implements the composite combiner, key container and
 * encodings.
 */
#ifndef COMPOSITE_H
#define COMPOSITE_H

#include <stddef.h>
#include <stdint.h>
#include <openssl/core.h>
#include <openssl/evp.h>

/* draft-ietf-lamps-pq-composite-sigs-19 §7 / lines 1841-1864 */
#define COMP_OID          "1.3.6.1.5.5.7.6.45"
#define COMP_SN           "MLDSA65-ECDSA-P256-SHA512"
#define COMP_LN           "id-MLDSA65-ECDSA-P256-SHA512"
#define COMP_NAMES        COMP_SN ":" COMP_LN ":" COMP_OID
#define COMP_PREFIX       "CompositeAlgorithmSignatures2025"   /* §2.2 */
#define COMP_LABEL        "COMPSIG-MLDSA65-ECDSA-P256-SHA512"
/* TLS: draft-reddy-tls-composite-mldsa-12 leaves the codepoint as TBD2;
 * 0x0908 is unassigned in the IANA registry (checked 2026-09-30) and is
 * used here as a test value only. */
#define COMP_TLS_NAME     "mldsa65_ecdsa_secp256r1_sha512"
#define COMP_TLS_CODEPOINT 0x0908

#define MLDSA_PK_LEN      1952
#define MLDSA_SIG_LEN     3309
#define MLDSA_SEED_LEN    32
#define EC_POINT_LEN      65    /* uncompressed P-256 point */
#define ECDSA_SIG_MAX     72    /* DER Ecdsa-Sig-Value, P-256 */
#define COMP_PK_LEN       (MLDSA_PK_LEN + EC_POINT_LEN)
#define COMP_SIG_MAX      (MLDSA_SIG_LEN + ECDSA_SIG_MAX)

typedef struct {
    const OSSL_CORE_HANDLE *handle;
    OSSL_LIB_CTX *libctx;      /* child libctx: sees the default provider */
} COMP_PROVCTX;

typedef struct {
    COMP_PROVCTX *provctx;
    EVP_PKEY *mldsa;           /* ML-DSA-65 component */
    EVP_PKEY *ec;              /* ECDSA P-256 component */
    int has_priv;
    unsigned char pub[COMP_PK_LEN];   /* SerializePublicKey: mldsaPK || tradPK */
    int refcnt;
} COMP_KEY;

/* key container (composite_keymgmt.c) */
COMP_KEY *comp_key_new(COMP_PROVCTX *provctx);
void comp_key_free(COMP_KEY *key);
int comp_key_up_ref(COMP_KEY *key);
COMP_KEY *comp_key_from_pub(COMP_PROVCTX *provctx,
                            const unsigned char *pub, size_t publen);
COMP_KEY *comp_key_from_priv(COMP_PROVCTX *provctx,
                             const unsigned char *priv, size_t privlen);
/* SerializePrivateKey: mldsaSeed || ECPrivateKey DER; caller frees */
int comp_key_priv_encode(const COMP_KEY *key, unsigned char **out, size_t *outlen);

int comp_key_import(void *key, int selection, const OSSL_PARAM params[]);
int comp_key_export(void *key, int selection, OSSL_CALLBACK *cb, void *cbarg);

extern const OSSL_DISPATCH comp_keymgmt_functions[];
extern const OSSL_DISPATCH comp_signature_functions[];
extern const OSSL_ALGORITHM comp_encoders[];
extern const OSSL_ALGORITHM comp_decoders[];

#endif
