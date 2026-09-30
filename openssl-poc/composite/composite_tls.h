#ifndef COMPOSITE_TLS_H
#define COMPOSITE_TLS_H

#include <openssl/evp.h>
#include <stddef.h>
#include <stdint.h>

int composite_tls_ctx(const uint8_t client_random[32],
                      const uint8_t server_random[32],
                      uint8_t ctx[255], uint8_t *ctx_len);
int composite_tls_sign(EVP_PKEY *trad_sk, const char *mldsa_sk_path,
                       const uint8_t *ctx, uint8_t ctx_len,
                       const uint8_t *message, size_t message_len,
                       uint8_t **signature, size_t *signature_len);
int composite_tls_verify(EVP_PKEY *trad_pk, const char *mldsa_pk_path,
                         const uint8_t *ctx, uint8_t ctx_len,
                         const uint8_t *message, size_t message_len,
                         const uint8_t *signature, size_t signature_len);

#endif
