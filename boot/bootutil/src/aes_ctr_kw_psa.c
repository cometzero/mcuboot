/* SPDX-License-Identifier: Apache-2.0 */
#include "bootutil/crypto/aes_ctr_psa.h"

void bootutil_aes_ctr_init(bootutil_aes_ctr_context *ctx)
{
    memset(ctx, 0, sizeof(*ctx));
}

void bootutil_aes_ctr_drop(bootutil_aes_ctr_context *ctx)
{
    memset(ctx, 0, sizeof(*ctx));
}

int bootutil_aes_ctr_set_key(bootutil_aes_ctr_context *ctx, const uint8_t *key)
{
    memcpy(ctx->key, key, sizeof(ctx->key));
    return 0;
}

int bootutil_aes_ctr_encrypt(bootutil_aes_ctr_context *ctx, uint8_t *counter,
                             const uint8_t *in, uint32_t len, size_t skip, uint8_t *out)
{
    psa_cipher_operation_t op = PSA_CIPHER_OPERATION_INIT;
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t id;
    uint8_t prefix[16] = { 0 };
    size_t used;
    psa_status_t status;

    if (skip >= sizeof(prefix)) {
        return -1;
    }
    /* BL2's thin PSA core has one volatile key slot shared with signature
     * verification. Import the slot key for the duration of each operation. */
    psa_set_key_algorithm(&attr, PSA_ALG_CTR);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_ENCRYPT);
    psa_set_key_type(&attr, PSA_KEY_TYPE_AES);
    status = psa_import_key(&attr, ctx->key, sizeof(ctx->key), &id);
    if (status != PSA_SUCCESS) {
        return -1;
    }
    status = psa_cipher_encrypt_setup(&op, id, PSA_ALG_CTR);
    if (status == PSA_SUCCESS) {
        status = psa_cipher_set_iv(&op, counter, sizeof(prefix));
    }
    if (status == PSA_SUCCESS && skip) {
        status = psa_cipher_update(&op, prefix, skip, prefix, sizeof(prefix), &used);
        if (status == PSA_SUCCESS && used != skip) {
            status = PSA_ERROR_CORRUPTION_DETECTED;
        }
    }
    if (status == PSA_SUCCESS) {
        status = psa_cipher_update(&op, in, len, out, len, &used);
        if (status == PSA_SUCCESS && used != len) {
            status = PSA_ERROR_CORRUPTION_DETECTED;
        }
    }
    if (status == PSA_SUCCESS) {
        status = psa_cipher_finish(&op, prefix, sizeof(prefix), &used);
        if (status == PSA_SUCCESS && used != 0) {
            status = PSA_ERROR_CORRUPTION_DETECTED;
        }
    }
    psa_cipher_abort(&op);
    psa_destroy_key(id);
    return status == PSA_SUCCESS ? 0 : -1;
}

int bootutil_aes_ctr_decrypt(bootutil_aes_ctr_context *ctx, uint8_t *counter,
                             const uint8_t *in, uint32_t len, size_t skip, uint8_t *out)
{
    return bootutil_aes_ctr_encrypt(ctx, counter, in, len, skip, out);
}
