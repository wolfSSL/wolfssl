/* lkcapi_ecdh_glue.c -- glue logic to register ecdh wolfCrypt
 * implementations with the Linux Kernel Cryptosystem
 *
 * Copyright (C) 2006-2026 wolfSSL Inc.
 *
 * This file is part of wolfSSL.
 *
 * wolfSSL is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * wolfSSL is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1335, USA
 */

/* included by linuxkm/lkcapi_glue.c */
#ifndef WC_SKIP_INCLUDED_C_FILES

#ifndef LINUXKM_LKCAPI_REGISTER
    #error lkcapi_ecdh_glue.c included in non-LINUXKM_LKCAPI_REGISTER project.
#endif

#ifdef HAVE_ECC
    #if (defined(LINUXKM_LKCAPI_REGISTER_ALL) || \
         (defined(LINUXKM_LKCAPI_REGISTER_ALL_KCONFIG) && defined(CONFIG_CRYPTO_ECDH))) && \
        !defined(LINUXKM_LKCAPI_DONT_REGISTER_ECDH) &&     \
        !defined(LINUXKM_LKCAPI_REGISTER_ECDH)
        #define LINUXKM_LKCAPI_REGISTER_ECDH
    #endif
#else
    #undef LINUXKM_LKCAPI_REGISTER_ECDH
#endif /* HAVE_ECC */

#ifdef LINUXKM_LKCAPI_REGISTER_ECDH
    #if LINUX_VERSION_CODE < KERNEL_VERSION(5, 13, 0)
        /* currently incompatible with kernel 5.12 or earlier. */
        #undef LINUXKM_LKCAPI_REGISTER_ECDH

        #if defined(LINUXKM_LKCAPI_REGISTER_ALL_KCONFIG) && defined(CONFIG_CRYPTO_ECDH) && \
            !defined(LINUXKM_LKCAPI_DONT_REGISTER_ECDH)
            #error Config conflict: missing implementation forces off LINUXKM_LKCAPI_REGISTER_ECDH.
        #endif
    #endif
#endif

#if defined(LINUXKM_LKCAPI_REGISTER_ALL_KCONFIG) && \
    defined(CONFIG_CRYPTO_ECDH) && \
    !defined(LINUXKM_LKCAPI_DONT_REGISTER_ECDH) && \
    !defined(LINUXKM_LKCAPI_REGISTER_ECDH)
    #error Config conflict: target kernel has CONFIG_CRYPTO_ECDH, but module is missing LINUXKM_LKCAPI_REGISTER_ECDH.
#endif

#if defined(LINUXKM_LKCAPI_REGISTER_ECDH)

#ifdef NO_ECC_CHECK_PUBKEY_ORDER
    #error LINUXKM_LKCAPI_REGISTER_ECDH is incompatible with NO_ECC_CHECK_PUBKEY_ORDER.
#endif

#include <wolfssl/wolfcrypt/asn.h>
#include <wolfssl/wolfcrypt/ecc.h>
#include <crypto/ecdh.h>

#if defined(WOLFSSL_SP_X86_64_ASM) && !defined(NO_AVX2_SUPPORT)
    #define WOLFKM_ECDH_DRIVER_ISA_EXT "-avx2"
#else
    #define WOLFKM_ECDH_DRIVER_ISA_EXT ""
#endif
#define WOLFKM_ECDH_DRIVER_SUFFIX WOLFKM_ECDH_DRIVER_ISA_EXT \
                           WOLFKM_DRIVER_SUFFIX_BASE

#define WOLFKM_ECDH_DRIVER       ("ecdh" WOLFKM_ECDH_DRIVER_SUFFIX)

#define WOLFKM_ECDH_P192_NAME    ("ecdh-nist-p192")
#define WOLFKM_ECDH_P192_DRIVER  ("ecdh-nist-p192" WOLFKM_ECDH_DRIVER_SUFFIX)

#define WOLFKM_ECDH_P256_NAME    ("ecdh-nist-p256")
#define WOLFKM_ECDH_P256_DRIVER  ("ecdh-nist-p256" WOLFKM_ECDH_DRIVER_SUFFIX)

#define WOLFKM_ECDH_P384_NAME    ("ecdh-nist-p384")
#define WOLFKM_ECDH_P384_DRIVER  ("ecdh-nist-p384" WOLFKM_ECDH_DRIVER_SUFFIX)

#define WOLFKM_ECDH_P521_NAME    ("ecdh-nist-p521")
#define WOLFKM_ECDH_P521_DRIVER  ("ecdh-nist-p521" WOLFKM_ECDH_DRIVER_SUFFIX)

static int linuxkm_test_ecdh_nist_driver(const char * driver,
                                         const byte * b_pub,
                                         const byte * expected_a_pub,
                                         word32 pub_len,
                                         const byte * secret,
                                         word32 secret_len,
                                         const byte * shared_secret,
                                         word32 shared_s_len);

#if defined(LINUXKM_ECDH_ECC192)
static int ecdh_nist_p192_loaded = 0;
#endif /* LINUXKM_ECDH_ECC192 */
static int ecdh_nist_p256_loaded = 0;
static int ecdh_nist_p384_loaded = 0;
#if defined(LINUXKM_ECC521)
static int ecdh_nist_p521_loaded = 0;
#endif /* LINUXKM_ECC521 */

#if defined(LINUXKM_ECC521)
    #define KM_ECDH_MAX_CURVE_LEN 66
#else
    #define KM_ECDH_MAX_CURVE_LEN 48
#endif

/* The kernel crypto API permits concurrent operations on a single tfm,
 * with no serialization by the core, so the tfm context must be
 * effectively read-only after set_secret (cf. the ML-DSA glue, the
 * model for this pattern).  The former tfm-resident ecc_key and WC_RNG
 * were each a race under that contract -- the key doubly so, since
 * km_ecdh_gen_pub() promoted a private-only resident key in place with
 * wc_ecc_make_pub().  The ctx now holds only the raw key octets: the
 * private scalar, and the public point derived once at set_secret time
 * (generated or imported), so km_ecdh_gen_pub() is a straight copy and
 * each private-key operation deserializes a heap-transient ecc_key
 * wired to its own transient WC_RNG (struct km_ecdh_op_state below). */
struct km_ecdh_ctx {
    int          curve_id;
    word32       curve_len;
    byte         key_set; /* nonzero: priv and pub below are populated. */
    byte         priv[KM_ECDH_MAX_CURVE_LEN];
    byte         pub[2 * KM_ECDH_MAX_CURVE_LEN];
};

/* Per-operation state: a transient ecc_key deserialized from the ctx's
 * stored octets (or generated into, at set_secret time), plus its own
 * WC_RNG. */
struct km_ecdh_op_state {
    ecc_key key;
    WC_RNG  rng;
    byte    rng_inited;
};

/* shared ecdh callbacks */
static int          km_ecdh_set_secret(struct crypto_kpp *tfm, const void *buf,
                                       unsigned int len);
static int          km_ecdh_gen_pub(struct kpp_request *req);
static int          km_ecdh_compute_shared_secret(struct kpp_request *req);
static unsigned int km_ecdh_max_size(struct crypto_kpp *tfm);
static void         km_ecdh_exit(struct crypto_kpp *tfm);

/* ecdh_nist_pN callbacks */
#if defined(LINUXKM_ECDH_ECC192)
static int          km_ecdh_nist_p192_init(struct crypto_kpp *tfm);
#endif /* LINUXKM_ECDH_ECC192 */
static int          km_ecdh_nist_p256_init(struct crypto_kpp *tfm);
static int          km_ecdh_nist_p384_init(struct crypto_kpp *tfm);
#if defined(LINUXKM_ECC521)
static int          km_ecdh_nist_p521_init(struct crypto_kpp *tfm);
#endif /* LINUXKM_ECC521 */

#if defined(LINUXKM_ECDH_ECC192)
static struct kpp_alg ecdh_nist_p192 = {
    .base.cra_name         = WOLFKM_ECDH_P192_NAME,
    .base.cra_driver_name  = WOLFKM_ECDH_P192_DRIVER,
    .base.cra_priority     = WOLFSSL_LINUXKM_LKCAPI_PRIORITY,
    .base.cra_module       = THIS_MODULE,
    .base.cra_ctxsize      = sizeof(struct km_ecdh_ctx),
    .set_secret            = km_ecdh_set_secret,
    .generate_public_key   = km_ecdh_gen_pub,
    .compute_shared_secret = km_ecdh_compute_shared_secret,
    .max_size              = km_ecdh_max_size,
    .init                  = km_ecdh_nist_p192_init,
    .exit                  = km_ecdh_exit,
};
#endif /* LINUXKM_ECDH_ECC192 */

static struct kpp_alg ecdh_nist_p256 = {
    .base.cra_name         = WOLFKM_ECDH_P256_NAME,
    .base.cra_driver_name  = WOLFKM_ECDH_P256_DRIVER,
    .base.cra_priority     = WOLFSSL_LINUXKM_LKCAPI_PRIORITY,
    .base.cra_module       = THIS_MODULE,
    .base.cra_ctxsize      = sizeof(struct km_ecdh_ctx),
    .set_secret            = km_ecdh_set_secret,
    .generate_public_key   = km_ecdh_gen_pub,
    .compute_shared_secret = km_ecdh_compute_shared_secret,
    .max_size              = km_ecdh_max_size,
    .init                  = km_ecdh_nist_p256_init,
    .exit                  = km_ecdh_exit,
};

static struct kpp_alg ecdh_nist_p384 = {
    .base.cra_name         = WOLFKM_ECDH_P384_NAME,
    .base.cra_driver_name  = WOLFKM_ECDH_P384_DRIVER,
    .base.cra_priority     = WOLFSSL_LINUXKM_LKCAPI_PRIORITY,
    .base.cra_module       = THIS_MODULE,
    .base.cra_ctxsize      = sizeof(struct km_ecdh_ctx),
    .set_secret            = km_ecdh_set_secret,
    .generate_public_key   = km_ecdh_gen_pub,
    .compute_shared_secret = km_ecdh_compute_shared_secret,
    .max_size              = km_ecdh_max_size,
    .init                  = km_ecdh_nist_p384_init,
    .exit                  = km_ecdh_exit,
};

#if defined(LINUXKM_ECC521)
/* Note, the upstream kernel implementation (crypto/ecdh.c) has no
 * P-521 arm, so the "ecdh-nist-p521" cra_name is unknown to
 * crypto/testmgr.c: alg_test() takes its "notest" path and returns
 * success at registration time, with or without fips_enabled.  KATs
 * are instead supplied by linuxkm_test_ecdh_nist_p521() below. */
static struct kpp_alg ecdh_nist_p521 = {
    .base.cra_name         = WOLFKM_ECDH_P521_NAME,
    .base.cra_driver_name  = WOLFKM_ECDH_P521_DRIVER,
    .base.cra_priority     = WOLFSSL_LINUXKM_LKCAPI_PRIORITY,
    .base.cra_module       = THIS_MODULE,
    .base.cra_ctxsize      = sizeof(struct km_ecdh_ctx),
    .set_secret            = km_ecdh_set_secret,
    .generate_public_key   = km_ecdh_gen_pub,
    .compute_shared_secret = km_ecdh_compute_shared_secret,
    .max_size              = km_ecdh_max_size,
    .init                  = km_ecdh_nist_p521_init,
    .exit                  = km_ecdh_exit,
};
#endif /* LINUXKM_ECC521 */

/* The ecdh secret is passed in this format:
 *    __________________________________________________________
 *   | secret hdr          | key_size |  key                    |
 *   | (struct kpp_secret) | (int)    | (curve_len, if present) |
 *    ----------------------------------------------------------
 *
 *   - the key_size field is mandatory, but may be 0 value.
 *   - the key is optional.
 *
 * If key_size is 0, then key pair should be generated.
 * */
#define ECDH_KPP_SECRET_MIN_SIZE (sizeof(struct kpp_secret) + sizeof(short))

static int km_ecdh_decode_secret(const u8 * buf, unsigned int len,
                                 struct ecdh * params)
{
    struct kpp_secret secret;
    const u8 *        ptr = NULL;
    size_t            expected_len = 0;

    if (unlikely(!buf || len < ECDH_KPP_SECRET_MIN_SIZE || !params)) {
        return -EINVAL;
    }

    /* the type of secret should be the first byte. */
    ptr = buf;
    XMEMCPY(&secret, ptr, sizeof(secret));
    ptr += sizeof(secret);
    if (secret.type != CRYPTO_KPP_SECRET_TYPE_ECDH) {
        return -EINVAL;
    }

    /* the key_size field will be present */
    XMEMCPY(&params->key_size, ptr, sizeof(params->key_size));
    ptr += sizeof(params->key_size);

    /* Calculate expected len. Verify we got expected data. */
    expected_len = ECDH_KPP_SECRET_MIN_SIZE + params->key_size;

    if (secret.len != expected_len) {
        #ifdef WOLFKM_DEBUG_ECDH
        pr_err("%s: km_ecdh_decode_secret: got %d, expected %zu\n",
               WOLFKM_ECDH_DRIVER, secret.len, expected_len);
        #endif /* WOLFKM_DEBUG_ECDH */
        return -EINVAL;
    }

    if (len != expected_len) {
        #ifdef WOLFKM_DEBUG_ECDH
        pr_err("%s: km_ecdh_decode_secret: caller passed %u, expected %zu\n",
               WOLFKM_ECDH_DRIVER, len, expected_len);
        #endif /* WOLFKM_DEBUG_ECDH */
        return -EINVAL;
    }

    /* Only set the key if it was provided.  */
    if (params->key_size) {
        params->key = (void *)ptr;
    }

    return 0;
}

static void km_ecdh_op_free(struct km_ecdh_op_state *op)
{
    if (op == NULL)
        return;
    wc_ecc_free(&op->key);
    if (op->rng_inited)
        wc_FreeRng(&op->rng);
    ForceZero(op, sizeof(*op));
    free(op);
}

/* Allocate per-operation state with a freshly initialized ecc_key.
 * need_rng selects whether a transient WC_RNG is initialized (and,
 * under ECC_TIMING_RESISTANT, wired to the key).  Returns 0, -EINVAL,
 * or -ENOMEM; *op_out is non-NULL only on success, and must be passed
 * to km_ecdh_op_free() when done. */
static int km_ecdh_op_new(int need_rng, struct km_ecdh_op_state **op_out)
{
    struct km_ecdh_op_state *op = NULL;
    int                      err;

    *op_out = NULL;

    op = (struct km_ecdh_op_state *)malloc(sizeof(*op));
    if (unlikely(op == NULL))
        return -ENOMEM;
    XMEMSET(op, 0, sizeof(*op));

    err = wc_ecc_init(&op->key);
    if (unlikely(err < 0)) {
        free(op);
        return -ENOMEM;
    }

    if (need_rng) {
        err = LKCAPI_INITRNG(&op->rng);
        if (err == 0) {
            op->rng_inited = 1;
            #ifdef ECC_TIMING_RESISTANT
            err = wc_ecc_set_rng(&op->key, &op->rng);
            #endif /* ECC_TIMING_RESISTANT */
        }
        if (unlikely(err)) {
            km_ecdh_op_free(op);
            if (err == WC_NO_ERR_TRACE(MEMORY_E))
                return -ENOMEM;
            else
                return -EINVAL;
        }
    }

    *op_out = op;
    return 0;
}

/* Materialize per-operation state from the ctx's stored private scalar
 * (see struct km_ecdh_op_state). */
static int km_ecdh_op_init(const struct km_ecdh_ctx *ctx, int need_rng,
                           struct km_ecdh_op_state **op_out)
{
    struct km_ecdh_op_state *op = NULL;
    int                      err;

    *op_out = NULL;

    if (! ctx->key_set)
        return -EINVAL;

    err = km_ecdh_op_new(need_rng, &op);
    if (err)
        return err;

    err = wc_ecc_import_private_key_ex(ctx->priv, ctx->curve_len, NULL, 0,
                                       &op->key, ctx->curve_id);
    if ((err == 0) && unlikely(op->key.type != ECC_PRIVATEKEY_ONLY))
        err = WC_NO_ERR_TRACE(WC_FAILURE);

    if (unlikely(err)) {
        #ifdef WOLFKM_DEBUG_ECDH
        pr_err("%s: per-op key materialization failed: %d\n",
               WOLFKM_ECDH_DRIVER, err);
        #endif /* WOLFKM_DEBUG_ECDH */
        km_ecdh_op_free(op);
        return -EINVAL;
    }

    *op_out = op;
    return 0;
}

/*
 * Set the secret. Kernel crypto expects secret is passed with
 * struct kpp_secret as header, followed by secret data as payload.
 * See these for more info:
 *  - crypto/ecdh_helper.c
 *  - include/crypto/kpp.h
 *
 * An empty payload means this function will gen the ecc key pair.
 */
static int km_ecdh_set_secret(struct crypto_kpp *tfm, const void *buf,
                              unsigned int len)
{
    int                       err = 0;
    struct km_ecdh_ctx *      ctx = NULL;
    struct km_ecdh_op_state * op = NULL;
    struct ecdh               params;

    ctx = kpp_tfm_ctx(tfm);
    XMEMSET(&params, 0, sizeof(params));

    switch (ctx->curve_len) {
    #if defined(LINUXKM_ECDH_ECC192)
    case 24: /* p192 */
    #endif
    case 32: /* p256 */
    case 48: /* p384 */
    #if defined(LINUXKM_ECC521)
    case 66: /* p521 */
    #endif
        break;
    default:
        /* key has not been inited or not supported. */
        return -EINVAL;
    }

    /* destroy-first, per kernel setkey semantics, and ahead of all
     * validation including the secret decode, matching the other glues'
     * setters: any rejected set_secret leaves the transform keyless. */
    ctx->key_set = 0;
    ForceZero(ctx->priv, sizeof(ctx->priv));
    ForceZero(ctx->pub, sizeof(ctx->pub));

    if (km_ecdh_decode_secret(buf, len, &params) < 0) {
        #ifdef WOLFKM_DEBUG_ECDH
        pr_err("%s: ecdh_set_secret: decode secret failed: %d\n",
               WOLFKM_ECDH_DRIVER, params.key_size);
        #endif /* WOLFKM_DEBUG_ECDH */
        return -EINVAL;
    }

    if (!params.key || !params.key_size) {
        /* Empty secret payload. Generate our own ecc key pair, on a
         * transient key (see struct km_ecdh_op_state), and store its
         * raw octets. */
        word32 priv_len = ctx->curve_len;

        err = km_ecdh_op_new(1 /* need_rng */, &op);
        if (err)
            return err;

        err = wc_ecc_make_key_ex(&op->rng, ctx->curve_len, &op->key,
                                 ctx->curve_id);

        if (unlikely(err)) {
            #ifdef WOLFKM_DEBUG_ECDH
            pr_err("%s: wc_ecc_make_key_ex failed: %d\n",
                   WOLFKM_ECDH_DRIVER, err);
            #endif
            km_ecdh_op_free(op);
            return -EINVAL;
        }

        /* We should get back ecc private key type. */
        if (unlikely(op->key.type != ECC_PRIVATEKEY)) {
            #ifdef WOLFKM_DEBUG_ECDH
            pr_err("%s: wc_ecc_make_key_ex bad key type: %d\n",
                   WOLFKM_ECDH_DRIVER, op->key.type);
            #endif
            km_ecdh_op_free(op);
            return -EINVAL;
        }

        PRIVATE_KEY_UNLOCK();
        err = wc_ecc_export_private_only(&op->key, ctx->priv, &priv_len);
        PRIVATE_KEY_LOCK();
        if (unlikely(err || (priv_len != ctx->curve_len))) {
            #ifdef WOLFKM_DEBUG_ECDH
            pr_err("%s: wc_ecc_export_private_only returned: %d, %d\n",
                   WOLFKM_ECDH_DRIVER, err, priv_len);
            #endif
            /* scrub any partial export. */
            ForceZero(ctx->priv, sizeof(ctx->priv));
            km_ecdh_op_free(op);
            return -EINVAL;
        }
    }
    else {
        if (params.key_size != ctx->curve_len) {
            #ifdef WOLFKM_DEBUG_ECDH
            pr_err("%s: ecdh_set_secret: invalid secret len: got %d, "
                   " expected %d\n",
                   WOLFKM_ECDH_DRIVER, params.key_size, ctx->curve_len);
            #endif /* WOLFKM_DEBUG_ECDH */
            return -EINVAL;
        }

        /* Validate the private scalar by a transient import (see
         * struct km_ecdh_op_state), derive the public point from it
         * while we are at it, and store the scalar verbatim.  need_rng
         * for the timing-resistant point multiplication in
         * wc_ecc_make_pub(). */
        err = km_ecdh_op_new(1 /* need_rng */, &op);
        if (err)
            return err;

        err = wc_ecc_import_private_key_ex((byte *)params.key, ctx->curve_len,
                                           NULL, 0, &op->key, ctx->curve_id);

        if (unlikely(err)) {
            #ifdef WOLFKM_DEBUG_ECDH
            pr_err("%s: wc_ecc_import_private_key_ex failed: %d\n",
                   WOLFKM_ECDH_DRIVER, err);
            #endif
            km_ecdh_op_free(op);
            return -EINVAL;
        }

        /* We should get back ecc priv only key type. */
        if (unlikely(op->key.type != ECC_PRIVATEKEY_ONLY)) {
            #ifdef WOLFKM_DEBUG_ECDH
            pr_err("%s: wc_ecc_import_private_key_ex bad key type: %d\n",
                   WOLFKM_ECDH_DRIVER, op->key.type);
            #endif
            km_ecdh_op_free(op);
            return -EINVAL;
        }

        err = wc_ecc_make_pub(&op->key, NULL);
        if (unlikely(err)) {
            #ifdef WOLFKM_DEBUG_ECDH
            pr_err("%s: wc_ecc_make_pub failed: %d\n",
                   WOLFKM_ECDH_DRIVER, err);
            #endif
            km_ecdh_op_free(op);
            return -EINVAL;
        }

        XMEMCPY(ctx->priv, params.key, ctx->curve_len);
    }

    /* Both paths now hold a full keypair in op->key: capture the public
     * point so km_ecdh_gen_pub() needs no ECC operations. */
    {
        word32 pub_x_len = ctx->curve_len;
        word32 pub_y_len = ctx->curve_len;

        err = wc_ecc_export_public_raw(&op->key,
                        /* x coord */  ctx->pub, &pub_x_len,
                        /* y coord */  ctx->pub + ctx->curve_len, &pub_y_len);
        if (unlikely(err || (pub_x_len != ctx->curve_len) ||
                     (pub_y_len != ctx->curve_len)))
        {
            #ifdef WOLFKM_DEBUG_ECDH
            pr_err("%s: wc_ecc_export_public_raw returned: %d, %d, %d\n",
                   WOLFKM_ECDH_DRIVER, err, pub_x_len, pub_y_len);
            #endif
            ForceZero(ctx->priv, sizeof(ctx->priv));
            km_ecdh_op_free(op);
            return -EINVAL;
        }
    }

    km_ecdh_op_free(op);
    ctx->key_set = 1;
    err = 0;

    #ifdef WOLFKM_DEBUG_ECDH
    pr_info("info: exiting km_ecdh_set_secret\n");
    #endif /* WOLFKM_DEBUG_ECDH */
    return err;
}

static unsigned int km_ecdh_max_size(struct crypto_kpp *tfm)
{
    struct km_ecdh_ctx * ctx = NULL;

    ctx = kpp_tfm_ctx(tfm);

    #ifdef WOLFKM_DEBUG_ECDH
    pr_info("info: exiting km_ecdh_max_size\n");
    #endif /* WOLFKM_DEBUG_ECDH */
    return (unsigned int) (ctx->curve_len << 1);
}

static void km_ecdh_exit(struct crypto_kpp *tfm)
{
    struct km_ecdh_ctx * ctx = NULL;

    ctx = kpp_tfm_ctx(tfm);

    /* the ctx holds the raw private scalar. */
    ForceZero(ctx, sizeof(*ctx));

    #ifdef WOLFKM_DEBUG_ECDH
    pr_info("info: exiting km_ecdh_exit\n");
    #endif /* WOLFKM_DEBUG_ECDH */
    return;
}

static int km_ecdh_init(struct crypto_kpp *tfm, int curve_id)
{
    struct km_ecdh_ctx * ctx = NULL;
    int                   ret = 0;

    ctx = kpp_tfm_ctx(tfm);
    XMEMSET(ctx, 0, sizeof(struct km_ecdh_ctx));
    ctx->curve_id = curve_id;
    ctx->curve_len = 0;

    ret = wc_ecc_get_curve_size_from_id(curve_id);
    if ((ret <= 0) || (ret > KM_ECDH_MAX_CURVE_LEN)) {
        #ifdef WOLFKM_DEBUG_ECDH
        pr_err("%s: unsupported curve_id: %d\n",
               WOLFKM_ECDH_DRIVER, curve_id);
        #endif /* WOLFKM_DEBUG_ECDH */
        return -EINVAL;
    }
    else {
        ctx->curve_len = (word32) ret;
    }

    #ifdef WOLFKM_DEBUG_ECDH
    pr_info("info: exiting km_ecdh_init: curve_id %d,  curve_len %d\n",
            ctx->curve_id, ctx->curve_len);
    #endif /* WOLFKM_DEBUG_ECDH */

    return 0;
}

#if defined(LINUXKM_ECDH_ECC192)
static int km_ecdh_nist_p192_init(struct crypto_kpp *tfm)
{
    return km_ecdh_init(tfm, ECC_SECP192R1);
}
#endif /* LINUXKM_ECDH_ECC192 */

static int km_ecdh_nist_p256_init(struct crypto_kpp *tfm)
{
    return km_ecdh_init(tfm, ECC_SECP256R1);
}

static int km_ecdh_nist_p384_init(struct crypto_kpp *tfm)
{
    return km_ecdh_init(tfm, ECC_SECP384R1);
}

#if defined(LINUXKM_ECC521)
static int km_ecdh_nist_p521_init(struct crypto_kpp *tfm)
{
    return km_ecdh_init(tfm, ECC_SECP521R1);
}
#endif /* LINUXKM_ECC521 */

/*
 * Generate the ecc public key:
 *   - req->src should be null
 *   - req->dst is where we place the public key.
 * The kernel api expects raw uncompressed pub key, without leading byte.
 */
static int km_ecdh_gen_pub(struct kpp_request *req)
{
    struct crypto_kpp *  tfm = NULL;
    struct km_ecdh_ctx * ctx = NULL;
    int                  err = -1;
    word32               raw_pub_len = 0;

    if (req->src != NULL || req->dst == NULL) {
        return -EINVAL;
    }

    tfm = crypto_kpp_reqtfm(req);
    ctx = kpp_tfm_ctx(tfm);

    switch (ctx->curve_len) {
    #if defined(LINUXKM_ECDH_ECC192)
    case 24: /* p192 */
    #endif
    case 32: /* p256 */
    case 48: /* p384 */
    #if defined(LINUXKM_ECC521)
    case 66: /* p521 */
    #endif
        break;
    default:
        /* key has not been inited or not supported. */
        return -EINVAL;
    }

    raw_pub_len = (ctx->curve_len << 1);

    if (! ctx->key_set) {
        /* no secret has been set. */
        err = -EINVAL;
        goto ecdh_gen_pub_end;
    }

    if (raw_pub_len > req->dst_len) {
        #ifdef WOLFKM_DEBUG_ECDH
        pr_err("error: dst_len too small: %d\n", req->dst_len);
        #endif /* WOLFKM_DEBUG_ECDH */
        err = -EOVERFLOW;
        req->dst_len = raw_pub_len;
        goto ecdh_gen_pub_end;
    }

    /* the public point was derived and stored at set_secret time --
     * copy it out directly. */
    scatterwalk_map_and_copy(ctx->pub, req->dst, 0, raw_pub_len, 1);

    err = 0;
ecdh_gen_pub_end:

    #ifdef WOLFKM_DEBUG_ECDH
    pr_info("info: exiting km_ecdh_gen_pub: %d\n", err);
    #endif /* WOLFKM_DEBUG_ECDH */
    return err;
}

/*
 * Generate ecc shared secret.
 *   - req->src has raw pub key from other party.
 *   - req->dst is shared secret output buffer.
 */
static int km_ecdh_compute_shared_secret(struct kpp_request *req)
{
    struct crypto_kpp *       tfm = NULL;
    struct km_ecdh_ctx *      ctx = NULL;
    struct km_ecdh_op_state * op = NULL;
    int                       err = -1;
    byte *                    pub = NULL;
    word32                    raw_pub_len = 0;
    ecc_key *                 ecc_pub = NULL;
    byte *                    shared_secret = NULL;
    word32                    shared_secret_len = 0;

    if (req->src == NULL || req->dst == NULL) {
        return -EINVAL;
    }

    tfm = crypto_kpp_reqtfm(req);
    ctx = kpp_tfm_ctx(tfm);

    switch (ctx->curve_len) {
    #if defined(LINUXKM_ECDH_ECC192)
    case 24: /* p192 */
    #endif
    case 32: /* p256 */
    case 48: /* p384 */
    #if defined(LINUXKM_ECC521)
    case 66: /* p521 */
    #endif
        break;
    default:
        /* key has not been inited or not supported. */
        return -EINVAL;
    }

    raw_pub_len = (ctx->curve_len << 1);

    if (! ctx->key_set) {
        /* no secret has been set. */
        err = -EINVAL;
        goto ecdh_shared_secret_end;
    }

    if (req->src_len != raw_pub_len) {
        #ifdef WOLFKM_DEBUG_ECDH
        pr_err("error: got src_len %d, expected %d\n", req->src_len, raw_pub_len);
        #endif /* WOLFKM_DEBUG_ECDH */
        err = -EINVAL;
        goto ecdh_shared_secret_end;
    }

    pub = malloc(raw_pub_len);
    if (!pub) {
        err = -ENOMEM;
        goto ecdh_shared_secret_end;
    }

    ecc_pub = (ecc_key *)malloc(sizeof(ecc_key));
    if (!ecc_pub) {
        err = -ENOMEM;
        goto ecdh_shared_secret_end;
    }

    err = wc_ecc_init(ecc_pub);
    if (err < 0) {
        err = -ENOMEM;
        goto ecdh_shared_secret_end;
    }

    /* copy req->src to pub */
    scatterwalk_map_and_copy(pub, req->src, 0, req->src_len, 0);

    err = wc_ecc_import_unsigned(ecc_pub, pub, (pub + ctx->curve_len),
                                 NULL, ctx->curve_id);
    #ifndef WOLFSSL_VALIDATE_ECC_IMPORT
    /* in this configuration the import does not validate the point. */
    if (err == 0)
        err = wc_ecc_check_key(ecc_pub);
    #endif
    if (unlikely(err)) {
        #ifdef WOLFKM_DEBUG_ECDH
        pr_err("error: peer public key import failed: %d\n", err);
        #endif
        switch (err) {
        case WC_NO_ERR_TRACE(MEMORY_E):
        case WC_NO_ERR_TRACE(MP_MEM):
            err = -ENOMEM;
            break;
        case WC_NO_ERR_TRACE(INTERRUPTED_E):
            err = -EINTR;
            break;
        default:
            err = -EINVAL;
            break;
        }
        goto ecdh_shared_secret_end;
    }

    shared_secret_len = ctx->curve_len;
    shared_secret = malloc(shared_secret_len);
    if (!shared_secret) {
        err = -ENOMEM;
        goto ecdh_shared_secret_end;
    }

    /* per-operation key, deserialized locally from the ctx's stored
     * private scalar (see struct km_ecdh_op_state); need_rng for
     * ECC_TIMING_RESISTANT point operations. */
    err = km_ecdh_op_init(ctx, 1 /* need_rng */, &op);
    if (err)
        goto ecdh_shared_secret_end;

    PRIVATE_KEY_UNLOCK();
    err = wc_ecc_shared_secret(&op->key, ecc_pub, shared_secret,
                               &shared_secret_len);
    PRIVATE_KEY_LOCK();

    if (unlikely(err || shared_secret_len != ctx->curve_len)) {
        #ifdef WOLFKM_DEBUG_ECDH
        pr_err("error: wc_ecc_shared_secret returned: %d, %d\n", err,
               shared_secret_len);
        #endif
        err = -EINVAL;
        goto ecdh_shared_secret_end;
    }

    if (req->dst_len < shared_secret_len) {
        err = -EOVERFLOW;
        req->dst_len = shared_secret_len;
        goto ecdh_shared_secret_end;
    }

    /* copy shared_secret to req->dst */
    scatterwalk_map_and_copy(shared_secret, req->dst, 0, shared_secret_len, 1);

ecdh_shared_secret_end:
    if (shared_secret) {
        ForceZero(shared_secret, shared_secret_len);
        free(shared_secret);
        shared_secret = NULL;
    }
    if (pub) { free(pub); pub = NULL; }

    if (ecc_pub) {
        wc_ecc_free(ecc_pub);
        free(ecc_pub);
        ecc_pub = NULL;
    }

    km_ecdh_op_free(op);

    #ifdef WOLFKM_DEBUG_ECDH
    pr_info("info: exiting km_ecdh_compute_shared_secret: %d\n", err);
    #endif /* WOLFKM_DEBUG_ECDH */
    return err;
}

#if defined(LINUXKM_ECDH_ECC192)
static int linuxkm_test_ecdh_nist_p192(void)
{
    int rc = 0;
    /* reference values from kernel crypto/testmgr.h */
    static const byte secret[] = {
#ifdef LITTLE_ENDIAN_ORDER
        0x02, 0x00, /* type */
        0x1e, 0x00, /* len */
        0x18, 0x00, /* key_size */
#else
        0x00, 0x02, /* type */
        0x00, 0x1e, /* len */
        0x00, 0x18, /* key_size */
#endif
        0xb5, 0x05, 0xb1, 0x71, 0x1e, 0xbf, 0x8c, 0xda,
        0x4e, 0x19, 0x1e, 0x62, 0x1f, 0x23, 0x23, 0x31,
        0x36, 0x1e, 0xd3, 0x84, 0x2f, 0xcc, 0x21, 0x72

    };

    /* 48 byte pub key */
    static const byte b_pub[] = {
        0xc3, 0xba, 0x67, 0x4b, 0x71, 0xec, 0xd0, 0x76,
        0x7a, 0x99, 0x75, 0x64, 0x36, 0x13, 0x9a, 0x94,
        0x5d, 0x8b, 0xdc, 0x60, 0x90, 0x91, 0xfd, 0x3f,
        0xb0, 0x1f, 0x8a, 0x0a, 0x68, 0xc6, 0x88, 0x6e,
        0x83, 0x87, 0xdd, 0x67, 0x09, 0xf8, 0x8d, 0x96,
        0x07, 0xd6, 0xbd, 0x1c, 0xe6, 0x8d, 0x9d, 0x67
    };

    static const byte expected_a_pub[] = {
        0x1a, 0x04, 0xdb, 0xa5, 0xe1, 0xdd, 0x4e, 0x79,
        0xa3, 0xe6, 0xef, 0x0e, 0x5c, 0x80, 0x49, 0x85,
        0xfa, 0x78, 0xb4, 0xef, 0x49, 0xbd, 0x4c, 0x7c,
        0x22, 0x90, 0x21, 0x02, 0xf9, 0x1b, 0x81, 0x5d,
        0x0c, 0x8a, 0xa8, 0x98, 0xd6, 0x27, 0x69, 0x88,
        0x5e, 0xbc, 0x94, 0xd8, 0x15, 0x9e, 0x21, 0xce
    };

    /* 24 byte shared secret */
    static const byte shared_secret[] = {
        0xf4, 0x57, 0xcc, 0x4f, 0x1f, 0x4e, 0x31, 0xcc,
        0xe3, 0x40, 0x60, 0xc8, 0x06, 0x93, 0xc6, 0x2e,
        0x99, 0x80, 0x81, 0x28, 0xaf, 0xc5, 0x51, 0x74
    };

    rc = linuxkm_test_ecdh_nist_driver(WOLFKM_ECDH_P192_DRIVER,
                                       b_pub, expected_a_pub, sizeof(b_pub),
                                       secret, sizeof(secret),
                                       shared_secret, sizeof(shared_secret));
    return rc;
}
#endif /* LINUXKM_ECDH_ECC192 */

static int linuxkm_test_ecdh_nist_p256(void)
{
    int rc = 0;
    /* reference values from kernel crypto/testmgr.h */
    static const byte secret[] = {
#ifdef LITTLE_ENDIAN_ORDER
        0x02, 0x00, /* type */
        0x26, 0x00, /* len */
        0x20, 0x00, /* key_size */
#else
        0x00, 0x02, /* type */
        0x00, 0x26, /* len */
        0x00, 0x20, /* key_size */
#endif
        0x24, 0xd1, 0x21, 0xeb, 0xe5, 0xcf, 0x2d, 0x83,
        0xf6, 0x62, 0x1b, 0x6e, 0x43, 0x84, 0x3a, 0xa3,
        0x8b, 0xe0, 0x86, 0xc3, 0x20, 0x19, 0xda, 0x92,
        0x50, 0x53, 0x03, 0xe1, 0xc0, 0xea, 0xb8, 0x82
    };

    /* 64 byte pub key */
    static const byte b_pub[] = {
        0xcc, 0xb4, 0xda, 0x74, 0xb1, 0x47, 0x3f, 0xea,
        0x6c, 0x70, 0x9e, 0x38, 0x2d, 0xc7, 0xaa, 0xb7,
        0x29, 0xb2, 0x47, 0x03, 0x19, 0xab, 0xdd, 0x34,
        0xbd, 0xa8, 0x2c, 0x93, 0xe1, 0xa4, 0x74, 0xd9,
        0x64, 0x63, 0xf7, 0x70, 0x20, 0x2f, 0xa4, 0xe6,
        0x9f, 0x4a, 0x38, 0xcc, 0xc0, 0x2c, 0x49, 0x2f,
        0xb1, 0x32, 0xbb, 0xaf, 0x22, 0x61, 0xda, 0xcb,
        0x6f, 0xdb, 0xa9, 0xaa, 0xfc, 0x77, 0x81, 0xf3,
    };

    static const byte expected_a_pub[] = {
        0x1a, 0x7f, 0xeb, 0x52, 0x00, 0xbd, 0x3c, 0x31,
        0x7d, 0xb6, 0x70, 0xc1, 0x86, 0xa6, 0xc7, 0xc4,
        0x3b, 0xc5, 0x5f, 0x6c, 0x6f, 0x58, 0x3c, 0xf5,
        0xb6, 0x63, 0x82, 0x77, 0x33, 0x24, 0xa1, 0x5f,
        0x6a, 0xca, 0x43, 0x6f, 0xf7, 0x7e, 0xff, 0x02,
        0x37, 0x08, 0xcc, 0x40, 0x5e, 0x7a, 0xfd, 0x6a,
        0x6a, 0x02, 0x6e, 0x41, 0x87, 0x68, 0x38, 0x77,
        0xfa, 0xa9, 0x44, 0x43, 0x2d, 0xef, 0x09, 0xdf
    };

    /* 32 byte shared secret */
    static const byte shared_secret[] = {
        0xea, 0x17, 0x6f, 0x7e, 0x6e, 0x57, 0x26, 0x38,
        0x8b, 0xfb, 0x41, 0xeb, 0xba, 0xc8, 0x6d, 0xa5,
        0xa8, 0x72, 0xd1, 0xff, 0xc9, 0x47, 0x3d, 0xaa,
        0x58, 0x43, 0x9f, 0x34, 0x0f, 0x8c, 0xf3, 0xc9
    };

    rc = linuxkm_test_ecdh_nist_driver(WOLFKM_ECDH_P256_DRIVER,
                                       b_pub, expected_a_pub, sizeof(b_pub),
                                       secret, sizeof(secret),
                                       shared_secret, sizeof(shared_secret));
    return rc;
}

static int linuxkm_test_ecdh_nist_p384(void)
{
    int rc = 0;
    /* reference values from kernel crypto/testmgr.h */
    static const byte secret[] = {
#ifdef LITTLE_ENDIAN_ORDER
        0x02, 0x00, /* type */
        0x36, 0x00, /* len */
        0x30, 0x00, /* key_size */
#else
        0x00, 0x02, /* type */
        0x00, 0x36, /* len */
        0x00, 0x30, /* key_size */
#endif
        0x09, 0x9F, 0x3C, 0x70, 0x34, 0xD4, 0xA2, 0xC6,
        0x99, 0x88, 0x4D, 0x73, 0xA3, 0x75, 0xA6, 0x7F,
        0x76, 0x24, 0xEF, 0x7C, 0x6B, 0x3C, 0x0F, 0x16,
        0x06, 0x47, 0xB6, 0x74, 0x14, 0xDC, 0xE6, 0x55,
        0xE3, 0x5B, 0x53, 0x80, 0x41, 0xE6, 0x49, 0xEE,
        0x3F, 0xAE, 0xF8, 0x96, 0x78, 0x3A, 0xB1, 0x94
    };

    /* 96 byte pub key */
    static const byte b_pub[] = {
        0xE5, 0x58, 0xDB, 0xEF, 0x53, 0xEE, 0xCD, 0xE3,
        0xD3, 0xFC, 0xCF, 0xC1, 0xAE, 0xA0, 0x8A, 0x89,
        0xA9, 0x87, 0x47, 0x5D, 0x12, 0xFD, 0x95, 0x0D,
        0x83, 0xCF, 0xA4, 0x17, 0x32, 0xBC, 0x50, 0x9D,
        0x0D, 0x1A, 0xC4, 0x3A, 0x03, 0x36, 0xDE, 0xF9,
        0x6F, 0xDA, 0x41, 0xD0, 0x77, 0x4A, 0x35, 0x71,
        0xDC, 0xFB, 0xEC, 0x7A, 0xAC, 0xF3, 0x19, 0x64,
        0x72, 0x16, 0x9E, 0x83, 0x84, 0x30, 0x36, 0x7F,
        0x66, 0xEE, 0xBE, 0x3C, 0x6E, 0x70, 0xC4, 0x16,
        0xDD, 0x5F, 0x0C, 0x68, 0x75, 0x9D, 0xD1, 0xFF,
        0xF8, 0x3F, 0xA4, 0x01, 0x42, 0x20, 0x9D, 0xFF,
        0x5E, 0xAA, 0xD9, 0x6D, 0xB9, 0xE6, 0x38, 0x6C
    };

    /* 96 byte pub key */
    static const byte expected_a_pub[] = {
        0x66, 0x78, 0x42, 0xD7, 0xD1, 0x80, 0xAC, 0x2C,
        0xDE, 0x6F, 0x74, 0xF3, 0x75, 0x51, 0xF5, 0x57,
        0x55, 0xC7, 0x64, 0x5C, 0x20, 0xEF, 0x73, 0xE3,
        0x16, 0x34, 0xFE, 0x72, 0xB4, 0xC5, 0x5E, 0xE6,
        0xDE, 0x3A, 0xC8, 0x08, 0xAC, 0xB4, 0xBD, 0xB4,
        0xC8, 0x87, 0x32, 0xAE, 0xE9, 0x5F, 0x41, 0xAA,
        0x94, 0x82, 0xED, 0x1F, 0xC0, 0xEE, 0xB9, 0xCA,
        0xFC, 0x49, 0x84, 0x62, 0x5C, 0xCF, 0xC2, 0x3F,
        0x65, 0x03, 0x21, 0x49, 0xE0, 0xE1, 0x44, 0xAD,
        0xA0, 0x24, 0x18, 0x15, 0x35, 0xA0, 0xF3, 0x8E,
        0xEB, 0x9F, 0xCF, 0xF3, 0xC2, 0xC9, 0x47, 0xDA,
        0xE6, 0x9B, 0x4C, 0x63, 0x45, 0x73, 0xA8, 0x1C
    };

    /* 48 byte shared secret */
    static const byte shared_secret[] = {
        0x11, 0x18, 0x73, 0x31, 0xC2, 0x79, 0x96, 0x2D,
        0x93, 0xD6, 0x04, 0x24, 0x3F, 0xD5, 0x92, 0xCB,
        0x9D, 0x0A, 0x92, 0x6F, 0x42, 0x2E, 0x47, 0x18,
        0x75, 0x21, 0x28, 0x7E, 0x71, 0x56, 0xC5, 0xC4,
        0xD6, 0x03, 0x13, 0x55, 0x69, 0xB9, 0xE9, 0xD0,
        0x9C, 0xF5, 0xD4, 0xA2, 0x70, 0xF5, 0x97, 0x46
    };

    rc = linuxkm_test_ecdh_nist_driver(WOLFKM_ECDH_P384_DRIVER,
                                       b_pub, expected_a_pub, sizeof(b_pub),
                                       secret, sizeof(secret),
                                       shared_secret, sizeof(shared_secret));
    return rc;
}


#if defined(LINUXKM_ECC521)
static int linuxkm_test_ecdh_nist_p521(void)
{
    int rc = 0;
    /* No reference values exist in kernel crypto/testmgr.h (the
     * upstream kernel has no P-521 ECDH); these vectors were generated
     * with wolfCrypt, with the shared secret computed through the same
     * import-private-only + wc_ecc_make_pub + wc_ecc_shared_secret
     * sequence the glue uses. */
    static const byte secret[] = {
#ifdef LITTLE_ENDIAN_ORDER
        0x02, 0x00, /* type */
        0x48, 0x00, /* len */
        0x42, 0x00, /* key_size */
#else
        0x00, 0x02, /* type */
        0x00, 0x48, /* len */
        0x00, 0x42, /* key_size */
#endif
        0x00, 0x09, 0xF0, 0x7E, 0xCA, 0xD3, 0xD6, 0xE1,
        0xCA, 0x8C, 0x7A, 0x12, 0xE5, 0x11, 0x66, 0x25,
        0x72, 0x70, 0xCC, 0xBF, 0x38, 0x22, 0x99, 0xE9,
        0x0C, 0x67, 0xFF, 0x36, 0x3E, 0x39, 0xE6, 0x0D,
        0xA2, 0xCA, 0xAF, 0xF2, 0x2E, 0x3C, 0x24, 0x66,
        0xC3, 0x7C, 0xB2, 0xE8, 0x34, 0x66, 0x35, 0xEB,
        0x3C, 0x2B, 0xDF, 0xBF, 0x27, 0x01, 0xF0, 0x74,
        0x2F, 0x74, 0x93, 0x42, 0x29, 0xE2, 0x5B, 0x20,
        0xED, 0xEB
    };

    /* 132 byte pub key */
    static const byte b_pub[] = {
        0x01, 0x09, 0x23, 0x72, 0xB7, 0x0B, 0x9A, 0x0E,
        0xDC, 0xC2, 0xC3, 0xE5, 0xC4, 0xEF, 0x2C, 0x82,
        0xD0, 0xC2, 0xC0, 0x1A, 0x27, 0xC9, 0xCD, 0x87,
        0x08, 0xFC, 0x63, 0x67, 0x14, 0x8B, 0x70, 0x48,
        0x17, 0x65, 0x07, 0xF8, 0x8E, 0x7F, 0x88, 0xD6,
        0x61, 0xD8, 0x5E, 0x3B, 0x82, 0x3A, 0x60, 0x66,
        0xE6, 0xF9, 0xFF, 0x4D, 0x86, 0xA3, 0x6E, 0x0B,
        0xA1, 0xCE, 0x2A, 0x16, 0x1E, 0x23, 0x73, 0xDA,
        0x3D, 0x6C, 0x00, 0x85, 0xA3, 0x4B, 0xB2, 0x7E,
        0xAF, 0xB2, 0xD6, 0x6F, 0xB4, 0x1B, 0x84, 0x77,
        0x26, 0xC9, 0x67, 0x57, 0x93, 0x67, 0x7A, 0x32,
        0x85, 0xE0, 0x6B, 0xA9, 0x58, 0xDC, 0x2D, 0x79,
        0x8E, 0xE1, 0x88, 0x45, 0x98, 0x5F, 0x47, 0x73,
        0xF0, 0x62, 0x7A, 0xC5, 0xD1, 0xD9, 0xAC, 0x25,
        0x64, 0xAE, 0xD2, 0x53, 0x46, 0x97, 0x31, 0x75,
        0x0E, 0x6E, 0x5A, 0xEB, 0x57, 0xD0, 0x58, 0xD5,
        0xDD, 0xC3, 0x32, 0x8E
    };

    /* 132 byte pub key */
    static const byte expected_a_pub[] = {
        0x00, 0x90, 0xF5, 0x3C, 0x1A, 0xE3, 0xAF, 0x05,
        0x1E, 0xD7, 0xDB, 0xDA, 0x3C, 0x50, 0xC8, 0x8F,
        0x32, 0x1F, 0x3F, 0x29, 0xE3, 0x3C, 0xFF, 0xCD,
        0x3A, 0xE9, 0x30, 0x69, 0x5A, 0x09, 0xA6, 0xAC,
        0xD7, 0x61, 0x25, 0xB0, 0xD5, 0x54, 0xDA, 0xC8,
        0x0A, 0x8E, 0xB9, 0x63, 0x32, 0x04, 0xAF, 0x82,
        0x2C, 0x99, 0xE9, 0x68, 0xE9, 0xF1, 0x53, 0xE7,
        0x03, 0xB3, 0x6D, 0x45, 0xB1, 0x4D, 0xBB, 0xEF,
        0xC5, 0xA8, 0x01, 0x07, 0x4F, 0xB4, 0x6E, 0x43,
        0x2D, 0x82, 0xB0, 0xF0, 0xAF, 0x6B, 0x77, 0x9E,
        0x9A, 0x7F, 0xDD, 0x53, 0x3F, 0xB8, 0x4A, 0xF8,
        0x60, 0x81, 0xBA, 0x88, 0x6E, 0x84, 0x14, 0xB1,
        0xA5, 0x28, 0xCD, 0xF4, 0x2C, 0x87, 0x26, 0x04,
        0x7C, 0x51, 0x46, 0x0E, 0x24, 0x5A, 0x75, 0xE3,
        0xE8, 0xB6, 0xA1, 0x1D, 0x31, 0x01, 0xDB, 0x12,
        0x24, 0xEC, 0xF1, 0x1A, 0x4A, 0x1A, 0xFD, 0x5C,
        0x5F, 0x33, 0x5A, 0xC0
    };

    /* 66 byte shared secret */
    static const byte shared_secret[] = {
        0x01, 0xBC, 0x92, 0xA0, 0xE5, 0x47, 0x6F, 0xB7,
        0xEF, 0xE3, 0xB7, 0x2D, 0xB6, 0x52, 0xC2, 0x4D,
        0xD8, 0xD1, 0x37, 0xD0, 0xA7, 0x5C, 0x34, 0x02,
        0x7E, 0xAA, 0xC2, 0xD0, 0x94, 0x11, 0x3C, 0xCB,
        0x4F, 0xBF, 0x23, 0xBB, 0x23, 0x8E, 0xC0, 0x74,
        0x52, 0x55, 0x22, 0xF9, 0xBC, 0xBD, 0xBD, 0xE5,
        0x96, 0x05, 0x56, 0xE0, 0x4F, 0x5F, 0xF6, 0x5B,
        0x06, 0xAA, 0xE5, 0x09, 0xD4, 0xB1, 0x7C, 0x86,
        0x75, 0x00
    };

    rc = linuxkm_test_ecdh_nist_driver(WOLFKM_ECDH_P521_DRIVER,
                                       b_pub, expected_a_pub, sizeof(b_pub),
                                       secret, sizeof(secret),
                                       shared_secret, sizeof(shared_secret));
    return rc;
}
#endif /* LINUXKM_ECC521 */

static int linuxkm_test_ecdh_nist_driver(const char * driver,
                                         const byte * b_pub,
                                         const byte * expected_a_pub,
                                         word32 pub_len,
                                         const byte * secret,
                                         word32 secret_len,
                                         const byte * shared_secret,
                                         word32 shared_s_len)
{
    int                  test_rc = WC_NO_ERR_TRACE(WC_FAILURE);
    struct crypto_kpp *  tfm = NULL;
    struct kpp_request * req = NULL;
    struct scatterlist   src, dst;
    int                  err = 0;
    byte *               src_buf = NULL;
    byte *               dst_buf = NULL;
    unsigned int         src_len = pub_len;
    unsigned int         dst_len = 0;
    /*
     * Allocate the kpp transform, and set up
     * the kpp request.
     */
    tfm = crypto_alloc_kpp(driver, 0, 0);
    if (IS_ERR(tfm)) {
        #if defined(HAVE_FIPS) && defined(CONFIG_CRYPTO_FIPS) && \
            defined(WC_LINUX_CONFIG_SELFTESTS)
        if ((PTR_ERR(tfm) == -ENOENT) && fips_enabled) {
            pr_info("info: skipping unsupported kpp algorithm %s: %d\n",
                    driver, (int)PTR_ERR(tfm));
            test_rc = FIPS_NOT_ALLOWED_E;
        }
        else
        #endif
        {
            pr_err("error: allocating kpp algorithm %s failed: %d\n",
                   driver, (int)PTR_ERR(tfm));
            if (PTR_ERR(tfm) == -WC_NO_ERR_TRACE(ENOMEM))
                test_rc = MEMORY_E;
            else
                test_rc = BAD_FUNC_ARG;
        }
        tfm = NULL;
        goto test_ecdh_nist_end;
    }

    req = kpp_request_alloc(tfm, GFP_KERNEL);
    if (! req) {
        test_rc = -ENOMEM;
        pr_err("error: allocating kpp request %s failed\n",
               driver);
        goto test_ecdh_nist_end;
    }

    err = crypto_kpp_set_secret(tfm, secret, secret_len);
    if (err) {
        pr_err("error: crypto_kpp_set_secret returned: %d\n", err);
        test_rc = BAD_FUNC_ARG;
        goto test_ecdh_nist_end;
    }

    /* large enough to hold largest req output. */
    dst_len = crypto_kpp_maxsize(tfm);
    if (dst_len <= 0) {
        pr_err("error: crypto_kpp_maxsize returned: %d\n", dst_len);
        test_rc = BAD_FUNC_ARG;
        goto test_ecdh_nist_end;
    }

    dst_buf = malloc(dst_len);
    if (dst_buf == NULL) {
        pr_err("error: allocating out buf failed\n");
        test_rc = BAD_FUNC_ARG;
        goto test_ecdh_nist_end;
    }

    XMEMSET(dst_buf, 0, dst_len);

    /* generate pub key from input, and verify matches expected. */
    kpp_request_set_input(req, NULL, 0);
    sg_init_one(&dst, dst_buf, dst_len);
    kpp_request_set_output(req, &dst, dst_len);

    err = crypto_kpp_generate_public_key(req);
    if (err) {
        pr_err("error: crypto_kpp_generate_public_key returned: %d\n", err);
        test_rc = BAD_FUNC_ARG;
        goto test_ecdh_nist_end;
    }

    if (memcmp(expected_a_pub, sg_virt(req->dst), pub_len)) {
        pr_err("error: crypto_kpp_generate_public_key: wrong output\n");
        test_rc = BAD_FUNC_ARG;
        goto test_ecdh_nist_end;
    }

    src_buf = malloc(src_len);
    if (src_buf == NULL) {
        pr_err("error: allocating in buf failed\n");
        test_rc = MEMORY_E;
        goto test_ecdh_nist_end;
    }

    XMEMCPY(src_buf, b_pub, pub_len);

    /* generate shared secret, verify matches expected value. */
    sg_init_one(&src, src_buf, src_len);
    sg_init_one(&dst, dst_buf, dst_len);
    kpp_request_set_input(req, &src, src_len);
    kpp_request_set_output(req, &dst, dst_len);

    /* a peer public key that is not on the curve must be refused. */
    src_buf[src_len - 1] ^= 1;
    err = crypto_kpp_compute_shared_secret(req);
    if (err != -WC_NO_ERR_TRACE(EINVAL)) {
        pr_err("error: crypto_kpp_compute_shared_secret (invalid peer key) "
               "returned %d, expected %d\n", err, -WC_NO_ERR_TRACE(EINVAL));
        test_rc = BAD_FUNC_ARG;
        goto test_ecdh_nist_end;
    }
    src_buf[src_len - 1] ^= 1;

    err = crypto_kpp_compute_shared_secret(req);
    if (err) {
        pr_err("error: crypto_kpp_compute_shared_secret returned: %d\n", err);
        test_rc = BAD_FUNC_ARG;
        goto test_ecdh_nist_end;
    }

    if (memcmp(shared_secret, sg_virt(req->dst), shared_s_len)) {
        pr_err("error: shared secret does not match\n");
        test_rc = BAD_FUNC_ARG;
        goto test_ecdh_nist_end;
    }

    /* a rejected set_secret must leave the transform keyless -- no
     * operation against the previously installed key -- and a restored
     * secret must work again.  the truncated blob fails the secret
     * decode, which with the destroy-first ordering still clears the
     * resident key octets. */
    err = crypto_kpp_set_secret(tfm, secret, secret_len - 1);
    if (err != -WC_NO_ERR_TRACE(EINVAL)) {
        pr_err("error: crypto_kpp_set_secret (truncated) returned %d, "
               "expected %d\n", err, -WC_NO_ERR_TRACE(EINVAL));
        test_rc = BAD_FUNC_ARG;
        goto test_ecdh_nist_end;
    }
    err = crypto_kpp_compute_shared_secret(req);
    if (err != -WC_NO_ERR_TRACE(EINVAL)) {
        pr_err("error: crypto_kpp_compute_shared_secret after rejected "
               "set_secret returned %d, expected %d\n", err,
               -WC_NO_ERR_TRACE(EINVAL));
        test_rc = BAD_FUNC_ARG;
        goto test_ecdh_nist_end;
    }
    kpp_request_set_input(req, NULL, 0);
    sg_init_one(&dst, dst_buf, dst_len);
    kpp_request_set_output(req, &dst, dst_len);
    err = crypto_kpp_generate_public_key(req);
    if (err != -WC_NO_ERR_TRACE(EINVAL)) {
        pr_err("error: crypto_kpp_generate_public_key after rejected "
               "set_secret returned %d, expected %d\n", err,
               -WC_NO_ERR_TRACE(EINVAL));
        test_rc = BAD_FUNC_ARG;
        goto test_ecdh_nist_end;
    }
    err = crypto_kpp_set_secret(tfm, secret, secret_len);
    if (err) {
        pr_err("error: crypto_kpp_set_secret (restore) returned: %d\n",
               err);
        test_rc = BAD_FUNC_ARG;
        goto test_ecdh_nist_end;
    }
    err = crypto_kpp_generate_public_key(req);
    if (err) {
        pr_err("error: crypto_kpp_generate_public_key after restored "
               "set_secret returned: %d\n", err);
        test_rc = BAD_FUNC_ARG;
        goto test_ecdh_nist_end;
    }
    if (memcmp(expected_a_pub, sg_virt(req->dst), pub_len)) {
        pr_err("error: crypto_kpp_generate_public_key after restored "
               "set_secret: wrong output\n");
        test_rc = BAD_FUNC_ARG;
        goto test_ecdh_nist_end;
    }

    test_rc = 0;
test_ecdh_nist_end:
    if (req) { kpp_request_free(req); req = NULL; }
    if (tfm) { crypto_free_kpp(tfm); tfm = NULL; }

    if (src_buf) { free(src_buf); src_buf = NULL; }
    if (dst_buf) { free(dst_buf); dst_buf = NULL; }

    #ifdef WOLFKM_DEBUG_ECDH
    pr_info("info: %s: self test returned: %d\n", driver, test_rc);
    #endif /* WOLFKM_DEBUG_ECDH */
    return test_rc;
}

#endif /* LINUXKM_LKCAPI_REGISTER_ECDH */

#endif /* !WC_SKIP_INCLUDED_C_FILES */
