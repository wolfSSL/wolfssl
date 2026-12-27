/* fips_test_7v0_kernel_shim.h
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

/* included by compiler -include in linuxkm/Kbuild */

/* FIPS v7.0.x compliance tooling expects a user mode build -- fix the resulting
 * kernel mode infinite recursions by bypassing wrappers in fips_test.c CASTs,
 * converting to exclusive reliance on the wc_RunAllCast_fips() by the module at
 * initialization.
 */

#define FIPS_NO_WRAPPERS
#define WOLFSSL_FIPS_EXPORT_LOCAL_APIS
#define CastRerunning() 0

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

/* Make sure the conversion is properly scoped. */
#if !defined(HAVE_FIPS) || FIPS_VERSION3_LT(7,0,0) || FIPS_VERSION3_GE(7,1,0) || \
    (!defined(WOLFSSL_KERNEL_MODE) && !defined(WOLFSSL_KERNEL_MODE_DEFAULTS))
    #error fips_test_7v0_kernel_shim.h is only for FIPS v7.0 in kernel mode.
#endif

#ifndef WOLFSSL_EXPERIMENTAL_SETTINGS
    #error FIPS v7.0 with WOLFSSL_KERNEL_MODE requires WOLFSSL_EXPERIMENTAL_SETTINGS.
#endif

/* Several API calls in fips_test.c <v7.1 call the wrappers explicitly --
 * convert those explicitly too.
 */
#define wc_AesCbcDecrypt_fips wc_AesCbcDecrypt
#define wc_AesCbcEncrypt_fips wc_AesCbcEncrypt
#define wc_AesEcbDecrypt_fips wc_AesEcbDecrypt
#define wc_AesEcbEncrypt_fips wc_AesEcbEncrypt
#define wc_AesGcmDecrypt_fips wc_AesGcmDecrypt
#define wc_AesGcmEncrypt_ex_fips wc_AesGcmEncrypt_ex
#define wc_AesGcmSetExtIV_fips wc_AesGcmSetExtIV
#define wc_AesGcmSetKey_fips wc_AesGcmSetKey
#define wc_AesSetKey_fips wc_AesSetKey
#define wc_FreeRsaKey_fips wc_FreeRsaKey
#define wc_HmacFinal_fips wc_HmacFinal
#define wc_HmacFree_fips wc_HmacFree
#define wc_HmacSetKey_fips wc_HmacSetKey
#define wc_HmacUpdate_fips wc_HmacUpdate
#define wc_InitRsaKey_fips wc_InitRsaKey
#define wc_InitSha256_fips wc_InitSha256
#define wc_InitSha384_fips wc_InitSha384
#define wc_PRF_TLS_fips wc_PRF_TLS
#define wc_RNG_HealthTest_fips wc_RNG_HealthTest
#define wc_RNG_HealthTest_SHA512_fips wc_RNG_HealthTest_SHA512
#define wc_RsaFunction_fips wc_RsaFunction
#define wc_RsaSSL_Sign_fips wc_RsaSSL_Sign
#define wc_RsaSSL_Verify_fips wc_RsaSSL_Verify
#define wc_Sha256Final_fips wc_Sha256Final
#define wc_Sha256Free_fips wc_Sha256Free
#define wc_Sha256Update_fips wc_Sha256Update
#define wc_Sha384Final_fips wc_Sha384Final
#define wc_Sha384Free_fips wc_Sha384Free
#define wc_Sha384Update_fips wc_Sha384Update
#define wc_SSH_KDF_fips wc_SSH_KDF
