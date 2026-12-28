/* des3.c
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

/*
 * DES3 Build Options:
 *
 * NO_DES3:                  Disable 3DES support entirely         default: off
 * WOLFSSL_DES_ECB:          Enable DES-ECB mode                   default: off
 *
 * Hardware Acceleration (DES3-specific):
 * WC_ASYNC_ENABLE_3DES:     Enable async 3DES operations          default: off
 * FREESCALE_LTC_DES:        Freescale LTC DES acceleration        default: off
 */

#define WC_FIPS_LL_CRYPTO
#define _WC_BUILDING_DES3_C

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#ifndef NO_DES3

#if defined(HAVE_FIPS) && defined(HAVE_FIPS_VERSION) && \
    (HAVE_FIPS_VERSION == 2 || HAVE_FIPS_VERSION == 3)

    /* set NO_WRAPPERS before headers, use direct internal f()s not wrappers */
    #define FIPS_NO_WRAPPERS

    #if defined(USE_WINDOWS_API) && defined(_MSC_VER)
        #pragma code_seg(".fipsA$d")
        #pragma const_seg(".fipsB$d")
    #endif
#endif

#include <wolfssl/wolfcrypt/des3.h>

#ifdef WOLF_CRYPTO_CB
    #include <wolfssl/wolfcrypt/cryptocb.h>
#endif

#if defined(WOLFSSL_TI_CRYPT)
    #include <wolfcrypt/src/port/ti/ti-des3.c>
#else


#ifdef NO_INLINE
    #include <wolfssl/wolfcrypt/misc.h>
#else
    #define WOLFSSL_MISC_INCLUDED
    #include <wolfcrypt/src/misc.c>
#endif


/* Hardware Acceleration */
#if defined(STM32_CRYPTO) && !defined(STM32_CRYPTO_AES_ONLY)

/* Push one DES block through CRYP. CRYP_DataIn/Out work in 32-bit words,
 * so stage the caller's byte buffers through an aligned local. */
#ifndef WOLFSSL_STM32_CUBEMX
static WC_INLINE void wc_Stm32_CrypDesBlock(const byte* in, byte* out)
{
    uint32_t tmp[DES_BLOCK_SIZE / sizeof(uint32_t)];

    XMEMCPY(tmp, in, DES_BLOCK_SIZE);

    CRYP_DataIn(tmp[0]);
    CRYP_DataIn(tmp[1]);

    /* wait until the complete message has been processed */
    while (CRYP_GetFlagStatus(CRYP_FLAG_BUSY) != RESET) {}

    tmp[0] = CRYP_DataOut();
    tmp[1] = CRYP_DataOut();

    XMEMCPY(out, tmp, DES_BLOCK_SIZE);
}
#endif


    /*
     * STM32F2/F4 hardware DES/3DES support through the standard
     * peripheral library. (See note in README).
     */

    int wc_Des_SetKey(Des* des, const byte* key, const byte* iv, int dir)
    {
        word32 *dkey = des->key;

        (void)dir;

        XMEMCPY(dkey, key, 8);
    #if !defined(WOLFSSL_STM32_CUBEMX) || defined(STM32_HAL_V2)
        ByteReverseWords(dkey, dkey, 8);
    #endif

        wc_Des_SetIV(des, iv);

        return 0;
    }

    int wc_Des3_SetKey(Des3* des, const byte* key, const byte* iv, int dir)
    {
        if (des == NULL || key == NULL)
            return BAD_FUNC_ARG;

        (void)dir;

    #ifndef WOLFSSL_STM32_CUBEMX
        {
            word32 *dkey1 = des->key[0];
            word32 *dkey2 = des->key[1];
            word32 *dkey3 = des->key[2];

            XMEMCPY(dkey1, key, 8);         /* set key 1 */
            XMEMCPY(dkey2, key + 8, 8);     /* set key 2 */
            XMEMCPY(dkey3, key + 16, 8);    /* set key 3 */

            ByteReverseWords(dkey1, dkey1, 8);
            ByteReverseWords(dkey2, dkey2, 8);
            ByteReverseWords(dkey3, dkey3, 8);
        }
    #else
        /* CUBEMX wants keys in sequential memory */
        XMEMCPY(des->key[0], key, DES3_KEYLEN);
        #ifdef STM32_HAL_V2
        ByteReverseWords((word32*)des->key, (word32*)des->key, DES3_KEYLEN);
        #endif
    #endif

        return wc_Des3_SetIV(des, iv);
    }

    static int DesCrypt(Des* des, byte* out, const byte* in, word32 sz,
                  int dir, int mode)
    {
        int ret;
    #ifdef WOLFSSL_STM32_CUBEMX
        CRYP_HandleTypeDef hcryp;
    #else
        word32 *dkey;
        CRYP_InitTypeDef DES_CRYP_InitStructure;
        CRYP_KeyInitTypeDef DES_CRYP_KeyInitStructure;
        CRYP_IVInitTypeDef DES_CRYP_IVInitStructure;
    #endif

        if (des == NULL || out == NULL || in == NULL)
            return BAD_FUNC_ARG;
        /* CRYP only processes whole blocks. A partial final block would read
         * and write past in/out, and wrap sz in the per-block loops. */
        if (sz % DES_BLOCK_SIZE != 0)
            return BAD_LENGTH_E;
        /* nothing to do, and the IV handling below needs a block */
        if (sz == 0)
            return 0;

        ret = wolfSSL_CryptHwMutexLock();
        if (ret != 0) {
            return ret;
        }

    #ifdef WOLFSSL_STM32_CUBEMX
        wc_Stm32_Aes_ClockOn();
        XMEMSET(&hcryp, 0, sizeof(CRYP_HandleTypeDef));
        hcryp.Instance = CRYP;
        hcryp.Init.KeySize  = CRYP_KEYSIZE_128B;
        hcryp.Init.DataType = CRYP_DATATYPE_8B;
        hcryp.Init.pKey = (STM_CRYPT_TYPE*)des->key;
        hcryp.Init.pInitVect = (STM_CRYPT_TYPE*)des->reg;
    #ifdef STM32_HAL_V2
        hcryp.Init.DataWidthUnit = CRYP_DATAWIDTHUNIT_BYTE;
        if (mode == DES_CBC)
            hcryp.Init.Algorithm = CRYP_DES_CBC;
        else
            hcryp.Init.Algorithm = CRYP_DES_ECB;
    #endif

        HAL_CRYP_Init(&hcryp);

    #ifdef STM32_HAL_V2
        {
            word32 rem = sz;
            word32 off = 0;
            HAL_StatusTypeDef status = HAL_OK;
            while (rem > 0 && status == HAL_OK) {
                word32 chunk = (rem > STM32_HAL_CRYP_MAX_DES_SZ) ?
                    STM32_HAL_CRYP_MAX_DES_SZ : rem;
                if (dir == DES_ENCRYPTION) {
                    status = HAL_CRYP_Encrypt(&hcryp, (uint32_t*)(in + off),
                        (uint16_t)chunk, (uint32_t*)(out + off),
                        STM32_HAL_TIMEOUT);
                }
                else {
                    status = HAL_CRYP_Decrypt(&hcryp, (uint32_t*)(in + off),
                        (uint16_t)chunk, (uint32_t*)(out + off),
                        STM32_HAL_TIMEOUT);
                }
                /* save CBC IV (ECB does not update IV registers, so reading
                 * them back would overwrite des->reg with stale contents) */
                if (status == HAL_OK && mode == DES_CBC) {
                #ifdef WOLFSSL_STM32MP13
                    des->reg[0] = ((CRYP_TypeDef *)(hcryp.Instance))->IV0LR;
                    des->reg[1] = ((CRYP_TypeDef *)(hcryp.Instance))->IV0RR;
                #else
                    des->reg[0] = hcryp.Instance->IV0LR;
                    des->reg[1] = hcryp.Instance->IV0RR;
                #endif
                }
                off += chunk;
                rem -= chunk;
            }
            if (status != HAL_OK) {
                ret = (status == HAL_TIMEOUT) ? WC_TIMEOUT_E : WC_HW_E;
            }
        }
    #else
        /* CRYP chains the blocks of this call itself, so des->reg only has to
         * carry the CBC IV into the next call: the last ciphertext block.
         * When decrypting that is the last input block, saved here before an
         * in-place operation overwrites it. ECB has no IV to carry. */
        if (mode == DES_CBC && dir == DES_DECRYPTION)
            XMEMCPY(des->tmp, in + sz - DES_BLOCK_SIZE, DES_BLOCK_SIZE);

        while (sz > 0) {
            if (mode == DES_CBC) {
                if (dir == DES_ENCRYPTION) {
                    HAL_CRYP_DESCBC_Encrypt(&hcryp, (uint8_t*)in,
                                    DES_BLOCK_SIZE, out, STM32_HAL_TIMEOUT);
                }
                else {
                    HAL_CRYP_DESCBC_Decrypt(&hcryp, (uint8_t*)in,
                                    DES_BLOCK_SIZE, out, STM32_HAL_TIMEOUT);
                }
            }
            else {
                if (dir == DES_ENCRYPTION) {
                    HAL_CRYP_DESECB_Encrypt(&hcryp, (uint8_t*)in,
                                    DES_BLOCK_SIZE, out, STM32_HAL_TIMEOUT);
                }
                else {
                    HAL_CRYP_DESECB_Decrypt(&hcryp, (uint8_t*)in,
                                    DES_BLOCK_SIZE, out, STM32_HAL_TIMEOUT);
                }
            }

            sz  -= DES_BLOCK_SIZE;
            in  += DES_BLOCK_SIZE;
            out += DES_BLOCK_SIZE;
        }

        if (mode == DES_CBC) {
            if (dir == DES_ENCRYPTION)
                XMEMCPY(des->reg, out - DES_BLOCK_SIZE, DES_BLOCK_SIZE);
            else
                XMEMCPY(des->reg, des->tmp, DES_BLOCK_SIZE);
        }
    #endif /* STM32_HAL_V2 */

        HAL_CRYP_DeInit(&hcryp);
        wc_Stm32_Aes_Cleanup();
    #else
        dkey = des->key;

        /* crypto structure initialization */
        CRYP_KeyStructInit(&DES_CRYP_KeyInitStructure);
        CRYP_StructInit(&DES_CRYP_InitStructure);
        CRYP_IVStructInit(&DES_CRYP_IVInitStructure);

        /* reset registers to their default values */
        CRYP_DeInit();

        /* set direction, mode, and datatype */
        if (dir == DES_ENCRYPTION) {
            DES_CRYP_InitStructure.CRYP_AlgoDir  = CRYP_AlgoDir_Encrypt;
        } else { /* DES_DECRYPTION */
            DES_CRYP_InitStructure.CRYP_AlgoDir  = CRYP_AlgoDir_Decrypt;
        }

        if (mode == DES_CBC) {
            DES_CRYP_InitStructure.CRYP_AlgoMode = CRYP_AlgoMode_DES_CBC;
        } else { /* DES_ECB */
            DES_CRYP_InitStructure.CRYP_AlgoMode = CRYP_AlgoMode_DES_ECB;
        }

        DES_CRYP_InitStructure.CRYP_DataType = CRYP_DataType_8b;
        CRYP_Init(&DES_CRYP_InitStructure);

        /* load key into correct registers */
        DES_CRYP_KeyInitStructure.CRYP_Key1Left  = dkey[0];
        DES_CRYP_KeyInitStructure.CRYP_Key1Right = dkey[1];
        CRYP_KeyInit(&DES_CRYP_KeyInitStructure);

        /* set iv, leaving des->reg untouched so ECB keeps the CBC IV */
        DES_CRYP_IVInitStructure.CRYP_IV0Left  = ByteReverseWord32(des->reg[0]);
        DES_CRYP_IVInitStructure.CRYP_IV0Right = ByteReverseWord32(des->reg[1]);
        CRYP_IVInit(&DES_CRYP_IVInitStructure);

        /* enable crypto processor */
        CRYP_Cmd(ENABLE);

        /* CRYP chains the blocks of this call itself, so des->reg only has to
         * carry the CBC IV into the next call: the last ciphertext block.
         * When decrypting that is the last input block, saved here before an
         * in-place operation overwrites it. ECB has no IV to carry. */
        if (mode == DES_CBC && dir == DES_DECRYPTION)
            XMEMCPY(des->tmp, in + sz - DES_BLOCK_SIZE, DES_BLOCK_SIZE);

        while (sz > 0) {
            /* flush IN/OUT FIFOs */
            CRYP_FIFOFlush();

            wc_Stm32_CrypDesBlock(in, out);

            sz  -= DES_BLOCK_SIZE;
            in  += DES_BLOCK_SIZE;
            out += DES_BLOCK_SIZE;
        }

        if (mode == DES_CBC) {
            if (dir == DES_ENCRYPTION)
                XMEMCPY(des->reg, out - DES_BLOCK_SIZE, DES_BLOCK_SIZE);
            else
                XMEMCPY(des->reg, des->tmp, DES_BLOCK_SIZE);
        }

        /* disable crypto processor */
        CRYP_Cmd(DISABLE);
    #endif /* WOLFSSL_STM32_CUBEMX */
        wolfSSL_CryptHwMutexUnLock();

        return ret;
    }

    int wc_Des_CbcEncrypt(Des* des, byte* out, const byte* in, word32 sz)
    {
        return DesCrypt(des, out, in, sz, DES_ENCRYPTION, DES_CBC);
    }

    int wc_Des_CbcDecrypt(Des* des, byte* out, const byte* in, word32 sz)
    {
        return DesCrypt(des, out, in, sz, DES_DECRYPTION, DES_CBC);
    }

    /* The CRYP takes the same key in both directions, so ECB decryption
     * cannot come from a reversed key schedule as it does in software:
     * des3.h maps wc_Des_EcbDecrypt / wc_Des3_EcbDecrypt to these. */
    int wc_Des_EcbEncrypt(Des* des, byte* out, const byte* in, word32 sz)
    {
        return DesCrypt(des, out, in, sz, DES_ENCRYPTION, DES_ECB);
    }

    int wc_Des_EcbDecrypt(Des* des, byte* out, const byte* in, word32 sz)
    {
        return DesCrypt(des, out, in, sz, DES_DECRYPTION, DES_ECB);
    }

    static int Des3Crypt(Des3* des, byte* out, const byte* in, word32 sz,
                   int dir, int mode)
    {
        int ret;

        if (des == NULL || out == NULL || in == NULL)
            return BAD_FUNC_ARG;
        /* CRYP only processes whole blocks. A partial final block would read
         * and write past in/out, and wrap sz in the per-block loops. */
        if (sz % DES_BLOCK_SIZE != 0)
            return BAD_LENGTH_E;
        /* nothing to do, and the IV handling below needs a block */
        if (sz == 0)
            return 0;

        ret = wolfSSL_CryptHwMutexLock();
        if (ret != 0) {
            return ret;
        }

    #ifdef WOLFSSL_STM32_CUBEMX
        {
            CRYP_HandleTypeDef hcryp;

            wc_Stm32_Aes_ClockOn();
            XMEMSET(&hcryp, 0, sizeof(CRYP_HandleTypeDef));
            hcryp.Instance = CRYP;
            hcryp.Init.KeySize  = CRYP_KEYSIZE_128B;
            hcryp.Init.DataType = CRYP_DATATYPE_8B;
            hcryp.Init.pKey = (STM_CRYPT_TYPE*)des->key;
            hcryp.Init.pInitVect = (STM_CRYPT_TYPE*)des->reg;
        #ifdef STM32_HAL_V2
            hcryp.Init.DataWidthUnit = CRYP_DATAWIDTHUNIT_BYTE;
            if (mode == DES_CBC)
                hcryp.Init.Algorithm = CRYP_TDES_CBC;
            else
                hcryp.Init.Algorithm = CRYP_TDES_ECB;
        #endif

            HAL_CRYP_Init(&hcryp);

        #ifdef STM32_HAL_V2
            {
                word32 rem = sz;
                word32 off = 0;
                HAL_StatusTypeDef status = HAL_OK;
                while (rem > 0 && status == HAL_OK) {
                    word32 chunk = (rem > STM32_HAL_CRYP_MAX_DES_SZ) ?
                        STM32_HAL_CRYP_MAX_DES_SZ : rem;
                    if (dir == DES_ENCRYPTION) {
                        status = HAL_CRYP_Encrypt(&hcryp,
                            (uint32_t*)(in + off), (uint16_t)chunk,
                            (uint32_t*)(out + off), STM32_HAL_TIMEOUT);
                    }
                    else {
                        status = HAL_CRYP_Decrypt(&hcryp,
                            (uint32_t*)(in + off), (uint16_t)chunk,
                            (uint32_t*)(out + off), STM32_HAL_TIMEOUT);
                    }
                    /* save off the CBC IV (not used by ECB, see DesCrypt) */
                    if (status == HAL_OK && mode == DES_CBC) {
                    #ifdef WOLFSSL_STM32MP13
                        des->reg[0] = ((CRYP_TypeDef *)(hcryp.Instance))->IV0LR;
                        des->reg[1] = ((CRYP_TypeDef *)(hcryp.Instance))->IV0RR;
                    #else
                        des->reg[0] = hcryp.Instance->IV0LR;
                        des->reg[1] = hcryp.Instance->IV0RR;
                    #endif
                    }
                    off += chunk;
                    rem -= chunk;
                }
                if (status != HAL_OK) {
                    ret = (status == HAL_TIMEOUT) ? WC_TIMEOUT_E : WC_HW_E;
                }
            }
        #else
            /* CRYP chains the blocks of this call itself, so des->reg only
             * has to carry the CBC IV into the next call: the last ciphertext
             * block. When decrypting that is the last input block, saved here
             * before an in-place operation overwrites it. ECB has no IV to
             * carry. */
            if (mode == DES_CBC && dir == DES_DECRYPTION)
                XMEMCPY(des->tmp, in + sz - DES_BLOCK_SIZE, DES_BLOCK_SIZE);

            while (sz > 0) {
                if (mode == DES_CBC) {
                    if (dir == DES_ENCRYPTION) {
                        HAL_CRYP_TDESCBC_Encrypt(&hcryp, (byte*)in,
                                       DES_BLOCK_SIZE, out, STM32_HAL_TIMEOUT);
                    }
                    else {
                        HAL_CRYP_TDESCBC_Decrypt(&hcryp, (byte*)in,
                                       DES_BLOCK_SIZE, out, STM32_HAL_TIMEOUT);
                    }
                }
                else {
                    if (dir == DES_ENCRYPTION) {
                        HAL_CRYP_TDESECB_Encrypt(&hcryp, (byte*)in,
                                       DES_BLOCK_SIZE, out, STM32_HAL_TIMEOUT);
                    }
                    else {
                        HAL_CRYP_TDESECB_Decrypt(&hcryp, (byte*)in,
                                       DES_BLOCK_SIZE, out, STM32_HAL_TIMEOUT);
                    }
                }

                sz  -= DES_BLOCK_SIZE;
                in  += DES_BLOCK_SIZE;
                out += DES_BLOCK_SIZE;
            }

            if (mode == DES_CBC) {
                if (dir == DES_ENCRYPTION)
                    XMEMCPY(des->reg, out - DES_BLOCK_SIZE, DES_BLOCK_SIZE);
                else
                    XMEMCPY(des->reg, des->tmp, DES_BLOCK_SIZE);
            }
        #endif /* STM32_HAL_V2 */

            HAL_CRYP_DeInit(&hcryp);
            wc_Stm32_Aes_Cleanup();
        }
    #else
        {
            word32 *dkey1, *dkey2, *dkey3;
            CRYP_InitTypeDef DES3_CRYP_InitStructure;
            CRYP_KeyInitTypeDef DES3_CRYP_KeyInitStructure;
            CRYP_IVInitTypeDef DES3_CRYP_IVInitStructure;

            dkey1 = des->key[0];
            dkey2 = des->key[1];
            dkey3 = des->key[2];

            /* crypto structure initialization */
            CRYP_KeyStructInit(&DES3_CRYP_KeyInitStructure);
            CRYP_StructInit(&DES3_CRYP_InitStructure);
            CRYP_IVStructInit(&DES3_CRYP_IVInitStructure);

            /* reset registers to their default values */
            CRYP_DeInit();

            /* set direction, mode, and datatype */
            if (dir == DES_ENCRYPTION) {
                DES3_CRYP_InitStructure.CRYP_AlgoDir  = CRYP_AlgoDir_Encrypt;
            } else {
                DES3_CRYP_InitStructure.CRYP_AlgoDir  = CRYP_AlgoDir_Decrypt;
            }

            if (mode == DES_CBC) {
                DES3_CRYP_InitStructure.CRYP_AlgoMode = CRYP_AlgoMode_TDES_CBC;
            } else { /* DES_ECB */
                DES3_CRYP_InitStructure.CRYP_AlgoMode = CRYP_AlgoMode_TDES_ECB;
            }
            DES3_CRYP_InitStructure.CRYP_DataType = CRYP_DataType_8b;
            CRYP_Init(&DES3_CRYP_InitStructure);

            /* load key into correct registers */
            DES3_CRYP_KeyInitStructure.CRYP_Key1Left  = dkey1[0];
            DES3_CRYP_KeyInitStructure.CRYP_Key1Right = dkey1[1];
            DES3_CRYP_KeyInitStructure.CRYP_Key2Left  = dkey2[0];
            DES3_CRYP_KeyInitStructure.CRYP_Key2Right = dkey2[1];
            DES3_CRYP_KeyInitStructure.CRYP_Key3Left  = dkey3[0];
            DES3_CRYP_KeyInitStructure.CRYP_Key3Right = dkey3[1];
            CRYP_KeyInit(&DES3_CRYP_KeyInitStructure);

            /* set iv, without modifying des->reg */
            DES3_CRYP_IVInitStructure.CRYP_IV0Left  =
                ByteReverseWord32(des->reg[0]);
            DES3_CRYP_IVInitStructure.CRYP_IV0Right =
                ByteReverseWord32(des->reg[1]);
            CRYP_IVInit(&DES3_CRYP_IVInitStructure);

            /* enable crypto processor */
            CRYP_Cmd(ENABLE);

            /* CRYP chains the blocks of this call itself, so des->reg only
             * has to carry the CBC IV into the next call: the last ciphertext
             * block. When decrypting that is the last input block, saved here
             * before an in-place operation overwrites it. ECB has no IV to
             * carry. */
            if (mode == DES_CBC && dir == DES_DECRYPTION)
                XMEMCPY(des->tmp, in + sz - DES_BLOCK_SIZE, DES_BLOCK_SIZE);

            while (sz > 0)
            {
                /* flush IN/OUT FIFOs */
                CRYP_FIFOFlush();

                wc_Stm32_CrypDesBlock(in, out);

                sz  -= DES_BLOCK_SIZE;
                in  += DES_BLOCK_SIZE;
                out += DES_BLOCK_SIZE;
            }

            if (mode == DES_CBC) {
                if (dir == DES_ENCRYPTION)
                    XMEMCPY(des->reg, out - DES_BLOCK_SIZE, DES_BLOCK_SIZE);
                else
                    XMEMCPY(des->reg, des->tmp, DES_BLOCK_SIZE);
            }

            /* disable crypto processor */
            CRYP_Cmd(DISABLE);
        }
    #endif /* WOLFSSL_STM32_CUBEMX */
        wolfSSL_CryptHwMutexUnLock();

        return ret;
    }

    int wc_Des3_CbcEncrypt(Des3* des, byte* out, const byte* in, word32 sz)
    {
        return Des3Crypt(des, out, in, sz, DES_ENCRYPTION, DES_CBC);
    }

    int wc_Des3_CbcDecrypt(Des3* des, byte* out, const byte* in, word32 sz)
    {
        return Des3Crypt(des, out, in, sz, DES_DECRYPTION, DES_CBC);
    }

    int wc_Des3_EcbEncrypt(Des3* des, byte* out, const byte* in, word32 sz)
    {
        return Des3Crypt(des, out, in, sz, DES_ENCRYPTION, DES_ECB);
    }

    int wc_Des3_EcbDecrypt(Des3* des, byte* out, const byte* in, word32 sz)
    {
        return Des3Crypt(des, out, in, sz, DES_DECRYPTION, DES_ECB);
    }

#elif defined(HAVE_COLDFIRE_SEC)

    #include "sec.h"
    #include "mcf5475_sec.h"
    #include "mcf5475_siu.h"

    #if defined (HAVE_THREADX)
    #include "memory_pools.h"
    extern TX_BYTE_POOL mp_ncached;  /* Non Cached memory pool */
    #endif

    #define DES_BUFFER_SIZE (DES_BLOCK_SIZE * 64)
    static unsigned char *desBuffIn = NULL;
    static unsigned char *desBuffOut = NULL;
    static byte *secIV;
    static byte *secKey;
    static volatile SECdescriptorType *secDesc;

    static wolfSSL_Mutex Mutex_DesSEC;

    #define SEC_DESC_DES_CBC_ENCRYPT  0x20500010
    #define SEC_DESC_DES_CBC_DECRYPT  0x20400010
    #define SEC_DESC_DES3_CBC_ENCRYPT 0x20700010
    #define SEC_DESC_DES3_CBC_DECRYPT 0x20600010

    #define DES_IVLEN 8
    #define DES_KEYLEN 8
    #define DES3_IVLEN 8
    #define DES3_KEYLEN 24

    extern volatile unsigned char __MBAR[];

    static int wc_Des_Cbc(byte* out, const byte* in, word32 sz,
                        byte *key, byte *iv, word32 desc)
    {
        #ifdef DEBUG_WOLFSSL
        int ret;  int stat1,stat2;
        #endif
        int size;
        volatile int v;
        int err = 0;

        if (out == NULL || in == NULL)
            return BAD_FUNC_ARG;
        if (sz % DES_BLOCK_SIZE != 0)
            return BAD_LENGTH_E;

        if (wc_LockMutex(&Mutex_DesSEC) != 0)
            return BAD_MUTEX_E;

        secDesc->length1 = 0x0;
        secDesc->pointer1 = NULL;
        if((desc==SEC_DESC_DES_CBC_ENCRYPT)||(desc==SEC_DESC_DES_CBC_DECRYPT)){
            secDesc->length2 = DES_IVLEN;
            secDesc->length3 = DES_KEYLEN;
        } else {
            secDesc->length2 = DES3_IVLEN;
            secDesc->length3 = DES3_KEYLEN;
        }
        secDesc->pointer2 = secIV;
        secDesc->pointer3 = secKey;
        secDesc->pointer4 = desBuffIn;
        secDesc->pointer5 = desBuffOut;
        secDesc->length6 = 0;
        secDesc->pointer6 = NULL;
        secDesc->length7 = 0x0;
        secDesc->pointer7 = NULL;
        secDesc->nextDescriptorPtr = NULL;

        while(sz) {
            XMEMCPY(secIV, iv, secDesc->length2);
            if((sz%DES_BUFFER_SIZE) == sz) {
                size = sz;
                sz = 0;
            } else {
                size = DES_BUFFER_SIZE;
                sz -= DES_BUFFER_SIZE;
            }

            XMEMCPY(desBuffIn, in, size);
            XMEMCPY(secKey, key, secDesc->length3);

            secDesc->header = desc;
            secDesc->length4 = size;
            secDesc->length5 = size;
            /* Point SEC to the location of the descriptor */
            MCF_SEC_FR0 = (uint32)secDesc;
            /* Initialize SEC and wait for encryption to complete */
            MCF_SEC_CCCR0 = 0x0000001a;
            /* poll SISR to determine when channel is complete */
            v=0;
            while((secDesc->header>> 24) != 0xff) {
                if(v++ > 1000)break;
            }
            if ((secDesc->header >> 24) != 0xff) {
                err = WC_TIMEOUT_E;
                break;
            }

        #ifdef DEBUG_WOLFSSL
            ret = MCF_SEC_SISRH;
            stat1 = MCF_SEC_DSR;
            stat2 = MCF_SEC_DISR;
            if(ret & 0xe0000000) {
                /* db_printf("Des_Cbc(%x):ISRH=%08x, DSR=%08x, DISR=%08x\n", desc, ret, stat1, stat2); */
            }
        #endif

            XMEMCPY(out, desBuffOut, size);

            if ((desc==SEC_DESC_DES3_CBC_ENCRYPT)||(desc==SEC_DESC_DES_CBC_ENCRYPT)) {
                XMEMCPY((void*)iv, (void*)&(out[size-secDesc->length2]), secDesc->length2);
            } else {
                /* read from the input copy; in may alias out */
                XMEMCPY((void*)iv, (void*)&(desBuffIn[size-secDesc->length2]), secDesc->length2);
            }

            in  += size;
            out += size;

        }
        ForceZero(secKey, secDesc->length3);
        wc_UnLockMutex(&Mutex_DesSEC) ;

        return err;
    }


    int wc_Des_CbcEncrypt(Des* des, byte* out, const byte* in, word32 sz)
    {
        if (des == NULL)
            return BAD_FUNC_ARG;

        return wc_Des_Cbc(out, in, sz, (byte *)des->key, (byte *)des->reg,
                          SEC_DESC_DES_CBC_ENCRYPT);
    }

    int wc_Des_CbcDecrypt(Des* des, byte* out, const byte* in, word32 sz)
    {
        if (des == NULL)
            return BAD_FUNC_ARG;

        return wc_Des_Cbc(out, in, sz, (byte *)des->key, (byte *)des->reg,
                          SEC_DESC_DES_CBC_DECRYPT);
    }

    int wc_Des3_CbcEncrypt(Des3* des3, byte* out, const byte* in, word32 sz)
    {
        if (des3 == NULL)
            return BAD_FUNC_ARG;

        return wc_Des_Cbc(out, in, sz, (byte *)des3->key, (byte *)des3->reg,
                          SEC_DESC_DES3_CBC_ENCRYPT);
    }


    int wc_Des3_CbcDecrypt(Des3* des3, byte* out, const byte* in, word32 sz)
    {
        if (des3 == NULL)
            return BAD_FUNC_ARG;

        return wc_Des_Cbc(out, in, sz, (byte *)des3->key, (byte *)des3->reg,
                          SEC_DESC_DES3_CBC_DECRYPT);
    }

    static void setParity(byte *buf, int len)
    {
        int i, j;
        byte v;
        int bits;

        for (i=0; i<len; i++) {
            v = buf[i] >> 1;
            buf[i] = v << 1;
            bits = 0;
            for (j=0; j<7; j++) {
                bits += (v&0x1);
                v = v >> 1;
            }
            buf[i] |= (1 - (bits&0x1));
        }

    }

    /* Allocate the buffers shared with the SEC on first use */
    static int wc_Des_InitSEC(void)
    {
    #if defined (HAVE_THREADX)
        int s1, s2, s3, s4, s5;
        int ret = WC_NO_ERR_TRACE(MEMORY_E);
        void *pDesc = NULL, *pIn = NULL, *pOut = NULL, *pKey = NULL,
             *pIV = NULL;

        if (desBuffIn != NULL)
            return 0;

        s5 = tx_byte_allocate(&mp_ncached, &pDesc,
                              sizeof(SECdescriptorType), TX_NO_WAIT);
        s1 = tx_byte_allocate(&mp_ncached, &pIn,
                              DES_BUFFER_SIZE, TX_NO_WAIT);
        s2 = tx_byte_allocate(&mp_ncached, &pOut,
                              DES_BUFFER_SIZE, TX_NO_WAIT);
        /* Don't know des or des3 to be used. Allocate larger buffers */
        s3 = tx_byte_allocate(&mp_ncached, &pKey,
                              DES3_KEYLEN, TX_NO_WAIT);
        s4 = tx_byte_allocate(&mp_ncached, &pIV,
                              DES3_IVLEN, TX_NO_WAIT);

        if (!(s1 || s2 || s3 || s4 || s5)) {
            ret = wc_InitMutex(&Mutex_DesSEC);
        }
        if (ret != 0) {
            if (s5 == TX_SUCCESS)
                tx_byte_release(pDesc);
            if (s1 == TX_SUCCESS)
                tx_byte_release(pIn);
            if (s2 == TX_SUCCESS)
                tx_byte_release(pOut);
            if (s3 == TX_SUCCESS)
                tx_byte_release(pKey);
            if (s4 == TX_SUCCESS)
                tx_byte_release(pIV);
            return ret;
        }
        secDesc = (volatile SECdescriptorType*)pDesc;
        desBuffOut = (unsigned char*)pOut;
        secKey = (byte*)pKey;
        secIV = (byte*)pIV;
        desBuffIn = (unsigned char*)pIn;

        return 0;
    #else
        #warning "Allocate non-Cache buffers"
        return wc_InitMutex(&Mutex_DesSEC);
    #endif
    }

    int wc_Des_SetKey(Des* des, const byte* key, const byte* iv, int dir)
    {
        int ret;

        if (des == NULL || key == NULL) {
            return BAD_FUNC_ARG;
        }

        ret = wc_Des_InitSEC();
        if (ret != 0)
            return ret;

        XMEMCPY(des->key, key, DES_KEYLEN);
        setParity((byte *)des->key, DES_KEYLEN);

        if (iv) {
            XMEMCPY(des->reg, iv, DES_IVLEN);
        }   else {
            XMEMSET(des->reg, 0x0, DES_IVLEN);
        }
        return 0;
    }

    int wc_Des3_SetKey(Des3* des3, const byte* key, const byte* iv, int dir)
    {
        int ret;

        if (des3 == NULL || key == NULL) {
            return BAD_FUNC_ARG;
        }

        ret = wc_Des_InitSEC();
        if (ret != 0)
            return ret;

        XMEMCPY(des3->key[0], key, DES3_KEYLEN);
        setParity((byte *)des3->key[0], DES3_KEYLEN);

        if (iv) {
            XMEMCPY(des3->reg, iv, DES3_IVLEN);
        }   else {
            XMEMSET(des3->reg, 0x0, DES3_IVLEN);
        }
        return 0;

    }
#elif defined(FREESCALE_LTC_DES)

    #include "fsl_ltc.h"
    int wc_Des_SetKey(Des* des, const byte* key, const byte* iv, int dir)
    {
        byte* dkey;

        if (des == NULL || key == NULL) {
            return BAD_FUNC_ARG;
        }

        dkey = (byte*)des->key;

        XMEMCPY(dkey, key, 8);

        wc_Des_SetIV(des, iv);

        return 0;
    }

    int wc_Des3_SetKey(Des3* des, const byte* key, const byte* iv, int dir)
    {
        int ret = 0;
        byte* dkey1;
        byte* dkey2;
        byte* dkey3;

        if (des == NULL || key == NULL) {
            return BAD_FUNC_ARG;
        }

        dkey1 = (byte*)des->key[0];
        dkey2 = (byte*)des->key[1];
        dkey3 = (byte*)des->key[2];

        XMEMCPY(dkey1, key, 8);         /* set key 1 */
        XMEMCPY(dkey2, key + 8, 8);     /* set key 2 */
        XMEMCPY(dkey3, key + 16, 8);    /* set key 3 */

        ret = wc_Des3_SetIV(des, iv);
        if (ret != 0)
            return ret;

        return ret;
    }

    /* key2 and key3 are NULL for single DES */
    static int wc_Des_LtcCbc(byte* out, const byte* in, word32 sz, byte* iv,
        const byte* key1, const byte* key2, const byte* key3, int dir)
    {
        status_t status;
        int ret;
        byte nextIv[DES_BLOCK_SIZE];

        if (sz % DES_BLOCK_SIZE != 0)
            return BAD_LENGTH_E;
        if (sz == 0)
            return 0;

        /* in may alias out, so save the last ciphertext block first */
        if (dir == DES_DECRYPTION)
            XMEMCPY(nextIv, in + sz - DES_BLOCK_SIZE, DES_BLOCK_SIZE);

        ret = wolfSSL_CryptHwMutexLock();
        if (ret != 0)
            return ret;
        if (dir == DES_ENCRYPTION) {
            if (key2 == NULL)
                status = LTC_DES_EncryptCbc(LTC_BASE, in, out, sz, iv, key1);
            else
                status = LTC_DES3_EncryptCbc(LTC_BASE, in, out, sz, iv, key1,
                    key2, key3);
        }
        else {
            if (key2 == NULL)
                status = LTC_DES_DecryptCbc(LTC_BASE, in, out, sz, iv, key1);
            else
                status = LTC_DES3_DecryptCbc(LTC_BASE, in, out, sz, iv, key1,
                    key2, key3);
        }
        wolfSSL_CryptHwMutexUnLock();

        if (status != kStatus_Success)
            return -1;

        /* store iv for next call */
        if (dir == DES_ENCRYPTION)
            XMEMCPY(nextIv, out + sz - DES_BLOCK_SIZE, DES_BLOCK_SIZE);
        XMEMCPY(iv, nextIv, DES_BLOCK_SIZE);

        return 0;
    }

    int wc_Des_CbcEncrypt(Des* des, byte* out, const byte* in, word32 sz)
    {
        if (des == NULL || out == NULL || in == NULL)
            return BAD_FUNC_ARG;

        return wc_Des_LtcCbc(out, in, sz, (byte*)des->reg, (byte*)des->key,
            NULL, NULL, DES_ENCRYPTION);
    }

    int wc_Des_CbcDecrypt(Des* des, byte* out, const byte* in, word32 sz)
    {
        if (des == NULL || out == NULL || in == NULL)
            return BAD_FUNC_ARG;

        return wc_Des_LtcCbc(out, in, sz, (byte*)des->reg, (byte*)des->key,
            NULL, NULL, DES_DECRYPTION);
    }

    int wc_Des3_CbcEncrypt(Des3* des, byte* out, const byte* in, word32 sz)
    {
        if (des == NULL || out == NULL || in == NULL)
            return BAD_FUNC_ARG;

        return wc_Des_LtcCbc(out, in, sz, (byte*)des->reg, (byte*)des->key[0],
            (byte*)des->key[1], (byte*)des->key[2], DES_ENCRYPTION);
    }

    int wc_Des3_CbcDecrypt(Des3* des, byte* out, const byte* in, word32 sz)
    {
        if (des == NULL || out == NULL || in == NULL)
            return BAD_FUNC_ARG;

        return wc_Des_LtcCbc(out, in, sz, (byte*)des->reg, (byte*)des->key[0],
            (byte*)des->key[1], (byte*)des->key[2], DES_DECRYPTION);
    }

#elif defined(FREESCALE_MMCAU)
    /*
     * Freescale mmCAU hardware DES/3DES support through the CAU/mmCAU library.
     * Documentation located in ColdFire/ColdFire+ CAU and Kinetis mmCAU
     * Software Library User Guide (See note in README).
     */
    #ifdef FREESCALE_MMCAU_CLASSIC
        #include "cau_api.h"
    #else
        #include "fsl_mmcau.h"
    #endif

    const unsigned char parityLookup[128] = {
        1,0,0,1,0,1,1,0,0,1,1,0,1,0,0,1,0,1,1,0,1,0,0,1,1,0,0,1,0,1,1,0,
        0,1,1,0,1,0,0,1,1,0,0,1,0,1,1,0,1,0,0,1,0,1,1,0,0,1,1,0,1,0,0,1,
        0,1,1,0,1,0,0,1,1,0,0,1,0,1,1,0,1,0,0,1,0,1,1,0,0,1,1,0,1,0,0,1,
        1,0,0,1,0,1,1,0,0,1,1,0,1,0,0,1,0,1,1,0,1,0,0,1,1,0,0,1,0,1,1,0
     };

    int wc_Des_SetKey(Des* des, const byte* key, const byte* iv, int dir)
    {
        int i = 0;
        byte* dkey;


        if (des == NULL || key == NULL) {
            return BAD_FUNC_ARG;
        }

        dkey = (byte*)des->key;

        XMEMCPY(dkey, key, 8);

        wc_Des_SetIV(des, iv);

        /* fix key parity, if needed */
        for (i = 0; i < 8; i++) {
            dkey[i] = ((dkey[i] & 0xFE) | parityLookup[dkey[i] >> 1]);
        }

        return 0;
    }

    int wc_Des3_SetKey(Des3* des, const byte* key, const byte* iv, int dir)
    {
        int i = 0, ret = 0;
        byte* dkey1;
        byte* dkey2;
        byte* dkey3;

        if (des == NULL || key == NULL) {
            return BAD_FUNC_ARG;
        }

        dkey1 = (byte*)des->key[0];
        dkey2 = (byte*)des->key[1];
        dkey3 = (byte*)des->key[2];

        XMEMCPY(dkey1, key, 8);         /* set key 1 */
        XMEMCPY(dkey2, key + 8, 8);     /* set key 2 */
        XMEMCPY(dkey3, key + 16, 8);    /* set key 3 */

        ret = wc_Des3_SetIV(des, iv);
        if (ret != 0)
            return ret;

        /* fix key parity if needed */
        for (i = 0; i < 8; i++)
           dkey1[i] = ((dkey1[i] & 0xFE) | parityLookup[dkey1[i] >> 1]);

        for (i = 0; i < 8; i++)
           dkey2[i] = ((dkey2[i] & 0xFE) | parityLookup[dkey2[i] >> 1]);

        for (i = 0; i < 8; i++)
           dkey3[i] = ((dkey3[i] & 0xFE) | parityLookup[dkey3[i] >> 1]);

        des->keySet = 1;

        return ret;
    }

    int wc_Des_CbcEncrypt(Des* des, byte* out, const byte* in, word32 sz)
    {
        int offset = 0;
        int len = sz;
        int ret = 0;
        byte *iv;
        byte temp_block[DES_BLOCK_SIZE];

        if (des == NULL || out == NULL || in == NULL) {
            return BAD_FUNC_ARG;
        }

        iv = (byte*)des->reg;

    #ifdef FREESCALE_MMCAU_CLASSIC
        if ((wc_ptr_t)out % WOLFSSL_MMCAU_ALIGNMENT) {
            WOLFSSL_MSG("Bad cau_des_encrypt alignment");
            return BAD_ALIGN_E;
        }
    #endif

        if (sz & (DES_BLOCK_SIZE - 1)) {
            WOLFSSL_MSG("Buffer length was not a multiple of DES block size");
            return BAD_LENGTH_E;
        }

        while (len > 0)
        {
            XMEMCPY(temp_block, in + offset, DES_BLOCK_SIZE);

            /* XOR block with IV for CBC */
            xorbuf(temp_block, iv, DES_BLOCK_SIZE);

            ret = wolfSSL_CryptHwMutexLock();
            if(ret != 0) {
                return ret;
            }
        #ifdef FREESCALE_MMCAU_CLASSIC
            cau_des_encrypt(temp_block, (byte*)des->key, out + offset);
        #else
            MMCAU_DES_EncryptEcb(temp_block, (byte*)des->key, out + offset);
        #endif
            wolfSSL_CryptHwMutexUnLock();

            len    -= DES_BLOCK_SIZE;
            offset += DES_BLOCK_SIZE;

            /* store IV for next block */
            XMEMCPY(iv, out + offset - DES_BLOCK_SIZE, DES_BLOCK_SIZE);
        }

        return ret;
    }

    int wc_Des_CbcDecrypt(Des* des, byte* out, const byte* in, word32 sz)
    {
        int offset = 0;
        int len = sz;
        int ret = 0;
        byte* iv;
        byte temp_block[DES_BLOCK_SIZE];

        if (des == NULL || out == NULL || in == NULL) {
            return BAD_FUNC_ARG;
        }

        iv = (byte*)des->reg;

    #ifdef FREESCALE_MMCAU_CLASSIC
        if ((wc_ptr_t)out % WOLFSSL_MMCAU_ALIGNMENT) {
            WOLFSSL_MSG("Bad cau_des_decrypt alignment");
            return BAD_ALIGN_E;
        }
    #endif

        if (sz & (DES_BLOCK_SIZE - 1)) {
            WOLFSSL_MSG("Buffer length was not a multiple of DES block size");
            return BAD_LENGTH_E;
        }

        while (len > 0)
        {
            XMEMCPY(temp_block, in + offset, DES_BLOCK_SIZE);

            ret = wolfSSL_CryptHwMutexLock();
            if(ret != 0) {
                return ret;
            }

        #ifdef FREESCALE_MMCAU_CLASSIC
            cau_des_decrypt(in + offset, (byte*)des->key, out + offset);
        #else
            MMCAU_DES_DecryptEcb(in + offset, (byte*)des->key, out + offset);
        #endif
            wolfSSL_CryptHwMutexUnLock();

            /* XOR block with IV for CBC */
            xorbuf(out + offset, iv, DES_BLOCK_SIZE);

            /* store IV for next block */
            XMEMCPY(iv, temp_block, DES_BLOCK_SIZE);

            len     -= DES_BLOCK_SIZE;
            offset += DES_BLOCK_SIZE;
        }

        return ret;
    }

    int wc_Des3_CbcEncrypt(Des3* des, byte* out, const byte* in, word32 sz)
    {
        int offset = 0;
        int len = sz;
        int ret = 0;

        byte *iv;
        byte temp_block[DES_BLOCK_SIZE];

        if (des == NULL || out == NULL || in == NULL) {
            return BAD_FUNC_ARG;
        }

        iv = (byte*)des->reg;

    #ifdef FREESCALE_MMCAU_CLASSIC
        if ((wc_ptr_t)out % WOLFSSL_MMCAU_ALIGNMENT) {
            WOLFSSL_MSG("Bad 3ede cau_des_encrypt alignment");
            return BAD_ALIGN_E;
        }
    #endif

        if (sz & (DES_BLOCK_SIZE - 1)) {
            WOLFSSL_MSG("Buffer length was not a multiple of DES block size");
            return BAD_LENGTH_E;
        }

        while (len > 0)
        {
            XMEMCPY(temp_block, in + offset, DES_BLOCK_SIZE);

            /* XOR block with IV for CBC */
            xorbuf(temp_block, iv, DES_BLOCK_SIZE);

            ret = wolfSSL_CryptHwMutexLock();
            if(ret != 0) {
                return ret;
            }
    #ifdef FREESCALE_MMCAU_CLASSIC
            cau_des_encrypt(temp_block,   (byte*)des->key[0], out + offset);
            cau_des_decrypt(out + offset, (byte*)des->key[1], out + offset);
            cau_des_encrypt(out + offset, (byte*)des->key[2], out + offset);
    #else
            MMCAU_DES_EncryptEcb(temp_block  , (byte*)des->key[0], out + offset);
            MMCAU_DES_DecryptEcb(out + offset, (byte*)des->key[1], out + offset);
            MMCAU_DES_EncryptEcb(out + offset, (byte*)des->key[2], out + offset);
    #endif
            wolfSSL_CryptHwMutexUnLock();

            len    -= DES_BLOCK_SIZE;
            offset += DES_BLOCK_SIZE;

            /* store IV for next block */
            XMEMCPY(iv, out + offset - DES_BLOCK_SIZE, DES_BLOCK_SIZE);
        }

        return ret;
    }

    int wc_Des3_CbcDecrypt(Des3* des, byte* out, const byte* in, word32 sz)
    {
        int offset = 0;
        int len = sz;
        int ret = 0;

        byte* iv;
        byte temp_block[DES_BLOCK_SIZE];

        if (des == NULL || out == NULL || in == NULL) {
            return BAD_FUNC_ARG;
        }

        iv = (byte*)des->reg;

    #ifdef FREESCALE_MMCAU_CLASSIC
        if ((wc_ptr_t)out % WOLFSSL_MMCAU_ALIGNMENT) {
            WOLFSSL_MSG("Bad 3ede cau_des_decrypt alignment");
            return BAD_ALIGN_E;
        }
    #endif

        if (sz & (DES_BLOCK_SIZE - 1)) {
            WOLFSSL_MSG("Buffer length was not a multiple of DES block size");
            return BAD_LENGTH_E;
        }

        while (len > 0)
        {
            XMEMCPY(temp_block, in + offset, DES_BLOCK_SIZE);

            ret = wolfSSL_CryptHwMutexLock();
            if(ret != 0) {
                return ret;
            }
        #ifdef FREESCALE_MMCAU_CLASSIC
            cau_des_decrypt(in + offset,  (byte*)des->key[2], out + offset);
            cau_des_encrypt(out + offset, (byte*)des->key[1], out + offset);
            cau_des_decrypt(out + offset, (byte*)des->key[0], out + offset);
        #else
            MMCAU_DES_DecryptEcb(in + offset , (byte*)des->key[2], out + offset);
            MMCAU_DES_EncryptEcb(out + offset, (byte*)des->key[1], out + offset);
            MMCAU_DES_DecryptEcb(out + offset, (byte*)des->key[0], out + offset);
        #endif
            wolfSSL_CryptHwMutexUnLock();

            /* XOR block with IV for CBC */
            xorbuf(out + offset, iv, DES_BLOCK_SIZE);

            /* store IV for next block */
            XMEMCPY(iv, temp_block, DES_BLOCK_SIZE);

            len    -= DES_BLOCK_SIZE;
            offset += DES_BLOCK_SIZE;
        }

        return ret;
    }


#ifdef WOLFSSL_DES_ECB
    /* One block, compatibility only */
    int wc_Des_EcbEncrypt(Des* des, byte* out, const byte* in, word32 sz)
    {
        int offset = 0;
        int len = sz;
        int ret = 0;
        byte temp_block[DES_BLOCK_SIZE];

        if (des == NULL || out == NULL || in == NULL) {
            return BAD_FUNC_ARG;
        }

    #ifdef FREESCALE_MMCAU_CLASSIC
        if ((wc_ptr_t)out % WOLFSSL_MMCAU_ALIGNMENT) {
            WOLFSSL_MSG("Bad cau_des_encrypt alignment");
            return BAD_ALIGN_E;
        }
    #endif

        if (sz & (DES_BLOCK_SIZE - 1)) {
            WOLFSSL_MSG("Buffer length was not a multiple of DES block size");
            return BAD_LENGTH_E;
        }

        while (len > 0)
        {
            XMEMCPY(temp_block, in + offset, DES_BLOCK_SIZE);

            ret = wolfSSL_CryptHwMutexLock();
            if (ret != 0) {
                return ret;
            }
        #ifdef FREESCALE_MMCAU_CLASSIC
            cau_des_encrypt(temp_block, (byte*)des->key, out + offset);
        #else
            MMCAU_DES_EncryptEcb(temp_block, (byte*)des->key, out + offset);
        #endif
            wolfSSL_CryptHwMutexUnLock();

            len    -= DES_BLOCK_SIZE;
            offset += DES_BLOCK_SIZE;

        }
       return ret;

    }

    int wc_Des_EcbDecrypt(Des* des, byte* out, const byte* in, word32 sz)
    {
        int offset = 0;
        int len = sz;
        int ret = 0;
        byte temp_block[DES_BLOCK_SIZE];

        if (des == NULL || out == NULL || in == NULL) {
            return BAD_FUNC_ARG;
        }

    #ifdef FREESCALE_MMCAU_CLASSIC
        if ((wc_ptr_t)out % WOLFSSL_MMCAU_ALIGNMENT) {
            WOLFSSL_MSG("Bad cau_des_decrypt alignment");
            return BAD_ALIGN_E;
        }
    #endif

        if (sz & (DES_BLOCK_SIZE - 1)) {
            WOLFSSL_MSG("Buffer length was not a multiple of DES block size");
            return BAD_LENGTH_E;
        }

        while (len > 0)
        {
            XMEMCPY(temp_block, in + offset, DES_BLOCK_SIZE);

            ret = wolfSSL_CryptHwMutexLock();
            if (ret != 0) {
                return ret;
            }

        #ifdef FREESCALE_MMCAU_CLASSIC
            cau_des_decrypt(in + offset, (byte*)des->key, out + offset);
        #else
            MMCAU_DES_DecryptEcb(in + offset, (byte*)des->key, out + offset);
        #endif
            wolfSSL_CryptHwMutexUnLock();

            len    -= DES_BLOCK_SIZE;
            offset += DES_BLOCK_SIZE;
        }

        return ret;
    }

    int wc_Des3_EcbEncrypt(Des3* des, byte* out, const byte* in, word32 sz)
    {
        int offset = 0;
        int len = sz;
        int ret = 0;

        byte temp_block[DES_BLOCK_SIZE];

        if (des == NULL || out == NULL || in == NULL) {
            return BAD_FUNC_ARG;
        }

        if (!des->keySet) {
            return MISSING_KEY;
        }

        if (sz & (DES_BLOCK_SIZE - 1)) {
            WOLFSSL_MSG("Buffer length was not a multiple of DES block size");
            return BAD_LENGTH_E;
        }

    #ifdef FREESCALE_MMCAU_CLASSIC
        if ((wc_ptr_t)out % WOLFSSL_MMCAU_ALIGNMENT) {
            WOLFSSL_MSG("Bad 3ede cau_des_encrypt alignment");
            return BAD_ALIGN_E;
        }
    #endif

        while (len > 0)
        {
            XMEMCPY(temp_block, in + offset, DES_BLOCK_SIZE);

            ret = wolfSSL_CryptHwMutexLock();
            if (ret != 0) {
                return ret;
            }
    #ifdef FREESCALE_MMCAU_CLASSIC
            cau_des_encrypt(temp_block,   (byte*)des->key[0], out + offset);
            cau_des_decrypt(out + offset, (byte*)des->key[1], out + offset);
            cau_des_encrypt(out + offset, (byte*)des->key[2], out + offset);
    #else
            MMCAU_DES_EncryptEcb(temp_block  , (byte*)des->key[0], out + offset);
            MMCAU_DES_DecryptEcb(out + offset, (byte*)des->key[1], out + offset);
            MMCAU_DES_EncryptEcb(out + offset, (byte*)des->key[2], out + offset);
    #endif
            wolfSSL_CryptHwMutexUnLock();

            len    -= DES_BLOCK_SIZE;
            offset += DES_BLOCK_SIZE;

        }

        return ret;
    }

    int wc_Des3_EcbDecrypt(Des3* des, byte* out, const byte* in, word32 sz)
    {
        int offset = 0;
        int len = sz;
        int ret = 0;

        byte temp_block[DES_BLOCK_SIZE];

        if (des == NULL || out == NULL || in == NULL) {
            return BAD_FUNC_ARG;
        }

        if (!des->keySet) {
            return MISSING_KEY;
        }

        if (sz & (DES_BLOCK_SIZE - 1)) {
            WOLFSSL_MSG("Buffer length was not a multiple of DES block size");
            return BAD_LENGTH_E;
        }

    #ifdef FREESCALE_MMCAU_CLASSIC
        if ((wc_ptr_t)out % WOLFSSL_MMCAU_ALIGNMENT) {
            WOLFSSL_MSG("Bad 3ede cau_des_decrypt alignment");
            return BAD_ALIGN_E;
        }
    #endif

        while (len > 0)
        {
            XMEMCPY(temp_block, in + offset, DES_BLOCK_SIZE);

            ret = wolfSSL_CryptHwMutexLock();
            if (ret != 0) {
                return ret;
            }
        #ifdef FREESCALE_MMCAU_CLASSIC
            cau_des_decrypt(in + offset,  (byte*)des->key[2], out + offset);
            cau_des_encrypt(out + offset, (byte*)des->key[1], out + offset);
            cau_des_decrypt(out + offset, (byte*)des->key[0], out + offset);
        #else
            MMCAU_DES_DecryptEcb(in + offset , (byte*)des->key[2], out + offset);
            MMCAU_DES_EncryptEcb(out + offset, (byte*)des->key[1], out + offset);
            MMCAU_DES_DecryptEcb(out + offset, (byte*)des->key[0], out + offset);
        #endif
            wolfSSL_CryptHwMutexUnLock();

            len    -= DES_BLOCK_SIZE;
            offset += DES_BLOCK_SIZE;
        }

        return ret;
    }
#endif /* WOLFSSL_DES_ECB */


#elif defined(WOLFSSL_PIC32MZ_CRYPT)

    /* PIC32MZ DES hardware requires size multiple of block size */
    #include <wolfssl/wolfcrypt/port/pic32/pic32mz-crypt.h>

    int wc_Des_SetKey(Des* des, const byte* key, const byte* iv, int dir)
    {
        if (des == NULL || key == NULL || iv == NULL)
            return BAD_FUNC_ARG;

        XMEMCPY(des->key, key, DES_KEYLEN);
        XMEMCPY(des->reg, iv, DES_IVLEN);

        return 0;
    }

    int wc_Des3_SetKey(Des3* des, const byte* key, const byte* iv, int dir)
    {
        if (des == NULL || key == NULL || iv == NULL)
            return BAD_FUNC_ARG;

        XMEMCPY(des->key[0], key, DES3_KEYLEN);
        XMEMCPY(des->reg, iv, DES3_IVLEN);

        des->keySet = 1;

        return 0;
    }

    int wc_Des_CbcEncrypt(Des* des, byte* out, const byte* in, word32 sz)
    {
        if (des == NULL || out == NULL || in == NULL)
            return BAD_FUNC_ARG;
        if (sz % DES_BLOCK_SIZE != 0)
            return BAD_LENGTH_E;

        return wc_Pic32DesCrypt(des->key, DES_KEYLEN, des->reg, DES_IVLEN,
            out, in, sz,
            PIC32_ENCRYPTION, PIC32_ALGO_DES, PIC32_CRYPTOALGO_CBC);
    }

    int wc_Des_CbcDecrypt(Des* des, byte* out, const byte* in, word32 sz)
    {
        if (des == NULL || out == NULL || in == NULL)
            return BAD_FUNC_ARG;
        if (sz % DES_BLOCK_SIZE != 0)
            return BAD_LENGTH_E;

        return wc_Pic32DesCrypt(des->key, DES_KEYLEN, des->reg, DES_IVLEN,
            out, in, sz,
            PIC32_DECRYPTION, PIC32_ALGO_DES, PIC32_CRYPTOALGO_CBC);
    }

    int wc_Des3_CbcEncrypt(Des3* des, byte* out, const byte* in, word32 sz)
    {
        if (des == NULL || out == NULL || in == NULL)
            return BAD_FUNC_ARG;
        if (sz % DES_BLOCK_SIZE != 0)
            return BAD_LENGTH_E;

        return wc_Pic32DesCrypt(des->key[0], DES3_KEYLEN, des->reg, DES3_IVLEN,
            out, in, sz,
            PIC32_ENCRYPTION, PIC32_ALGO_TDES, PIC32_CRYPTOALGO_TCBC);
    }

    int wc_Des3_CbcDecrypt(Des3* des, byte* out, const byte* in, word32 sz)
    {
        if (des == NULL || out == NULL || in == NULL)
            return BAD_FUNC_ARG;
        if (sz % DES_BLOCK_SIZE != 0)
            return BAD_LENGTH_E;

        return wc_Pic32DesCrypt(des->key[0], DES3_KEYLEN, des->reg, DES3_IVLEN,
            out, in, sz,
            PIC32_DECRYPTION, PIC32_ALGO_TDES, PIC32_CRYPTOALGO_TCBC);
    }

    #ifdef WOLFSSL_DES_ECB
        int wc_Des_EcbEncrypt(Des* des, byte* out, const byte* in, word32 sz)
        {
            word32 blocks = sz / DES_BLOCK_SIZE;

            if (des == NULL || out == NULL || in == NULL)
                return BAD_FUNC_ARG;

            return wc_Pic32DesCrypt(des->key, DES_KEYLEN, des->reg, DES_IVLEN,
                out, in, (blocks * DES_BLOCK_SIZE),
                    PIC32_ENCRYPTION, PIC32_ALGO_DES, PIC32_CRYPTOALGO_ECB);
        }

        int wc_Des3_EcbEncrypt(Des3* des, byte* out, const byte* in, word32 sz)
        {
            word32 blocks = sz / DES_BLOCK_SIZE;

            if (des == NULL || out == NULL || in == NULL)
                return BAD_FUNC_ARG;

            if (!des->keySet)
                return MISSING_KEY;

            return wc_Pic32DesCrypt(des->key[0], DES3_KEYLEN, des->reg, DES3_IVLEN,
                out, in, (blocks * DES_BLOCK_SIZE),
                PIC32_ENCRYPTION, PIC32_ALGO_TDES, PIC32_CRYPTOALGO_TECB);
        }
    #endif /* WOLFSSL_DES_ECB */

#else
    #define NEED_SOFT_DES

#endif


#ifdef NEED_SOFT_DES

    /* permuted choice table (key) */
    static const FLASH_QUALIFIER byte pc1[] = {
           57, 49, 41, 33, 25, 17,  9,
            1, 58, 50, 42, 34, 26, 18,
           10,  2, 59, 51, 43, 35, 27,
           19, 11,  3, 60, 52, 44, 36,

           63, 55, 47, 39, 31, 23, 15,
            7, 62, 54, 46, 38, 30, 22,
           14,  6, 61, 53, 45, 37, 29,
           21, 13,  5, 28, 20, 12,  4
    };

    /* number left rotations of pc1 */
    static const FLASH_QUALIFIER byte totrot[] = {
           1,2,4,6,8,10,12,14,15,17,19,21,23,25,27,28
    };

    /* permuted choice key (table) */
    static const FLASH_QUALIFIER byte pc2[] = {
           14, 17, 11, 24,  1,  5,
            3, 28, 15,  6, 21, 10,
           23, 19, 12,  4, 26,  8,
           16,  7, 27, 20, 13,  2,
           41, 52, 31, 37, 47, 55,
           30, 40, 51, 45, 33, 48,
           44, 49, 39, 56, 34, 53,
           46, 42, 50, 36, 29, 32
    };

    /* End of DES-defined tables */

    /* bit 0 is left-most in byte */
    static const FLASH_QUALIFIER int bytebit[] = {
        0200,0100,040,020,010,04,02,01
    };

    static const FLASH_QUALIFIER word32 Spbox[8][64] = {
    {   0x01010400,0x00000000,0x00010000,0x01010404,
        0x01010004,0x00010404,0x00000004,0x00010000,
        0x00000400,0x01010400,0x01010404,0x00000400,
        0x01000404,0x01010004,0x01000000,0x00000004,
        0x00000404,0x01000400,0x01000400,0x00010400,
        0x00010400,0x01010000,0x01010000,0x01000404,
        0x00010004,0x01000004,0x01000004,0x00010004,
        0x00000000,0x00000404,0x00010404,0x01000000,
        0x00010000,0x01010404,0x00000004,0x01010000,
        0x01010400,0x01000000,0x01000000,0x00000400,
        0x01010004,0x00010000,0x00010400,0x01000004,
        0x00000400,0x00000004,0x01000404,0x00010404,
        0x01010404,0x00010004,0x01010000,0x01000404,
        0x01000004,0x00000404,0x00010404,0x01010400,
        0x00000404,0x01000400,0x01000400,0x00000000,
        0x00010004,0x00010400,0x00000000,0x01010004},
    {   0x80108020,0x80008000,0x00008000,0x00108020,
        0x00100000,0x00000020,0x80100020,0x80008020,
        0x80000020,0x80108020,0x80108000,0x80000000,
        0x80008000,0x00100000,0x00000020,0x80100020,
        0x00108000,0x00100020,0x80008020,0x00000000,
        0x80000000,0x00008000,0x00108020,0x80100000,
        0x00100020,0x80000020,0x00000000,0x00108000,
        0x00008020,0x80108000,0x80100000,0x00008020,
        0x00000000,0x00108020,0x80100020,0x00100000,
        0x80008020,0x80100000,0x80108000,0x00008000,
        0x80100000,0x80008000,0x00000020,0x80108020,
        0x00108020,0x00000020,0x00008000,0x80000000,
        0x00008020,0x80108000,0x00100000,0x80000020,
        0x00100020,0x80008020,0x80000020,0x00100020,
        0x00108000,0x00000000,0x80008000,0x00008020,
        0x80000000,0x80100020,0x80108020,0x00108000},
    {   0x00000208,0x08020200,0x00000000,0x08020008,
        0x08000200,0x00000000,0x00020208,0x08000200,
        0x00020008,0x08000008,0x08000008,0x00020000,
        0x08020208,0x00020008,0x08020000,0x00000208,
        0x08000000,0x00000008,0x08020200,0x00000200,
        0x00020200,0x08020000,0x08020008,0x00020208,
        0x08000208,0x00020200,0x00020000,0x08000208,
        0x00000008,0x08020208,0x00000200,0x08000000,
        0x08020200,0x08000000,0x00020008,0x00000208,
        0x00020000,0x08020200,0x08000200,0x00000000,
        0x00000200,0x00020008,0x08020208,0x08000200,
        0x08000008,0x00000200,0x00000000,0x08020008,
        0x08000208,0x00020000,0x08000000,0x08020208,
        0x00000008,0x00020208,0x00020200,0x08000008,
        0x08020000,0x08000208,0x00000208,0x08020000,
        0x00020208,0x00000008,0x08020008,0x00020200},
    {   0x00802001,0x00002081,0x00002081,0x00000080,
        0x00802080,0x00800081,0x00800001,0x00002001,
        0x00000000,0x00802000,0x00802000,0x00802081,
        0x00000081,0x00000000,0x00800080,0x00800001,
        0x00000001,0x00002000,0x00800000,0x00802001,
        0x00000080,0x00800000,0x00002001,0x00002080,
        0x00800081,0x00000001,0x00002080,0x00800080,
        0x00002000,0x00802080,0x00802081,0x00000081,
        0x00800080,0x00800001,0x00802000,0x00802081,
        0x00000081,0x00000000,0x00000000,0x00802000,
        0x00002080,0x00800080,0x00800081,0x00000001,
        0x00802001,0x00002081,0x00002081,0x00000080,
        0x00802081,0x00000081,0x00000001,0x00002000,
        0x00800001,0x00002001,0x00802080,0x00800081,
        0x00002001,0x00002080,0x00800000,0x00802001,
        0x00000080,0x00800000,0x00002000,0x00802080},
    {   0x00000100,0x02080100,0x02080000,0x42000100,
        0x00080000,0x00000100,0x40000000,0x02080000,
        0x40080100,0x00080000,0x02000100,0x40080100,
        0x42000100,0x42080000,0x00080100,0x40000000,
        0x02000000,0x40080000,0x40080000,0x00000000,
        0x40000100,0x42080100,0x42080100,0x02000100,
        0x42080000,0x40000100,0x00000000,0x42000000,
        0x02080100,0x02000000,0x42000000,0x00080100,
        0x00080000,0x42000100,0x00000100,0x02000000,
        0x40000000,0x02080000,0x42000100,0x40080100,
        0x02000100,0x40000000,0x42080000,0x02080100,
        0x40080100,0x00000100,0x02000000,0x42080000,
        0x42080100,0x00080100,0x42000000,0x42080100,
        0x02080000,0x00000000,0x40080000,0x42000000,
        0x00080100,0x02000100,0x40000100,0x00080000,
        0x00000000,0x40080000,0x02080100,0x40000100},
    {   0x20000010,0x20400000,0x00004000,0x20404010,
        0x20400000,0x00000010,0x20404010,0x00400000,
        0x20004000,0x00404010,0x00400000,0x20000010,
        0x00400010,0x20004000,0x20000000,0x00004010,
        0x00000000,0x00400010,0x20004010,0x00004000,
        0x00404000,0x20004010,0x00000010,0x20400010,
        0x20400010,0x00000000,0x00404010,0x20404000,
        0x00004010,0x00404000,0x20404000,0x20000000,
        0x20004000,0x00000010,0x20400010,0x00404000,
        0x20404010,0x00400000,0x00004010,0x20000010,
        0x00400000,0x20004000,0x20000000,0x00004010,
        0x20000010,0x20404010,0x00404000,0x20400000,
        0x00404010,0x20404000,0x00000000,0x20400010,
        0x00000010,0x00004000,0x20400000,0x00404010,
        0x00004000,0x00400010,0x20004010,0x00000000,
        0x20404000,0x20000000,0x00400010,0x20004010},
    {   0x00200000,0x04200002,0x04000802,0x00000000,
        0x00000800,0x04000802,0x00200802,0x04200800,
        0x04200802,0x00200000,0x00000000,0x04000002,
        0x00000002,0x04000000,0x04200002,0x00000802,
        0x04000800,0x00200802,0x00200002,0x04000800,
        0x04000002,0x04200000,0x04200800,0x00200002,
        0x04200000,0x00000800,0x00000802,0x04200802,
        0x00200800,0x00000002,0x04000000,0x00200800,
        0x04000000,0x00200800,0x00200000,0x04000802,
        0x04000802,0x04200002,0x04200002,0x00000002,
        0x00200002,0x04000000,0x04000800,0x00200000,
        0x04200800,0x00000802,0x00200802,0x04200800,
        0x00000802,0x04000002,0x04200802,0x04200000,
        0x00200800,0x00000000,0x00000002,0x04200802,
        0x00000000,0x00200802,0x04200000,0x00000800,
        0x04000002,0x04000800,0x00000800,0x00200002},
    {   0x10001040,0x00001000,0x00040000,0x10041040,
        0x10000000,0x10001040,0x00000040,0x10000000,
        0x00040040,0x10040000,0x10041040,0x00041000,
        0x10041000,0x00041040,0x00001000,0x00000040,
        0x10040000,0x10000040,0x10001000,0x00001040,
        0x00041000,0x00040040,0x10040040,0x10041000,
        0x00001040,0x00000000,0x00000000,0x10040040,
        0x10000040,0x10001000,0x00041040,0x00040000,
        0x00041040,0x00040000,0x10041000,0x00001000,
        0x00000040,0x10040040,0x00001000,0x00041040,
        0x10001000,0x00000040,0x10000040,0x10040000,
        0x10040040,0x10000000,0x00040000,0x10001040,
        0x00000000,0x10041040,0x00040040,0x10000040,
        0x10040000,0x10001000,0x10001040,0x00000000,
        0x10041040,0x00041000,0x00041000,0x00001040,
        0x00001040,0x00040040,0x10000000,0x10041000}
    };

    static WC_INLINE void IPERM(word32* left, word32* right)
    {
        word32 work;

        *right = rotlFixed(*right, 4U);
        work = (*left ^ *right) & 0xf0f0f0f0;
        *left ^= work;

        *right = rotrFixed(*right^work, 20U);
        work = (*left ^ *right) & 0xffff0000;
        *left ^= work;

        *right = rotrFixed(*right^work, 18U);
        work = (*left ^ *right) & 0x33333333;
        *left ^= work;

        *right = rotrFixed(*right^work, 6U);
        work = (*left ^ *right) & 0x00ff00ff;
        *left ^= work;

        *right = rotlFixed(*right^work, 9U);
        work = (*left ^ *right) & 0xaaaaaaaa;
        *left = rotlFixed(*left^work, 1U);
        *right ^= work;
    }

    static WC_INLINE void FPERM(word32* left, word32* right)
    {
        word32 work;

        *right = rotrFixed(*right, 1U);
        work = (*left ^ *right) & 0xaaaaaaaa;
        *right ^= work;

        *left = rotrFixed(*left^work, 9U);
        work = (*left ^ *right) & 0x00ff00ff;
        *right ^= work;

        *left = rotlFixed(*left^work, 6U);
        work = (*left ^ *right) & 0x33333333;
        *right ^= work;

        *left = rotlFixed(*left^work, 18U);
        work = (*left ^ *right) & 0xffff0000;
        *right ^= work;

        *left = rotlFixed(*left^work, 20U);
        work = (*left ^ *right) & 0xf0f0f0f0;
        *right ^= work;

        *left = rotrFixed(*left^work, 4U);
    }

    static int DesSetKey(const byte* key, int dir, word32* out)
    {
        #define DES_KEY_BUFFER_SIZE (56+56+8)
    #ifdef WOLFSSL_SMALL_STACK
        byte* buffer = (byte*)XMALLOC(DES_KEY_BUFFER_SIZE, NULL, DYNAMIC_TYPE_TMP_BUFFER);

        if (buffer == NULL)
            return MEMORY_E;
    #else
        byte buffer[DES_KEY_BUFFER_SIZE];
    #endif

        {
            byte* const  pc1m = buffer;            /* place to modify pc1 into */
            byte* const  pcr  = pc1m + 56;         /* place to rotate pc1 into */
            byte* const  ks   = pcr  + 56;
            int i, j, l;
            int          m;

            for (j = 0; j < 56; j++) {             /* convert pc1 to bits of key  */
                l = pc1[j] - 1;                    /* integer bit location        */
                m = l & 07;                        /* find bit                    */
                pc1m[j] = (key[l >> 3] &           /* find which key byte l is in */
                    bytebit[m])                    /* and which bit of that byte  */
                    ? 1 : 0;                       /* and store 1-bit result      */
            }

            for (i = 0; i < 16; i++) {            /* key chunk for each iteration */
                XMEMSET(ks, 0, 8);                /* Clear key schedule */

                /* rotate left and right halves independently */
                for (j = 0; j < 28; j++) {   /* rotate pc1 the right amount */
                    l = (j + totrot[i]) % 28;
                    pcr[j]      = pc1m[l];
                    pcr[j + 28] = pc1m[l + 28];
                }

                for (j = 0; j < 48; j++) { /* select bits individually */
                    byte bit;
                    byte mask;
                    bit =
                        (byte)(pcr[pc2[j] - 1]); /* all pcr values are either 0
                                                    or 1 */
                    mask = (byte)(0 - bit);   /* mask is either 0xFF or 0x00 */
                    /* only set to bytebit value if bit == 1 */
                    ks[j/6] |=
                        (byte)((bytebit[j % 6] >> 2) & mask);
                }

                /* Now convert to odd/even interleaved form for use in F */
                out[2*i] = ((word32) ks[0] << 24)
                         | ((word32) ks[2] << 16)
                         | ((word32) ks[4] << 8)
                         | ((word32) ks[6]);

                out[2*i + 1] = ((word32) ks[1] << 24)
                             | ((word32) ks[3] << 16)
                             | ((word32) ks[5] << 8)
                             | ((word32) ks[7]);
            }

            /* reverse key schedule order */
            if (dir == DES_DECRYPTION) {
                for (i = 0; i < 16; i += 2) {
                    word32 swap = out[i];
                    out[i] = out[DES_KS_SIZE - 2 - i];
                    out[DES_KS_SIZE - 2 - i] = swap;

                    swap = out[i + 1];
                    out[i + 1] = out[DES_KS_SIZE - 1 - i];
                    out[DES_KS_SIZE - 1 - i] = swap;
                }
            }

            WC_FREE_VAR_EX(buffer, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        }

        return 0;
    }

    int wc_Des_SetKey(Des* des, const byte* key, const byte* iv, int dir)
    {
        wc_Des_SetIV(des, iv);

        return DesSetKey(key, dir, des->key);
    }

    int wc_Des3_SetKey(Des3* des, const byte* key, const byte* iv, int dir)
    {
        int ret;

        if (des == NULL || key == NULL || dir < 0) {
            return BAD_FUNC_ARG;
        }

        XMEMSET(des->key, 0, sizeof(*(des->key)));
        XMEMSET(des->reg, 0, sizeof(*(des->reg)));
        XMEMSET(des->tmp, 0, sizeof(*(des->tmp)));

    #if defined(WOLF_CRYPTO_CB) || \
        (defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_ASYNC_ENABLE_3DES))
        #ifdef WOLF_CRYPTO_CB
        if (des->devId != INVALID_DEVID)
        #endif
        {
            XMEMCPY(des->devKey, key, DES3_KEYLEN);
        }
    #endif

        ret = DesSetKey(key + (dir == DES_ENCRYPTION ? 0:16), dir, des->key[0]);
        if (ret != 0)
            return ret;

        ret = DesSetKey(key + 8, !dir, des->key[1]);
        if (ret != 0)
            return ret;

        ret = DesSetKey(key + (dir == DES_DECRYPTION ? 0:16), dir, des->key[2]);
        if (ret != 0)
            return ret;

        des->keySet = 1;

        return wc_Des3_SetIV(des, iv);
    }

    static void DesRawProcessBlock(word32* lIn, word32* rIn, const word32* kptr)
    {
        word32 l = *lIn, r = *rIn, i;

        for (i=0; i<8; i++)
        {
            word32 work = rotrFixed(r, 4U) ^ kptr[4*i+0];
            l ^= Spbox[6][(work) & 0x3f]
              ^  Spbox[4][(work >> 8) & 0x3f]
              ^  Spbox[2][(work >> 16) & 0x3f]
              ^  Spbox[0][(work >> 24) & 0x3f];
            work = r ^ kptr[4*i+1];
            l ^= Spbox[7][(work) & 0x3f]
              ^  Spbox[5][(work >> 8) & 0x3f]
              ^  Spbox[3][(work >> 16) & 0x3f]
              ^  Spbox[1][(work >> 24) & 0x3f];

            work = rotrFixed(l, 4U) ^ kptr[4*i+2];
            r ^= Spbox[6][(work) & 0x3f]
              ^  Spbox[4][(work >> 8) & 0x3f]
              ^  Spbox[2][(work >> 16) & 0x3f]
              ^  Spbox[0][(work >> 24) & 0x3f];
            work = l ^ kptr[4*i+3];
            r ^= Spbox[7][(work) & 0x3f]
              ^  Spbox[5][(work >> 8) & 0x3f]
              ^  Spbox[3][(work >> 16) & 0x3f]
              ^  Spbox[1][(work >> 24) & 0x3f];
        }

        *lIn = l; *rIn = r;
    }

    static void DesProcessBlock(Des* des, const byte* in, byte* out)
    {
        word32 l = 0, r = 0;

        XMEMCPY(&l, in, sizeof(l));
        XMEMCPY(&r, in + sizeof(l), sizeof(r));
        #ifdef LITTLE_ENDIAN_ORDER
            l = ByteReverseWord32(l);
            r = ByteReverseWord32(r);
        #endif
        IPERM(&l,&r);

        DesRawProcessBlock(&l, &r, des->key);

        FPERM(&l,&r);
        #ifdef LITTLE_ENDIAN_ORDER
            l = ByteReverseWord32(l);
            r = ByteReverseWord32(r);
        #endif
        XMEMCPY(out, &r, sizeof(r));
        XMEMCPY(out + sizeof(r), &l, sizeof(l));
    }

    static void Des3ProcessBlock(Des3* des, const byte* in, byte* out)
    {
        word32 l = 0, r = 0;

        XMEMCPY(&l, in, sizeof(l));
        XMEMCPY(&r, in + sizeof(l), sizeof(r));
        #ifdef LITTLE_ENDIAN_ORDER
            l = ByteReverseWord32(l);
            r = ByteReverseWord32(r);
        #endif
        IPERM(&l,&r);

        DesRawProcessBlock(&l, &r, des->key[0]);
        DesRawProcessBlock(&r, &l, des->key[1]);
        DesRawProcessBlock(&l, &r, des->key[2]);

        FPERM(&l,&r);
        #ifdef LITTLE_ENDIAN_ORDER
            l = ByteReverseWord32(l);
            r = ByteReverseWord32(r);
        #endif
        XMEMCPY(out, &r, sizeof(r));
        XMEMCPY(out + sizeof(r), &l, sizeof(l));
    }

    int wc_Des_CbcEncrypt(Des* des, byte* out, const byte* in, word32 sz)
    {
        word32 blocks;

        if (des == NULL || out == NULL || in == NULL) {
            return BAD_FUNC_ARG;
        }

        if (sz % DES_BLOCK_SIZE != 0) {
            return BAD_LENGTH_E;
        }

        blocks = sz / DES_BLOCK_SIZE;
        while (blocks--) {
            xorbuf((byte*)des->reg, in, DES_BLOCK_SIZE);
            DesProcessBlock(des, (byte*)des->reg, (byte*)des->reg);
            XMEMCPY(out, des->reg, DES_BLOCK_SIZE);

            out += DES_BLOCK_SIZE;
            in  += DES_BLOCK_SIZE;
        }
        return 0;
    }

    int wc_Des_CbcDecrypt(Des* des, byte* out, const byte* in, word32 sz)
    {
        word32 blocks;

        if (des == NULL || out == NULL || in == NULL) {
            return BAD_FUNC_ARG;
        }

        if (sz % DES_BLOCK_SIZE != 0) {
            return BAD_LENGTH_E;
        }

        blocks = sz / DES_BLOCK_SIZE;
        while (blocks--) {
            XMEMCPY(des->tmp, in, DES_BLOCK_SIZE);
            DesProcessBlock(des, (byte*)des->tmp, out);
            xorbuf(out, (byte*)des->reg, DES_BLOCK_SIZE);
            XMEMCPY(des->reg, des->tmp, DES_BLOCK_SIZE);

            out += DES_BLOCK_SIZE;
            in  += DES_BLOCK_SIZE;
        }
        return 0;
    }

    int wc_Des3_CbcEncrypt(Des3* des, byte* out, const byte* in, word32 sz)
    {
        word32 blocks;

        if (des == NULL || out == NULL || in == NULL) {
            return BAD_FUNC_ARG;
        }

        if (sz % DES_BLOCK_SIZE != 0) {
            return BAD_LENGTH_E;
        }

        if (!des->keySet) {
            return MISSING_KEY;
        }

    #ifdef WOLF_CRYPTO_CB
        if (des->devId != INVALID_DEVID) {
            int ret = wc_CryptoCb_Des3Encrypt(des, out, in, sz);
            if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
                return ret;
            /* fall-through when unavailable */
        }
    #endif

    #if defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_ASYNC_ENABLE_3DES)
        if (des->asyncDev.marker == WOLFSSL_ASYNC_MARKER_3DES &&
                                            sz >= WC_ASYNC_THRESH_DES3_CBC) {
        #if defined(HAVE_CAVIUM)
            return NitroxDes3CbcEncrypt(des, out, in, sz);
        #elif defined(HAVE_INTEL_QA)
            return IntelQaSymDes3CbcEncrypt(&des->asyncDev, out, in, sz,
                (const byte*)des->devKey, DES3_KEYLEN, (byte*)des->reg, DES3_IVLEN);
        #elif defined(WOLFSSL_ASYNC_CRYPT_SW)
            if (wc_AsyncSwInit(&des->asyncDev, ASYNC_SW_DES3_CBC_ENCRYPT)) {
                WC_ASYNC_SW* sw = &des->asyncDev.sw;
                sw->des.des = des;
                sw->des.out = out;
                sw->des.in = in;
                sw->des.sz = sz;
                return WC_PENDING_E;
            }
        #endif
        }
    #endif /* WOLFSSL_ASYNC_CRYPT */

        blocks = sz / DES_BLOCK_SIZE;
        while (blocks--) {
            xorbuf((byte*)des->reg, in, DES_BLOCK_SIZE);
            Des3ProcessBlock(des, (byte*)des->reg, (byte*)des->reg);
            XMEMCPY(out, des->reg, DES_BLOCK_SIZE);

            out += DES_BLOCK_SIZE;
            in  += DES_BLOCK_SIZE;
        }
        return 0;
    }


    int wc_Des3_CbcDecrypt(Des3* des, byte* out, const byte* in, word32 sz)
    {
        word32 blocks;

        if (des == NULL || out == NULL || in == NULL) {
            return BAD_FUNC_ARG;
        }

        if (sz % DES_BLOCK_SIZE != 0) {
            return BAD_LENGTH_E;
        }

        if (!des->keySet) {
            return MISSING_KEY;
        }

    #ifdef WOLF_CRYPTO_CB
        if (des->devId != INVALID_DEVID) {
            int ret = wc_CryptoCb_Des3Decrypt(des, out, in, sz);
            if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
                return ret;
            /* fall-through when unavailable */
        }
    #endif

    #if defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_ASYNC_ENABLE_3DES)
        if (des->asyncDev.marker == WOLFSSL_ASYNC_MARKER_3DES &&
                                            sz >= WC_ASYNC_THRESH_DES3_CBC) {
        #if defined(HAVE_CAVIUM)
            return NitroxDes3CbcDecrypt(des, out, in, sz);
        #elif defined(HAVE_INTEL_QA)
            return IntelQaSymDes3CbcDecrypt(&des->asyncDev, out, in, sz,
                (const byte*)des->devKey, DES3_KEYLEN, (byte*)des->reg, DES3_IVLEN);
        #elif defined(WOLFSSL_ASYNC_CRYPT_SW)
            if (wc_AsyncSwInit(&des->asyncDev, ASYNC_SW_DES3_CBC_DECRYPT)) {
                WC_ASYNC_SW* sw = &des->asyncDev.sw;
                sw->des.des = des;
                sw->des.out = out;
                sw->des.in = in;
                sw->des.sz = sz;
                return WC_PENDING_E;
            }
        #endif
        }
    #endif /* WOLFSSL_ASYNC_CRYPT */

        blocks = sz / DES_BLOCK_SIZE;
        while (blocks--) {
            XMEMCPY(des->tmp, in, DES_BLOCK_SIZE);
            Des3ProcessBlock(des, (byte*)des->tmp, out);
            xorbuf(out, (byte*)des->reg, DES_BLOCK_SIZE);
            XMEMCPY(des->reg, des->tmp, DES_BLOCK_SIZE);

            out += DES_BLOCK_SIZE;
            in  += DES_BLOCK_SIZE;
        }
        return 0;
    }

    #ifdef WOLFSSL_DES_ECB
        /* One block, compatibility only */
        int wc_Des_EcbEncrypt(Des* des, byte* out, const byte* in, word32 sz)
        {
            word32 blocks = sz / DES_BLOCK_SIZE;

            if (des == NULL || out == NULL || in == NULL) {
                return BAD_FUNC_ARG;
            }

            while (blocks--) {
                DesProcessBlock(des, in, out);

                out += DES_BLOCK_SIZE;
                in  += DES_BLOCK_SIZE;
            }
            return 0;
        }

        int wc_Des3_EcbEncrypt(Des3* des, byte* out, const byte* in, word32 sz)
        {
            word32 blocks = sz / DES_BLOCK_SIZE;

            if (des == NULL || out == NULL || in == NULL) {
                return BAD_FUNC_ARG;
            }

            if (!des->keySet) {
                return MISSING_KEY;
            }

            while (blocks--) {
                Des3ProcessBlock(des, in, out);

                out += DES_BLOCK_SIZE;
                in  += DES_BLOCK_SIZE;
            }
            return 0;
        }
    #endif /* WOLFSSL_DES_ECB */

#endif /* NEED_SOFT_DES */


void wc_Des_SetIV(Des* des, const byte* iv)
{
    if (des && iv) {
        XMEMCPY(des->reg, iv, DES_BLOCK_SIZE);
    #if defined(STM32_CRYPTO) && !defined(STM32_CRYPTO_AES_ONLY) && defined(STM32_HAL_V2)
        ByteReverseWords(des->reg, des->reg, DES_BLOCK_SIZE);
    #endif
    }
    else if (des)
        XMEMSET(des->reg,  0, DES_BLOCK_SIZE);
}

int wc_Des3_SetIV(Des3* des, const byte* iv)
{
    if (des == NULL) {
        return BAD_FUNC_ARG;
    }
    if (iv) {
        XMEMCPY(des->reg, iv, DES_BLOCK_SIZE);
    #if defined(STM32_CRYPTO) && !defined(STM32_CRYPTO_AES_ONLY) && defined(STM32_HAL_V2)
        ByteReverseWords(des->reg, des->reg, DES_BLOCK_SIZE);
    #endif
    }
    else
        XMEMSET(des->reg,  0, DES_BLOCK_SIZE);

    return 0;
}


/* Initialize Des3 for use with async device */
int wc_Des3Init(Des3* des3, void* heap, int devId)
{
    int ret = 0;
    if (des3 == NULL)
        return BAD_FUNC_ARG;

    des3->heap = heap;
    des3->keySet = 0;

#ifdef WOLF_CRYPTO_CB
    des3->devId = devId;
    des3->devCtx = NULL;
#else
    (void)devId;
#endif

#if defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_ASYNC_ENABLE_3DES)
    ret = wolfAsync_DevCtxInit(&des3->asyncDev, WOLFSSL_ASYNC_MARKER_3DES,
                                                        des3->heap, devId);
#elif defined(WOLFSSL_ASYNC_CRYPT) && defined(WOLF_CRYPTO_CB) && \
    defined(WOLF_CRYPTO_CB_ASYNC_POLL)
    /* A crypto callback can still pend an op without an async context. */
    des3->asyncDev.cryptocbDevId = INVALID_DEVID;
#endif
#if defined(WOLFSSL_CHECK_MEM_ZERO) && (defined(WOLF_CRYPTO_CB) || \
        (defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_ASYNC_ENABLE_3DES)))
    wc_MemZero_Add("DES3 devKey", &des3->devKey, sizeof(des3->devKey));
#endif

    return ret;
}

/* Free Des3 from use with async device */
void wc_Des3Free(Des3* des3)
{
    if (des3 == NULL)
        return;

#if defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_ASYNC_ENABLE_3DES)
    wolfAsync_DevCtxFree(&des3->asyncDev, WOLFSSL_ASYNC_MARKER_3DES);
#endif /* WOLFSSL_ASYNC_CRYPT */
#if defined(WOLF_CRYPTO_CB) || \
        (defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_ASYNC_ENABLE_3DES))
    ForceZero(des3->devKey, sizeof(des3->devKey));
#endif
    ForceZero(des3, sizeof(Des3));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(des3, sizeof(Des3));
#endif
}

#endif /* WOLFSSL_TI_CRYPT */
#endif /* NO_DES3 */
