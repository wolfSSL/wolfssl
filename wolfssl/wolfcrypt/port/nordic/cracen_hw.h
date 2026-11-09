/* cracen_hw.h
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

/* Hardware interface for the callbacks: cracen_hw_bare.c accesses registers;
 * cracen_hw_shim.c supports host tests.
 * Operations return 0 on success, CRYPTOCB_UNAVAILABLE for software fallback,
 * or a negative wolfCrypt error. */

#ifndef WOLFSSL_CRACEN_HW_H
#define WOLFSSL_CRACEN_HW_H

#include <wolfssl/wolfcrypt/types.h>

#ifdef __cplusplus
    extern "C" {
#endif

/* DMA descriptor layout required by the hardware. */
typedef struct wc_CracenDesc {
    word32 addr;
    word32 next;
    word32 len;
    word32 tag;
} wc_CracenDesc;

typedef struct wc_CracenSeg {
    const byte* in;
    byte*       out;
    word32      sz;
} wc_CracenSeg;

#define WC_CRACEN_MAX_SEGS 2

typedef struct wc_CracenHwInfo {
    word32 engines;    /* CRYPTMSTRHW.INCLIPSHWCFG */
    word32 aesModes;   /* CRYPTMSTRHW.BA411EAESHWCFG1 */
    word32 aesCtrSz;   /* CRYPTMSTRHW.BA411EAESHWCFG2 */
    word32 hashCfg;    /* CRYPTMSTRHW.BA413HASHHWCFG */
    word32 rngCfg;     /* RNGCONTROL.HWCONFIG */
} wc_CracenHwInfo;

/* TRNG diagnostics, accumulated since init. */
typedef struct wc_CracenTrngStats {
    word32 starts;      /* starts, including restarts */
    word32 errors;      /* recoveries from errors or failed startup tests */
    word32 repFail;     /* repetition count test alarms */
    word32 propFail;    /* adaptive proportion test alarms */
    word32 ais31Prelim; /* AIS31 preliminary noise alarms */
    word32 ais31Alarm;  /* AIS31 noise alarms */
    word32 bytes;
    word32 lastStatus;  /* last RNGCONTROL.STATUS read */
} wc_CracenTrngStats;

WOLFSSL_LOCAL int    wc_CracenHw_Init(void);
WOLFSSL_LOCAL void   wc_CracenHw_Cleanup(void);
WOLFSSL_LOCAL int    wc_CracenHw_GetInfo(wc_CracenHwInfo* info);

/* dataSz must be a nonzero multiple of the hash block size. state is NULL
 * or stateSz bytes saved by a previous call. With final == 0, out receives
 * stateSz bytes of state. Otherwise data must include hash padding, and out
 * receives outSz bytes of digest. */
WOLFSSL_LOCAL int    wc_CracenHw_Hash(word32 algo, const byte* state,
                         word32 stateSz, const byte* data, word32 dataSz,
                         byte* out, word32 outSz, int final);

/* Each segment must contain a nonzero multiple of 16 bytes.
 * mode is WC_CM_AES_MODE_ECB/CBC/CTR; iv is 16 bytes, or NULL for ECB. */
WOLFSSL_LOCAL int    wc_CracenHw_AesCrypt(word32 mode, int decrypt,
                         const byte* key, word32 keySz, const byte* iv,
                         const wc_CracenSeg* segs, int nSegs);

/* Requires a 96-bit IV and a 4..16-byte tag. Writes the computed tag for both
 * encryption and decryption; the caller must verify it when decrypting. */
WOLFSSL_LOCAL int    wc_CracenHw_AesGcm(int decrypt, const byte* key,
                         word32 keySz, const byte* iv, const byte* aad,
                         word32 aadSz, const byte* in, word32 sz, byte* out,
                         byte* tag, word32 tagSz);

/* dataSz is a byte count and must be a multiple of 16. state is NULL or
 * 16 bytes saved by a previous call. With final == 0, dataSz must be nonzero
 * and out receives 16 bytes of state. Otherwise append tailSz bytes (1..16,
 * or 0 for an empty message) and write the 16-byte MAC to out. */
WOLFSSL_LOCAL int    wc_CracenHw_AesCmac(const byte* key, word32 keySz,
                         const byte* state, const byte* data, word32 dataSz,
                         const byte* tail, word32 tailSz, byte* out,
                         int final);

/* Read conditioned TRNG output, starting the module and loading its key as
 * needed. Restart on health test failures; return RNG_FAILURE_E after repeated
 * failures or a FIFO timeout. */
WOLFSSL_LOCAL int    wc_CracenHw_TrngRead(byte* out, word32 sz);
/* Power the RNG module down; the next read starts it again. */
WOLFSSL_LOCAL void   wc_CracenHw_TrngOff(void);
WOLFSSL_LOCAL int    wc_CracenHw_TrngGetStats(wc_CracenTrngStats* stats);

#ifdef __cplusplus
    }
#endif

#endif /* WOLFSSL_CRACEN_HW_H */
