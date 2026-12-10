/* csec_port.h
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

#ifndef WOLFSSL_NXP_CSEC_PORT_H
#define WOLFSSL_NXP_CSEC_PORT_H

#include <wolfssl/wolfcrypt/types.h>

#ifdef WOLFSSL_NXP_CSEC

#include <wolfssl/wolfcrypt/cryptocb.h>

#ifdef __cplusplus
    extern "C" {
#endif

/* Register map shared by S32K14x and MCXE24x. Override for other parts. */
#ifndef WOLFSSL_NXP_CSEC_FTFC_BASE
    #define WOLFSSL_NXP_CSEC_FTFC_BASE  0x40020000UL
#endif
#ifndef WOLFSSL_NXP_CSEC_PRAM_BASE
    #define WOLFSSL_NXP_CSEC_PRAM_BASE  0x14001000UL
#endif
#ifndef WOLFSSL_NXP_CSEC_SIM_SDID
    #define WOLFSSL_NXP_CSEC_SIM_SDID   0x40048024UL
#endif
#ifndef WOLFSSL_NXP_CSEC_SMC_PMSTAT
    #define WOLFSSL_NXP_CSEC_SMC_PMSTAT 0x4007E014UL
#endif
/* Attribute that places the routine starting each command and waiting for it
 * in RAM, such as __attribute__((section(".ramcode"), long_call)). The CPU
 * may not read program flash while the engine does, so wc_Csec_CmacFlash
 * needs it. */
#ifndef WOLFSSL_NXP_CSEC_RAMFUNC
    #define WOLFSSL_NXP_CSEC_RAMFUNC
#endif
/* Busy-wait iterations before WC_TIMEOUT_E. INIT_RNG can take hundreds of
 * milliseconds, so keep this generous. wc_Csec_CmacFlash waits without it. */
#ifndef WOLFSSL_NXP_CSEC_TIMEOUT
    #define WOLFSSL_NXP_CSEC_TIMEOUT    100000000UL
#endif
#if WOLFSSL_NXP_CSEC_TIMEOUT == 0
    #error WOLFSSL_NXP_CSEC_TIMEOUT must be nonzero
#endif

/* CSE_PRAM is eight 128-bit pages; page 0 holds the command header. */
#define WC_CSEC_PAGE_SZ         16
#define WC_CSEC_DATA_PAGES      7
#define WC_CSEC_DATA_SZ         (WC_CSEC_PAGE_SZ * WC_CSEC_DATA_PAGES)
#define WC_CSEC_UID_SZ          15
#define WC_CSEC_MAC_MIN_SZ      4
/* Program flash read partition, which a pointer-method MAC may not cross,
 * and the largest program flash of the family (S32K148, MCXE247). */
#define WC_CSEC_READ_PART_SZ    0x80000UL
#define WC_CSEC_PFLASH_MAX_SZ   0x180000UL
/* PAGE_LENGTH is 16 bits, so one AES command sequence covers at most this
 * many blocks. */
#define WC_CSEC_MAX_PAGES       0xFFFFU

/* AES and CMAC run on CSEc with keys held in its slots, named by a one byte
 * key ID (enum wc_CsecKeyId) through wc_AesInit_Id and wc_InitCmac_Id. A
 * one-shot CMAC with a plain 128-bit key runs in RAM_KEY unless
 * WOLFSSL_NXP_CSEC_NO_RAM_KEY; plain-key AES does too with
 * WOLFSSL_NXP_CSEC_AES_RAM_KEY, which is off by default because it is no
 * faster than software. */
#if !defined(NO_AES) && !defined(WOLFSSL_NXP_CSEC_NO_AES) && \
    (defined(HAVE_AES_CBC) || defined(HAVE_AES_ECB) || \
     defined(WOLFSSL_AES_DIRECT)) && \
    (defined(WOLF_PRIVATE_KEY_ID) || \
     (defined(WOLFSSL_NXP_CSEC_AES_RAM_KEY) && \
      !defined(WOLFSSL_NXP_CSEC_NO_RAM_KEY)))
    #define WOLFSSL_NXP_CSEC_HAVE_AES
#endif
#if !defined(NO_AES) && !defined(WOLFSSL_NXP_CSEC_NO_CMAC) && \
    defined(WOLFSSL_CMAC) && \
    (defined(WOLF_PRIVATE_KEY_ID) || !defined(WOLFSSL_NXP_CSEC_NO_RAM_KEY))
    #define WOLFSSL_NXP_CSEC_HAVE_CMAC
#endif

/* FCSESTAT bits */
#define WC_CSEC_STAT_BSY        0x01
#define WC_CSEC_STAT_SB         0x02
#define WC_CSEC_STAT_BIN        0x04
#define WC_CSEC_STAT_BFN        0x08
#define WC_CSEC_STAT_BOK        0x10
#define WC_CSEC_STAT_RIN        0x20
#define WC_CSEC_STAT_EDB        0x40
#define WC_CSEC_STAT_IDB        0x80

/* Command FuncID values */
enum wc_CsecFuncId {
    WC_CSEC_CMD_ENC_ECB         = 0x01,
    WC_CSEC_CMD_ENC_CBC         = 0x02,
    WC_CSEC_CMD_DEC_ECB         = 0x03,
    WC_CSEC_CMD_DEC_CBC         = 0x04,
    WC_CSEC_CMD_GENERATE_MAC    = 0x05,
    WC_CSEC_CMD_VERIFY_MAC      = 0x06,
    WC_CSEC_CMD_LOAD_KEY        = 0x07,
    WC_CSEC_CMD_LOAD_PLAIN_KEY  = 0x08,
    WC_CSEC_CMD_EXPORT_RAM_KEY  = 0x09,
    WC_CSEC_CMD_INIT_RNG        = 0x0A,
    WC_CSEC_CMD_EXTEND_SEED     = 0x0B,
    WC_CSEC_CMD_RND             = 0x0C,
    WC_CSEC_CMD_BOOT_FAILURE    = 0x0E,
    WC_CSEC_CMD_BOOT_OK         = 0x0F,
    WC_CSEC_CMD_GET_ID          = 0x10,
    WC_CSEC_CMD_BOOT_DEFINE     = 0x11,
    WC_CSEC_CMD_DBG_CHAL        = 0x12,
    WC_CSEC_CMD_DBG_AUTH        = 0x13,
    WC_CSEC_CMD_MP_COMPRESS     = 0x16
};

#define WC_CSEC_FMT_COPY        0x00
#define WC_CSEC_FMT_POINTER     0x01
#define WC_CSEC_SEQ_FIRST       0x00
#define WC_CSEC_SEQ_NEXT        0x01

/* Key IDs are {KBS, KeyIDx}: KEY_11 and up live in bank 1. */
enum wc_CsecKeyId {
    WC_CSEC_KEY_SECRET          = 0x00,
    WC_CSEC_KEY_MASTER_ECU      = 0x01,
    WC_CSEC_KEY_BOOT_MAC_KEY    = 0x02,
    WC_CSEC_KEY_BOOT_MAC        = 0x03,
    WC_CSEC_KEY_1               = 0x04,
    WC_CSEC_KEY_10              = 0x0D,
    WC_CSEC_KEY_RAM             = 0x0F,
    WC_CSEC_KEY_11              = 0x14,
    WC_CSEC_KEY_17              = 0x1A
};
#define WC_CSEC_KEY_ID_MASK     0x1F
/* Key ID of user key KEY_n, n = 1..17 */
#define WC_CSEC_KEY_N(n)        ((byte)(((n) <= 10) ? \
                                    (WC_CSEC_KEY_1 + (n) - 1) : \
                                    (WC_CSEC_KEY_11 + (n) - 11)))

/* SHE error codes returned in the command header */
enum wc_CsecErc {
    WC_CSEC_ERC_NO_ERROR            = 0x0001,
    WC_CSEC_ERC_SEQUENCE_ERROR      = 0x0002,
    WC_CSEC_ERC_KEY_NOT_AVAILABLE   = 0x0004,
    WC_CSEC_ERC_KEY_INVALID         = 0x0008,
    WC_CSEC_ERC_KEY_EMPTY           = 0x0010,
    WC_CSEC_ERC_NO_SECURE_BOOT      = 0x0020,
    WC_CSEC_ERC_KEY_WRITE_PROTECTED = 0x0040,
    WC_CSEC_ERC_KEY_UPDATE_ERROR    = 0x0080,
    WC_CSEC_ERC_RNG_SEED            = 0x0100,
    WC_CSEC_ERC_NO_DEBUGGING        = 0x0200,
    WC_CSEC_ERC_MEMORY_FAILURE      = 0x0400,
    WC_CSEC_ERC_GENERAL_ERROR       = 0x0800
};

/* One CSEc command. pre (such as an IV) is written from page 1 onward and
 * padded to whole pages, then in follows; out is read back starting outOff
 * bytes into page 1. param[0..2] are header words 1..3 on the way in and are
 * read back after the command. */
typedef struct wc_CsecCmd {
    const byte* pre;
    const byte* in;
    byte*       out;
    word32      preSz;
    word32      inSz;
    word32      outSz;
    word32      outOff;
    word32      param[3];
    word16      erc;
    byte        funcId;
    byte        funcFormat;
    byte        callSeq;
    byte        keyId;
} wc_CsecCmd;

WOLFSSL_LOCAL int wc_local_CsecCommand(wc_CsecCmd* cmd);

/* 0 when the part has CSEc and is idle; WC_HW_E on parts without it. */
WOLFSSL_API int wc_Csec_Init(void);
WOLFSSL_API int wc_Csec_GetStatus(byte* status);
/* CMD_GET_ID: the 15-byte UID, the status register and the CMAC over
 * challenge | UID | SREG under MASTER_ECU_KEY (all zero while that key is
 * empty). challenge (16 bytes) may be NULL for zeros; sreg and mac (16
 * bytes) may be NULL. */
WOLFSSL_API int wc_Csec_GetId(const byte* challenge, byte* uid, word32 uidSz,
    byte* sreg, byte* mac);

#ifndef WOLFSSL_NXP_CSEC_NO_RAM_KEY
/* CMD_LOAD_PLAIN_KEY: puts a 128-bit key in RAM_KEY, for use by key ID
 * WC_CSEC_KEY_RAM or for wc_SHE_ExportKey. It stays until the next load or
 * reset; load zeros to clear it. A plain-key operation through the crypto
 * callback also loads RAM_KEY, and clears it when done unless
 * WOLFSSL_NXP_CSEC_KEEP_RAM_KEY. */
WOLFSSL_API int wc_Csec_LoadPlainKey(const byte* key, word32 keySz);
#endif

/* CMD_GENERATE_MAC in pointer format: AES-CMAC under slot keyId of sz bytes
 * of program flash at addr, read by the engine as 32-bit words, most
 * significant byte first. On this little-endian core that is the CMAC of
 * the memory with the bytes of each word reversed. addr must be 16-byte
 * aligned, sz a multiple of 4 and the range within the part's program flash
 * (sized from SIM_SDID) and one read partition, and keyId a non-volatile
 * slot: RAM_KEY may hold a key the caller knows, and a MAC under a known
 * key gives the flash contents back (BAD_FUNC_ARG otherwise).
 * Needs WOLFSSL_NXP_CSEC_RAMFUNC and a known part (BAD_STATE_E otherwise).
 * Interrupts are masked while the engine reads, and the wait has no
 * timeout, since leaving RAM before the engine is done locks the core up.
 * macSz is 4 to 16. */
WOLFSSL_API int wc_Csec_CmacFlash(byte keyId, word32 addr, word32 sz,
    byte* mac, word32 macSz);

#if !defined(WC_NO_RNG) && !defined(WOLFSSL_NXP_CSEC_NO_RNG)
/* Fills out from the CSEc PRNG (CMD_RND), running CMD_INIT_RNG first when
 * needed; sz 0 only initializes. Suitable as CUSTOM_RAND_GENERATE_SEED. */
WOLFSSL_API int wc_Csec_GenerateSeed(byte* out, word32 sz);
/* Mixes WC_CSEC_PAGE_SZ bytes of entropy into the PRNG seed. */
WOLFSSL_API int wc_Csec_ExtendSeed(const byte* entropy, word32 sz);
#endif

WOLFSSL_LOCAL int wc_CsecCryptoDevCb(int devId, wc_CryptoInfo* info,
    void* ctx);

/* INVALID_DEVID selects WOLFSSL_NXP_CSEC_DEVID. */
WOLFSSL_API int wc_Csec_RegisterDevice(int devId);
WOLFSSL_API void wc_Csec_UnRegisterDevice(int devId);

#ifdef __cplusplus
    }
#endif

#endif /* WOLFSSL_NXP_CSEC */
#endif /* WOLFSSL_NXP_CSEC_PORT_H */
