/* csec_port.c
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

/* Crypto callback device for the NXP CSEc (SHE) engine in the FTFC flash
 * controller of S32K14x and MCXE24x parts. Bare-metal register access, no
 * vendor SDK. Operations the device does not handle return
 * CRYPTOCB_UNAVAILABLE so wolfCrypt uses software instead. */

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#ifdef WOLFSSL_NXP_CSEC

#include <wolfssl/wolfcrypt/port/nxp/csec_port.h>
#include <wolfssl/wolfcrypt/error-crypt.h>
#include <wolfssl/wolfcrypt/logging.h>
#ifdef WOLFSSL_NXP_CSEC_HAVE_AES
    #include <wolfssl/wolfcrypt/aes.h>
#endif
#ifdef WOLFSSL_NXP_CSEC_HAVE_CMAC
    #include <wolfssl/wolfcrypt/cmac.h>
#endif
#ifdef WOLFSSL_SHE
    #include <wolfssl/wolfcrypt/wc_she.h>
#endif

/* A slot key has no software copy, so a mode CSEc cannot run must fail in
 * software instead of running with the all-zero key schedule. */
#if defined(WOLFSSL_NXP_CSEC_HAVE_AES) && defined(WOLF_PRIVATE_KEY_ID) && \
    !defined(WOLFSSL_AES_REQUIRE_KEY_SET)
    #error "CSEc slot keys need the AES key-set check"
#endif

#define CSEC_REG8(addr)     (*(volatile byte*)(addr))
#define CSEC_REG32(addr)    (*(volatile word32*)(addr))

#define CSEC_FSTAT          CSEC_REG8(WOLFSSL_NXP_CSEC_FTFC_BASE + 0x00UL)
#define CSEC_FCSESTAT       CSEC_REG8(WOLFSSL_NXP_CSEC_FTFC_BASE + 0x2CUL)
#define CSEC_SDID           CSEC_REG32(WOLFSSL_NXP_CSEC_SIM_SDID)
#define CSEC_PMSTAT         CSEC_REG32(WOLFSSL_NXP_CSEC_SMC_PMSTAT)
#define CSEC_PRAM(i)        CSEC_REG32(WOLFSSL_NXP_CSEC_PRAM_BASE + \
                                       ((word32)(i) * sizeof(word32)))

#define CSEC_FSTAT_CCIF     0x80U
#define CSEC_FSTAT_ACCERR   0x20U
#define CSEC_FSTAT_FPVIOL   0x10U
#define CSEC_SDID_SECURITY  0x80UL
#define CSEC_SDID_SUBSERIES(sdid)   (((sdid) >> 24) & 0xFUL)
#define CSEC_SDID_DERIVATE(sdid)    (((sdid) >> 20) & 0xFUL)
#define CSEC_SUBSERIES_14X  4UL     /* S32K14x, S32K14xW and MCXE24x */
#define CSEC_PMSTAT_MASK    0xFFUL
#define CSEC_PMSTAT_HSRUN   0x80UL

#define CSEC_WORDS_PER_PAGE (WC_CSEC_PAGE_SZ / sizeof(word32))
#define CSEC_DATA_WORD      CSEC_WORDS_PER_PAGE
#define CSEC_DATA_WORDS     (WC_CSEC_DATA_SZ / sizeof(word32))
#define CSEC_PARAM_WORDS    3

static int csec_wait_ccif(void)
{
    word32 i;

    for (i = 0; i < WOLFSSL_NXP_CSEC_TIMEOUT; i++) {
        if ((CSEC_FSTAT & CSEC_FSTAT_CCIF) != 0U) {
            return 0;
        }
    }

    return WC_TIMEOUT_E;
}

/* SHE data is a big-endian byte stream packed into 32-bit PRAM words. */
static void csec_write_bytes(word32 word, const byte* in, word32 sz)
{
    word32 i;
    word32 j;
    word32 w;

    for (i = 0; i < sz; i += (word32)sizeof(word32)) {
        w = 0;
        for (j = 0; j < (word32)sizeof(word32); j++) {
            w <<= 8;
            if (i + j < sz) {
                w |= in[i + j];
            }
        }
        CSEC_PRAM(word + (i / sizeof(word32))) = w;
    }
}

static void csec_read_bytes(word32 word, byte* out, word32 sz)
{
    word32 i;
    word32 w = 0;

    for (i = 0; i < sz; i++) {
        if ((i % sizeof(word32)) == 0) {
            w = CSEC_PRAM(word + (i / sizeof(word32)));
        }
        out[i] = (byte)(w >> (24 - (8 * (i % sizeof(word32)))));
    }
}

/* PRAM keeps its contents after a command, including plaintext keys. */
static void csec_clear_data(void)
{
    word32 i;

    for (i = 0; i < CSEC_DATA_WORDS; i++) {
        CSEC_PRAM(CSEC_DATA_WORD + i) = 0;
    }
}

static int csec_erc_to_ret(word16 erc)
{
    int ret;

    switch (erc) {
        case WC_CSEC_ERC_NO_ERROR:
            ret = 0;
            break;
        case WC_CSEC_ERC_SEQUENCE_ERROR:
            ret = BAD_STATE_E;
            break;
        case WC_CSEC_ERC_KEY_INVALID:
            ret = BAD_FUNC_ARG;
            break;
        case WC_CSEC_ERC_KEY_EMPTY:
            ret = MISSING_KEY;
            break;
        case WC_CSEC_ERC_RNG_SEED:
            ret = RNG_FAILURE_E;
            break;
        default:
            ret = WC_HW_E;
            break;
    }

    if (ret != 0) {
        WOLFSSL_MSG_EX("CSEc command failed, ERC 0x%04x", erc);
    }

    return ret;
}

/* While the engine reads program flash for a pointer-method MAC, a CPU read
 * of program flash in any read partition faults (a vector fetch then locks
 * the core up), so interrupts are masked for those commands. */
#if defined(__GNUC__) && (defined(__ARM_ARCH_7EM__) || \
    defined(__ARM_ARCH_7M__) || defined(__ARM_ARCH_6M__))
    #define CSEC_MASK_IRQ
#endif

/* Starts a command and waits for it, touching nothing but the FTFC and
 * CSE_PRAM, so it can run from RAM while the engine reads program flash. */
static int WOLFSSL_NXP_CSEC_RAMFUNC csec_run(word32 header)
{
    int ret = WC_TIMEOUT_E;
    word32 i;
#ifdef CSEC_MASK_IRQ
    word32 primask = 0;
    int mask = (((header >> 16) & 0xFFU) == WC_CSEC_FMT_POINTER);

    if (mask) {
        __asm__ volatile ("mrs %0, primask\n\tcpsid i" : "=r" (primask) ::
            "memory");
    }
#endif

    CSEC_PRAM(0) = header;
    i = 0;
    while (i < WOLFSSL_NXP_CSEC_TIMEOUT) {
        if ((CSEC_FSTAT & CSEC_FSTAT_CCIF) != 0U) {
            ret = 0;
            break;
        }
#ifdef CSEC_MASK_IRQ
        /* Returning to flash code while the engine still reads program
         * flash would lock the core up, so a pointer command never times
         * out. */
        if (mask) {
            continue;
        }
#endif
        i++;
    }

#ifdef CSEC_MASK_IRQ
    if (mask) {
        __asm__ volatile ("msr primask, %0" :: "r" (primask) : "memory");
    }
#endif
    return ret;
}

/* Called through a volatile pointer so it is never inlined into flash code */
static int (* volatile csec_run_fn)(word32 header) = csec_run;

/* Runs one command; the caller holds the crypto HW mutex. */
static int csec_cmd(wc_CsecCmd* cmd)
{
    int ret;
    word32 i;
    word32 preWords;
    byte fstat;

    if (cmd == NULL) {
        return BAD_FUNC_ARG;
    }
    if ((cmd->preSz > 0 && cmd->pre == NULL) ||
        (cmd->inSz > 0 && cmd->in == NULL) ||
        (cmd->outSz > 0 && cmd->out == NULL)) {
        return BAD_FUNC_ARG;
    }
    if (cmd->preSz > WC_CSEC_DATA_SZ) {
        return BAD_FUNC_ARG;
    }
    preWords = ((cmd->preSz + WC_CSEC_PAGE_SZ - 1) / WC_CSEC_PAGE_SZ) *
               CSEC_WORDS_PER_PAGE;
    if (cmd->inSz > WC_CSEC_DATA_SZ - (preWords * sizeof(word32)) ||
        cmd->outOff > WC_CSEC_DATA_SZ ||
        cmd->outSz > WC_CSEC_DATA_SZ - cmd->outOff ||
        (cmd->outOff % sizeof(word32)) != 0 ||
        (cmd->keyId & ~WC_CSEC_KEY_ID_MASK) != 0) {
        return BAD_FUNC_ARG;
    }
    /* The FTFC rejects CSEc commands in HSRUN. */
    if ((CSEC_PMSTAT & CSEC_PMSTAT_MASK) == CSEC_PMSTAT_HSRUN) {
        return BAD_STATE_E;
    }

    ret = csec_wait_ccif();
    if (ret == 0) {
        CSEC_FSTAT = CSEC_FSTAT_ACCERR | CSEC_FSTAT_FPVIOL;
        csec_write_bytes(CSEC_DATA_WORD, cmd->pre, cmd->preSz);
        csec_write_bytes(CSEC_DATA_WORD + preWords, cmd->in, cmd->inSz);
        for (i = 0; i < CSEC_PARAM_WORDS; i++) {
            CSEC_PRAM(1 + i) = cmd->param[i];
        }
        /* Writing the header word starts the command, so it goes last. */
        ret = csec_run_fn(((word32)cmd->funcId << 24) |
                          ((word32)cmd->funcFormat << 16) |
                          ((word32)cmd->callSeq << 8) |
                          (word32)cmd->keyId);
    }

    if (ret == 0) {
        fstat = CSEC_FSTAT;
        for (i = 0; i < CSEC_PARAM_WORDS; i++) {
            cmd->param[i] = CSEC_PRAM(1 + i);
        }
        cmd->erc = (word16)(cmd->param[0] >> 16);
        if ((fstat & (CSEC_FSTAT_ACCERR | CSEC_FSTAT_FPVIOL)) != 0U) {
            CSEC_FSTAT = CSEC_FSTAT_ACCERR | CSEC_FSTAT_FPVIOL;
            WOLFSSL_MSG_EX("CSEc command rejected, FSTAT 0x%02x", fstat);
            ret = WC_HW_E;
        }
        else {
            ret = csec_erc_to_ret(cmd->erc);
        }
        if (ret == 0) {
            csec_read_bytes(CSEC_DATA_WORD + (cmd->outOff / sizeof(word32)),
                cmd->out, cmd->outSz);
        }
        csec_clear_data();
    }

    return ret;
}

int wc_local_CsecCommand(wc_CsecCmd* cmd)
{
    int ret;

    ret = wolfSSL_CryptHwMutexLock();
    if (ret == 0) {
        ret = csec_cmd(cmd);
        wolfSSL_CryptHwMutexUnLock();
    }

    return ret;
}

int wc_Csec_Init(void)
{
    int ret = 0;
    word32 i;

    /* Parts without CSEc still decode the PRAM, so check the SKU. */
    if ((CSEC_SDID & CSEC_SDID_SECURITY) == 0UL) {
        WOLFSSL_MSG("CSEc not present on this part");
        ret = WC_HW_E;
    }

    if (ret == 0) {
        ret = wolfSSL_CryptHwMutexInit();
    }

    /* Parallel secure boot may still be running. */
    if (ret == 0) {
        for (i = 0; i < WOLFSSL_NXP_CSEC_TIMEOUT; i++) {
            if ((CSEC_FCSESTAT & WC_CSEC_STAT_BSY) == 0U) {
                break;
            }
        }
        if (i == WOLFSSL_NXP_CSEC_TIMEOUT) {
            ret = WC_TIMEOUT_E;
        }
    }

    return ret;
}

int wc_Csec_GetStatus(byte* status)
{
    if (status == NULL) {
        return BAD_FUNC_ARG;
    }

    *status = CSEC_FCSESTAT;

    return 0;
}

int wc_Csec_GetId(const byte* challenge, byte* uid, word32 uidSz,
    byte* sreg, byte* mac)
{
    int ret;
    byte zero[WC_CSEC_PAGE_SZ];
    byte out[2 * WC_CSEC_PAGE_SZ];
    wc_CsecCmd cmd;

    if (uid == NULL || uidSz < WC_CSEC_UID_SZ) {
        return BAD_FUNC_ARG;
    }

    XMEMSET(zero, 0, sizeof(zero));
    XMEMSET(&cmd, 0, sizeof(cmd));
    cmd.funcId = WC_CSEC_CMD_GET_ID;
    cmd.in = (challenge != NULL) ? challenge : zero;
    cmd.inSz = WC_CSEC_PAGE_SZ;
    /* Page 2 holds UID | SREG, page 3 the MAC. */
    cmd.out = out;
    cmd.outSz = sizeof(out);
    cmd.outOff = WC_CSEC_PAGE_SZ;
    ret = wc_local_CsecCommand(&cmd);
    if (ret == 0) {
        XMEMCPY(uid, out, WC_CSEC_UID_SZ);
        if (sreg != NULL) {
            *sreg = out[WC_CSEC_UID_SZ];
        }
        if (mac != NULL) {
            XMEMCPY(mac, out + WC_CSEC_PAGE_SZ, WC_CSEC_PAGE_SZ);
        }
    }

    return ret;
}

#ifndef WOLFSSL_NXP_CSEC_NO_RAM_KEY
int wc_Csec_LoadPlainKey(const byte* key, word32 keySz)
{
    wc_CsecCmd cmd;

    if (key == NULL || keySz != WC_CSEC_PAGE_SZ) {
        return BAD_FUNC_ARG;
    }

    XMEMSET(&cmd, 0, sizeof(cmd));
    cmd.funcId = WC_CSEC_CMD_LOAD_PLAIN_KEY;
    cmd.keyId = WC_CSEC_KEY_RAM;
    cmd.in = key;
    cmd.inSz = WC_CSEC_PAGE_SZ;

    return wc_local_CsecCommand(&cmd);
}
#endif

/* 1 when keyId names a slot for AES and CMAC: KEY_1 to KEY_17 or RAM_KEY */
static int csec_aes_slot(byte keyId)
{
    return (keyId >= WC_CSEC_KEY_1 && keyId <= WC_CSEC_KEY_10) ||
           keyId == WC_CSEC_KEY_RAM ||
           (keyId >= WC_CSEC_KEY_11 && keyId <= WC_CSEC_KEY_17);
}

/* Program flash size of this part from SIM_SDID, or 0 if it is unknown */
static word32 csec_pflash_size(void)
{
    word32 sdid = CSEC_SDID;
    word32 sz = 0;

    if (CSEC_SDID_SUBSERIES(sdid) == CSEC_SUBSERIES_14X) {
        switch (CSEC_SDID_DERIVATE(sdid)) {
            case 2: /* S32K142 */
            case 3: /* S32K142W */
                sz = 0x40000UL;
                break;
            case 4: /* S32K144, MCXE245 */
            case 5: /* S32K144W */
                sz = 0x80000UL;
                break;
            case 6: /* S32K146, MCXE246 */
                sz = 0x100000UL;
                break;
            case 8: /* S32K148, MCXE247 */
                sz = WC_CSEC_PFLASH_MAX_SZ;
                break;
            default:
                break;
        }
    }

    return sz;
}

int wc_Csec_CmacFlash(byte keyId, word32 addr, word32 sz, byte* mac,
    word32 macSz)
{
    word32 pflashSz;
#ifdef CSEC_MASK_IRQ
    int ret;
    byte ptr[sizeof(word32)];
    byte out[WC_CSEC_PAGE_SZ];
    wc_CsecCmd cmd;
#endif

    if (mac == NULL || macSz < WC_CSEC_MAC_MIN_SZ ||
        macSz > WC_CSEC_PAGE_SZ || !csec_aes_slot(keyId) ||
        keyId == WC_CSEC_KEY_RAM || (addr % WC_CSEC_PAGE_SZ) != 0U ||
        sz == 0U || (sz % sizeof(word32)) != 0U) {
        return BAD_FUNC_ARG;
    }
    pflashSz = csec_pflash_size();
    if (pflashSz == 0U) {
        WOLFSSL_MSG("CSEc flash MAC: program flash size of this part unknown");
        return BAD_STATE_E;
    }
    /* The engine reads program flash only, within one read partition */
    if (addr >= pflashSz || sz > pflashSz - addr ||
        (addr / WC_CSEC_READ_PART_SZ) !=
            ((addr + sz - 1U) / WC_CSEC_READ_PART_SZ)) {
        WOLFSSL_MSG("CSEc flash MAC: range not in one read partition");
        return BAD_FUNC_ARG;
    }
#ifndef CSEC_MASK_IRQ
    WOLFSSL_MSG("CSEc flash MAC: no interrupt masking for this compiler");
    return NOT_COMPILED_IN;
#else
    /* The CPU may not read program flash while the engine does */
    if ((word32)((wc_ptr_t)csec_run_fn & ~(wc_ptr_t)1) < pflashSz) {
        WOLFSSL_MSG("CSEc flash MAC: define WOLFSSL_NXP_CSEC_RAMFUNC");
        return BAD_STATE_E;
    }

    ptr[0] = (byte)(addr >> 24);
    ptr[1] = (byte)(addr >> 16);
    ptr[2] = (byte)(addr >> 8);
    ptr[3] = (byte)addr;
    XMEMSET(&cmd, 0, sizeof(cmd));
    cmd.funcId = WC_CSEC_CMD_GENERATE_MAC;
    cmd.funcFormat = WC_CSEC_FMT_POINTER;
    cmd.keyId = keyId;
    cmd.param[2] = sz * 8U;
    cmd.in = ptr;
    cmd.inSz = sizeof(ptr);
    /* The MAC comes back in page 2 */
    cmd.out = out;
    cmd.outSz = sizeof(out);
    cmd.outOff = WC_CSEC_PAGE_SZ;
    ret = wc_local_CsecCommand(&cmd);
    if (ret == 0) {
        XMEMCPY(mac, out, macSz);
    }
    wc_ForceZero(out, sizeof(out));

    return ret;
#endif /* CSEC_MASK_IRQ */
}

#if !defined(WC_NO_RNG) && !defined(WOLFSSL_NXP_CSEC_NO_RNG)
/* The PRNG needs CMD_INIT_RNG once after every reset. */
static int csec_rng_ready(void)
{
    int ret;
    wc_CsecCmd cmd;

    if ((CSEC_FCSESTAT & WC_CSEC_STAT_RIN) != 0U) {
        return 0;
    }

    ret = wolfSSL_CryptHwMutexLock();
    if (ret == 0) {
        /* Another caller may have run INIT_RNG while this one waited */
        if ((CSEC_FCSESTAT & WC_CSEC_STAT_RIN) == 0U) {
            XMEMSET(&cmd, 0, sizeof(cmd));
            cmd.funcId = WC_CSEC_CMD_INIT_RNG;
            ret = csec_cmd(&cmd);
        }
        wolfSSL_CryptHwMutexUnLock();
    }

    return ret;
}

int wc_Csec_GenerateSeed(byte* out, word32 sz)
{
    int ret;
    word32 off = 0;
    wc_CsecCmd cmd;

    if (out == NULL && sz > 0) {
        return BAD_FUNC_ARG;
    }

    ret = csec_rng_ready();
    /* CMD_RND returns one 128-bit block per call. */
    while (ret == 0 && off < sz) {
        XMEMSET(&cmd, 0, sizeof(cmd));
        cmd.funcId = WC_CSEC_CMD_RND;
        cmd.out = out + off;
        cmd.outSz = sz - off;
        if (cmd.outSz > WC_CSEC_PAGE_SZ) {
            cmd.outSz = WC_CSEC_PAGE_SZ;
        }
        ret = wc_local_CsecCommand(&cmd);
        off += cmd.outSz;
    }

    return ret;
}

int wc_Csec_ExtendSeed(const byte* entropy, word32 sz)
{
    int ret;
    wc_CsecCmd cmd;

    if (entropy == NULL || sz != WC_CSEC_PAGE_SZ) {
        return BAD_FUNC_ARG;
    }

    ret = csec_rng_ready();
    if (ret == 0) {
        XMEMSET(&cmd, 0, sizeof(cmd));
        cmd.funcId = WC_CSEC_CMD_EXTEND_SEED;
        cmd.in = entropy;
        cmd.inSz = sz;
        ret = wc_local_CsecCommand(&cmd);
    }

    return ret;
}
#endif /* !WC_NO_RNG && !WOLFSSL_NXP_CSEC_NO_RNG */

#if defined(WOLFSSL_NXP_CSEC_HAVE_AES) || defined(WOLFSSL_NXP_CSEC_HAVE_CMAC)
#ifdef WOLF_PRIVATE_KEY_ID
/* An ID on this device names a CSEc slot in one byte. Anything else is an
 * error rather than a fallback, since software has no copy of a slot key. */
static int csec_slot_id(const byte* id, int idLen, byte* keyId)
{
    if (idLen <= 0) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    if (idLen != 1) {
        WOLFSSL_MSG("CSEc key ID must be one byte");
        return BAD_FUNC_ARG;
    }
    if (!csec_aes_slot(id[0])) {
        WOLFSSL_MSG("CSEc key ID is not an AES key slot");
        return BAD_FUNC_ARG;
    }
    *keyId = id[0];

    return 0;
}
#endif /* WOLF_PRIVATE_KEY_ID */

/* Takes the crypto HW mutex for a whole operation, since a command sequence
 * and the key load before it must not interleave with other commands. key,
 * when not NULL, is a plain key to load into RAM_KEY first. */
static int csec_begin(const byte* key)
{
    int ret;
#ifndef WOLFSSL_NXP_CSEC_NO_RAM_KEY
    wc_CsecCmd cmd;
#endif

    ret = wolfSSL_CryptHwMutexLock();
#ifndef WOLFSSL_NXP_CSEC_NO_RAM_KEY
    if (ret == 0 && key != NULL) {
        XMEMSET(&cmd, 0, sizeof(cmd));
        cmd.funcId = WC_CSEC_CMD_LOAD_PLAIN_KEY;
        cmd.keyId = WC_CSEC_KEY_RAM;
        cmd.in = key;
        cmd.inSz = WC_CSEC_PAGE_SZ;
        ret = csec_cmd(&cmd);
        if (ret != 0) {
            wolfSSL_CryptHwMutexUnLock();
        }
    }
#else
    (void)key;
#endif

    return ret;
}

/* Ends what csec_begin started. Unless WOLFSSL_NXP_CSEC_KEEP_RAM_KEY, a
 * plain key it loaded is overwritten with zeros, so RAM_KEY does not keep
 * serving it. Returns ret, or the clear's error when ret is 0. */
static int csec_end(const byte* key, int ret)
{
#if !defined(WOLFSSL_NXP_CSEC_NO_RAM_KEY) && \
    !defined(WOLFSSL_NXP_CSEC_KEEP_RAM_KEY)
    int clr;
    byte zero[WC_CSEC_PAGE_SZ];
    wc_CsecCmd cmd;

    if (key != NULL) {
        XMEMSET(zero, 0, sizeof(zero));
        XMEMSET(&cmd, 0, sizeof(cmd));
        cmd.funcId = WC_CSEC_CMD_LOAD_PLAIN_KEY;
        cmd.keyId = WC_CSEC_KEY_RAM;
        cmd.in = zero;
        cmd.inSz = WC_CSEC_PAGE_SZ;
        clr = csec_cmd(&cmd);
        if (ret == 0) {
            ret = clr;
        }
    }
#else
    (void)key;
#endif
    wolfSSL_CryptHwMutexUnLock();

    return ret;
}
#endif /* WOLFSSL_NXP_CSEC_HAVE_AES || WOLFSSL_NXP_CSEC_HAVE_CMAC */

#ifdef WOLFSSL_NXP_CSEC_HAVE_AES
/* Picks the key for an Aes: its slot ID, or else (with
 * WOLFSSL_NXP_CSEC_AES_RAM_KEY) its plain 128-bit key, which runs in
 * RAM_KEY. key is set to that plain key, or NULL. */
static int csec_aes_key(const Aes* aes, byte* keyId, const byte** key)
{
    *key = NULL;
#ifdef WOLF_PRIVATE_KEY_ID
    if (aes->idLen > 0) {
        return csec_slot_id(aes->id, aes->idLen, keyId);
    }
#endif
#if defined(WOLFSSL_NXP_CSEC_AES_RAM_KEY) && \
    !defined(WOLFSSL_NXP_CSEC_NO_RAM_KEY)
    /* keyInstalled is cleared by a rejected rekey, which keeps keylen. */
    if ((aes->keyInstalled != 0) && (aes->keylen == WC_CSEC_PAGE_SZ)) {
        *keyId = WC_CSEC_KEY_RAM;
        *key = (const byte*)aes->devKey;
        return 0;
    }
#endif

    return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
}

/* Runs one command sequence of at most WC_CSEC_MAX_PAGES blocks. The CBC IV
 * takes page 1 of the first call, which leaves room for 6 blocks. */
static int csec_aes_seq(byte funcId, byte keyId, const byte* iv, byte* out,
    const byte* in, word32 blocks)
{
    int ret = 0;
    word32 off = 0;
    word32 sz = blocks * WC_AES_BLOCK_SIZE;
    word32 n;
    wc_CsecCmd cmd;

    while (ret == 0 && off < sz) {
        XMEMSET(&cmd, 0, sizeof(cmd));
        cmd.funcId = funcId;
        cmd.keyId = keyId;
        cmd.callSeq = (off == 0) ? WC_CSEC_SEQ_FIRST : WC_CSEC_SEQ_NEXT;
        /* PAGE_LENGTH is the sequence total, latched by the first call. */
        cmd.param[2] = blocks;
        n = WC_CSEC_DATA_SZ;
        if (iv != NULL && off == 0) {
            cmd.pre = iv;
            cmd.preSz = WC_AES_BLOCK_SIZE;
            cmd.outOff = WC_AES_BLOCK_SIZE;
            n -= WC_AES_BLOCK_SIZE;
        }
        if (n > sz - off) {
            n = sz - off;
        }
        cmd.in = in + off;
        cmd.inSz = n;
        cmd.out = out + off;
        cmd.outSz = n;
        ret = csec_cmd(&cmd);
        off += n;
    }

    return ret;
}

/* Partial blocks are an error with a slot key; with a plain key software
 * handles them as it would without the device. */
static int csec_aes_check_len(const byte* key, word32 sz)
{
    if ((sz % WC_AES_BLOCK_SIZE) == 0) {
        return 0;
    }
    if (key != NULL) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }

    return BAD_LENGTH_E;
}

#if defined(HAVE_AES_ECB) || defined(WOLFSSL_AES_DIRECT)
static int csec_aes_ecb(Aes* aes, int enc, byte* out, const byte* in,
    word32 sz)
{
    int ret;
    byte keyId = 0;
    const byte* key = NULL;
    word32 blocks;

    /* Nothing to do, so no plain key is loaded into RAM_KEY */
    if (sz == 0U) {
        return 0;
    }
    ret = csec_aes_key(aes, &keyId, &key);
    if (ret == 0) {
        ret = csec_aes_check_len(key, sz);
    }
    if (ret == 0) {
        ret = csec_begin(key);
    }
    if (ret == 0) {
        while (ret == 0 && sz > 0) {
            blocks = sz / WC_AES_BLOCK_SIZE;
            if (blocks > WC_CSEC_MAX_PAGES) {
                blocks = WC_CSEC_MAX_PAGES;
            }
            ret = csec_aes_seq(enc ? WC_CSEC_CMD_ENC_ECB : WC_CSEC_CMD_DEC_ECB,
                keyId, NULL, out, in, blocks);
            in += blocks * WC_AES_BLOCK_SIZE;
            out += blocks * WC_AES_BLOCK_SIZE;
            sz -= blocks * WC_AES_BLOCK_SIZE;
        }
        ret = csec_end(key, ret);
    }

    return ret;
}
#endif

#ifdef HAVE_AES_CBC
/* Chains through aes->reg like the software CBC, so calls can be split. */
static int csec_aes_cbc(Aes* aes, int enc, byte* out, const byte* in,
    word32 sz)
{
    int ret;
    byte keyId = 0;
    const byte* key = NULL;
    word32 blocks;
    word32 len;
    byte iv[WC_AES_BLOCK_SIZE];
    byte next[WC_AES_BLOCK_SIZE];

    ret = csec_aes_key(aes, &keyId, &key);
    if (ret == 0) {
        ret = csec_aes_check_len(key, sz);
    }
    if (ret == 0) {
        XMEMCPY(iv, aes->reg, WC_AES_BLOCK_SIZE);
        ret = csec_begin(key);
    }
    if (ret == 0) {
        while (ret == 0 && sz > 0) {
            blocks = sz / WC_AES_BLOCK_SIZE;
            if (blocks > WC_CSEC_MAX_PAGES) {
                blocks = WC_CSEC_MAX_PAGES;
            }
            len = blocks * WC_AES_BLOCK_SIZE;
            /* Decrypt may run in place, so keep the last cipher block. */
            if (!enc) {
                XMEMCPY(next, in + len - WC_AES_BLOCK_SIZE,
                    WC_AES_BLOCK_SIZE);
            }
            ret = csec_aes_seq(enc ? WC_CSEC_CMD_ENC_CBC : WC_CSEC_CMD_DEC_CBC,
                keyId, iv, out, in, blocks);
            if (ret == 0) {
                if (enc) {
                    XMEMCPY(iv, out + len - WC_AES_BLOCK_SIZE,
                        WC_AES_BLOCK_SIZE);
                }
                else {
                    XMEMCPY(iv, next, WC_AES_BLOCK_SIZE);
                }
            }
            in += len;
            out += len;
            sz -= len;
        }
        ret = csec_end(key, ret);
        if (ret == 0) {
            XMEMCPY(aes->reg, iv, WC_AES_BLOCK_SIZE);
        }
    }

    return ret;
}
#endif /* HAVE_AES_CBC */

static int csec_cipher(wc_CryptoInfo* info)
{
    int ret = WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);

    switch (info->cipher.type) {
    #ifdef HAVE_AES_CBC
        case WC_CIPHER_AES_CBC:
            if (info->cipher.aescbc.aes != NULL) {
                ret = csec_aes_cbc(info->cipher.aescbc.aes, info->cipher.enc,
                    info->cipher.aescbc.out, info->cipher.aescbc.in,
                    info->cipher.aescbc.sz);
            }
            break;
    #endif
    #if defined(HAVE_AES_ECB) || defined(WOLFSSL_AES_DIRECT)
        case WC_CIPHER_AES_ECB:
            if (info->cipher.aesecb.aes != NULL) {
                ret = csec_aes_ecb(info->cipher.aesecb.aes, info->cipher.enc,
                    info->cipher.aesecb.out, info->cipher.aesecb.in,
                    info->cipher.aesecb.sz);
            }
            break;
    #endif
        default:
            break;
    }

    return ret;
}
#endif /* WOLFSSL_NXP_CSEC_HAVE_AES */

#ifdef WOLFSSL_NXP_CSEC_HAVE_CMAC
/* CMD_GENERATE_MAC needs the message length in its first command, so only
 * whole messages run on the device: wc_AesCmacGenerate_ex and
 * wc_AesCmacVerify_ex, with a 128-bit key in the call (loaded into RAM_KEY)
 * or on a Cmac set up with wc_InitCmac_Id. Streaming with a plain key stays
 * in software. */
static int csec_cmac(wc_CryptoInfo* info)
{
    int ret = 0;
#ifndef WOLFSSL_NXP_CSEC_NO_RAM_KEY
    int devId;
#endif
    byte keyId = 0;
    const byte* key = NULL;
    byte mac[WC_AES_BLOCK_SIZE];
    word32 off = 0;
    word32 n;
    wc_CsecCmd cmd;

    if (info->cmac.key != NULL) {
    #ifndef WOLFSSL_NXP_CSEC_NO_RAM_KEY
        /* An init for streaming, or anything the engine cannot MAC (an
         * empty message gets ERC_GENERAL_ERROR), goes to software. */
        if (info->cmac.keySz != WC_CSEC_PAGE_SZ || info->cmac.out == NULL ||
            info->cmac.outSz == NULL || info->cmac.in == NULL ||
            info->cmac.inSz == 0 || info->cmac.inSz > (0xFFFFFFFFUL / 8) ||
            *info->cmac.outSz < WC_CMAC_TAG_MIN_SZ ||
            *info->cmac.outSz > WC_CMAC_TAG_MAX_SZ) {
            return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
        }
        /* The one-shot skips the software init, so leave the caller's
         * Cmac, which may be uninitialized, safe to free. */
        if (info->cmac.cmac != NULL) {
            devId = info->cmac.cmac->devId;
            XMEMSET(info->cmac.cmac, 0, sizeof(Cmac));
            info->cmac.cmac->devId = devId;
        }
        key = info->cmac.key;
        keyId = WC_CSEC_KEY_RAM;
    #else
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    #endif
    }
    else {
    #ifdef WOLF_PRIVATE_KEY_ID
        if (info->cmac.cmac == NULL) {
            return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
        }
        /* cmac.c checks this only when the callback declines */
        if (info->cmac.keySz != 0) {
            return BAD_FUNC_ARG;
        }
        ret = csec_slot_id(info->cmac.cmac->id, info->cmac.cmac->idLen,
            &keyId);
        if (ret != 0) {
            return ret;
        }
        /* Init: the slot holds the key, so there is nothing to set up. */
        if (info->cmac.out == NULL && info->cmac.outSz == NULL &&
            info->cmac.in == NULL && info->cmac.inSz == 0) {
            return 0;
        }
        /* Not NOT_COMPILED_IN: the dispatcher turns that into
         * CRYPTOCB_UNAVAILABLE, and software would take the update. */
        if (info->cmac.out == NULL && info->cmac.outSz == NULL) {
            WOLFSSL_MSG("CSEc CMAC: use wc_AesCmacGenerate_ex for slot keys");
            return BAD_STATE_E;
        }
        if (info->cmac.out == NULL || info->cmac.outSz == NULL ||
            (info->cmac.in == NULL && info->cmac.inSz > 0)) {
            return BAD_FUNC_ARG;
        }
        if (*info->cmac.outSz < WC_CMAC_TAG_MIN_SZ ||
            *info->cmac.outSz > WC_CMAC_TAG_MAX_SZ) {
            return BUFFER_E;
        }
        /* MESSAGE_LENGTH counts bits in 32 bits, and the engine returns
         * ERC_GENERAL_ERROR for an empty message. */
        if (info->cmac.inSz == 0 || info->cmac.inSz > (0xFFFFFFFFUL / 8)) {
            WOLFSSL_MSG("CSEc CMAC: message length out of range");
            return BAD_LENGTH_E;
        }
    #else
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    #endif
    }

    ret = csec_begin(key);
    if (ret == 0) {
        do {
            XMEMSET(&cmd, 0, sizeof(cmd));
            cmd.funcId = WC_CSEC_CMD_GENERATE_MAC;
            cmd.keyId = keyId;
            cmd.callSeq = (off == 0) ? WC_CSEC_SEQ_FIRST : WC_CSEC_SEQ_NEXT;
            cmd.param[2] = info->cmac.inSz * 8;
            n = info->cmac.inSz - off;
            if (n > WC_CSEC_DATA_SZ) {
                n = WC_CSEC_DATA_SZ;
            }
            cmd.in = info->cmac.in + off;
            cmd.inSz = n;
            off += n;
            /* The MAC replaces page 2 once the whole message is in. */
            if (off == info->cmac.inSz) {
                cmd.out = mac;
                cmd.outSz = WC_AES_BLOCK_SIZE;
                cmd.outOff = WC_CSEC_PAGE_SZ;
            }
            ret = csec_cmd(&cmd);
        } while (ret == 0 && off < info->cmac.inSz);
        ret = csec_end(key, ret);
    }

    if (ret == 0) {
        XMEMCPY(info->cmac.out, mac, *info->cmac.outSz);
    }
    /* A verify compares against this tag */
    wc_ForceZero(mac, sizeof(mac));

    return ret;
}
#endif /* WOLFSSL_NXP_CSEC_HAVE_CMAC */

#if defined(WOLFSSL_SHE) && !defined(WOLFSSL_NXP_CSEC_NO_SHE)
#ifndef NO_WC_SHE_IMPORT_M123
/* CMD_LOAD_KEY with the M1, M2 and M3 imported into she. The port cannot see
 * the flags inside M2, so a caller that sets WRITE_PROTECTION makes the slot,
 * and the mass erase of the part, permanent. */
static int csec_she_load(const wc_SHE* she, byte* m4, word32 m4Sz, byte* m5,
    word32 m5Sz)
{
    int ret = 0;
    byte keyId;
    byte msg[WC_SHE_M1_SZ + WC_SHE_M2_SZ + WC_SHE_M3_SZ];
    wc_CsecCmd cmd;

    if (m4 == NULL || m4Sz < WC_SHE_M4_SZ || m5 == NULL ||
        m5Sz < WC_SHE_M5_SZ) {
        return BAD_FUNC_ARG;
    }

    keyId = (byte)(she->m1[WC_SHE_M1_KID_OFFSET] >> WC_SHE_M1_KID_SHIFT);
#ifdef WOLF_PRIVATE_KEY_ID
    /* M1 has 4 bits of key ID; a one byte ID adds the bank (KBS) that
     * KEY_11 to KEY_17 need. */
    if (she->idLen == 1) {
        if ((she->id[0] & ~WC_CSEC_KEY_ID_MASK) != 0 ||
            (she->id[0] & 0x0F) != keyId) {
            ret = BAD_FUNC_ARG;
        }
        else {
            keyId = she->id[0];
        }
    }
    else if (she->idLen != 0) {
        ret = BAD_FUNC_ARG;
    }
    /* Labels are not resolved; M1 alone cannot name a bank 1 key */
    if (she->labelLen != 0) {
        ret = BAD_FUNC_ARG;
    }
#endif

    if (ret == 0) {
        XMEMCPY(msg, she->m1, WC_SHE_M1_SZ);
        XMEMCPY(msg + WC_SHE_M1_SZ, she->m2, WC_SHE_M2_SZ);
        XMEMCPY(msg + WC_SHE_M1_SZ + WC_SHE_M2_SZ, she->m3, WC_SHE_M3_SZ);
        XMEMSET(&cmd, 0, sizeof(cmd));
        cmd.funcId = WC_CSEC_CMD_LOAD_KEY;
        cmd.keyId = keyId;
        cmd.in = msg;
        cmd.inSz = sizeof(msg);
        /* M4 and M5 come back in pages 5 to 7. */
        cmd.out = msg;
        cmd.outSz = WC_SHE_M4_SZ + WC_SHE_M5_SZ;
        cmd.outOff = sizeof(msg);
        ret = wc_local_CsecCommand(&cmd);
    }
    if (ret == 0) {
        XMEMCPY(m4, msg, WC_SHE_M4_SZ);
        XMEMCPY(m5, msg + WC_SHE_M4_SZ, WC_SHE_M5_SZ);
    }
    wc_ForceZero(msg, sizeof(msg));

    return ret;
}
#endif /* !NO_WC_SHE_IMPORT_M123 */

#ifndef NO_WC_SHE_EXPORTKEY
/* CMD_EXPORT_RAM_KEY: M1 to M5 for a RAM_KEY loaded in plain text, wrapped
 * under the device's SECRET_KEY. */
static int csec_she_export(wc_CryptoInfo* info)
{
    int ret = 0;
    word32 i;
    word32 off = 0;
    byte* msg[5];
    word32 msgSz[5];
    static const word32 len[5] = {
        WC_SHE_M1_SZ, WC_SHE_M2_SZ, WC_SHE_M3_SZ, WC_SHE_M4_SZ, WC_SHE_M5_SZ
    };
    wc_CsecCmd cmd;
    void* heap = NULL;
    WC_DECLARE_VAR(out, byte, WC_CSEC_DATA_SZ, NULL);

    if (info->she.she != NULL) {
        heap = ((wc_SHE*)info->she.she)->heap;
    }
    msg[0] = info->she.op.exportKey.m1;
    msg[1] = info->she.op.exportKey.m2;
    msg[2] = info->she.op.exportKey.m3;
    msg[3] = info->she.op.exportKey.m4;
    msg[4] = info->she.op.exportKey.m5;
    msgSz[0] = info->she.op.exportKey.m1Sz;
    msgSz[1] = info->she.op.exportKey.m2Sz;
    msgSz[2] = info->she.op.exportKey.m3Sz;
    msgSz[3] = info->she.op.exportKey.m4Sz;
    msgSz[4] = info->she.op.exportKey.m5Sz;
    for (i = 0; i < 5; i++) {
        if (msg[i] != NULL && msgSz[i] < len[i]) {
            return BAD_FUNC_ARG;
        }
    }

    WC_ALLOC_VAR_EX(out, byte, WC_CSEC_DATA_SZ, heap, DYNAMIC_TYPE_TMP_BUFFER,
        return MEMORY_E);
    XMEMSET(&cmd, 0, sizeof(cmd));
    cmd.funcId = WC_CSEC_CMD_EXPORT_RAM_KEY;
    cmd.out = out;
    cmd.outSz = WC_CSEC_DATA_SZ;
    ret = wc_local_CsecCommand(&cmd);
    for (i = 0; ret == 0 && i < 5; i++) {
        if (msg[i] != NULL) {
            XMEMCPY(msg[i], out + off, len[i]);
        }
        off += len[i];
    }
    wc_ForceZero(out, WC_CSEC_DATA_SZ);
    WC_FREE_VAR_EX(out, heap, DYNAMIC_TYPE_TMP_BUFFER);
    (void)heap;

    return ret;
}
#endif /* !NO_WC_SHE_EXPORTKEY */

/* GET_UID, LOAD_KEY (through GenerateM4M5 on imported M1 to M3, as
 * wc_SHE_LoadKey does) and EXPORT_KEY. CSEc has no command for the counter,
 * and M1 to M3 are made in software. */
static int csec_she(wc_CryptoInfo* info)
{
    int ret = WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
#ifndef NO_WC_SHE_IMPORT_M123
    const wc_SHE* she = (const wc_SHE*)info->she.she;
#endif

    switch (info->she.type) {
        case WC_SHE_GET_UID:
            /* ctx, when set, is a 16-byte challenge. */
            ret = wc_Csec_GetId((const byte*)info->she.ctx,
                info->she.op.getUid.uid, info->she.op.getUid.uidSz, NULL,
                NULL);
            break;
    #ifndef NO_WC_SHE_IMPORT_M123
        case WC_SHE_GENERATE_M4M5:
            /* With a UID or key the caller wants M4/M5 computed in
             * software. */
            if (she != NULL && she->generated &&
                info->she.op.generateM4M5.uid == NULL &&
                info->she.op.generateM4M5.newKey == NULL) {
                ret = csec_she_load(she, info->she.op.generateM4M5.m4,
                    info->she.op.generateM4M5.m4Sz,
                    info->she.op.generateM4M5.m5,
                    info->she.op.generateM4M5.m5Sz);
            }
            break;
    #endif
    #ifndef NO_WC_SHE_EXPORTKEY
        case WC_SHE_EXPORT_KEY:
            ret = csec_she_export(info);
            break;
    #endif
        default:
            break;
    }

    return ret;
}
#endif /* WOLFSSL_SHE && !WOLFSSL_NXP_CSEC_NO_SHE */

int wc_CsecCryptoDevCb(int devId, wc_CryptoInfo* info, void* ctx)
{
    int ret = WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);

    (void)devId;
    (void)ctx;

    if (info == NULL) {
        return BAD_FUNC_ARG;
    }

    switch (info->algo_type) {
#if !defined(WC_NO_RNG) && !defined(WOLFSSL_NXP_CSEC_NO_RNG)
        case WC_ALGO_TYPE_SEED:
            ret = wc_Csec_GenerateSeed(info->seed.seed, info->seed.sz);
            break;
#endif
#ifdef WOLFSSL_NXP_CSEC_HAVE_AES
        case WC_ALGO_TYPE_CIPHER:
            ret = csec_cipher(info);
            break;
#endif
#ifdef WOLFSSL_NXP_CSEC_HAVE_CMAC
        case WC_ALGO_TYPE_CMAC:
            ret = csec_cmac(info);
            break;
#endif
#if defined(WOLFSSL_SHE) && !defined(WOLFSSL_NXP_CSEC_NO_SHE)
        case WC_ALGO_TYPE_SHE:
            ret = csec_she(info);
            break;
#endif
        default:
            break;
    }

    return ret;
}

int wc_Csec_RegisterDevice(int devId)
{
    int ret;

    ret = wc_Csec_Init();
    if (ret == 0) {
        if (devId == INVALID_DEVID) {
            devId = WOLFSSL_NXP_CSEC_DEVID;
        }
        ret = wc_CryptoCb_RegisterDevice(devId, wc_CsecCryptoDevCb, NULL);
    }

    return ret;
}

void wc_Csec_UnRegisterDevice(int devId)
{
    if (devId == INVALID_DEVID) {
        devId = WOLFSSL_NXP_CSEC_DEVID;
    }
    wc_CryptoCb_UnRegisterDevice(devId);
}

#endif /* WOLFSSL_NXP_CSEC */
