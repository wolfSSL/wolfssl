#ifndef _WIN_USER_SETTINGS_H_
#define _WIN_USER_SETTINGS_H_

/* Verify this is Windows */
#ifndef _WIN32
#error This user_settings.h header is only designed for Windows
#endif

#define USE_WOLFSSL_IO
#define HAVE_AESGCM
#define WOLFSSL_TLS13
#define HAVE_HKDF
#define HAVE_FFDHE_4096
#define WC_RSA_PSS
#define WOLFSSL_DTLS
#define WOLFSSL_DTLS13
#define WOLFSSL_SEND_HRR_COOKIE
#define WOLFSSL_DTLS_CID

/* Configurations */
#if defined(HAVE_FIPS)
    /* FIPS */
    #define OPENSSL_EXTRA
    #define HAVE_THREAD_LS
    #define WOLFSSL_KEY_GEN
    #define HAVE_HASHDRBG
    #define WOLFSSL_SHA384
    #define WOLFSSL_SHA512
    #define NO_PSK
    #define NO_RC4
    #define NO_DSA
    #define NO_MD4

    #define GCM_NONCE_MID_SZ 12
#else
    /* Enables blinding mode, to prevent timing attacks */
    #define WC_RSA_BLINDING
    #define NO_MULTIBYTE_PRINT

    #if 0 /* AES CTR_DRBG (NIST SP 800-90A) in place of the Hash_DRBG */
        /* Set for the library and the applications alike: it changes the
         * layout of WC_RNG.  Not available with FIPS. */
        #define WOLFSSL_DRBG_CTR
        /* CTR_DRBG makes the C table AES touch every cache line, which is
         * much slower, so x64 uses AES-NI (the project files assemble
         * aes_x86_64_asm.asm): the C AES is then only the fallback for
         * CPUs without AES-NI.  32-bit and Arm builds keep the C AES, and
         * all their AES becomes much slower.  Counter mode lets the DRBG
         * encrypt many blocks in one call.  Both change the layout of Aes,
         * so they are set for the applications too.  _WIN64 is set on
         * ARM64 as well, and ARM64EC sets _M_X64: neither has AES-NI. */
        #if defined(_M_X64) && !defined(_M_ARM64EC)
            #define WOLFSSL_AESNI
            /* aes.c only calls the aes_x86_64_asm.asm routines with this:
             * without it, CBC decrypt calls AES_CBC_decrypt_AESNI_by8,
             * which no assembly defines, and the link fails.  The
             * WolfSSLIntelAsm build passes it on the command line too. */
            #ifndef WOLFSSL_X86_64_BUILD
                #define WOLFSSL_X86_64_BUILD
            #endif
        #endif
        #define WOLFSSL_AES_COUNTER
    #endif

    #define HAVE_CRL
    #define HAVE_CRL_MONITOR

    #define HAVE_OCSP
    #define HAVE_OCSP_RESPONDER
    #define WOLFSSL_CERT_GEN
    #define HAVE_CERTIFICATE_STATUS_REQUEST

    #if defined(WOLFSSL_LIB)
        /* The lib */
        #define OPENSSL_EXTRA
        #define WOLFSSL_RIPEMD
        #define NO_PSK
        #define HAVE_EXTENDED_MASTER
        #define WOLFSSL_SNIFFER
        #define HAVE_SECURE_RENEGOTIATION

        #define HAVE_AESGCM
        #define WOLFSSL_AESGCM_STREAM
        #define WOLFSSL_SHA384
        #define WOLFSSL_SHA512

        #define HAVE_SUPPORTED_CURVES
        #define HAVE_TLS_EXTENSIONS

        #define HAVE_ECC
        #define ECC_SHAMIR
        #define ECC_TIMING_RESISTANT

        #define WOLFSSL_SP_X86_64
        #define SP_INT_BITS  4096

        /* Optional Performance Speedups */
        #if 0
            /* AESNI on x64 */
            #ifdef _WIN64
                #define HAVE_INTEL_RDSEED
                #define WOLFSSL_AESNI
                #define HAVE_INTEL_AVX1
                #if 0
                    #define HAVE_INTEL_AVX2
                #endif

                #define USE_INTEL_CHACHA_SPEEDUP
                #define USE_INTEL_POLY1305_SPEEDUP
            #endif

            /* Single Precision Support.  Sizes always assembled are
             * RSA/DH 2048 and 3072 and ECC P-256. */
            #define WOLFSSL_SP
            #define WOLFSSL_HAVE_SP_ECC
            #define WOLFSSL_HAVE_SP_DH
            #define WOLFSSL_HAVE_SP_RSA

            /* Opt in Single Precision sizes.  ml64.exe cannot read this
             * header, so each size must also be assembled.  The project files
             * assemble 384 and 4096; 521 and 1024 need /p:WolfSSLSpAsmDefs.
             * 4096 is in that default because HAVE_FFDHE_4096 above makes
             * settings.h define WOLFSSL_SP_4096 whenever SP DH is on. */
            #if 0
                #define WOLFSSL_SP_384
                #define WOLFSSL_SP_4096
                #if 0
                    #define WOLFSSL_SP_521
                    #define WOLFSSL_SP_1024
                #endif
            #endif

            #ifdef _WIN64
                /* Old versions of MASM compiler do not recognize newer
                 * instructions. */
                #if 0
                    #define NO_AVX2_SUPPORT
                    #define NO_MOVBE_SUPPORT
                #endif
                #define WOLFSSL_SP_ASM
                #define WOLFSSL_SP_X86_64_ASM
            #endif
        #endif
    #else
        /* The servers and clients */
        #define OPENSSL_EXTRA
        #define NO_PSK
    #endif
#endif /* HAVE_FIPS */

#endif /* _WIN_USER_SETTINGS_H_ */
