/* user_settings.h - minimal wolfCrypt config for the TI C2000 (C28x,
 * CHAR_BIT==16) compile-only CI guard.
 *
 * This is NOT a board config: it has no BSP/device dependencies.  Its only job
 * is to enable the wolfCrypt subset that carries the CHAR_BIT != 8 gated code
 * (SHA-1/2/3/SHAKE, ML-DSA-87 verify, ECDSA/ECDH P-256 via SP math, AES and its
 * modes, ChaCha20-Poly1305, X25519/Ed25519, X448/Ed448) so that
 * IDE/C2000/compile.sh can compile them with cl2000 and catch regressions.
 * cl2000 predefines __TMS320C28XX__, so types.h auto-enables WOLFSSL_WIDE_BYTE;
 * we do not set it here. */
#ifndef TI_C2000_CI_USER_SETTINGS_H
#define TI_C2000_CI_USER_SETTINGS_H

#define WOLFCRYPT_ONLY              /* crypto only - no TLS (no MD5/SHA1 dep) */
/* The C28x has a 16-bit int as well as a 16-bit char, so this models the real
 * target rather than a half-configured one.  It is a broad switch, not just an
 * OID knob: settings.h and types.h key several decisions off it - the old
 * 16-bit-safe OID sums (without which the 32-bit sums in wc_OidGetHash()
 * collide once truncated to int and hash.c will not compile), MP_16BIT for the
 * big-int backends, the small GCM tables, WORD64_AVAILABLE handling, and the
 * ML-DSA cl2000 codegen workarounds in dilithium.h.  The reference example
 * defines it too; keep the two in step. */
#define WC_16BIT_CPU
#define WOLFSSL_GENERAL_ALIGNMENT 2
#define HAVE_LIMITS_H
#define WOLFSSL_NO_ASM
#define NO_INLINE
#define SINGLE_THREADED

/* C28x has a 16-bit int.  Without this word32 is `unsigned int` (16 bits) and
 * every 32-bit crypto value silently truncates.  long is 32-bit and long long
 * 64-bit on this toolchain. */
#define WC_16BIT_CPU
#define SIZEOF_LONG       4
#define SIZEOF_LONG_LONG  8
#define NO_FILESYSTEM
#define NO_WOLFSSL_DIR
#define NO_MAIN_DRIVER
#define NO_DEV_RANDOM
#define WOLFSSL_IGNORE_FILE_WARN
#define BENCH_EMBEDDED
#define NO_WOLFSSL_MEMORY
/* Use the DCC oscillator-noise source for wc_GenerateSeed(). Hardware builds
 * must also compile rng_noisesrc.c and port/ti/ti-c2000-entropy.c. */
#define WOLFSSL_C2000_ENTROPY

/* Hashes (SHA-1 is on by default - NO_SHA is not set) */
#define WOLFSSL_SHA512
#define WOLFSSL_SHA384
#define WOLFSSL_SHA3
#define WOLFSSL_SHAKE128
#define WOLFSSL_SHAKE256

/* AES + modes (block/key/keystream octet I/O and the XTS tweak carry) */
#define HAVE_AES_CBC
#define HAVE_AES_DECRYPT
#define WOLFSSL_AES_COUNTER
#define WOLFSSL_AES_CFB
#define WOLFSSL_AES_OFB
#define HAVE_AESGCM
#define GCM_SMALL
#define HAVE_AESCCM
#define WOLFSSL_CMAC
#define WOLFSSL_AES_XTS
#define WOLFSSL_AES_SIV
#define WOLFSSL_AES_EAX
#define WOLFSSL_AES_DIRECT
#define HAVE_AES_ECB

/* Crypto callbacks, so cryptocb.c is compile-guarded here too.  This is what
 * the AESA hardware-AES port (WOLFSSL_C2000_AES, wolfcrypt/src/port/ti/
 * ti-c2000-aes.c) plugs into.  WOLFSSL_C2000_AES itself is deliberately NOT
 * set: it needs C2000Ware driverlib headers, which this hardware-free guard
 * does not have.  compile.sh builds that file as a separate opt-in leg when
 * C2000WARE is set in the environment. */
#define WOLF_CRYPTO_CB

/* ChaCha20-Poly1305 (chunk size, keystream and Poly1305 length octet I/O) */
#define HAVE_CHACHA
#define HAVE_POLY1305

/* SRAM PUF: BCH parity shift register and HKDF key derivation octet I/O.
 * WOLFSSL_PUF_TEST is test-only: it adds the synthetic SRAM injection hook
 * that puf_test needs and must not be set in a production build. */
#define HAVE_HKDF
#define WOLFSSL_PUF
#define WOLFSSL_PUF_TEST

/* Curve25519/Ed25519 + Curve448/Ed448 (field serialization octet I/O).  448
 * uses the SMALL byte-array backend (no __uint128_t on this toolchain). */
#define HAVE_CURVE25519
#define HAVE_ED25519
#define HAVE_CURVE448
#define CURVE448_SMALL
#define HAVE_ED448
#define ED448_SMALL

/* ML-DSA verify, all three parameter sets (smallest-mem streaming) */
#define WOLFSSL_HAVE_MLDSA
/* All three parameter sets: level 44 is the only one whose w1 commitment
 * encoder packs 6-bit values (mldsa_encode_w1_88_c), so without it this guard
 * would not compile the very code the CHAR_BIT != 8 masking protects. */
#define WOLFSSL_MLDSA_NO_ASN1
#define WOLFSSL_MLDSA_VERIFY_ONLY
#define WOLFSSL_MLDSA_VERIFY_SMALL_MEM
#define WOLFSSL_MLDSA_VERIFY_NO_MALLOC
#define WOLFSSL_MLDSA_VERIFY_SMALLEST_MEM
#undef  WOLFSSL_MLDSA_ALIGNMENT
#define WOLFSSL_MLDSA_ALIGNMENT 16
#define WOLFSSL_SMALL_STACK

/* ECDSA / ECDH P-256 via SP single-precision math (sp_c32.c) */
#define HAVE_ECC
#define ECC_USER_CURVES
#define HAVE_ECC256
#define HAVE_ECC_VERIFY
#define HAVE_ECC_SIGN
#define HAVE_ECC_DHE
#define ECC_TIMING_RESISTANT
#define WOLFSSL_SP_MATH
#define WOLFSSL_HAVE_SP_ECC
#define WOLFSSL_SP_NO_MALLOC
#define WOLFSSL_SP_SMALL
#define SP_WORD_SIZE 32
#define WOLFSSL_SP_ALLOW_16BIT_CPU

/* Off: big-int/ASN and legacy algorithms not part of the CHAR_BIT != 8 surface.
 * (RSA/DH are validated on hardware but their CHAR_BIT != 8 fixes live in
 * sp_int.c/sp_c32.c, already compiled here via ECC.) */
#define NO_RSA
#define NO_DH
#define NO_DSA
#define NO_ASN
#define NO_CERTS
#define NO_PWDBASED
#define NO_PKCS7
#define NO_PKCS12
#define NO_SIG_WRAPPER
#define NO_DES3
#define NO_RC4
#define NO_MD4
#define NO_MD5
#define NO_ASN_TIME
#define WOLFSSL_USER_CURRTIME

#endif /* TI_C2000_CI_USER_SETTINGS_H */
