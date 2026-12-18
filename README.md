# wolfSSL Embedded SSL/TLS Library

The [wolfSSL embedded SSL library](https://www.wolfssl.com/products/wolfssl/)
(formerly CyaSSL) is a lightweight SSL/TLS library written in ANSI C and
targeted for embedded, RTOS, and resource-constrained environments - primarily
because of its small size, speed, and feature set.  It is commonly used in
standard operating environments as well because of its royalty-free pricing
and excellent cross platform support. wolfSSL supports industry standards up
to the current [TLS 1.3](https://www.wolfssl.com/tls13) and DTLS 1.3, is up to
20 times smaller than OpenSSL, and offers progressive ciphers such as ChaCha20,
Curve25519, BLAKE2b/BLAKE2s and Post-Quantum TLS 1.3 groups. User benchmarking
and feedback reports dramatically better performance when using wolfSSL over
OpenSSL.

wolfSSL is powered by the wolfCrypt cryptography library. Two versions of
wolfCrypt have been FIPS 140-2 validated (Certificate #2425 and
certificate #3389). FIPS 140-3 validated (Certificate #4718). For additional
information, visit the [wolfCrypt FIPS FAQ](https://www.wolfssl.com/license/fips/)
or contact fips@wolfssl.com.

wolfCrypt also includes support for deriving device-unique keys from hardware entropy
(`--enable-puf[=small|balanced|strong|strongest]`, selecting the BCH error-correction
strength). Each raw SRAM readout is health tested before use, so a degenerate readout -
all zero, all ones, a repeating block, or an implausible bit bias - cannot silently
produce a device-independent key. An example exists at
[SRAM PUF](https://github.com/wolfSSL/wolfssl-examples/tree/master/puf).

## Why Choose wolfSSL?

There are many reasons to choose wolfSSL as your embedded, desktop, mobile, or
enterprise SSL/TLS solution. Some of the top reasons include size (typical
footprint sizes range from 20-100 kB), support for the newest standards
(SSL 3.0, TLS 1.0, TLS 1.1, TLS 1.2, TLS 1.3, DTLS 1.0, DTLS 1.2, and DTLS 1.3),
current and progressive cipher support (including stream ciphers), multi-platform,
royalty free, and an OpenSSL compatibility API to ease porting into existing
applications which have previously used the OpenSSL package. For a complete
feature list, see [Chapter 4](https://www.wolfssl.com/docs/wolfssl-manual/ch4/)
of the wolfSSL manual.

## SBOM / CRA Compliance

wolfSSL provides a Software Bill of Materials (SBOM) for EU Cyber Resilience
Act (CRA) compliance via two entry points:

- `python3 scripts/gen-sbom …` for embedded / RTOS / IDE-based builds
  (Keil, IAR, STM32CubeIDE, ESP-IDF, Zephyr, plain CMake, custom Makefile)
  configured through a hand-edited `user_settings.h`. No autotools required.
- `make sbom` for Linux server / Debian / RPM / Yocto / FIPS-Ready
  builds that already use `./configure && make`.

Both produce SPDX 2.3 + CycloneDX 1.6 JSON intended to satisfy the
NTIA minimum elements. The `make sbom` path additionally runs
SPDX-spec validation via `pyspdxtools` and gates the build on it;
the standalone path validates only on demand (see `doc/SBOM.md`
§ 1.3). Neither path runs an NTIA-minimum-elements checker by
default. See `doc/SBOM.md` for per-toolchain recipes and the full
flag reference.

## OmniBOR / Bomsh

wolfSSL supports generating an OmniBOR artifact dependency graph via
`make bomsh`, providing cryptographic traceability from the installed
library back to every source file that produced it. See `doc/SBOM.md`
for details.

## Security advisories (CSAF / VEX)

wolfSSL can generate machine-readable security advisories via
`make advisory` (requires `python3`), emitting one CSAF 2.0 document
and one CycloneDX 1.6 VEX document per CVE into `advisories/out/`
(`*.csaf.json` and `*.cdx.json`) from the git-tracked records under
`advisories/`. See section 21 of `INSTALL` for details.

## Notes, Please Read

### Note 1
wolfSSL as of 3.6.6 no longer enables SSLv3 by default. By default, wolfSSL
disables static key cipher suites that use PSK, RSA, or ECDH without ephemeral
key exchange. Instead, wolfSSL enables cipher suites that provide perfect
forward secrecy (PFS) using ephemeral Diffie-Hellman (DH) or Elliptic Curve
(ECC) key exchange, both of which are enabled by default.

If you need to support legacy systems that require static key cipher suites,
you can enable them using one or more of these defines:

* `WOLFSSL_STATIC_DH`
* `WOLFSSL_STATIC_RSA`
* `WOLFSSL_STATIC_PSK`

**Important:** Static key cipher suites reduce security by eliminating perfect
forward secrecy. These cipher suites reuse the same long-term private key for
all session key exchanges. In contrast, PFS-enabled cipher suites (the wolfSSL
default) generate a new ephemeral key for each session, ensuring that
compromising a long-term key cannot decrypt past sessions.

When compiling `ssl.c`, wolfSSL will now issue a compiler error if no cipher
suites are available. You can remove this error by defining
`WOLFSSL_ALLOW_NO_SUITES` in the event that you desire that, i.e., you're
not using TLS cipher suites.

### AES CryptoCB Key Import Support

wolfSSL supports hardware-accelerated AES operations via CryptoCB.

When `WOLF_CRYPTO_CB_AES_SETKEY` is defined, wolfSSL invokes a CryptoCB
callback during AES key setup. The callback behavior determines the mode:

**If callback returns 0 (success) and leaves `aes->rounds` at 0:**
- Key is imported to Secure Element/HSM
- Key is NOT copied to wolfSSL RAM (true key isolation)
- GCM tables are NOT generated (full hardware offload)
- All subsequent AES operations route through CryptoCB; in default builds a
  mode the callback declines returns MISSING_KEY, as does streaming AES-GCM

A callback that sets `aes->rounds` must also build a software key schedule,
since wolfSSL then treats the key as a software key as well. It does so by
calling `wc_AesSetKey()` on the same object with `aes->devId` set to a devId
no device is registered under, then restoring it. `INVALID_DEVID` only works
without `WOLF_CRYPTO_CB_FIND`, whose find callback can map it back to the
device. This request carries no key direction, so only a
`WOLF_CRYPTO_CB_SETKEY` callback, which is given one, can build it.

**If callback returns CRYPTOCB_UNAVAILABLE:**
- SE doesn't support key import
- Normal software AES path is used
- Key is copied to devKey for CryptoCB encrypt/decrypt acceleration
- The callback must first release any key it holds for this object and set
  `aes->devCtx` to NULL, since wolfSSL does not clear it

This feature enables TLS 1.3 traffic key protection on embedded platforms
where symmetric keys must never exist in main RAM.

Enable with: `CPPFLAGS="-DWOLF_CRYPTO_CB_AES_SETKEY -DWOLF_CRYPTO_CB_FREE"`

### Note 2
wolfSSL takes a different approach to certificate verification than OpenSSL
does. The default policy for the client is to verify the server, this means
that if you don't load CAs to verify the server you'll get a connect error,
no signer error to confirm failure (-188).

If you want to mimic OpenSSL behavior of having `SSL_connect` succeed even if
verifying the server fails and reducing security you can do this by calling:

```c
wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_NONE, NULL);
```

before calling `wolfSSL_new();`. Though it's not recommended.

### Note 3
The enum values SHA, SHA256, SHA384, SHA512 are no longer available when
wolfSSL is built with `--enable-opensslextra` (`OPENSSL_EXTRA`) or with the
macro `NO_OLD_SHA_NAMES`. These names get mapped to the OpenSSL API for a
single call hash function. Instead the name `WC_SHA`, `WC_SHA256`, `WC_SHA384` and
`WC_SHA512` should be used for the enum name.

# wolfSSL Release 5.9.6 (December 18, 2026)

Release 5.9.6 has been developed according to wolfSSL's development and QA
process (see link below) and successfully passed the quality criteria.
https://www.wolfssl.com/about/wolfssl-software-development-process-quality-assurance

PR stands for Pull Request, and PR \<NUMBER\> references a GitHub pull request number where the code change was added.

## Vulnerabilities

* [High] CVE-2026-150191
  `wolfSSL_X509_verify_cert()` loads each candidate issuer as a temporary CA and then checks the link against every CA still loaded. A stale temporary CA lets a forged leaf verify under a real intermediate and a trusted root. This is `OPENSSL_EXTRA` only (--enable-opensslextra, --enable-opensslall, or --enable-all) and only if making calls directly to `wolfSSL_X509_verify_cert()`. The native TLS/DTLS handshake path is not affected. Affected wolfSSL versions are 5.8.4 through 5.9.4. Found by the Anthropic OSS Scanner (finding ANT-2026-T2LM64M0). Fixed in PR 11834.

* [High] CVE-2026-150192
  `wolfSSL_clear()` resets the peer ephemeral-key flags and leaves the previous peer certificate public key in its slot. The next handshake on that same WOLFSSL object can accept a peer that does not hold the key for the certificate it presents. This affects all previous versions of wolfSSL, but only applications that reuse the WOLFSSL object through `wolfSSL_clear()`. Found by the Anthropic OSS Scanner (finding ANT-2026-WWMSUTT1). Fixed in PR 11835.

* [High] CVE-2026-155377
  A flaw existed in the linuxkm (wolfSSL Linux kernel module) `km_pkcs1_sign()` and `km_pkcs1pad_sign()` implementations that could result in a kernel stack buffer overflow. The linuxkm pkcs1 sign implementations checked the input digest length was bounded by the RSA key size, but not that it matched exactly the specific digest size. If an attacker passed an oversized digest length via the Linux keyctl facility, then linuxkm pkcs1 sign would overwrite a 64-byte stack buffer in `wc_EncodeSignature()`. Only affects builds with --enable-linuxkm-lkcapi-register=all or --enable-linuxkm-lkcapi-register=rsa. Both the linuxkm pkcs1 implementations and `wc_EncodeSignature()` were hardened in the fix. The linuxkm code path affected is in wolfSSL versions 5.8.0 through 5.9.4. Thanks to Owais for the report. Fixed in PR 12107.

* [Med] CVE-2026-154341
  When processing a cert chain with alt cert chain enabled, `ASN_NO_SIGNER_E` and `ASN_SELF_SIGNED_E` were properly ignored but cleared any previous verification errors stored on the ssl object. This caused applications using the OpenSSL pattern of checking the ssl object for errors after verification with `SSL_get_verify_result()` to get an incorrect `X509_V_OK`. This affects wolfSSL with --enable-opensslextra + --enable-altcertchains (e.g. nginx and Apple native trust store configurations). Affected wolfSSL versions are 4.1.0 through 5.9.4. Found by the Anthropic OSS Scanner (finding ANT-2026-MPN4R7ZT). Fixed in PR 12024.

* [Med] CVE-2026-118098
  In wolfSSL 5.9.4 and earlier versions the portable software AES implementation uses T-table (and S-box) lookups whose memory access pattern depends on secret key and state bytes. On targets where memory access timing is data-dependent like microcontrollers with a flash accelerator or line/row latch, or any cached memory, the final-round lookups leak enough timing information to recover the AES key by cache-collision correlation (Bonneau-Mironov). The weakness is in the AES block primitive, so it underlies every software-AES mode (ECB, CBC, CTR, GCM, CCM, GCM-SIV); practical exploitability is highest for direct/low-level AES usage (ECB/CBC, or an application that exposes an encryption or decryption oracle) where an attacker observes per-operation timing and the AES input/output. Exploitation over TLS is substantially harder: a TLS record batches many AES blocks so per-block timing is not individually observable, GCM/CCM (CTR-based) only exposes the AES output where plaintext is known, and the per-session ephemeral key confines an attacker to a single session's traces. Attacks have been demonstrated with physical/local access and through a local network switch; no internet-remote recovery has been demonstrated. Hardware-AES backends, builds using `WOLFSSL_AES_TOUCH_LINES` (constant-time masked cache-line scan), and bit-sliced AES are not affected. Thanks to Colin O'Flynn for the report. Fixed in PR 11814.

* [Med] CVE-2026-154324
  When wolfSSL is built with --enable-pkcs7 and an application verifies a detached PKCS#7/CMS signature through `wc_PKCS7_VerifySignedData()` or `wc_PKCS7_VerifySignedData_ex()`, the functions can return success without verifying any signature. The compatibility function `wolfSSL_PKCS7_verify()` is not affected, nor are applications that call `wc_PKCS7_AllowDegenerate(pkcs7, 0)` before verifying or that require `pkcs7->verifyCert` to be non-NULL after a successful return. As a workaround, call `wc_PKCS7_AllowDegenerate(pkcs7, 0)` before verifying and, as an additional check, confirm that `pkcs7->verifyCert` is non-NULL after a successful return. Affected wolfSSL versions are 5.9.4 and earlier. Found by the Anthropic OSS Scanner (finding ANT-2026-ST27MLWN). Fixed in PR 12353.

* [Med] CVE-2026-151701
  PKCS#7/CMS SignedData verification (`wc_PKCS7_VerifySignedData()`/`_ex()`, --enable-pkcs7) silently ignored caller-supplied content (`pkcs7->content`/`contentSz`) when the bundle carried embedded eContent, verifying the signature against the embedded content and returning success for content the caller never supplied. Verification now fails and returns `SIG_VERIFY_E` on mismatch. wolfSSL versions 5.7.0 through 5.9.4 are affected. Thanks to @007bsd for the report. Fixed in PR 12100.

* [Med] CVE-2026-154343
  Incomplete reset of session-ticket resumption state on reused server connections enables forged resumption with attacker-known keys. If a malicious client knows that a server uses `wolfSSL_clear()` and requires client authentication, it can keep sending ClientHello requests and eventually be let in because it connected to a wolfSSL object that has the resuming flag set. Zephyr TLS sockets are believed to be affected by this. Affected wolfSSL versions are 5.9.4 and earlier. Thanks to ByteRay Ltd for the report. Fixed in PR 11600.

* [Med] CVE-2026-153398
  In wolfSSL 3.12.0 through 5.9.4, when built with STM32 CubeMX HAL hardware cryptographic offload (`WOLFSSL_STM32_CUBEMX`), wolfCrypt passes 32-bit byte lengths directly into ST's `uint16_t` Size HAL CRYP parameters without chunking across single-shot AES-CBC, AES-GCM, multi-block AES-ECB, DES, and 3DES calls. Any single-shot input of 65,536 bytes or more silently wraps modulo 65,536 while wolfCrypt still returns 0, leaving bytes past sz % 65536 unencrypted in-place or unprocessed out-of-place. In AES-GCM, ST's HAL also computes the authentication tag over only the truncated byte count, allowing an attacker who intercepts a valid ciphertext and tag on a single-shot caller such as CMS AuthEnvelopedData or HPKE to append multiples of 65,536 bytes while `wc_AesGcmDecrypt()` still returns 0. Software builds, `WOLFSSL_STM32_BARE`, Standard Peripheral Library builds, FIPS-validated modules, TLS and DTLS (16 KiB records), standard Secure Boot, and streaming APIs are unaffected. Thanks to Abhinav Agarwal @abhinavagarwal07 for the report. Fixed in PR 12626.

* [Low] CVE-2026-154342
  Client-certificate authentication bypass on session resumption: peerAuthGood is granted from ticket possession alone. The session in the cache is not tied to a specific `WOLFSSL_CTX` object, meaning there isn't any guarantee that the same rules are being applied. It is believed that lighttpd, nginx, stunnel and haproxy are affected by this. Affected wolfSSL versions are 5.9.4 and earlier. Thanks to ByteRay Ltd for the report. Fixed in PR 11600.

* [Low] CVE-2026-154296
  `wolfSSL_X509_check_email()` ignores email SANs. The OpenSSL compatibility API checks only the subject DN's emailAddress, never the rfc822Name SANs, diverging from OpenSSL and RFC 5280/6125, while its siblings `check_host()`/`check_ip_asc()` in the same file are SAN-aware. This is in the same invariant family as CVE-2026-89134 and has been present since wolfSSL version 4.8.0. Thanks to Mark Tamas (v1rtu3x) for the report. Fixed in PR 11928.

* [Low] CVE-2026-154295
  Renegotiation continuity relies on the subject-name hash only. The TLS 1.2 secure-renegotiation check compares a hash of the subject DN rather than the certificate or key, so a peer can switch to a different key for the same DN mid-session without triggering `SCR_DIFFERENT_CERT_E`. This is in the same invariant family as CVE-2026-93302 and has been present since 2014. Thanks to Mark Tamas (v1rtu3x) for the report. Fixed in PR 11939.

* [Low] CVE-2026-122046
  The ML-KEM assembly used on a Cortex-M3 was not side-channel resistant. The UMULL instruction on a Cortex-M3 takes different amounts of time to execute depending on operand values. Affected wolfSSL versions are 5.8.0 through 5.9.4. Thanks to Sebastien Riou for the report. Fixed in PR 11652.

* [Low] CVE-2026-154291
  When verifying a PKCS7 bundle and using NOVERIFY + NOINTERN, wolfSSL will accept a bundle that is signed by an untrusted signer, whereas OpenSSL rejects it. Affected wolfSSL versions are 5.9.4 and earlier. Thanks to Anil Mylevahanan for the report. Fixed in PR 11947.

* [Low] CVE-2026-121726
  An attacker with a copy of any validly signed PKCS#7 SignedData message that carries a messageDigest attribute can, without the signing key, retag the eContent OCTET STRING to a SEQUENCE and append their own bytes after the original element, because the legacy PKCS#7 "ANY" path hashed only the first element's value but returned the whole eContent region as `pkcs7->content`. Verification still succeeds, so the application receives the signed bytes plus the unsigned appended bytes under one "signature OK" result. Any consumer that trusts the returned length and parses the content loosely, such as line by line, then acts on attacker-controlled data as if the signer had vouched for it. Affects wolfSSL versions 5.6.4 through 5.9.4. Thanks to Jeroen Robben for the report. Fixed in PR 11963.

* [Low] CVE-2026-124215
  In wolfSSL 5.9.0 through 5.9.4 built with Intel QuickAssist support (--enable-asynccrypt --with-intelqa), `wc_DhAgree()` offloaded to QAT skipped the peer public value checks that the software path makes, so peer values of 0, 1, p-1 and p were accepted and could give a zero or one shared secret. When the shared secret was all zeros, `IntelQaDhAgreeCallback()` also read one byte past the output buffer while trimming leading zeros. No out-of-bounds write and no large copy occurs. In TLS the issue is reachable only by a malicious TLS 1.2 server sending non-prime DH parameters to a client that has turned off the default DH parameter check, or by an application that calls `wc_DhAgree()` directly with untrusted values on a QAT device. Builds without Intel QuickAssist are not affected. Thanks to Md. Raisul Islam Mobin for the report. Fixed in PR 12029.

* [Low] CVE-2026-110038
  The OCSP responder certificate's signature previously was not properly checked. The OCSP responder feature is off by default. wolfSSL versions before 5.9.4 are affected. Thanks to Satoru Kanno (GMO CONNECT Inc. / GMO Internet Group, Inc.) for the report. Fixed in PR 11195.

* [Low] CVE-2026-154344
  When built with both the fixed-point ECC cache (`FP_ECC`) and with custom curves (`WOLFSSL_CUSTOM_CURVES`) enabled, wolfSSL previously looked up cached ECC points by their coordinates alone, without checking which curve they belonged to. Neither of these build options is on by default. By not checking the curve, a public key with explicitly specified curve parameters could therefore leave a cache entry that was later reused for a different curve sharing the same point, causing incorrect ECC results and potentially allowing signature or certificate verification to be bypassed. Affects wolfSSL versions 5.9.4 and earlier. Found by the Anthropic OSS Scanner (finding ANT-2026-99DUO6FL). Fixed in PR 11852.

* [Low] CVE-2026-151872
  When handling an anonymous (`DH_anon`) cipher suite, a TLS 1.2 or DTLS 1.2 client accepts an incoming server Certificate message despite RFC specifications prohibiting servers from transmitting certificates in anonymous exchanges. This affects anonymous suite support builds (`HAVE_ANON`) in wolfSSL versions 5.9.4 and earlier, and it has to be explicitly enabled at runtime. Found by the Anthropic OSS Scanner (finding ANT-2026-KPJEHIUE). Fixed in PR 12529.

## Security bugs in experimental code

These are security-related issues in features that have been marked as experimental.

* wolfSSL previously did not enforce a CKS list (X9.146 dual-algorithm certificates) set by the application. A client accepts a CKS value it never offered, or a server that skips CKS, and a server accepts a certificate from a client that sent no CKS. Either peer can then authenticate with only the native (classical) signature, even when the list asked for the alternative (post-quantum) one. This only affects the experimental dual-alg-certs feature (--enable-experimental --enable-dual-alg-certs). Thanks to György Bolyki as well as Yu Yan, Min Liu, and Huashuo Liu for the report. Fixed in PR 12509 and PR 12538.

## New Features

* New ports:
  * Silicon Labs EFR32xG25 Secure Element (also core ChaCha20-Poly1305 and PBKDF2 dispatch)
  * NXP EdgeLock Secure Enclave (ELE, TRNG)
  * NXP ELS on RW612
  * NXP CSEc for S32K14x/MCXE24x
  * NXP QorIQ SEC (CAAM) for PowerPC T-series via crypto callback
  * Microchip PolarFire SoC Athena F5200 (TeraFire)
  * Nuvoton NuMicro M2354 wolfCrypt port
  * Altera Agilex 5 SDM offload (libfcs)
  * TI AM64x acceleration
* Experimental HQC KEM (v5.1) implementation added to wolfCrypt (PR 12394) and MLKEM1024X448 hybrid TLS key-exchange group added (PR 12420).
* Non-blocking operations for ML-DSA and ML-KEM (PR 12052); also non-blocking PQC driven from the TLS 1.3 handshake (PR 12146).
* New build options: --enable-wolfEntropy=amd-aperf (AMD APERF RDPRU timer for coarse-TSC AMD CPUs, PR 11748), --enable-rng-extras (RNG locks, pools, daemon support and the SP 800-90C minimalistic RBGC tree on SHA-512 Hash_DRBG; FIPS v7 services 6.17-6.21, PR 11850), and --enable-enterprise (bundles enterprise feature set plus an OpenSSL-option mapping document, PR 11329).
* One-shot HMAC APIs `wc_HmacGenerate()`/`wc_HmacVerify()` with `_ex` variants (PR 12096); Ed25519/Ed448 device private keys addressable by id or label (PR 11680); Ed25519/Ed448 keys can be printed (PR 11869).
* SP C RSA/DH sliding-window exponentiation plus a hardened fixed-window variant (PR 11245); handshake memory trimmed via single-allocation supported-groups extension (PR 11756).

## Crypto Callback Additions

* **New callbacks:** AES direct and XTS (one-shot/streaming), ShangMi ciphers, SHAKE absorb/squeeze/reset, `WC_SHA3_USER_BLOCK` permutation override, SHA-512/224 and SHA-512/256 dispatch, Ed448 keygen, ML-DSA public key derivation, Falcon key check, Frodo-KEM, and `CB_ONLY` offload modes for ML-KEM/ML-DSA/LMS/XMSS.
* **Improvements:** `wc_CryptoCb_SetKeyLocation()` lets a SetKey callback report software vs device-only keys (PR 11754).
* **Fixes:** internal ML-KEM/ML-DSA hashing routed through the key's device and stale SHA-3 variant repair (PR 11544); TLS CBC record MAC verification with device-held HMAC keys (PR 11447); AES/AES-GCM/CCM state after SETKEY claims a key (PR 11666); id-/label-named keys across ML-KEM encapsulate, LMS/XMSS and HMAC (PR 11858); stack overflow and wrong return in `wolfSSL_ECDSA_do_verify()` under `WOLF_CRYPTO_CB_ONLY_ECC` (PR 11926); zero shared secrets from the device now rejected (PR 12298).

## Post-Quantum Cryptography (PQC)

* **ML-KEM:** ASN.1 key encoding and X.509 support including RFC 9935 private key forms (PR 11352); reduced heap use and cacheable matrix A in small-memory configs (PR 11565); id-addressed keys can decapsulate on callback devices (PR 11773); inverse NTT overflow fix for ML-KEM-1024 (PR 12273, 11717); malformed key shares now trigger alerts (PR 11702, 12421); repaired ML-KEM-only TLS configurations (PR 12127).
* **ML-DSA:** reduced RAM under small memory plus `WOLFSSL_MLDSA_SIGN_SMALLEST_MEM` (PR 11569, 12113, 12207); `EVP_PKEY`/X.509 improvements (PKCS#8/SPKI, printing, dual-algorithm certs, ML-DSA-44/65/87 in `set1_sigalgs_list`) (PR 11597, 11598, 12137); public key derivation and `wc_MlDsaKey_GenMu` (PR 10985, 12070); fault-injection hardening (PR 12367); broad robustness fixes (PR 11642, 11765, 11463, 11725, 11571, 11644, 11997, 12411); `WOLFSSL_MLDSA_ALLOW_WEAK_PREHASH` for TPM firmware (PR 11736); ML-DSA and Falcon TLS 1.3 signature schemes bound at the peer key level, identified by RatioLabs (ZD 22901) (PR 12381). Added a test confirming ML-DSA verify rejects repeated hint indices. Reported by Yuxiang Ji. (PR 12477)
* **SLH-DSA:** performance/memory improvements and `NO_ASN` support (PR 11566, 11894, 12366); PKCS#7/CMS SignedData support for all twelve parameter sets (RFC 9814) (PR 11720, 12408).
* **Falcon:** signing caches, per-level builds, dynamic keys, smallest-memory signer, constant-time fpr emulation (PR 11567, 11656, 11639).
* **XMSS/LMS:** secret state zeroized before free (PR 11372); assorted LMS/LMS-SigsLeft/OID-prefix fixes (PR 11772, 11864, 12409, 12346).
* **Assembly:** n-way SHA-256/512/SHA-3 (AVX2/AVX512) for LMS/XMSS/SLH-DSA, AArch64/AArch32 NEON ML-DSA, constant-time ML-KEM for Cortex-M, non-NEON ARM32 ML-DSA, interleaved SHA-3 permutation for Cortex-R (PR 11300, 11188, 11652, 12193, 12331).
* **FIPS 140-3 (v7) lab prep:** in-core integrity markers for all PQ algorithms, TLS 1.3 hybrid shared secrets, verify-only LMS/XMSS, SP 800-series conformance corrections (PR 11443, 11748, 11980, 11983, 12057, 12058, 11815, 11359).

## Behavioral Changes

* RNG caller-seed API changes: `wc_RNG_DRBG_Reseed_Nonce` and `wc_RNG_DRBG_Stir_Nonce` are renamed `wc_RNG_DRBG_Reseed_AddIn` and `wc_RNG_DRBG_Stir_AddIn`. The caller-seed APIs (`wc_InitRngNonce_UserSeed`, `wc_RNG_DRBG_Reseed`, `wc_RNG_DRBG_Reseed_AddIn`, `wc_RNG_DRBG_Stir`, `wc_RNG_DRBG_Stir_AddIn`, `wc_RNG_DRBG_Reseed_Now`, `wc_RNG_DRBG_Reseed_Now_Primary`) remain compiled in and public. In FIPS builds with the RBGC tree, `wc_RNG_DRBG_Reseed()`/`wc_RNG_DRBG_Reseed_AddIn()` refuse to reseed a module-seeded instance with caller bytes (`WRONG_TYPE_OBJECT_E`); use `wc_RNG_DRBG_Stir()` to mix caller bytes as additional input with no entropy credit, or `wc_RNG_DRBG_Reseed_Now()` to reseed from the module's own source. `wc_InitRngNonce_UserSeed()` returns `NOT_COMPILED_IN` in builds without the RBGC tree. `wolfSSL_RAND_poll()` reseeds from the module's own source, and in kernel tree builds stdrng mixes seed bytes without entropy credit (PR 11850). In FIPS builds the `wc_RNG_HealthTest*` self-test entry points are no longer exported unless `WOLFSSL_FIPS_EXPORT_LOCAL_APIS` or `HAVE_FORCE_FIPS_FAILURE` is defined (PR 11960).
* `NO_SESSION_CACHE_REF` is now the default everywhere. `settings.h` defines it unless `WOLFSSL_SESSION_CACHE_REF` is defined, so every build selects it, including `user_settings.h`, IDE and bare-metal builds with no configure step.  `wolfSSL_get_session()` therefore returns a non-persistent reference to `ssl->session` rather than a handle into the process-global client cache.  **Mind the lifetime when migrating**: the old handle stayed valid after `wolfSSL_free()`, this one does not, so code holding the result past its `WOLFSSL` must move to `wolfSSL_get1_session()` plus `wolfSSL_SESSION_free()`.  The old behaviour is opt-in through `WOLFSSL_SESSION_CACHE_REF`, `--enable-session-cache-ref` or `-DWOLFSSL_SESSION_CACHE_REF=yes`; such a build warns at compile time and marks `wolfSSL_get_session()` deprecated at every call site, unless `WOLFSSL_SESSION_CACHE_REF_WARNED` is defined.  The recipes that already defined `NO_SESSION_CACHE_REF` still force it on over the option, which both build systems now report. (PR 11519)
* Partial-label wildcard names (e.g. `foo*.example.com`) are rejected by default per RFC 9525; define `WOLFSSL_ALLOW_PARTIAL_WILDCARDS` to allow them. Thanks to Han Qiu and Shuaigangran Yue (Southeast University) for reporting this issue (PR 12119).
* minMlDsaKeySz and minFalconKeySz now take effect for peer keys (previously compared against maximum key size constants). Thanks to @tcp-raw for reporting this issue (PR 12391).
* `wc_MlKemKey_DecodePublicKey()` zeroizes and drops a private key when the new public key does not match (PR 11748).
* ECDSA verify now rejects a negative r or s (FIPS 186-5 section 6.4.2) (PR 11748).
* FIPS v7 builds LMS and XMSS as verify-only (SP 800-208 section 8.1); FIPS v7 builds including LMS/XMSS signing now fail with a clear error (PR 11748).
* With `HAVE_THREAD_LS`, `THREAD_LS_T` maps to `__thread` under Zephyr (`CONFIG_THREAD_LOCAL_STORAGE`) and FreeRTOS (`configUSE_PICOLIBC_TLS` == 1), enabling `ERROR_QUEUE_PER_THREAD` on those configurations (PR 11850 series).

## Legacy Integration Removals

* Removed the following features, integrations and legacy project support; each now produces a clear compile-time removal error or migration path: direct CryptoCell 310 backend (`WOLFSSL_CRYPTOCELL`), nRF51 AES acceleration (`WOLFSSL_NRF51_AES`), Apache Mynewt, Contiki/uIP, Frosted OS, picoTCP, Intel Galileo configuration, the game build profile (`WOLFSSL_GAME_BUILD`), EROAD/LSR/QL forced-configuration profiles, Whitewood netRandom backend (`HAVE_WNR`, --with-wnr), legacy OPENSTM32/TrueSTUDIO STM32 IDE projects, Kinetis Design Studio and LPCXpresso projects, the legacy Visual Studio ARM project, pre-MDK5 Keil projects, and the IDE/MYSQL CMake build helper. (PRs: 11778-11798 and PR 12162)

## TLS/DTLS

* **TLS 1.3:** hardened handling of legacy record versions in plaintext records, unknown record types (fatal `unexpected_message`), repeated plaintext ChangeCipherSpecs, all-zero X25519 shared secrets (`illegal_parameter`), 0-RTT acceptance gated on a session cache hit, per-connection ticket nonces and ticket fragmentation/zero-lifetime handling, DHE-PSK pre-master buffer overflow fix, key-schedule secret zeroization, and PSK extension input validation.
* **Resumption/PSK:** ticket resumption/PSK identity buffer fixes; new `WOLFSSL_DYNAMIC_PEER_CERT`; no TLS 1.3 resume after downgrade below 1.3; default session ticket encryption callback made available (bug report ANT-2026-0ZWH954L, thanks to the Anthropic OSS program); cache mode honored in the TLS 1.3 stateful ticket lookup.
* TLS 1.3 `certificate_authorities` native API without `OPENSSL_EXTRA` (PR 11089); post-handshake auth fixes (PR 11557, 11552, 12014, 12027); KeyUpdate hardening and `HAVE_SERVER_RENEGOTIATION_INFO` on by default in CMake (PR 11826, 11884).
* **DTLS 1.3:** session export/import (`wolfSSL_dtls_export()`/`import()`) (PR 11095); fragmented first ClientHello accepted with cookies disabled and lost HelloRetryRequest resent (PR 11475, 12224, 12219); replay window survives rollover and AEAD limits corrected per RFC 9147 (PR 11584, 11767, 11975); retransmission timers, `WANT_WRITE` propagation, cookie length validation, and empty `legacy_session_id` on resume.
* **ECH:** hardened TLS 1.2 downgrade rejection; ECH with DTLS 1.3 rejected outright (PR 11870, 11626, 12047).
* **Signature schemes:** ECDSA scheme bound to the certificate curve (thanks to Eva Crystal (0xiviel), XSource Security, for the report) (PR 11494); RSA-PSS selected by key OID with `rsa_pss_pss_*` accepted in TLS 1.2 CertificateVerify, plus `wolfSSL_CTX_set1_sigalgs_cert_list()` (PR 12004, 12259); max fragment length always validated for TLS 1.3.
* **Hardening/fixes:** rejected ServerHello cipher suites unusable at the negotiated version (PR 11484); memory-safety fixes for static memory, session cache and DH prime reuse (thanks to ByteRay Ltd for the reports) (PR 11606); `wolfSSL_clear()` resets remaining fields and always frees ephemeral keys between handshakes (thanks to Pu Cheng for the report) (PR 11964); application-data handling in DoProcessReply (credit to Vladimir Tokarev (G1ND1L4)) (PR 11532); secrets kept out of variable-time modular inversion in ECC/ECCSI/SAKKE/BN (reported by Alexandre Laroche) (PR 12023); ECCSI/SAKKE inversion blinding and key-state fixes (PR 12117, 11998, 11848, 12018); constant-time MAC verify block count and peer cert chain lifetime fixes (PR 12433); DTLS 1.2/1.3 handshake fixes (PR 12462-12465); default I/O context fix so TLS objects without an fd no longer perform I/O on stdin (PR 11956); blocked-write resume accounting (PR 12296); sniffer parser fixes (PR 11390, 11589, 11906); group-support, brainpool and hybrid key-share fixes (PR 11760, 11857, 11871, 12501); binary ALPN name preservation (PR 11230, 11730); SRP g-value validation (PR 11855); async record and PSK resume fixes (PR 12443, 12533); ClientHello size and legacy version checks (PR 12489, 12491); server CKS alternative key signing in dual-alg certs (PR 12508).

## OpenSSL Compatibility Layer

* **Misc:** Interoperability fixes and CI for a dozen applications; added OpenSSL 1.1 APIs for xmlsec; `SSL_CTX_get_ciphers()`, `SSL_[CTX_]set_max_send_fragment()` and further X509 APIs (PR 11499, 11579, 11609, 11661, 12285).
* **Certs:** Certificate verification and trust anchoring reworked: explicit depth 0 honored, `WOLFSSL_CHAIN_VERIFY_CB` added, `wolfSSL_get0_verified_chain()` returns the built path, trust anchors restricted to the `X509_STORE_CTX` trusted stack; CRL check verify flag values corrected (PR 11440, 11367, 12375, 12406).
* **EVP hardening:** AEAD tag checks on `EVP_Cipher()` finalization, fresh IVs for ARIA-GCM, RSA-sized encrypt/decrypt output, DSA digest truncated to q per FIPS 186-4, non-canonical BOOLEAN DERs rejected, AES-CFB1 length conversion fixes (PR 11649, 12344, 11594, 12479, 12415, 11549, 11813, 11929, 11924, 12275, 12276, 12106). DER BOOLEAN rejection, RSA output sizing and DSA digest truncation reported by Oleg Lazari (PR 11813); custom-curve/PKCS#8/`i2c_ASN1_INTEGER` fixes reported by Anthropic (PR 11516).
* **CRL/OCSP handling fixes:** real date lengths, cached revoked-list invalidation, OCSP response timestamp validation, nonce leak fixes (PR 11151, 11468, 11427, 11539, 12071, 11297, 11628, 12216).
* **Print/DN fixes:** control characters escaped in X509/CRL/CSR printers; IPv6 text rendering per RFC 5952 (thanks to Jeroen Robben for the report) (PR 11682, 11446, 11627, 11946); `ASN1_INTEGER` stored as value bytes; `X509_V_FLAG` zero values corrected (PR 11776, 12172, 11470).
* **Borrowed X509 public key:** `wolfSSL_X509_get_pubkey()` now returns the certificate's cached public key with a new reference (matching `X509_get_pubkey()`); the new `wolfSSL_X509_get0_pubkey()` (`X509_get0_pubkey()`, `X509_REQ_get0_pubkey()`) returns it without one, as in OpenSSL. The borrowed key is shared with the certificate and must be treated as read only; code that freed the result of `X509_get0_pubkey()` to avoid a leak must stop doing so (PR 11428).
* **SSL object hardening:** NULL dereference in `wolfSSL_free()`, shutdown failure on unprocessable peer record, mutual-auth request validation, EC scalar wipe after `EC_KEY` read, previous peer cert public key dropped in `wolfSSL_clear()` (PR 11605, 11708, 11856, 12446, 11403, 12322, 11835, 12131); `WOLFSSL_ALLOW_SINGLE_LABEL_HOSTNAME` added (PR 11573); 2038+ date handling on 32-bit `time_t` (PR 12189).
* **PKCS:** `PKCS12_create()` builds a MAC for `mac_iter` 0 (PR 11726); `wolfSSL_PKCS7_verify()` accepts any BIO for detached content (PR 12300); multi-certificate `d2i_X509` handling fixed (PR 12073, 12160); error queue and X509 extension handling improved (PR 12159, 11375, 12002); per-certificate memory reduced (PR 11914, 11992, 11428).

## ASN and Certificate Parsing

* **PKCS#7/CMS:** indefinite-length EnvelopedData/AuthEnvelopedData decode, multi-recipient decode, RFC 5084 ICV tag enforcement, hardened SignedData verification (content without signers rejected, trailing ANY-typed eContent rejected, detached content match, `wc_PKCS7` reuse safety), freed-recipient and streaming-chunk fixes, single-DES key schedule zeroized.
* PKCS#7 KTRI hardened (thanks to Basavesh Ammanaghatta Shivakumar and Swarn Priya (Washington State University) for the hardening report) (PR 12147).
* **Certificate verification:** self-issued vs self-signed distinguished, expiry checked for trusted certificates, name-constraint bypasses fixed (empty dNSName, quoted mailboxes, peer-chain CAs), subject emailAddress checked against name constraints (thanks to @007bsd for reporting a name-constraint bypass). `WOLFSSL_CA_NO_SELF_SIG_VERIFY` opt-in to skip self-signature verification of loaded CAs (PR 12515).
* **CRL:** issuer name checked against signing CA, unverified CRL cannot replace a verified one, out-of-bounds read fixed when printing the CRL authority key id (thanks to @parthod0x for the report) (PR 11476, 11477, 12327, 12175).
* DSA signature length in certificate verification sized from the verifying key's q (thanks to Anthropic for the report) (PR 11482); SNI/certificate-setup callback error when the certificate buffer was freed (credit to SecBuddyF, Tencent KeenLab, for the report) (PR 11886); certificatePolicies limits enforced (PR 11293, 11417).
* IEEE 802.1AR IDevID encoding fixes (name, otherName, HardwareModuleName, CSR, extension callbacks) and certificate body hashed on the signing key's device (PR 12191, 12190, 12480).
* **Misc:** OCSP stapling/CRL revocation gaps closed and revocation HTTP fetches bounded (PR 11553, 11977, 12335, 11592); certificate/CSR encoding zero-malloc for `WOLFSSL_NO_MALLOC` (PR 11625); peer certificate memory reduced (PR 12020, 12021); OpenSSL TRUSTED CERTIFICATE format accepted with trust-bit checks (PR 11941, 12550); PKCS#12-to-DER edge-case checks (bug report ANT-2026-YQOV10KV, thanks to the Anthropic OSS program) (PR 11828); OpenVPN --peer-fingerprint/--verify-hash fixed via OpenSSL-style verify callbacks (PR 11752).

## Hardware and Embedded Ports

* **STM32:** hardware crypto detection/enablement expanded (AES-GCM, SHA on more parts), bare-metal V2 PKA fixes, CRYP DES/3DES and RNG fixes, Zephyr entropy seeding, HAL cipher calls chunked to 16-bit (PR 12144, 12371, 12372, 11550, 11909, 12215, 12079, 12266, 12265, 12179, 12626, 12438).
* **PKCS#11:** LMS/HSS stateful keys, persistent token keys across sessions, AES-CTR/CBC streaming carry-over, build and token-handling fixes, hardening.
* **KeyStore:** CAAM Linux user-space backend (hardening suggestion from Lemohang Khaile (strokep)) (PR 11197, 11346, 11672), `WOLFSSL_OPTEE` trusted-application support (PR 11919, 11927), Infineon PSoC Edge AI (E8x) (PR 11888), PolarFire SoC Athena engine extended (PR 12055), Realtek RTL8735B HUK key slots (PR 12056), NXP EdgeLock RW612 ELS/PKC offload (PR 11944), LPC55S69 hardware mutexes and PUF API (PR 11315, 11700).
* **Renesas:** TSIP TLS 1.3/AES-GCM input-validation fixes and RA6M4 (SCE/FSPSM) tooling fixes (PR 11479, 11679, 12033, 11563).
* **SE05x:** dedicated mutex, out-of-bounds length fix, hashing/AES/RSA-OAEP/Ed25519/fork fixes (PR 11660, 12357, 12318).
* **Intel QuickAssist / Cavium Nitrox:** DMA-copy use-after-free (a 5.9.4 regression), DH input validation, RSA prime/length handling, DRBG chunking fixes (DH agree issue reported by Md. Raisul Islam Mobin) (PR 12029, 12473, 12083).
* **Espressif:** ESP-IDF crypto locks, `esp_crt_bundle` updated to Mozilla 2026-11-05, ESP32 loop bounds checks (reported by Md. Raisul Islam Mobin), Arduino ESP32-C3 flash overflow fix (PR 12453, 12222, 12221, 12364, 12045, 12573).
* **Assorted:** maxq10xx fixes (PR 11658, 12067, 12369), Silicon Labs SE key import validation (PR 11530, 11687), TI/Xilinx AES fixes (PR 11902), PIC32MZ buffer and unaligned-access fixes (PR 11394, 12590), MMCAU/LTC/ColdFire error returns (PR 12416, 12001), MAX3266X sqrmod fix (PR 12349), PSA ECC verify zero-extension (PR 12401), i.MX RT DCP fixes (PR 12472), SHE cleartext cleanup (PR 12355).

## Assembly and Performance

* **Cache-resistant hardening:** modular exponentiation and ECC/SAKKE scalar-mult copies address-oblivious by default in SP/TFM/SAKKE (pointer-masking copy behind `WOLFSSL_SP_FAST_MODEXP_COPY`) (PR 11967); finer-grained `WC_NO_MODEXP_TIMING_RESISTANT` opt-out, constant-time Montgomery reduction, ECDSA signing (PR 12075, 12109); SP ECC scalar recoding hardened (PR 12104, 12091, 12118); value barriers against compiler-introduced branches in X25519/Ed25519 and RSA OAEP unpad (PR 12088, 12092, 12105); SAKKE constant-time with optional RNG blinding (PR 12120); opt-in `WOLFSSL_SRP_CT_SECRET` (thanks to Basavesh Ammanaghatta Shivakumar and Swarn Priya (Washington State University) for the report) (PR 12158); scratch zeroization and FP ECC order lookup fix (PR 12417).
* **GCM:** table-free `GCM_INT_MUL` GHASH multiply now default where CPU multiply is constant time (PR 12089); Zephyr constant-time AES extended to GHASH and Arm symmetric asm (PR 11691); AES-NI partial-block writes avoided, `WOLFSSL_AES_CBC_LENGTH_CHECKS` default (PR 11852).
* **New/fixed assembly:** SHA-1 AArch64 (base/NEON/hw-crypto) (PR 11507), AES-XTS streaming across C/ATT/MASM (PR 11496, 11423), Thumb2 Keccak theta fusion (PR 12238), curve25519 `sc_reduce`/`sc_muladd` regeneration (PR 12277), MIPS Release 6 SP support (PR 11966), ppc64 SHA-2 byte-swap (PR 11999, 11987), PPC32 PIC fix (PR 12245), x86_64 lane selection and Arrow/Lunar Lake tuning (PR 11422, 11986, 12035), ARM/AArch64/Thumb fixes (PR 11747, 11785, 11770, 12123, 12121, 12053, 12541), Poly1305 Windows x64/ARM NEON tag fix (PR 12520), P-521 SP asm division fix (thanks to Yanju Chen for the report) (PR 12328), C SP regeneration for carry fixes (PR 12354).
* **SP/ECC integration:** Montgomery reduction in RSA private-key and ECDSA signing (PR 12377), SP/SP-int fixed-size ECC in `wc_ecc_mulmod()` and stack-use reduction (PR 11912, 11911, 11971, 12042), ECC non-blocking across SP assembly (PR 11585, 11715, 12025, 12390), SP int and fast/heap-math edge-case fixes.
* **Misc:** ML-KEM/ML-DSA AVX2 and AVX-512 keygen/encapsulate/decapsulate/signing speedups (PR 12469, 12559); opt-in size-first constant-time P-256 (PR 12192); AES-CTR/OFB `WOLFSSL_AES_DIRECT` and one-tag-length key association per SP 800-38B/C/D (PR 11478, 11829); XChaCha20-Poly1305 conformant streaming tags and DTLS fragment reassembly hardening (PR 11916, 12284, 11757).

## Rust Wrapper

* Fallible `rand_core` traits (0.10 TryRngCore/TryCryptoRng; optional `rand_core_0_9` feature) (PR 11511, 11910).
* cfg-detection guard fixes across RSA, ML-DSA, ML-KEM, curve25519 and SHA (PR 11358 et al.).
* Zeroization of private-key/secret/password material, SHA struct free-before-reinit, unsound `HMAC::clone()` fix (PR 11635, 11638, 11503, 11527).
* Input-validation hardening against panics and integer wrapping (>=4 GB buffers, oversized `ssh_kdf` types, huge key sizes, short PBKDF2/scrypt outputs, keypairs without a public component) (PR 11540, 11531, 11568, 11556, 11485).
* RSA PKCS#1 v1.5 sign/verify for keys of any size (PR 12097); `SigningKey::verifying_key` infallible; LMS `export_pub()`/`export_pub_ex()` (PR 11512, 11515).
* FIPS support in the wolfssl-wolfcrypt crate (v5, v5.2.3, v6 modules); crate released at 3.0.0 (PR 11833, 11895, 12212, 12048, 11823).

## Build System and Portability

* **RNG:** Weak-entropy-source checks tightened: hardware TRNGs enabled by default; building with weak sources now requires `WOLFSSL_ACCEPT_WEAK_ENTROPY` / --enable-weak-entropy (PR 12065).
* **Linux kernel module:** LKCAPI registration extended with EdDSA, ML-KEM/ML-DSA/SLH-DSA/LMS/XMSS drivers and back-ported to kernels as old as 4.4; crypto-only and non-FP-ECC are now kernel defaults; AES-ECB uses a per-request Aes context; assorted build/runtime fixes.
* **Zephyr module:** `WOLFSSL_ZEPHYR_MAIN_ARGS` test/benchmark argument parsing, FIPS v5 boundary alignment, Zephyr 4.5 support with DTLS 1.3/CID, SHA3-small Kconfig option (PR 11495, 11543, 12044, 12239, 11879).
* **Toolchain portability:** Green Hills, IAR/Keil, CMSIS-RTOS, MSVC/32-bit, FIPS v6 and feature-combination build fixes (PR 11749, 11959, 12099, 12080, 12152, 12178, 11863, 11936, 11851, 11839).
* **Misc:** Unprefixed exported test-visibility symbols prefixed with `wolfssl_local_`/`wc_local_` since v5.9.0 (no semantic change) (PR 12570); vendored wolfssl-compliance-tooling for make sbom (PR 11701); AUTOSAR Crypto port fixes (PR 11695, 11995); RFC 6979 deterministic-k alignment and DSA/DH parameter-generation fixes (PR 11993, 12365); memory/fault hardening (zeroization, `size_t` truncation, allocation-failure returns). `V5_NONFIPS_SHAKE` opt-in restoring SHAKE/ML-DSA/ML-KEM under --enable-fips=v5 (PR 11831).

## Bug Fixes

### Bug fixes with external reports

* `mldsa_mont_red` multiplication fix. Thanks to Sunwoo Lee, Hyuk Lim, Seunghyun Yoon, and the Korea Institute of Energy Technology (KENTECH) for the report. (PR 11725)
* Redundant ConstantCompares (`WOLFSSL_CHECK_VER_FAULTS`) no longer optimized out by gcc -Os. Thanks to Melih Sirlanci, The Ohio State University, for the report. (PR 12023)
* PKCS7 zero encryptedKey length accepted with XMALLOC(0), then read by the Bleichenbacher fallback copy (PR 12086). Thanks to AISLE and to @007bsd for both independently reporting the issue.
* `wc_PKCS7_VerifySignedData()` returned 0 ("verified") for non-DER-SEQUENCE input in streaming builds (PR 12086). Thanks to the Anthropic OSS Scanner and to @007bsd for both independently reporting the issue.
* LMS W=1 checksum digit encoding for SHAKE256/192 without SHA-256/192 (PR 12325). Found by Ying Zhang (Wake Forest University).
* secp224k1 compressed ECC point decompression fix (PR 11982). Also reported by @mimoex (ZD 22735).
* ECC scalar-length check computed without scalar-dependent timing (PR 12129). Reported by Alexandre Laroche.
* `RsaPrivateDecryptEx()` no longer writes to the output buffer on zero length or bad padding; interrupted-send retries bounded (PR 12166, PR 12168). Thanks to Basavesh Ammanaghatta Shivakumar and Swarn Priya (Washington State University) for the report.

### Selected core fixes

* **RNG:** hardened internals (RBG-C stratum freeze, lock-free DRBG enable state, entropy-epoch invalidation), SP 800-90B health-test verdict preservation, wolfEntropy sliding-window persistent-failure detection, global RNG lock cleanup, seed-source validation.
* **Secret wiping:** long-term secrets wiped before free across SRP, SAKKE, DH/DSA/EC keys and PEM buffers; key material scrubbed on realloc and key regeneration; `ForceZero()` sped up on x86; SP ECC secret scalars zeroized (PR 12483); RSA private-decrypt copy constant time (PR 12449).
* **ECC:** point arithmetic corrections (point at infinity, Montgomery base point, scalar range checks, P-521 carry folding), curve parameter validation, RFC 7748 non-canonical value acceptance, build/init fixes.
* **AES:** cache-touch-lines hardening and AES-GCM tag corruption under word-C GHASH (PR 11814, 12272); AES-CTS single-block CBC handling, NULL key SetKey dispatch, CFB/CTR stale keystream (PR 12235, 11811, 12468); context alignment for NEON SIGBUS (PR 12110, 12180).
* **Streaming Ciphers:** Camellia keySz reset and ChaCha20/XChaCha20 counter fixes (PR 11805, 12194); slow AES-GCM decrypt fix (PR 12522).
* **RSA/DH:** PKCS#1 v1.5 short pad blocks rejected, prime tests error-reporting, DH agree output bounded and `wc_DhCheckPubValue()` prime stripping, RSA prime lower bound above 4096 bits (thanks to Yavuz Murat TAŞ for reporting the RSA prime lower bound issue) (PR 12423, 11669, 11930, 12173, 12593).
* **Misc:** OID widened to word32 with encode/decode helpers (PR 10710); Ed25519/Ed448 `key->k` synchronized after public-key import (PR 12016); RSA callback free ordering and pending-operation resume (PR 12028, PR 12289); signature wrapper hash-input validation (PR 12263, PR 12397); input-validation hardening (ConstantCompare negative length, `wc_DeCompressDynamic`, async thread checks) (PR 11561, 11816, 12031); FIPS v7 compliance work (PR 11668, 12187, 12199, 11434, 12114); TLS extension memory reduction (PR 11342, 11353); handshake/session fixes (PR 11541, 11460, 12026, 12445, 11721); OCSP memory leak F-12562 and double free F-7523 (PR 11935, 11937); SHA-224 `WOLFSSL_HASH_KEEP` free F-9958 (PR 12451); ECC verify bounds and modular square-root loop (PR 12521); ECDH rejecting x = 0 shared secret on SP curves (PR 12528); AsconAEAD SetAD state rejection and `DES_cbc_cksum` length check F-8866 (PR 11314, 11891); Base64 post-NUL rejection (PR 12384); SAKKE HashToIntegerRange truncation (PR 12247, 12090); SP/mp math edge cases incl. CHERI secret-dependent branches (PR 12081, 12456, 12087); linuxkm fixes for arm64 6.19+ and i386 pre-5.11 (PR 11748); `wc_SlhDsaKey_Free()` safe after failed init (PR 11748).

For additional vulnerability information visit the vulnerability page at:
https://www.wolfssl.com/docs/security-vulnerabilities/

See INSTALL file for build instructions.
More info can be found on-line at: https://wolfssl.com/wolfSSL/Docs.html

# Resources

[wolfSSL Website](https://www.wolfssl.com/)

[wolfSSL Wiki](https://github.com/wolfSSL/wolfssl/wiki)

[FIPS 140-2/140-3 FAQ](https://wolfssl.com/license/fips)

[wolfSSL Documentation](https://wolfssl.com/wolfSSL/Docs.html)

[wolfSSL Manual](https://wolfssl.com/wolfSSL/Docs-wolfssl-manual-toc.html)

[wolfSSL API Reference](https://wolfssl.com/wolfSSL/Docs-wolfssl-manual-17-wolfssl-api-reference.html)

[wolfCrypt API Reference](https://wolfssl.com/wolfSSL/Docs-wolfssl-manual-18-wolfcrypt-api-reference.html)

[TLS 1.3](https://www.wolfssl.com/docs/tls13/)

[wolfSSL Vulnerabilities](https://www.wolfssl.com/docs/security-vulnerabilities/)

[Additional wolfSSL Examples](https://github.com/wolfssl/wolfssl-examples)

[wolfSSL MemBrowse Dashboard](https://membrowse.com/public/wolfSSL/wolfssl)

# Directory structure

```
<wolfssl_root>
├── certs   [Certificates used in tests and examples]
├── cmake   [Cmake build utilities]
├── debian  [Debian packaging files]
├── doc     [Documentation for wolfSSL (Doxygen)]
├── Docker  [Prebuilt Docker environments]
├── examples    [wolfSSL examples]
│   ├── asn1    [ASN.1 printing example]
│   ├── async   [Asynchronous Cryptography example]
│   ├── benchmark   [TLS benchmark example]
│   ├── client  [Client example]
│   ├── configs [Example build configurations]
│   ├── echoclient  [Echoclient example]
│   ├── echoserver  [Echoserver example]
│   ├── pem [Example for convert between PEM and DER]
│   ├── sctp    [Servers and clients that demonstrate wolfSSL's DTLS-SCTP support]
│   └── server  [Server example]
├── IDE     [Contains example projects for various development environments]
├── linuxkm [Linux Kernel Module implementation]
├── m4      [Autotools utilities]
├── mcapi   [wolfSSL MPLAB X Project Files]
├── mplabx  [wolfSSL MPLAB X Project Files]
├── mqx     [wolfSSL Freescale CodeWarrior Project Files]
├── rpm     [RPM packaging metadata]
├── RTOS
│   └── nuttx   [Port of wolfSSL for NuttX]
├── scripts [Testing scripts]
├── src     [wolfSSL source code]
├── sslSniffer  [wolfSSL sniffer can be used to passively sniff SSL traffic]
├── support [Contains the pkg-config file]
├── tests   [Unit and configuration testing]
├── testsuite   [Test application that orchestrates tests]
├── tirtos  [Port of wolfSSL for TI RTOS]
├── wolfcrypt   [The wolfCrypt component]
│   ├── benchmark   [Cryptography benchmarking application]
│   ├── src         [wolfCrypt source code]
│   │   └── port    [Supported hardware acceleration ports]
│   └── test        [Cryptography testing application]
├── wolfssl [Header files]
│   ├── openssl [Compatibility layer headers]
│   └── wolfcrypt   [Header files]
├── wrapper [wolfSSL language wrappers]
└── zephyr  [Port of wolfSSL for Zephyr RTOS]
```
