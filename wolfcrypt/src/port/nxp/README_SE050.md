# wolfSSL NXP SE050 Support

wolfSSL includes support for the NXP SE050 Plug & Trust Secure Element.

For details about the NXP SE050, see [NXP's SE050 page](https://www.nxp.com/products/security-and-authentication/authentication/edgelock-se050-plug-trust-secure-element-family-enhanced-iot-security-with-maximum-flexibility:SE050).

## SE050 Acceleration

wolfSSL supports the following hardware acceleration with SE050:

- TRNG
- AES (128, 192, 256) encrypt/decrypt
- SHA-1, SHA2-224, SHA2-256, SHA2-384, SHA2-512
- ECC support and key generation (NIST 192-521 bit, Brainpool, Koblitz)
    * ECDSA sign/verify and key generation
    * ECDH shared secret generation
- Ed25519 sign/verify and key generation (Twisted Edwards)
- Curve25519 shared secret and key generation
- RSA sign/verify/encrypt/decrypt and key generation (up to 4096-bit)

## Building SE05x Plug & Trust Middleware (simw-top)

wolfSSL uses the "EdgeLock SE05x Plug & Trust Middleware" to interface with
SE050. This can be downloaded from the NXP website [here](https://www.nxp.com/products/security-and-authentication/authentication/edgelock-se050-plug-trust-secure-element-family-enhanced-iot-security-with-high-flexibility:SE050#design-resources).
An free NXP account is required to download the middleware.

wolfSSL last tested with SE05x middleware version 04.07.01.

Instructions for building will vary on target platform and host operating
system. A Raspberry Pi with an NXP EdgeLock SE050 Development Kit can be used
to easily set up and test the SE050. For build instructions on this combination,
follow the AN12570 application note (EdgeLock SE05x Quick start guide with
Raspberry Pi, [here](https://www.nxp.com/docs/en/application-note/AN12570.pdf).

Summarizing the build steps for Raspberry Pi:

In `raspi-config` go to "Interface Options" and enable I2C.

```sh
$ sudo apt update
$ sudo apt install cmake libssl-dev cmake-curses-gui git
$ cd ~
$ mkdir se_mw
$ unzip SE-PLUG-TRUST-MW.zip -d se_mw
$ cd se_mw/se05x_mw_v04.05.01/simw-top/scripts
$ python create_cmake_projects.py rpi
$ cd ~/se_mw/se05x_mw_v04.05.01/simw-top_build/raspbian_native_se050_t1oi2c
$ ccmake .
# Make sure the following are set:
#    `PTMW_Host` to `Raspbian`
#    `PTMW_HostCrypto` to `User` (see HostCrypto section below)
#    `SMCOM` to `T1oI2C`
$ c # to configure
$ g # to generate, this will exit upon completion
$ cmake --build .
$ sudo make install
```

This will also compile several demo apps which can be run if wanted, ie:

```sh
$ cd ~/se_mw/se05x_mw_v04.05.01/simw-top_build/raspbian_native_se050_t1oi2c/bin
$ ./ex_ecc  # (or, ./se05x_GetInfo, etc)
```

Running `sudo make install` will install SE050 library and header files to:

    /usr/local/lib
    /usr/local/include/se05x

### Customizing SE05x Middleware

The SE05x Middleware can be configured to use a custom `fsl_sss_ftr.h` header
file when **`SSS_USE_FTR_FILE`** is defined when compiling the SDK.

When wolfSSL tested SE050 integration on an embedded target, `fsl_sss_ftr.h`:

- Enabled SE050 variant C (`SSS_HAVE_APPLET_SE05X_C`)
- Enabled SE05X applet version 03 for SE050 (`SSS_HAVE_SE05X_VER_03_XX`)
- Enabled wolfSSL HostCrypto support (`SSS_HAVE_HOSTCRYPTO_WOLFSSL`)
- Disabled mbedTLS alt API (`SSS_HAVE_MBEDTLS_ALT_NONE`)
- Enabled SSS layer for SCP03 (`SSS_HAVE_SCP_SCP03_SSS`)
- Enabled Platform SCP03 (`SSS_HAVE_SE05X_AUTH_PLATFSCP03`)
- Set default SCP03 ENC/MAC/DEK keys to match variant in use
- Algorithm selection left same as default configuration

## Building wolfSSL

To compile wolfSSL with SE050 support using Autoconf/configure:

```sh
$ cd wolfssl-X.X.X
$ ./configure --with-se050
OR
$ ./configure --with-se050=PATH
$ make
```

If no installation path is provided to `--with-se05x`, wolfSSL will use the
default installation locations above.

Example: `--with-se050=/home/pi/se_mw/simw-top/`

If the SE05x middleware libraries have been linked against OpenSSL (on Linux),
and you run into compiler errors in wolfSSL due to conflicts with the wolfSSL
compatibility layer headers when compiling wolfSSL's examples and test apps,
you can compile and install only the wolfSSL library proper using:

```sh
$ cd wolfssl-X.X.X
$ ./configure --with-se050 <options>
$ make src/libwolfssl.la
$ sudo make install-binPROGRAMS
$ sudo make install-nobase_includeHEADERS
```

### wolfSSL Key Generation Inside SE050

wolfSSL can generate RSA and ECC keys inside the SE050. To include that support,
wolfSSL should be configured with `--enable-keygen` or `-DWOLFSSL_KEY_GEN`.

```sh
$ ./configure --with-se050 --enable-keygen
```

### wolfSSL HostCrypto support for SCP03 Authentication

wolfSSL can be used on the host side (HostCrypto) for secure SCP03
authentication, in place of OpenSSL or mbedTLS. See the HostCrypto section
below. To support SCP03, wolfSSL also needs to be compiled with CMAC support:

```
$ cd wolfssl-X.X.X
$ ./configure --with-se050 --enable-keygen --enable-cmac
```

To disable SCP03 and use a non-authenticated I2C connection, wolfSSL was using
the following define set in `fsl_sss_ftr.h`, with other defines left to the
defaults:

```c
#define SSS_HAVE_APPLET_SE05X_C 1
#define SSS_HAVE_SE05X_VER_03_XX 1
#define SSS_HAVE_HOSTCRYPTO_NONE 1
#define SSS_HAVE_MBEDTLS_ALT_NONE 1
#define SSS_HAVE_SCP_NONE 1
#define SSS_HAVE_SCP_SCP03_SSS 0
#define SSS_HAVE_SCP_SCP03_HOSTCRYPTO 0
#define SSS_HAVE_SE05X_AUTH_NONE 1
#define SSS_HAVE_SE05X_AUTH_PLATFSCP03 0
```

To enable SCP03 authentication, wolfSSL was using the following defines:

```c
#define SSS_HAVE_APPLET_SE05X_C 1
#define SSS_HAVE_SE05X_VER_03_XX 1
#define SSS_HAVE_HOSTCRYPTO_WOLFSSL 1
#define SSS_HAVE_HOSTCRYPTO_NONE 0
#define SSS_HAVE_MBEDTLS_ALT_NONE 1
#define SSS_HAVE_SCP_NONE 0
#define SSS_HAVE_SCP_SCP03_SSS 1
#define SSS_HAVE_SCP_SCP03_HOSTCRYPTO 0
#define SSS_HAVE_SE05X_AUTH_NONE 0
#define SSS_HAVE_SE05X_AUTH_PLATFSCP03 1
```

Default ENC, MAC, and DEK keys for SCP03 should be set by defining the
following values. These are the default keys wolfSSL used for the SE50C2
variant (OEF OID: A201). The variant can be seen by running the
`se05x_GetInfo` sample application.

```c
#define EX_SSS_AUTH_SE05X_KEY_ENC SSS_AUTH_SE050C2_KEY_ENC
#define EX_SSS_AUTH_SE05X_KEY_MAC SSS_AUTH_SE050C2_KEY_MAC
#define EX_SSS_AUTH_SE05X_KEY_DEK SSS_AUTH_SE050C2_KEY_DEK
```

Default SCP03 keys are located in the following middleware file:

```sh
<middleware>/simw-top/sss/ex/inc/ex_sss_tp_scp03_keys.h
```

### wolfSSL SE050 Build Customization

There are several preprocessor defines that can control wolfSSL's SE050
integration behavior, including:

**`WOLFSSL_SE050_INIT`**

wolfSSL will initialize the SE050 internally. When this is used, developers
also need to define `SE050_DEFAULT_PORT`. See wolfSSL library initialization
below.

**`SE050_DEFAULT_PORT`**

Mentinoed above, this should be defined to match the mount location of the
SE050 if on Linux. Or defined to **NULL** for embedded targets.

**`SE050_KEYID_START`**

When generating keys inside SE050, wolfSSL will automatically pick a key ID
value based on an incrementing counter past the value defined by this define.

If not defined, this value will default to **100**.

**`WOLFSSL_SE050_AUTO_ERASE`**

Automatically erases the key from the SE050 when `wc_*_free()` is called.

**`WOLFSSL_SE050_FACTORY_RESET`**

When defined, calls to `wolfSSL_Init()` or `wolfCrypt_Init()` will factory
reset the SE050 board by calling `ex_sss_boot_factory_reset()` internally.

This will erase all user-provisioned key and credential material, leaving only
the NXP pre-provisioned credentials in place.

**`WOLFSSL_SE050_HASH`**

wolfSSL supports offloading hash operations (SHA-1, SHA2-224, SHA2-256,
SHA2-384, SHA2-512) to the SE050. This is MUCH slower than using wolfCrypt
software cryptography due to the I2C communication channel. This support is
disabled by default unless this define explicitly enables it.

The SHA-256 or SHA-512 inside wolfCrypt's Hash DRBG stays in software either
way, so the DRBG state (V, C and seed material) never crosses the I2C bus and
generating random data sends no commands to the SE050.

The SE050 keeps no intermediate digest, so the raw hash accessors
(`wc_ShaFinalRaw()`, `wc_Sha512FinalRaw()`, `wc_Sha256FinalRaw()` and the
`wc_Sha*Transform()` functions) return `NOT_COMPILED_IN` for a hash on the
SE050. This define therefore also defines `WOLFSSL_NO_HASH_RAW`, so TLS, LMS
and XMSS use the full hash calls.

**`WOLFSSL_SE050_CRYPT`**

wolfSSL supports offloading symmetric crypto operations (AES-ECB/CBC) to the
SE050. Also due to the I2C communication channel, this is MUCH slower than using
wolfCrypt software crypto. This support is disabled by default unless this
define explicitly enables it.

**`WOLFSSL_SE050_NO_TRNG`**

By default when `WOLFSSL_SE050` is defined, wolfSSL will try to use the TRNG
on the SE050 device as a TRNG for seeding wolfCrypt's PRNG/DRBG. To disable
the use of the SE050 TRNG inside wolfCrypt and instead fall back to the system
default, this can be defined. This might be used for example when working on
a Raspberry Pi with SE05x EdgeLock dev kit. If `WOLFSSL_SE050_NO_TRNG` is
defined, wolfCrypt will instead fall back to using `/dev/random` and
`/dev/urandom` on the Raspberry Pi.

**`WOLFSSL_SE050_NO_RSA`**

Disables using the SE050 for RSA, useful for the SE050E which does not have
RSA support.

**`WOLFSSL_SE050_NO_ATTEST`**

Removes the SE05x object-attestation and host-verification helpers. Define this
for small builds that do not provision or validate attested objects.

**`WOLFSSL_SE050_SCP03_ROTATE`**

Enables the destructive Platform SCP03 key-rotation APIs. This is deliberately
opt-in. The middleware must enable Platform SCP03 and HostCrypto, and wolfSSL
must be built with `WOLFSSL_SE050_INIT` and AES direct support
(`WOLFSSL_AES_DIRECT`). The seed-based helper additionally requires HKDF
(`--enable-hkdf` / `HAVE_HKDF`).

**`WOLFSSL_SE050_NO_ECDHE`**

Disables offloading ECDH key generation and shared secret operations to the
SE050. When defined, `wc_ecc_make_key()` and `wc_ecc_shared_secret()` will
use wolfCrypt software instead of the SE050.

**`WOLFSSL_SE050_NO_ECDSA_VERIFY`**

When defined, ECDSA signing (`wc_ecc_sign_hash()`) continues to be offloaded
to the SE050, but ECDSA verification (`wc_ecc_verify_hash()`) uses wolfCrypt
software.

**`WOLFSSL_SE050_NO_RSA_VERIFY`**

When defined, RSA PKCS#1 v1.5 signing (`wc_RsaSSL_Sign()`) continues to be
offloaded to the SE050, but RSA PKCS#1 v1.5 verification (`wc_RsaSSL_Verify()`)
uses wolfCrypt software (public-key exponentiation + unpad). RSA PSS verify and
RSA key-exchange decrypt are unaffected.

**`WOLFSSL_SE050_ONLY_KEY_ID`**

Requires `WOLFSSL_SE050`. By default every keyed operation is routed to the
SE050 at compile time. When this macro is defined, routing becomes a per-key
*runtime* decision based on `key->keyIdSet`:

- A key resident in the SE050 (`keyIdSet == 1`, established via
  `wc_ecc_use_key_id()`, `wc_se050_ecc_insert_private_key()`, `wc_RsaUseKeyId()`,
  `wc_se050_rsa_insert_private_key()`, etc.) runs the operation on the SE050.
- A software key (`keyIdSet == 0`) runs the operation in wolfCrypt software.

Because both paths must be available, the build compiles *both* the SE050 and
the wolfCrypt software implementations (larger code size). Key generation
(`wc_ecc_make_key()`, `wc_curve25519_make_key()`, `wc_MakeRsaKey()`; Ed25519
key generation is already software-only) produces a *software* key
(`keyIdSet == 0`); it does not implicitly create a key inside the SE050.

In-scope operations: ECC sign/verify/ECDH/keygen, Ed25519 sign/verify,
Curve25519 shared-secret/keygen, and RSA sign/verify/encrypt/decrypt/keygen.
RNG (TRNG) and hashing have no key and are unaffected. AES routing continues to
be governed by `WOLFSSL_SE050_CRYPT` and the AES `useSWCrypt` flag (the SE050
AES path is opt-in and already chosen per-key at runtime).

This macro composes with the `WOLFSSL_SE050_NO_*` macros above: if a `NO_*`
macro disables an operation, that operation always uses wolfCrypt software
regardless of `keyIdSet`. The SE050 port's "import a software key into the
SE050 on first use" behavior is disabled under this macro, so a software key is
never silently moved into hardware.

**`WOLFSSL_NO_RSA_SW`**

Builds RSA with no wolfCrypt software implementation at all: the software
modular exponentiation (including the SP and non-blocking variants and the
800-56B input bounds check), the prime search behind `wc_MakeRsaKey()` and the
software key consistency check (`wc_CheckRsaKey()`, which is forced off along
with `WOLFSSL_RSA_KEY_CHECK`) are left out of the build, and every RSA
operation is performed by the SE050.

Requires `WOLFSSL_SE050` without `WOLFSSL_SE050_NO_RSA`, so RSA padding and
key generation are performed by the SE050. It is rejected at
compile time together with `WOLFSSL_SE050_ONLY_KEY_ID` and
`WOLFSSL_SE050_NO_RSA_VERIFY` (both route some operations to wolfCrypt
software by design), `WOLF_CRYPTO_CB_ONLY_RSA`, `WC_RSA_NONBLOCK` and
asynchronous RSA.

Still available: PKCS#1 v1.5 sign/verify, public encrypt and private decrypt
with PKCS#1 v1.5 or OAEP padding, key generation inside the SE050, the key
insert/use-by-ID helpers, DER encode/decode, `wc_RsaEncryptSize()` and
`wc_RsaFlattenPublicKey()`/`wc_RsaExportKey()`.

Not available: the raw, unpadded operation (`wc_RsaFunction()` and
`wc_RsaDirect()`) and RSA-PSS. The SE050 PSS API hashes the message itself, so
it cannot serve wolfCrypt's sign-a-digest PSS interface; both return
`NOT_COMPILED_IN`. TLS 1.3 authenticates RSA certificates with RSA-PSS, so a
TLS 1.3 build still compiles but any RSA handshake fails at run time; use ECC
certificates for TLS 1.3, and TLS 1.2 (or wolfCrypt on its own) for RSA.

The PKCS#1 v1.5 un-pad helper (`wc_RsaUnPad_ex()`) stays in the build: the
SE050 verify path performs the raw public operation in hardware and unpads on
the host so that `wc_RsaSSL_Verify()` can hand the decoded DigestInfo back to
the caller.

For the smallest build, also configure RSA-PSS out (`--disable-rsapss`, which
in turn needs `--disable-tls13`). With `WC_RSA_PSS` undefined, `rsa.c` drops
the padding generation and the OAEP/PSS mask-generation and un-padding helpers
as well, roughly halving its object size; with RSA-PSS enabled those stay
compiled in even though the operation has no provider. For the same reason do
not select an SP variant that includes RSA (`--enable-sp=yes`,
`--enable-sp=rsa2048`, ...) - the SP RSA code would only be dead weight.

**`WOLFSSL_NO_ECC_SW`**

The ECC counterpart of `WOLFSSL_NO_RSA_SW`. Builds ECC with no wolfCrypt
software implementation: the projective point add/double and mapping, the
scalar multiplication (including Shamir's trick, used only by the software
verify), the software signer, the software ECDH and the software derivation of
a public key from a private scalar are all left out, and every keyed ECC
operation is performed by the SE050.

`ecc.c` already excludes that code for the ATECC508A/608A, TA100, SiLabs and
KCAPI ports and for `WOLF_CRYPTO_CB_ONLY_ECC`; this macro extends
the same treatment to the SE05x port, which offloads every keyed ECC operation
but otherwise still compiled the software curve math. On a 3-curve build
(P-256/P-384/P-521) that takes `ecc.o` from roughly 30 KB to 17 KB. The macro
does not remove the SP ECC code, so also select an SP variant without ECC if
that is compiled in - otherwise it stays as dead weight.

Requires `WOLFSSL_SE050`. It is rejected at compile time together with
`WOLFSSL_SE050_ONLY_KEY_ID`,
`WOLFSSL_SE050_NO_ECDHE` (which also puts key generation back in software),
`WOLFSSL_SE050_NO_ECDSA_VERIFY`, `WOLF_CRYPTO_CB_ONLY_ECC` and asynchronous
ECC.

The library and the application must be built with the same setting. Unlike the
other macros in this section, this one is visible in a public header:
`wolfssl/wolfcrypt/ecc.h` aliases `wc_ecc_shared_secret_ssh()` to
`wc_ecc_shared_secret()` when it is defined and to `wc_ecc_shared_secret_ex()`
when it is not, and those two take a different second argument type. There is
no `./configure` option for it, so a generated `wolfssl/options.h` does not
record it - put it in the `user_settings.h` that both the library and the
application compile against.

Still available: ECDSA sign and verify, ECDH between an SE050-resident private
key and a peer public key, key generation inside the SE050, the key
insert/use-by-ID helpers, x963 and DER key import/export, the raw key
accessors, `wc_ecc_size()`/`wc_ecc_sig_size()` and the curve lookups.

Not available, the same way they are absent on the ports listed above. Where a
`NOT_COMPILED_IN` return is called out the function is still there and reports
that; the rest are not compiled at all, and since their prototypes are
unguarded a caller gets an undefined reference at link time.

- `wc_ecc_make_pub()`/`wc_ecc_make_pub_ex()` - deriving `Q = d*G` for an
  imported bare private key needs the software base-point multiply. These stay
  in the build and return `NOT_COMPILED_IN`, which is what they already do on
  the ports listed above.
- ECDH where the private key is *not* resident in the SE050 (`keyIdSet == 0`,
  for example one decoded from DER). The software fallback in
  `wc_ecc_shared_secret()` returns `NOT_COMPILED_IN` instead. **This includes
  PKCS#7 KARI** (`wc_PKCS7_EncodeEnvelopedData()` /
  `wc_PKCS7_DecodeEnvelopedData()` with a key-agreement RecipientInfo), which
  derives with an ephemeral key decoded from DER, and ECIES
  (`wc_ecc_encrypt()`/`wc_ecc_decrypt()`) whenever the key it derives with is
  not SE050-resident.
- The public APIs over the curve arithmetic: `wc_ecc_mulmod()`,
  `wc_ecc_mulmod_ex()`,
  `wc_ecc_shared_secret_ex()` (`wc_ecc_shared_secret_ssh()` aliases to
  `wc_ecc_shared_secret()` as it already does for those ports) and
  `wc_ecc_check_key()`'s public-key order check.
- Compressed-point import (`HAVE_COMP_KEY`) unless SP ECC provides the
  uncompress helper for the curve; otherwise it returns `WC_KEY_SIZE_E`.
- In an `OPENSSL_EXTRA` build, `EC_POINT_add()`, `EC_POINT_mul()` and
  `ECDH_compute_key()`, which are built on the same curve arithmetic. They are
  dropped as they already are for the ATECC ports, so an application calling
  them fails to link. `EC_POINT_is_at_infinity()` keeps working. The
  Jacobian-to-affine conversion that
  `EC_POINT_get_affine_coordinates_GFp()` and `EC_POINT_invert()` fall back on
  for a point whose z-ordinate is not one is built on `ecc_map()`, so it is
  still there but always reports failure, which is what it already does under
  `WOLF_CRYPTO_CB_ONLY_ECC`.

`WOLFCRYPT_HAVE_ECCSI`, `WOLFCRYPT_HAVE_SAKKE`, `WOLFSSL_PUBLIC_ECC_ADD_DBL`
and `WC_ECC_NONBLOCK` are rejected at compile time: all four are built directly
on the software point arithmetic and have no hardware path to fall back to.

Public-key point validation is **not** affected by this macro. Importing an
untrusted public key (`wc_ecc_import_x963()`, `wc_ecc_import_x963_ex()`, and
the peer key-share and ECDHE paths in TLS that call them) still rejects the
point at infinity and still checks that the point satisfies the curve equation
before the key is used, as SP 800-56A Rev. 3 sections 5.6.2.3.3 and 5.6.2.3.4
require. Neither check needs the software curve arithmetic: the first is a pair
of `mp_iszero()` calls and the second evaluates `y^2 = x^3 + ax + b mod p`
directly, so both stay compiled in and an invalid peer point is rejected on the
host before it ever reaches the SE05x. That is a deliberate difference from the
ATECC508A/608A and CryptoCell ports, which keep their public keys in a raw
hardware buffer rather than as `mp_int` ordinates and so cannot run these
checks.

## wolfSSL HostCrypto Support

The NXP SE05x Plug & Trust Middleware by default can use either OpenSSL or
mbedTLS has a HostCrypto provider to support secure SCP03 authenticated
communication between the host and SE050. The HostCrypto provider is used
for AES CMAC operations on the host side to set up and authenticate the SE050.
If SCP03 is not used, a plaintext communication channel can be used.

wolfSSL has implemented a HostCrypto layer that can integrate into the
SE05x Middleware to provide an alternative crypto provider to OpenSSL or
mbedTLS. To learn more about access to this layer, please contact wolfSSL
at support@wolfssl.com.

Once a SE05x Middleware source tree has been updated with wolfSSL HostCrypto
support, wolfSSL support can be enabled by defining
`SSS_HAVE_HOSTCRYPTO_WOLFSSL` in `fsl_sss_ftr.h`. In this scenario, all of the
following must be defined to 0 in `fsl_sss_ftr.h`:

```c
#define SSS_HAVE_HOSTCRYPTO_WOLFSSL 1
#define SSS_HAVE_HOSTCRYPTO_MBEDTLS 0
#define SSS_HAVE_HOSTCRYPTO_OPENSSL 0
#define SSS_HAVE_HOSTCRYPTO_USER 0
#define SSS_HAVE_HOSTCRYPTO_NONE 0
```
## wolfSSL Usage with NXP SE050

### Library and SE050 Initialization and Cleanup

When looking at NXP's SE050 demo applications, developers will notice that the
connection to SE050 is handled by shared code in
`<middleware>/sss/ex/inc/ex_sss_main_inc.h`. This code calls
`ex_sss_boot_open()` to open the connection to SE050. NXP demo applications then
implement an `ex_sss_entry()` function, which is called by `main()` in
`ex_sss_main_inc.h`.

wolfSSL has the ability to open the connection to SE050 internally upon library
initialization. This can make it much easier and simpler for developers who will
be using the SE050 primarily underneath the wolfSSL APIs.

wolfSSL will initialize the SE050 when the wolfSSL library has been compiled
with `WOLFSSL_SE050_INIT` defined. When this is used, applications need to:

1. Also define `SE050_DEFAULT_PORT` when compiling wolfSSL
(ie: `user_settings.h`) to match the mount location of SE050 if on Linux. Or, if
on an embedded target, this should be defined to **NULL**.

2. Application code should initialize the wolfSSL library like normal with
`wolfSSL_Init()` or `wolfCrypt_Init()`. When the application is done using
wolfSSL, resources can be freed and the SE050 connection closed using
`wolfSSL_Cleanup()` or `wolfCrypt_Cleanup()`. For example:

```c
/* Initialize wolfCrypt, debugging, logging */
wolfCrypt_Init();
wolfSSL_SetLoggingCb(my_logging_cb);
wolfSSL_Debugging_ON();
...
wolfCrypt_Cleanup();
```

An application using runtime Platform-SCP03 keys may need to authenticate to
the SE05x before global wolfCrypt initialization. In that case,
`wolfCrypt_Init()` detects and retains the already configured session instead
of attempting a second connection with the middleware's compiled-in keys.
`wolfCrypt_Cleanup()` closes sessions owned by wolfSSL, including sessions
opened by `wc_se050_init_ex()` before global initialization. For example:

```c
wc_se050_scp03_keys activeKeys;
int ret;

/* Recover activeKeys from protected storage, or derive them from a protected
 * seed as shown in the Platform SCP03 section below. */
ret = wc_se050_init_ex(NULL, &activeKeys);
/* Securely erase the temporary activeKeys copy here. */
if (ret == 0)
    ret = wolfCrypt_Init();
if (ret != 0) {
    (void)wc_se050_close();
    return ret;
}

/* Use wolfCrypt and the authenticated SE05x session. */

return wolfCrypt_Cleanup();
```

Sessions supplied by `wc_se050_set_config()` remain caller-owned and are not
closed by `wolfCrypt_Cleanup()`.

If `WOLFSSL_SE050_INIT` has not been defined when compiling wolfSSL, the
following API can be called after wolfSSL library initialization to pass the
correct pre-initialized `sss_session_t` and `sss_key_store_t` structure
pointers to wolfSSL for internal use. These structures would need to be set up
by the application using NXP's SSS API from the middleware SDK.

```c
#include <wolfssl/wolfcrypt/port/nxp/se050_port.h>
int wc_se050_set_config(
        sss_session_t *pSession,
        sss_key_store_t *pHostKeyStore,
        sss_key_store_t *pKeyStore);
```

### Accessing the wolfSSL SE05x Session

Applications that need an SSS operation not wrapped by wolfSSL can retrieve
the configured objects with:

```c
sss_session_t* wc_se050_get_session(void);
pSe05xSession_t wc_se050_get_se05x_session(void);
int wc_se050_get_config(sss_session_t** session,
        sss_key_store_t** hostKeyStore, sss_key_store_t** keyStore);
```

When `WOLFSSL_SE050_INIT` is enabled, `wc_se050_close()` safely closes a
session opened by `wc_se050_init()` or `wc_se050_init_ex()` and clears the
configured pointers. It returns `BAD_STATE_E` when wolfSSL does not own the
active session. A second initialization attempt while any SE05x session is
configured also returns `BAD_STATE_E` instead of replacing or leaking it.
When SCP03 rotation support is compiled in, both initialization APIs retain an
internal copy of a non-NULL transport port name, so the caller may release its
input buffer after initialization returns.

The SE05x transport is shared with wolfCrypt. Threaded SE05x builds serialize
it with a dedicated SE05x mutex. This is separate from the wolfCrypt hardware
mutex (`wolfSSL_CryptHwMutexLock()`) used by on-chip accelerators such as the
STM32 CRYP/HASH/RNG, so those keep running while an SE05x transaction, which
can take hundreds of milliseconds, is in progress. Every direct middleware call
through one of these pointers must be serialized with the SE05x lock:

```c
int ret = wc_se050_lock();
if (ret == 0) {
    /* Direct SSS or Se05x_API_* call. */
    wc_se050_unlock();
}
```

Do not call another `wc_se050_*` function, or a wolfCrypt operation that the
build routes to the SE05x, while holding this lock; those acquire it
internally. wolfCrypt operations on other hardware, such as an on-chip
accelerator, do not take this lock and may be used while it is held.

### SE05x Sessions and fork()

A child created with `fork()` inherits the parent's SE05x session: the
transport file descriptor, the T=1 protocol state and, with Platform SCP03,
the secure channel state. If both processes sent commands on it, the commands
would interleave and break the session for both. The child also inherits the
SE05x mutex, possibly locked by a parent thread that does not exist in the
child.

On systems with `getpid()`, the port records which process configured the
session and refuses the session in any other process. In a forked child,
`wc_se050_lock()` and every wolfCrypt operation that the build routes to the
SE05x fail with an error (for example `BAD_STATE_E`, `BAD_MUTEX_E` or
`WC_HW_E`) and send nothing. The parent's session is not affected. Without
`WOLFSSL_SE050_NO_TRNG` this includes the seed, so a child cannot reseed or
draw from a `WC_RNG` in those builds either. The DRBG's own hash runs in
software, also with `WOLFSSL_SE050_HASH`, so it does not stop a child.

A child that needs the SE05x must set up its own session, and only once the
parent no longer uses its session (for example after the parent of a
daemonizing `fork()` has exited):

- With `WOLFSSL_SE050_INIT`, call `wc_se050_close()` (or `wolfCrypt_Cleanup()`
  for the last reference) in the child. In a child this discards the inherited
  session without sending anything. Then call `wc_se050_init()` or
  `wc_se050_init_ex()`, or `wolfCrypt_Init()`, to open a new one.
- With an application session, open a new one through the middleware and pass
  it to `wc_se050_set_config()` in the child.

### wolfSSL SE050 Key Generation

wolfSSL includes APIs for key generation when `WOLFSSL_KEY_GEN` has been
defined while compiling wolfSSL. When wolfSSL has been compiled with SE050
support (`WOLFSSL_SE050`), it will delegate these key generation operations to
the SE050 and the private keys will remain in the SE050 for added security.

wolfSSL APIs that will generate keys internal to SE050 are:

```c
int wc_ecc_make_key(WC_RNG* rng, int keysize, ecc_key* key);
int wc_MakeRsaKey(RsaKey* key, int size, long e, WC_RNG* rng);
int wc_ed25519_make_key(WC_RNG* rng, int keysize, ed25519_key* key);
int wc_curve25519_make_key(WC_RNG* rng, int keysize, curve25519_key* key);
```

wolfSSL will also use the SE050 for ECDH shared secret generation, but will
extract the shared secret to hand back to the application.

When generating keys in SE050 wolfSSL will automatically pick a key ID value
based on an incrementing counter past the value defined by `SE050_KEYID_START`.
`SE050_KEYID_START` should be defined when compiling wolfSSL
(`user_settings.h`), otherwise it will default to 100.

### wolfSSL SE050 Key Insertion

Applications can insert public or private RSA and ECC keys into the SE050 at a
specific key ID using the following wolfSSL helper functions:

```c
#include <wolfssl/wolfcrypt/port/nxp/se050_port.h>

int wc_se050_ecc_insert_public_key(word32 keyId,
        const byte* eccDer, word32 eccDerSize);
int wc_se050_ecc_insert_private_key(word32 keyId,
        const byte* eccDer, word32 eccDerSize);

int wc_se050_rsa_insert_public_key(word32 keyId,
        const byte* rsaDer, word32 rsaDerSize);
int wc_se050_rsa_insert_private_key(word32 keyId,
        const byte* rsaDer, word32 rsaDerSize);
```

These APIs will all return 0 on success or a negative error code on failure.
The input to all these functions is a DER-encoded key and the size of that DER
array in bytes.

### Provisioning and Generating Objects with Policies

The `_ex` insertion variants accept permission flags and an authentication
object ID. They are available for ECC public/private keys, RSA public/private
keys, and binary objects. For example:

```c
int ret = wc_se050_ecc_insert_private_key_ex(keyId, der, derSz,
    WC_SE050_POLICY_ALLOW_READ |
    WC_SE050_POLICY_ALLOW_SIGN |
    WC_SE050_POLICY_ALLOW_ATTEST,
    0); /* auth object 0 grants the permissions to every authenticated user */
```

Available flags are `WC_SE050_POLICY_ALLOW_DELETE`, `ALLOW_WRITE`,
`ALLOW_READ`, `ALLOW_SIGN`, `ALLOW_VERIFY`, `ALLOW_ENCRYPT`, `ALLOW_DECRYPT`,
`ALLOW_KA`, `ALLOW_KD`, `ALLOW_GEN`, `ALLOW_IMPORT_EXPORT`, `ALLOW_ATTEST`,
and `REQUIRE_SM`. Flags that do not apply to the object type are rejected.
`ALLOW_KD` grants HKDF on applet 7.2 and the general KDF permission on older
applets. The flag front end writes one applet policy record so common and
key-specific permissions remain combined across middleware versions, then
uses the normal middleware object writer (including binary chunking, RSA
component sequencing, and EC curve creation).
The corresponding `_policy` variants accept a complete middleware
`sss_policy_t` when the flag front end is not expressive enough.

Applications can also generate persistent ECC and RSA key pairs entirely
inside the SE05x while attaching the policy at creation time:

```c
int wc_se050_ecc_generate_key_ex(word32 keyId, int keySize,
    int curveId, word32 policyFlags, word32 authObjId);
int wc_se050_ecc_generate_key_policy(word32 keyId, int keySize,
    int curveId, const sss_policy_t* policy);

int wc_se050_rsa_generate_key_ex(word32 keyId, int size, long e,
    word32 policyFlags, word32 authObjId);
int wc_se050_rsa_generate_key_policy(word32 keyId, int size, long e,
    const sss_policy_t* policy);
```

For ECC, `keySize` is in bytes and `curveId` is a wolfCrypt curve ID such as
`ECC_SECP256R1`. For RSA, `size` is in bits and the SE05x requires `e` to be
65537. Generation requires an unused provisioning ID below
`SE050_KEYID_START`; it never replaces an existing object. The private key is
generated on-chip and is not returned to the host.

For example, generate a persistent P-256 signing key and then bind a wolfCrypt
key structure to it:

```c
ecc_key key;
word32 keyId = 0x20;
int ret;

ret = wc_se050_ecc_generate_key_ex(keyId, 32, ECC_SECP256R1,
    WC_SE050_POLICY_ALLOW_DELETE |
    WC_SE050_POLICY_ALLOW_READ |
    WC_SE050_POLICY_ALLOW_SIGN |
    WC_SE050_POLICY_ALLOW_VERIFY, 0);
if (ret == 0)
    ret = wc_ecc_init(&key);
if (ret == 0)
    ret = wc_ecc_use_key_id(&key, keyId, 0);

/* Use key, then call wc_ecc_free(&key). The SE05x object remains persistent. */
```

Include `ALLOW_READ` when the application will bind the object with
`wc_ecc_use_key_id()` or `wc_RsaUseKeyId()`, because those functions read the
public component. Include `ALLOW_DELETE` only when the provisioning lifecycle
must permit deletion. `ALLOW_GEN` grants the applet's regenerate permission,
but these wolfSSL helpers still require a new ID to prevent an accidental
replacement; use the direct middleware under `wc_se050_lock()` for an
intentional in-place regeneration allowed by a custom lifecycle.

A zero flag value attaches no policy and preserves the old applet-default
behavior. Any nonzero policy is default-deny: every permission not granted is
denied. Policies are immutable after object creation; replacing one requires
deleting and recreating the object. Every `_ex` insertion, including a zero
flag value, requires an unused object ID and refuses to overwrite an existing
object. In particular:

- Omitting `ALLOW_WRITE` prevents replacement of the value.
- Omitting `ALLOW_DELETE` makes normal deletion fail. The object remains until
  an applet factory reset. Test no-delete policies on a development part first,
  because an incorrect policy can permanently consume NV storage.
- `ALLOW_READ` does not make AES/symmetric secret values readable; SE05x
  applets reject those reads regardless of policy.

On applet 7.2 and later, `wc_se050_get_object_attributes()` returns the raw
applet attribute bytes,
including policy entries and origin, so provisioning code can verify what was
stored. It returns `NOT_COMPILED_IN` with older middleware configurations.
`wc_se050_erase_object()` returns `WC_HW_E` when deletion is denied;
the failure is the expected result for a no-delete object.

### wolfSSL SE050 Certificate Insertion and Retrieval

Applications can insert or retrieve certificates or binary data into an SE050
key ID using the following wolfSSL helper functions:

```c
int wc_se050_insert_binary_object(word32 keyId,
        const byte* object, word32 objectSz);
int wc_se050_get_binary_object(word32 keyId,
        byte* out, word32* outSz);
```

These APIs will all return 0 on success or a negative error code on failure.
The input to `wc_se050_insert_binary_object()` is a byte array to be stored in
the SE050 along with the size of that array in bytes.

The arguments to `wc_se050_get_binary_object()` are the key ID to retrieve data
from, the output array for data to be placed, and an IN/OUT variable “outSz”
representing the size of the “out” buffer on input, and on output “outSz” gets
set to the number of bytes written into “out”.

### wolfSSL SE050 Credential Deletion

wolfSSL will not auto-delete generated keys associated with wolfCrypt
structures (ex: `RsaKey`, `ecc_key`, etc) when the respective key free function
is called (ex: `wc_ecc_free()`, `wc_FreeRsaKey()`). This is done by design in
case the application wants to reuse that key that has been generated and
stored in the SE050.

Credentials can be deleted from the SE050 storage by calling the wolfSSL helper
function `wc_se050_erase_object(int keyId)`. This function is available through
`<wolfssl/wolfcrypt/port/nxp/se050_port.h>`, and should be passed the key ID
to be deleted.

### Platform SCP03 Runtime Keys and Rotation

For a middleware build configured with Platform SCP03, `wc_se050_init_ex()`
opens the wolfSSL-owned session using caller-supplied 16-byte ENC, MAC, and DEK
keys instead of the middleware's compiled defaults:

```c
wc_se050_scp03_keys keys;
/* Load all three fields from protected, durable storage. */
int ret = wc_se050_init_ex(NULL, &keys);
```

The port uses the configured middleware transport when its transport macro is
visible. Otherwise it uses T=1 over I2C, which is the documented/default SE05x
port configuration.

When the middleware HostCrypto backend uses wolfSSL, the SCP03 handshake needs
entropy before the authenticated SE05x session exists. Configure an independent
host entropy source and define `WOLFSSL_SE050_NO_TRNG` so the handshake does not
try to bootstrap itself from the SE05x TRNG.

When `HAVE_HKDF` is enabled, the active keys can be regenerated
deterministically from a protected seed without an open SE05x session:

```c
int wc_se050_scp03_derive_keys_seed(const byte* seed, word32 seedSz,
        wc_se050_scp03_keys* derivedOut);
```

This is the normal consecutive-power-cycle flow for seed-provisioned keys:

```c
#define SCP03_SEED_SIZE 32

wc_se050_scp03_keys activeKeys;
byte seed[SCP03_SEED_SIZE];
int ret;

/* Load the same protected seed that was committed before key rotation. */
ret = load_protected_scp03_seed(seed, sizeof(seed));
if (ret == 0)
    ret = wc_se050_scp03_derive_keys_seed(seed, sizeof(seed), &activeKeys);
/* Securely erase seed here. */
if (ret == 0)
    ret = wc_se050_init_ex(NULL, &activeKeys);
/* Securely erase activeKeys here. */
if (ret == 0)
    ret = wolfCrypt_Init();
if (ret != 0) {
    (void)wc_se050_close();
    return ret;
}

/* Use wolfCrypt and SE05x. */

return wolfCrypt_Cleanup();
```

The derive-only API does not change the SE05x and does not require
`WOLFSSL_SE050_SCP03_ROTATE`. It uses HKDF-SHA256 with an empty salt and the
three info strings listed below. The same seed therefore regenerates the same
ENC, MAC, and DEK values after every power cycle. The key-version byte is part
of the destructive PUT KEY operation, not this derivation or session setup.

Key rotation is only compiled when `WOLFSSL_SE050_SCP03_ROTATE` is defined:

```c
int wc_se050_scp03_rotate_keys(const wc_se050_scp03_keys* newKeys,
        byte keyVersion);
int wc_se050_scp03_rotate_keys_seed(const byte* seed, word32 seedSz,
        byte keyVersion, wc_se050_scp03_keys* derivedOut);
```

The direct API wraps all three new keys with the current DEK, closes the IoT
applet session, authenticates to the Supplementary Security Domain, sends one
secured GlobalPlatform PUT KEY command, and verifies the three returned KCVs.
It then returns with a fresh IoT applet session authenticated by the new keys.
`keyVersion` must match the Platform SCP03 version configured in the middleware
as `EX_SSS_AUTH_SE05X_KEY_VERSION_NO`; a mismatch returns `BAD_FUNC_ARG` before
the active session is closed.
The host AES block operation stages its input and output through 16-byte-aligned
buffers, which is required by strict-alignment hardware AES backends such as
STM32H7.
`WC_HW_E` means the PUT KEY command was rejected; `AES_GCM_AUTH_E` means the
returned KCVs did not match. The seed API uses this exact interoperable KDF:

- HKDF-SHA256 with an empty salt and `seed` as IKM.
- Three 16-byte outputs using info strings `SE050 SCP03 ENC`,
  `SE050 SCP03 MAC`, and `SE050 SCP03 DEK` respectively.

SCP03 key loss makes the part inaccessible through Platform SCP03. Persist
directly supplied keys before calling the direct API. For the seed API, persist
the seed before calling; the derive-only API can recover the same key set on
every subsequent boot, so storing the derived keys is optional. After a
successful rotation, verify an operation on the new session before retiring
the old provisioning record. `wc_se050_close()` closes that new session
normally. Never test rotation on a production part.

### Object Attestation and Provisioning Validation

`wc_se050_attest_object()` performs an attested read using an
application-provisioned attestation key. The attestation key's object policy
must grant
`WC_SE050_POLICY_ALLOW_ATTEST`. The caller must supply an independently
generated 16-byte freshness challenge. Generate and retain that challenge
outside the SE05x so a response cannot select its own freshness value.

```c
wc_se050_attst_result result;
byte freshness[16];
int valid;

ret = application_get_host_random(freshness, sizeof(freshness));
if (ret == 0)
    ret = wc_se050_attest_object(keyId, attestKeyId, WC_HASH_TYPE_SHA256,
        freshness, sizeof(freshness), &result);
if (ret == 0)
    ret = wc_se050_verify_attestation(&result, attestPublicDer,
        attestPublicDerSz, freshness, sizeof(freshness), &valid);
```

The verifier supports the pre-7.2 and 7.2+ signed-data formats and ECC or RSA
attestation public keys, including X25519 and Ed25519 object values. It requires
the independently retained 16-byte challenge and compares it with both the
host-side result metadata and every signed attestation component; a recorded
response therefore cannot be accepted for a new challenge. `result` contains
the returned object value, the challenge used for the request, parsed
origin/authentication ID/policy flags, object metadata, and the raw middleware
attestation records for remote verification. A valid signature proves the
response was signed by the corresponding attestation key; it does not establish
trust in that key. The application must validate the attestation key's
certificate/provisioning chain separately.

`wc_se050_validate_provisioned_key()` combines a SHA-256 attested read,
signature verification, and exact DER public-key comparison. It takes the
same caller-generated 16-byte freshness challenge:

```c
ret = wc_se050_validate_provisioned_key(keyId, attestKeyId,
    expectedPublicDer, expectedPublicDerSz, attestPublicDer,
    attestPublicDerSz, freshness, sizeof(freshness), &valid);
```

The attestation key and certificate chain are application-provisioned;
reserved NXP credentials are variant-specific and are not selected
automatically.

### wolfSSL SE050 Factory Reset

If wolfSSL is compiled with `WOLFSSL_SE050_FACTORY_RESET` defined, when
`wolfSSL_Init()` or `wolfCrypt_Init()` is called, wolfSSL will factory reset
the SE050 board by calling `ex_sss_boot_factory_reset()` internally.

This will erase all user-provisioned key and credential material, leaving only
the NXP pre-provisioned credentials in place.

## Building wolfSSL SE050 Examples

wolfSSL demos can be easily added to the SE05x middleware source tree such that
they are build with CMake when the middleware is compiled.

Assuming a Raspberry Pi host platform is being used, with an SE05x EdgeLock
dev kit:

1. Create a `wolfssl` directory under the demos directory for wolfSSL demos:

```sh
$ mkdir /home/pi/se_mw/simw-top/demos/wolfssl
```

2. Create a directory for a wolfSSL demo, for example to create one for the
wolfCrypt test application:

```sh
$ mkdir /home/pi/se_mw/simw-top/demos/wolfssl/wolfcrypt_test
```

3. Create a CMakeLists.txt to put inside `demos/wolfssl`, tying the
`wolfcrypt_test` app into CMake. This CMakeLists.txt would contain:

```cmake
ADD_SUBDIRECTORY(wolfcrypt_test)
```

4. Add the `demos/wolfssl` directory to the top `demos/CMakeLists.txt` file.
At the bottom of that file, place:

```cmake
ADD_SUBDIRECTORY(wolfssl)
```

5. Inside `demos/wolfssl/wolfcrypt_test`, copy the wolfCrypt `test.c` and
`test.h` files from a wolfSSL installation:

```sh
$ cd /home/pi/se_mw/simw-top/demos/wolfssl/wolfcrypt_test
$ cp wolfssl-X.X.X/wolfcrypt/test/test.c ./
$ cp wolfssl-X.X.X/wolfcrypt/test/test.h ./
```

6. Create a file called `wolfcrypt_test.c` which will act as the demo
application. That file would look similar to:

```c
#ifdef __cplusplus
extern "C" {
#endif

#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/types.h>
#include <wolfssl/wolfcrypt/port/nxp/se050_port.h>
#include <wolfssl/ssl.h>
#include "test.h"

#include <ex_sss_boot.h>
#include <fsl_sss_se05x_apis.h>
#include <nxLog_App.h>

#ifdef __cplusplus
}
#endif

#if defined(SIMW_DEMO_ENABLE__DEMO_WOLFCRYPTTEST)

static ex_sss_boot_ctx_t gex_sss_boot_ctx;

#define EX_SSS_BOOT_PCONTEXT (&gex_sss_boot_ctx)
#define EX_SSS_BOOT_DO_ERASE 1
#define EX_SSS_BOOT_EXPOSE_ARGC_ARGV 0

#include <ex_sss_main_inc.h>

sss_status_t ex_sss_entry(ex_sss_boot_ctx_t *pCtx)
{
    int ret = 0;
    sss_status_t status = kStatus_SSS_Success;
    sss_session_t *pSession = (sss_session_t*)&pCtx->session;
    sss_key_store_t *pKeyStore = (sss_key_store_t*)&pCtx->ks;

    LOG_I("running setconfig");
    ret = wc_se050_set_config(pSession, NULL, pKeyStore);
    if (ret != 0) {
        LOG_E("wc_se050_set_config failed");
        return kStatus_SSS_Fail;
    }
    LOG_I("Ran setconfig successfully");

    wolfSSL_Init();
    wolfcrypt_test(NULL);
    wolfSSL_Cleanup();

    LOG_I("Ran wolfCrypt test");
    return status;
}

#endif /* SIMW_DEMO_ENABLE__DEMO_WOLFCRYPTTEST */
```

7. Create a CMakeLists.txt inside `demos/wolfssl/wolfcrypt_test` so that it
can be compiled with CMake:

```cmake
PROJECT(wolfcrypt_test)
FILE(
    GLOB
    files
    *.c
)

ADD_EXECUTABLE(
    ${PROJECT_NAME}
    ${KSDK_STARTUP_FILE} ${files}
)

TARGET_COMPILE_DEFINITIONS(
    ${PROJECT_NAME}
    PRIVATE SIMW_DEMO_ENABLE__DEMO_WOLFCRYPTTEST NO_MAIN_DRIVER BENCH_EMBEDDED USE_CERT_BUFFERS_2048 USE_CERT_BUFFERS_256
)

TARGET_INCLUDE_DIRECTORIES(
    ${PROJECT_NAME}
    PRIVATE ${SIMW_TOP_DIR}/sss/ex/inc /home/pi/se_mw/wolfssl
)

TARGET_LINK_LIBRARIES(
    ${PROJECT_NAME}
    SSS_APIs
    ex_common
    wolfssl
)

CREATE_BINARY(${PROJECT_NAME})

IF(SSS_HAVE_HOST_LINUX_LIKE)
    INSTALL(TARGETS ${PROJECT_NAME} DESTINATION bin)
ENDIF()
```

8. Build the demo app with CMake

The wolfCrypt test demo app should now compile along with the SE05x middleware.
This assumes that the NXP instructions for setting up the build have been
completed.

```sh
$ cd /home/pi/se_mw/simw-top_build/raspbian_native_se050_t1oi2c
$ cmake --build .
```

Once the build has finished, the `wolfcrypt_test` executable can be run with:

```sh
$ cd /home/pi/se_mw/simw-top_build/raspbian_native_se050_t1oi2c/bin
$ ./wolfcrypt_test
```
