# Nordic nRF54L CRACEN port

This port provides hardware acceleration for wolfCrypt on the nRF54L15,
nRF54L10 and nRF54L05. It does not require a Nordic SDK installation.
Applications must run in secure mode and keep output buffers in RAM.

## Setup

Add this definition to the `user_settings.h` shared by wolfSSL and your
application. Compile both with `WOLFSSL_USER_SETTINGS`.

```c
#define WOLFSSL_NRF54L_CRACEN
```

Include `<wolfssl/wolfcrypt/port/nordic/cracen_cryptocb.h>` in your application.
After `wolfCrypt_Init()`, call `wc_CracenInit()` and check that it returns zero.
Pass `WOLFSSL_CRACEN_DEVID` to the wolfCrypt initialization functions for objects
that should use hardware acceleration. Use `INVALID_DEVID` for software.
Call `wc_CracenCleanup()` before `wolfCrypt_Cleanup()` when finished.

For an Autotools cross build, use `--enable-cracen=target` with your target
compiler. A plain `--enable-cracen` selects host testing, not hardware.

## Supported operations

| Algorithm | Support |
|---|---|
| SHA-1, SHA-224, SHA-256, SHA-384, SHA-512 | Hashing, including streaming updates |
| HMAC | Uses accelerated hashes |
| AES-ECB, AES-CBC, AES-CTR | Encryption and decryption |
| AES-GCM | Encryption and decryption with a 96-bit IV and tags of 4 to 16 bytes |
| AES-CMAC | Message authentication, including streaming updates |
| Random generation | Hardware random source for wolfCrypt's Hash-DRBG |
| ECC | ECDSA, ECDH, key generation, public key derivation and validation on prime curves up to 521 bits |
| RSA | Public and private operations |
| DH | Shared secret calculation |
| X25519 | Key generation, public key derivation and shared secret calculation |
| Ed25519, Ed25519ctx, Ed25519ph | Key generation, signing and verification |

AES-CCM, AES-CFB, AES-OFB, AES-XTS, ChaCha20-Poly1305, SHA-3,
SHA-512/224 and SHA-512/256 use software.
RSA and DH key generation, deterministic ECDSA, signing with a
caller-supplied ECDSA nonce, Ed448 and X448 also use software.

Unsupported parameter combinations also use software.
Hardware errors can still fail an operation, including a hash or CMAC already
in progress.

## Public key setup

Public key acceleration requires Nordic's `microcode_binary.h` from the nRF
Connect SDK. The file is not distributed with wolfSSL and is licensed under
`LicenseRef-Nordic-5-Clause`. The
[test project's Makefile](../../../../IDE/Nordic/nRF54L15/Makefile) provides a
download URL and a pinned revision.

After initializing the port, load the microcode supplied by that header:

```c
ret = wc_CracenPkLoadMicrocode(ba414ep_ucode, BA414EP_UCODE_SIZE);
if (ret != 0)
    return ret;
```

The size argument is a count of 32-bit words. `wc_CracenPkReady()` returns 1
when public key acceleration is ready. Without the microcode, public key
operations use software. Load it again after cleanup and reinitialization.

ECC, RSA and DH private key operations use side channel protection by
default. If the hardware cannot apply it, those operations use software.
`WOLFSSL_CRACEN_PK_NO_CM` disables this protection.

## Random generation

The hardware true random number generator (TRNG) seeds wolfCrypt's software
Hash-DRBG by default. Persistent health test failures or timeouts return
`RNG_FAILURE_E`.

For direct access to the TRNG, use these functions:

- `wc_CracenTrngRead()` reads conditioned random bytes and initializes the
  hardware if needed.
- `wc_CracenTrngOff()` powers it down until the next read.
- `wc_CracenTrngGetStats()` reports starts, recoveries, alarms and bytes read.

The TRNG stays powered between reads unless `WOLFSSL_CRACEN_TRNG_ON_DEMAND`
is defined. Powering it down saves idle power but adds a startup delay to the
next read.

## Configuration

Set these macros in the shared `user_settings.h` or compiler definitions.
Apart from engine selection, boolean options are off unless defined.

By default, the port enables acceleration for all supported algorithms in the
build. Defining any of the engine selection macros below selects only the
engines you explicitly enable. The corresponding wolfCrypt algorithms must
also be enabled.

| Engine selection macro | Algorithms |
|---|---|
| `WOLFSSL_CRACEN_HASH` | SHA-1 and SHA-2 |
| `WOLFSSL_CRACEN_CIPHER` | AES encryption and decryption |
| `WOLFSSL_CRACEN_CMAC` | AES-CMAC |
| `WOLFSSL_CRACEN_TRNG` | Hardware random generation |
| `WOLFSSL_CRACEN_PK` | ECC, RSA, DH, X25519 and Ed25519 |

| Option | Default | Description |
|---|---|---|
| `WOLFSSL_NRF54L_CRACEN` | Off | Enable the port |
| `WOLFSSL_CRACEN_DEVID` | `0x4352` | Device ID used by `wc_CracenInit()` |
| `WOLFSSL_CRACEN_NO_SEED` | Off | Do not select the TRNG as the `wc_GenerateSeed()` implementation |
| `WOLFSSL_CRACEN_RNG_DIRECT` | Off | Return TRNG output directly from `wc_RNG_GenerateBlock()` for this device |
| `WOLFSSL_CRACEN_TRNG_ON_DEMAND` | Off | Power down the TRNG after each read |
| `WOLFSSL_CRACEN_PK_NO_CM` | Off | Disable public key side channel protection |
| `WOLFSSL_CRACEN_HOST_TEST` | Off | Build for a host computer with software fallback |
| `WOLFSSL_CRACEN_HOST_EMULATE` | Off | Test the port with software emulation; also enables `WOLFSSL_CRACEN_HOST_TEST` |

Advanced timing and recovery settings:

| Option | Default | Description |
|---|---|---|
| `WOLFSSL_CRACEN_TIMEOUT` | `0x400000` | Hardware polling limit |
| `WOLFSSL_CRACEN_TRNG_CLKDIV` | 241 | TRNG sampling clock divider |
| `WOLFSSL_CRACEN_TRNG_INITWAIT` | 512 | Cycles to wait before sampling at startup |
| `WOLFSSL_CRACEN_TRNG_OFFTIMER` | 0 | Cycles to wait before stopping sampling when the output buffer is full |
| `WOLFSSL_CRACEN_TRNG_MAX_RECOVERIES` | 3 | Restart attempts after a failed health test |
| `WOLFSSL_CRACEN_PK_TIMEOUT` | `0x4000000` | Polling limit for public key operations |

## Testing

From a Git checkout, run `./autogen.sh` before configuring.
To test software fallback on a host computer:

```sh
./configure --enable-cracen --enable-aesctr --enable-aesecb --enable-cmac
make check
```

To test the port using software emulation:

```sh
./configure --enable-cracen=emulate --enable-aesctr --enable-aesecb --enable-cmac
make check
```

Emulation does not validate the physical hardware. Its random generator is
for testing only.

For hardware testing, use the
[nRF54L15 DK test project](../../../../IDE/Nordic/nRF54L15/README.md).

## Sources

The port uses hardware information from the Nordic datasheet, Nordic MDK and
nrfx (BSD-3-Clause), and the nRF Connect SDK. No SDK driver code is included.
