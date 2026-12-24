# wolfSSL on NXP MCX N947 with EdgeLock (ELS + PKC)

This directory configures wolfSSL for the NXP MCX N947 (FRDM-MCXN947) with the EdgeLock crypto callback port, `wolfcrypt/src/port/nxp/els_pkc_port.c`, built from an MCUXpresso SDK project. It is the same port as on RW612 and offloads the same operations: SHA-256/384/512, AES, AES-GCM, CMAC and the DRBG on the ELS, and RSA, X25519 and ECDSA on the PKC.

Everything in [IDE/MCUEXPRESSO/RW612](../RW612/README.md) applies here - what els_pkc is, its licence, the `wolfCrypt_Init()` -1000 and `getpid()` notes, and the run-time API. This file only lists what differs.

## What differs from RW612

| | RW612 | MCX N947 |
| --- | --- | --- |
| els_pkc platform layer | `rw61x` | `mcxn` |
| Part number macro | `CPU_RW612ETA2I` | `CPU_MCXN947VDF_cm33_core0` (match your package) |
| Core flags | `-mcpu=cortex-m33+nodsp` | `-mcpu=cortex-m33 -mfpu=fpv5-sp-d16 -mfloat-abi=hard` (the N947 has DSP and FPU) |
| PKC peripheral / RAM | `PKC`, 8 KB at `0x5015A000` | `PKC0`, 4 KB at `0x500B3000` |
| Die KEK derivation | NXP_DIE_KEK_SK constant | MCX N constant from NXP's PSA driver, plus `SYSCON0->ELS_KDF_MASK` |
| Zephyr | `CONFIG_WOLFSSL_ELS_PKC=y` | not yet: the els_pkc Zephyr glue only wires RW6XX |

The port picks all of these up from the els_pkc platform headers, so the source needs no configuration beyond the settings file. The PKC RAM window lies outside the `m_data` region of the SDK's MCXN947 linker scripts, so nothing has to be reserved for it; a custom linker script must keep it out as well. `PKC_PowerDownWakeupInit()`, which the port calls, also sets `SYSCON->RAM_INTERLEAVE`, which only changes how the PKC RAM is addressed.

## MCUXpresso IDE / SDK setup

1. Create a project for the `frdmmcxn947` board, CM33 core 0 (for example from the `hello_world` example).
2. In the SDK component selector add **els_pkc**. That brings in `src/comps`, the `mcxn` platform layer (`mcux_els.c`, `mcux_pkc.c`) and the bundled CMSIS.
3. Add the wolfSSL sources (`wolfcrypt/src/*.c` except `misc.c`, `evp.c`, `evp_pk.c`, `asn_orig.c` and `asn_tsp.c`, which other files `#include`, plus `wolfcrypt/src/port/nxp/els_pkc_port.c`), and `wolfcrypt/test/test.c` and/or `wolfcrypt/benchmark/benchmark.c` if you want them.

   `user_settings.h` defines `NO_MAIN_DRIVER`. Call `wolfcrypt_test(NULL)`
   and/or `benchmark_test(NULL)` from your `main()` after
   `BOARD_InitHardware()`. The benchmark requires a `current_time()` function
   that returns seconds since boot (`WOLFSSL_USER_CURRTIME`).

   For a 1 ms SysTick clock, call `SysTick_Config(SystemCoreClock / 1000U)`
   during initialization and define:

   ```c
   static volatile uint32_t s_msTicks;

   void SysTick_Handler(void) { s_msTicks++; }

   double current_time(int reset)
   {
       (void)reset;
       return (double)s_msTicks / 1000.0;
   }
   ```

4. Copy `user_settings.h` from this directory into the project and define `WOLFSSL_USER_SETTINGS`.
5. Include paths inside the els_pkc component: `src/inc`, `src/compiler`, `src/comps/*/inc`, `src/comps/*/inc/internal`, `src/platforms/mcxn`, `src/platforms/mcxn/inc`, `includes/platform/mcxn`. Use the SDK's own CMSIS and device headers rather than the copies under `src/platforms/mcxn`.
6. Define `NO_THREAD_LS` and `WOLFSSL_NO_GETPID` as on RW612 (both are already in `user_settings.h`).

## Building with autoconf instead

```sh
./autogen.sh
./configure --host=arm-none-eabi --disable-shared --enable-static \
    --enable-cryptonly --enable-cryptocb \
    --enable-ecc --enable-aesgcm --enable-cmac --enable-curve25519 --enable-rsa \
    --with-els-pkc=/path/to/els_pkc \
    --with-els-pkc-platform=mcxn \
    --with-mcux-sdk=/path/to/mcux-sdk-ng \
    --disable-filesystem --enable-singlethreaded \
    CFLAGS="-mcpu=cortex-m33 -mfpu=fpv5-sp-d16 -mfloat-abi=hard -mthumb -Os --specs=nosys.specs" \
    CPPFLAGS="-DWOLFSSL_NO_SOCK -DWOLFSSL_USER_IO -DNO_WRITEV -DNO_DEV_RANDOM \
              -DNO_THREAD_LS -DWOLFSSL_NO_GETPID"
make
arm-none-eabi-nm src/.libs/libwolfssl.a | grep wc_ElsPkc
```

`--with-mcux-sdk` must hold `devices/MCX/MCXN/MCXN947`, `devices/MCX/MCXN/periph` and `drivers/common`. For another MCX N part, add its device directory and part macro to `CPPFLAGS` (`-UCPU_MCXN947VDF_cm33_core0 -DCPU_<part>`).

The els_pkc copy in Zephyr's hal_nxp (`nxp_crypto_hal/els_pkc`, with `--with-mcux-sdk=<hal_nxp>/mcux/mcux-sdk-ng`) has no bundled CMSIS, so add the CMSIS Core headers to `CPPFLAGS`: `-I<mcuxsdk>/arch/arm/CMSIS/Core/Include` from an MCUXpresso SDK, or `CMSIS/Core/Include` from Zephyr's CMSIS module.

## Key store notes for MCX N

- Slot 0/1 hold `NXP_DIE_MK_SK`. `wc_ElsPkc_DeriveDieKek()` derives NXP's MCX N die KEK from it with the constant NXP's own PSA driver uses. It has not been checked against a blob that NXP provisioning tooling wrapped on a real part.
- Before every CKDF the port writes `SYSCON0->ELS_KDF_MASK` with the value NXP's driver uses, `0x07001FCF`. Define `WOLFSSL_ELS_PKC_KDF_MASK` to change it. The register is global, so the port puts back the value it found once the derivation finishes.
- The derivation rules in the port README (only slot 0 may parent a wrap-capable KWK, and the parent's protection bits are copied) were measured on RW612. The port enforces them on MCX N as well, which is the safe side.
- EdgeLock 2GO keys on MCX N do not sit in a ROM slot; see the port README.
