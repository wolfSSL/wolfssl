# wolfCrypt CRACEN test on the nRF54L15 DK

This standalone application compares CRACEN hardware results with wolfCrypt's
software implementation, then runs the wolfCrypt test suite. It does not
require Zephyr or a Nordic SDK installation. See the
[port README](../../../wolfcrypt/src/port/nordic/README.md) for supported
algorithms and integration instructions.

## Prerequisites

- An nRF54L15 DK.
- `arm-none-eabi-gcc` and `make`.
- `git` for `make deps`; `curl` for the optional `make microcode` target.
- `nrfutil` with the `device` command to flash the board.
- A serial terminal, such as `picocom`.

## Build and run

From the wolfSSL repository root:

```sh
cd IDE/Nordic/nRF54L15
make deps
make
make flash
```

`make deps` downloads nrfx and CMSIS into `deps/`. The files used by this
project have BSD-3-Clause or Apache-2.0 licenses, both compatible with GPLv3.
It does not download the [optional public key microcode](#public-key-microcode).
You can also [use existing dependency files](#using-existing-files).

The default firmware is `build/wolfcrypt_cracen_test.hex`. `make flash`
programs the board and resets it to start the tests.

Open the board's first virtual serial port, VCOM0, at 115200 baud with 8 data
bits, no parity and 1 stop bit. On Linux, for example:

```sh
picocom -b 115200 /dev/ttyACM0
```

Use the port assigned to your board. Reset the board after opening the terminal
if you missed the start of the output.

## Dependencies

### Public key microcode

Public key hardware acceleration requires Nordic's microcode.

The microcode is licensed under
[LicenseRef-Nordic-5-Clause](https://github.com/nrfconnect/sdk-nrf/blob/146ad6cc74d0ab962bd1f2bb32eb385549a63f0a/LICENSE),
which is incompatible with GPLv3. **Do not distribute firmware containing
this microcode unless you use wolfSSL under a commercial license.**
You must also comply with Nordic's license.

To download it to `deps/cracen_microcode.h` and rebuild:

```sh
make microcode
make clean
make
make flash
```

To distribute firmware under GPLv3, skip `make microcode` and remove
`deps/cracen_microcode.h` if it exists. Then run `make clean` before building.
Check for this file even if you have not run `make microcode`: older versions
of `make deps` downloaded it too.

### Using existing files

If you downloaded the dependencies separately, put them in these locations
under `IDE/Nordic/nRF54L15`:

| Dependency | Version | Location |
|---|---|---|
| nrfx | `v3.14.0` | Extract the repository into `deps/nrfx`, with `nrfx.h` and `mdk/` directly inside it |
| CMSIS_5 | `5.9.0` | Extract the repository into `deps/cmsis`, with `CMSIS/Core/Include/` inside it |
| Public key microcode (optional) | The `SDK_NRF_REF` revision in the Makefile | Copy `microcode_binary.h` to `deps/cracen_microcode.h` |

The [Makefile](Makefile) lists the download URLs. To use nrfx and CMSIS from
another directory:

```sh
make clean
make NRFX_DIR=/path/to/nrfx CMSIS_DIR=/path/to/CMSIS_5
make flash NRFX_DIR=/path/to/nrfx CMSIS_DIR=/path/to/CMSIS_5
```

For microcode stored elsewhere, set `DEPS_DIR` to the directory containing
`cracen_microcode.h` on both commands. Neither `make` nor `make flash`
downloads files.

## Results

The application prints individual test results and timings. A successful run
includes these lines:

```text
wolfcrypt_test() return code 0
ALL TESTS PASSED
```

Test failures identify the case and end with `FAILED:` and a failure count.
Include the full console output when reporting a problem.

The random generator checks look for obvious faults, such as repeated output.
They are not a certification test.

For public key hardware tests, check that the microcode message shows
`load 0, ready 1`.

## Configuration

Edit `user_settings.h` to select algorithms. See the
[port README](../../../wolfcrypt/src/port/nordic/README.md#configuration)
for the available options. You can also set them through `CFLAGS_EXTRA`:

```sh
make clean
make CFLAGS_EXTRA=-DWOLFSSL_CRACEN_RNG_DIRECT
make flash CFLAGS_EXTRA=-DWOLFSSL_CRACEN_RNG_DIRECT
```

Run `make clean` before rebuilding after changing compiler options,
`user_settings.h` or dependency files. Use the same options for the build
and flash commands.

The Makefile accepts these settings on the command line:

| Option | Default | Description |
|---|---|---|
| `TOOLCHAIN` | `arm-none-eabi-` | Compiler and tool prefix |
| `CFLAGS_EXTRA` | Empty | Additional compiler flags |
| `NRFX_TAG` | `v3.14.0` | nrfx version |
| `CMSIS_TAG` | `5.9.0` | CMSIS version |
| `SDK_NRF_REF` | Pinned in `Makefile` | nRF Connect SDK revision for the microcode |
| `TRNG_DUMP` | 0 | Bytes of TRNG output to print as hex after testing; 0 disables the dump |
| `TAMPER_RESET` | 1 | Set to 0 to report tamper events without resetting the board |

Build and dependency locations can also be overridden:

| Option | Default | Description |
|---|---|---|
| `WOLFSSL_ROOT` | `../../..` | wolfSSL source directory |
| `BUILD_DIR` | `build` | Build output directory |
| `BIN` | `wolfcrypt_cracen_test` | Output filename without an extension |
| `DEPS_DIR` | `deps` | Dependency directory |
| `NRFX_DIR` | `$(DEPS_DIR)/nrfx` | nrfx directory |
| `CMSIS_DIR` | `$(DEPS_DIR)/cmsis` | CMSIS directory |

To change dependency versions, run `make distclean`, then `make deps` with
the new version settings. If you use microcode, run `make microcode` again.
Set `SDK_NRF_REF` to change its version. `make distclean` removes build output
and everything in `DEPS_DIR`, including files you put there yourself.

## Export random data

To capture 1 MiB of TRNG output for analysis, build with `TRNG_DUMP` and log
the serial output:

```sh
make clean
make TRNG_DUMP=1048576
make flash TRNG_DUMP=1048576
picocom -b 115200 /dev/ttyACM0 --logfile trng.log
```

Reset the board after opening the terminal. Wait for `---END TRNG---`, then
close the terminal and extract the data:

```sh
sed -n '/---BEGIN TRNG---/,/---END TRNG---/p' trng.log |
    grep -v -- '---' | tr -d '\r' | xxd -r -p > trng.bin
```

Analyze `trng.bin` with `ent`, `dieharder`, or `rngtest`, if installed:

```sh
ent trng.bin
dieharder -a -g 201 -f trng.bin
rngtest < trng.bin
```

## Troubleshooting

If flashing reports a protected access port, run `nrfutil device recover`
and flash again. Recovery erases the device.

If the board repeatedly resets during public key tests, disable the automatic
tamper reset for diagnosis:

```sh
make clean
make TAMPER_RESET=0
make flash TAMPER_RESET=0
```

Tamper events still count as test failures and are printed in the console
output. Restore the default `TAMPER_RESET=1` after diagnosis.
