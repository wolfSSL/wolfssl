# wolfCrypt CRACEN test on the nRF54L15 DK

This standalone application compares CRACEN hardware results with wolfCrypt's
software implementation, then runs the wolfCrypt test suite. It does not
require Zephyr or a Nordic SDK installation. See the
[port README](../../../wolfcrypt/src/port/nordic/README.md) for supported
algorithms and integration instructions.

## Prerequisites

- An nRF54L15 DK.
- `arm-none-eabi-gcc`, `make` and `git`.
- `curl` to download the public key microcode.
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

`make deps` downloads nrfx and CMSIS headers into `deps/`. Their licenses are
BSD-3-Clause and Apache-2.0, respectively. Dependencies only need to be
downloaded once.

It also downloads Nordic's public key microcode to `deps/cracen_microcode.h`.
That file is licensed under `LicenseRef-Nordic-5-Clause` and is included in
the test firmware. Check its license before redistributing the firmware.
If the download fails, the build still works but public key operations use
software.

The default firmware is `build/wolfcrypt_cracen_test.hex`. `make flash`
programs the board and resets it to start the tests.

Open the board's first virtual serial port, VCOM0, at 115200 baud with 8 data
bits, no parity and 1 stop bit. On Linux, for example:

```sh
picocom -b 115200 /dev/ttyACM0
```

Use the port assigned to your board. Reset the board after opening the terminal
if you missed the start of the output.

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

For public key hardware tests, also check that the microcode message reports
`load 0, ready 1`. Passing software fallback tests does not confirm public key
hardware is working.

## Configuration

Edit `user_settings.h` to select algorithms. The port's full configuration
reference is in the [port README](../../../wolfcrypt/src/port/nordic/README.md#configuration).
You can also pass definitions through `CFLAGS_EXTRA`, for example:

```sh
make clean
make CFLAGS_EXTRA=-DWOLFSSL_CRACEN_RNG_DIRECT
make flash CFLAGS_EXTRA=-DWOLFSSL_CRACEN_RNG_DIRECT
```

Run `make clean` before rebuilding after changing compiler options or
`user_settings.h`. Use the same options for the build and flash commands.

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
the new version settings. `distclean` removes both build output and downloaded
dependencies.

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
