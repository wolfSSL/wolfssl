# wolfCrypt CRACEN test on the nRF54L15 DK

This standalone application compares CRACEN hardware results with wolfCrypt's
software implementation, then runs the wolfCrypt test suite. It does not
require Zephyr or a Nordic SDK installation. See the
[port README](../../../wolfcrypt/src/port/nordic/README.md) for supported
algorithms and integration instructions.

## Prerequisites

- An nRF54L15 DK.
- `arm-none-eabi-gcc`, `make` and `git`.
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
