# wolfSSL bsdkm (bsd kernel module)

libwolfssl supports building as a FreeBSD kernel module (`libwolfssl.ko`).
When loaded, wolfCrypt is made available to the rest of the kernel, allowing
other loadable modules to link to wolfCrypt.

Supported features:
- wolfCrypt in kernel.
- FIPS-wolfcrypt.
- crypto acceleration: AES-NI, AVX, etc.

Planned features:
- kernel opencrypto driver registration (supported for internal testing presently).
- full wolfSSL in kernel (kernel TLS).

## Building and Installing

Build bsdkm with:

```sh
./configure --enable-freebsdkm --enable-cryptonly && make
```

The default freebsdkm build assumes kernel source tree root at `/usr/src/sys/`.
Use `--with-kernel-source=PATH` to configure a different path.

Assuming you are targeting your native system, install with:

```sh
sudo kldload bsdkm/libwolfssl.ko
```

You should see it now:
```sh
kldstat -m libwolfssl
Id  Refs Name
509    1 libwolfssl
```

Unload with:
```sh
sudo kldunload libwolfssl
```

### options

| freebsdkm option                   | description                              |
| :--------------------------------- | :--------------------------------------- |
| --with-bsd-export-syms=LIST        | Export list of symbols as global. <br>. Options are 'all', 'none', or <br> comma separated list of symbols. |
| --with-kernel-source=PATH          | Path to kernel tree root (default `/usr/src/sys`) |
| --enable-kernel-benchmarks         | Run wolfcrypt benchmark at module load    |
| --enable-freebsdkm-crypto-register | Register with the FreeBSD kernel opencrypto <br>framework (preliminary, for testing) |

### FIPS

Building with FIPS is largely the same, with the additional step of
configuring a fips hash.

1. Build bsdkm (the `fips_hash` here is a placeholder):

```sh
fips_hash=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
./configure --enable-freebsdkm --enable-cryptonly --enable-fips=v6 \
  CFLAGS="-DWOLFCRYPT_FIPS_CORE_HASH_VALUE=$fips_hash" && make
```

2. Attempt first install. This is expected to fail, because the hash was a
placeholder.
```sh
$ sudo kldload bsdkm/libwolfssl.ko
kldload: an error occurred while loading module bsdkm/libwolfssl.ko. Please check dmesg(8) for more details.
```

3. Check dmesg output for the updated hash value (yours will be different).
```sh
$ dmesg | tail -n5
In-core integrity hash check failure.
Rebuild with "WOLFCRYPT_FIPS_CORE_HASH_VALUE=3B144A08F291DBA536324646BBD127447B8F222D29A135780E330351E0DF9F0F".
error: wc_RunAllCast_fips failed at shutdown with return value 19
info: libwolfssl unloaded
module_register_init: MOD_LOAD (libwolfssl_fips, 0xffffffff842c28d0, 0) error 85
```

4. Repeat steps 1-2 with the new hash value. The load should succeed now.

```
$ kldstat -m libwolfssl_fips
Id  Refs Name
523    1 libwolfssl_fips
```

The kernel linker patches load addresses into the module code and read-only
data that the hash covers. For FIPS v7 and later on amd64, the build makes
the hash independent of the load address, so the same module also passes
when it is loaded at another address, for example when the loader preloads
it at boot (`libwolfssl_load="YES"` in `/boot/loader.conf`):

- `fips_reloc_tool` (built and run on the build host) lists the relocations
  in the hashed code and read-only data, and the section that each one refers
  to, in `wolfkmod_fips_reloc_tab.c`, from a first link of the module. After
  the final link, the build checks that the list still matches the module.
- `wolfkmod_fips.c` implements the `WOLFSSL_SEGMENT_CANONICALIZER` hook of
  `fips_test.c`. Before the bytes are hashed, it replaces each patched field
  with a value that does not depend on the load address: the target's position
  in its section of the module, plus a tag for the section. For a target in
  the kernel the value is only the tag, because kernel addresses do not depend
  on the module. The hash therefore does not cover which kernel function or
  variable a field refers to.

The compiler flags and the module linker script are the same as for other
builds, so the module layout is unchanged. The build stops if `fips_test.c`
does not have the hook. With earlier FIPS versions, the module only passes
the integrity check at the address where the hash was taken.

Unload with
```
sudo kldunload libwolfssl
```

On unload, the FIPS self-test will run a final time and print its status
to system message buffer:

```
info: wolfCrypt FIPS re-self-test succeeded at unload: all algorithms re-verified.
info: libwolfssl unloaded
```

