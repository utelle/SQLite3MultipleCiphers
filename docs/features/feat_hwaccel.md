---
layout: default
title: Hardware Acceleration
parent: Features
nav_order: 5
---
# Hardware Acceleration
{: .no_toc }

## Table of contents
{: .no_toc .text-delta }

1. TOC
{:toc}

---

## Introduction

Encryption algorithms often require a significant amount of computational power, which can have a major impact on overall performance. It therefore makes sense to take advantage of the specialized instructions found in most modern processors to speed up the execution of cryptographic algorithms.

In _SQLite3 Multiple Ciphers_, this was used for the _AES_ based cipher schemes almost from the very beginning, initially for x86 processors and shortly thereafter for ARM processors as well.

Version **2.0.0** introduced the new _AEGIS_ cipher scheme. It includes specialized implementations for a wide variety of processor generations, ensuring efficient execution. The implementation best suited for the given architecture is selected at runtime.

Version **2.8.0** introduced the cipher scheme `aes256gcm`, which also relies on AES. All AES based cipher schemes now share one AES implementation with several selectable _backends_ (see [Selection of the AES backend](#selection-of-the-aes-backend)).

Special implementations were also introduced in version **2.6.0** for the `ChaCha20-Poly1305` default cipher scheme. The implementations were taken from the well-known [libsodium](https://github.com/jedisct1/libsodium) library and adapted for integration into _SQLite3 Multiple Ciphers_ (to be compilable in the source amalgamation).

## Information about CPU capabilities

Starting with version 2.6.0, a `PRAGMA` statement is available that can be used to query the available CPU features:

```sql
PRAGMA mc_cpu_info = { passphrase | 'passphrase' };
```
The result is a string containing a list of the detected CPU features.

| Feature Id  | Platform    |
| :---        | :---        |
| `sse2`      | x86, x86_64 |
| `ssse3`     | x86, x86_64 |
| `sse41`     | x86, x86_64 |
| `sse42`     | x86, x86_64 |
| `avx`       | x86, x86_64 |
| `avx2`      | x86, x86_64 |
| `avx512f`   | x86, x86_64 |
| `aesni`     | x86, x86_64 |
| `neon`      | ARM, ARM64 (little-endian only) |
| `armcrypto` | ARM, ARM64  |
| `altivec`   | AltiVec     |

However, just because the CPU supports certain features does not mean that implementations capable of taking advantage of those features are actually available.

## Information about AES hardware support

Starting with version 2.6.0, a `PRAGMA` statement is available that can be used to query whether AES algorithms use hardware acceleration:

```sql
PRAGMA mc_aes_info;
```

The result is a string containing either `hardware` or `software`.

`hardware` means that hardware acceleration is used for the AES algorithms of the cipher schemes `aes128cbc`, `aes256cbc`, `sqlcipher`, and `aes256gcm`. In contrast,  `software` means that a software implementation is used for the AES algorithms.

Hardware support can be omitted at compile time with the symbol `SQLITE3MC_OMIT_AES_HARDWARE_SUPPORT`, see [Installation]({{ site.baseurl }}{% link docs/installation/install_overview.md %}#cryptography-related-options).

## Selection of the AES backend

The AES based cipher schemes can use one of several AES implementations (_backends_):

| Backend | Description |
| :--- | :--- |
| `hardware` | AES-NI (x86, x86_64) or ARMv8 crypto extensions (ARM, ARM64) |
| `vpaes` | Optional implementation based on vector permutation instructions, only if provided by the build |
| `ct64` | Constant-time bitsliced software implementation with 64-bit words (from BearSSL) |
| `ct32` | Constant-time bitsliced software implementation with 32-bit words (from BearSSL) |
| `rijndael` | Table-based software implementation; not constant-time, therefore used only as a last resort |

By default the best available backend is selected automatically in the order of the table (on 32-bit platforms `ct32` is preferred over `ct64`). Two `PRAGMA` statements allow to query and to influence the selection:

```sql
PRAGMA mc_aes_backend_info;
PRAGMA mc_aes_backend [ = { name | auto } ];
```

`mc_aes_backend_info` returns a comma-separated list of the backends that are available on the current system. `mc_aes_backend` returns the name of the backend currently selected; with a name (or `auto`) the selection is changed. If the backend is unknown or not available, an error is returned. The selection affects all database connections of the process and applies to AES contexts created afterwards.

Individual backends can be omitted at compile time with the symbols `SQLITE3MC_AES_HARDWARE_ONLY`, `SQLITE3MC_AES_NO_CT64`, `SQLITE3MC_AES_NO_CT32`, `SQLITE3MC_AES_NO_VPAES`, and `SQLITE3MC_AES_NO_RIJNDAEL`.

## Configuration of hardware support for `chacha20`

Starting with version 2.6.0, a `PRAGMA` statement is available that can be used to query or to set which one of available CPU features should be used for accelerating the `chacha20` cipher scheme:

```sql
PRAGMA mc_chacha20_hwaccel [ = newValue ];
```

where `newValue` can be set to one value of the following list:

| New value | Platform    |
| :---      | :---        |
| `off`     | Do not use hardware acceleration |
| `ssse3`   | Choose given feature for x86, x86_64, WASM SIMD128 |
| `avx2`    | Choose given feature for x86, x86_64 |
| `avx512f` | Choose given feature for x86, x86_64 |
| `neon`    | Choose given feature for ARM, ARM64 |
| `auto`    | Choose the best available implementation automatically |
| `max`     | Choose maximal hardware acceleration, even if still experimental |

The result is a string naming the actually used implementation.

Note
{: .label .label-red .ml-0 .mb-1 .mt-2 }
`mc_chacha20_hwaccel` can also be used as a URI parameter to select the CPU feature for accelerating the ChaCha20 algorithm.
