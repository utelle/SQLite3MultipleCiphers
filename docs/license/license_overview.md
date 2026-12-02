---
layout: default
title: License
nav_order: 9
has_children: false
---
# License

**SQLite3 Multiple Ciphers** as a whole is distributed under the [MIT License](https://github.com/utelle/SQLite3MultipleCiphers/blob/main/LICENSE) (Copyright (c) 2019-2026 Ulrich Telle).

The package contains, in adapted or unmodified form, code of third-party projects. All of these components are available under licenses that are compatible with the MIT License. The copyright notices and license texts required by these licenses are collected in the file [THIRD_PARTY_NOTICES.md](https://github.com/utelle/SQLite3MultipleCiphers/blob/main/THIRD_PARTY_NOTICES.md) and in the directory [licenses](https://github.com/utelle/SQLite3MultipleCiphers/blob/main/licenses) of the source repository. Both have to be kept with source and binary distributions, as far as the license of the respective component requires this.

## Third-party components

| Component | Location in `src` | Copyright | License | License text |
| :--- | :--- | :--- | :--- | :--- |
| libaegis (AEGIS) | `aegis/` | (c) 2023-2026 Frank Denis | MIT | [MIT-libaegis.txt](https://github.com/utelle/SQLite3MultipleCiphers/blob/main/licenses/MIT-libaegis.txt) |
| libsodium (ChaCha20, Poly1305) | `chacha20/` | (c) 2013-2026 Frank Denis | ISC | [ISC-libsodium.txt](https://github.com/utelle/SQLite3MultipleCiphers/blob/main/licenses/ISC-libsodium.txt) |
| ascon-c (Ascon) | `ascon/` | no copyright holder named upstream | CC0 1.0 | [CC0-1.0.txt](https://github.com/utelle/SQLite3MultipleCiphers/blob/main/licenses/CC0-1.0.txt) |
| Argon2 reference implementation | `argon2/` | (c) 2015 Daniel Dinu, Dmitry Khovratovich, Jean-Philippe Aumasson, Samuel Neves | CC0 1.0 **or** Apache 2.0 (at your option) | [CC0-1.0.txt](https://github.com/utelle/SQLite3MultipleCiphers/blob/main/licenses/CC0-1.0.txt), [Apache-2.0.txt](https://github.com/utelle/SQLite3MultipleCiphers/blob/main/licenses/Apache-2.0.txt) |
| Argon2 `encoding.c` | `argon2/src/encoding.c` | (c) 2015 Thomas Pornin | CC0 1.0 | [CC0-1.0.txt](https://github.com/utelle/SQLite3MultipleCiphers/blob/main/licenses/CC0-1.0.txt) |
| BearSSL (constant-time AES) | `bearssl/` | (c) 2016 Thomas Pornin | MIT | [MIT-bearssl.txt](https://github.com/utelle/SQLite3MultipleCiphers/blob/main/licenses/MIT-bearssl.txt) |
| miniz (zlib replacement) | `miniz.c`, `miniz.h` | (c) 2013-2014 RAD Game Tools and Valve Software; (c) 2010-2014 Rich Geldreich and Tenacious Software LLC | MIT | [MIT-miniz.txt](https://github.com/utelle/SQLite3MultipleCiphers/blob/main/licenses/MIT-miniz.txt) |
| SHA-2 | `sha2.c`, `sha2.h` | (c) 2005, 2007 Olivier Gay | BSD-3-Clause | [BSD-3-Clause-sha2.txt](https://github.com/utelle/SQLite3MultipleCiphers/blob/main/licenses/BSD-3-Clause-sha2.txt) |
| fast-pbkdf2 | `fastpbkdf2.c`, `fastpbkdf2.h` | Joseph Birr-Pixton (2015) | CC0 1.0 | [CC0-1.0.txt](https://github.com/utelle/SQLite3MultipleCiphers/blob/main/licenses/CC0-1.0.txt) |
| MD5 | `md5.c` | Alexander Peslyak ("Solar Designer", 2001) | public domain, fallback: permissive terms | [PD-md5-solar-designer.txt](https://github.com/utelle/SQLite3MultipleCiphers/blob/main/licenses/PD-md5-solar-designer.txt) |
| SHA-1 | `sha1.c`, `sha1.h` | Steve Reid, James H. Brown and others | public domain | - |
| Rijndael | `rijndael.c`, `rijndael.h` | Szymon Stefanek; original code by Antoon Bosselaers, Vincent Rijmen, Paulo Barreto | public domain | - |
| ChaCha20/Poly1305 (sqleet variant) | `chacha20poly1305.c` | taken from the sqleet project (resilar) | public domain | - |
| ChaCha20 reference code | `chacha20/src/ref/` | D. J. Bernstein | public domain | - |
| SQLite and SQLite extensions | `sqlite3.c`, `sqlite3.h`, `sqlite3ext.h`, `shell.c`, `tclsqlite.c`, `carray.c`, `compress.c`, `csv.c`, `fileio.c`, `regexp.c`, `series.c`, `shathree.c`, `sqlar.c`, `uuid.c`, `zipfile.c`, `windirent.h` | The SQLite authors | public domain | - |
| VSV virtual table | `vsv.c` | Keith Medcalf (modifications), based on SQLite's `csv.c` | public domain | - |
| extensionfunctions | `extensionfunctions.c` | Liam Healy | no license information in the file; posted to the SQLite mailing list, assumed to be public domain | - |

All other files of the package are Copyright (c) Ulrich Telle (and, where named in the file header, further contributors) and licensed under the MIT License. The notices in the individual source files remain valid. A short description of every source file is available in [src/filelist.md](https://github.com/utelle/SQLite3MultipleCiphers/blob/main/src/filelist.md).
