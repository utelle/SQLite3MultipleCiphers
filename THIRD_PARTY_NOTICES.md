# Third-party components and their licenses

**SQLite3 Multiple Ciphers** as a whole is distributed under the [MIT License](LICENSE)
(Copyright (c) 2019-2026 Ulrich Telle). The package contains, in adapted or unmodified form,
code of the third-party projects listed below. All of these components are available under
licenses that are compatible with the MIT License. The copyright notices and license texts
required by these licenses are reproduced in this file and in the directory [licenses](licenses).

Where a component is placed in the public domain by its author(s), the name of the author(s)
is given for attribution only. The notices in the individual source files remain valid.
See also [src/filelist.md](src/filelist.md) for an overview of all source files.

The original license files of the projects _libaegis_, _libsodium_, _ascon-c_, _Argon2_ and _BearSSL_ are also kept in the respective source directories
(`src/aegis/LICENSE`, `src/chacha20/LICENSE`, `src/ascon/LICENSE`, `src/argon2/LICENSE`, `src/bearssl/LICENSE.txt`).

## Overview

| Component | Location in `src` | Copyright | License | License text |
| :--- | :--- | :--- | :--- | :--- |
| libaegis (AEGIS) | `aegis/` | (c) 2023-2026 Frank Denis | MIT | [MIT-libaegis.txt](licenses/MIT-libaegis.txt) |
| libsodium (ChaCha20, Poly1305) | `chacha20/` | (c) 2013-2026 Frank Denis | ISC | [ISC-libsodium.txt](licenses/ISC-libsodium.txt) |
| ascon-c (Ascon) | `ascon/` | no copyright holder named upstream | CC0 1.0 | [CC0-1.0.txt](licenses/CC0-1.0.txt) |
| Argon2 reference implementation | `argon2/` | (c) 2015 Daniel Dinu, Dmitry Khovratovich, Jean-Philippe Aumasson, Samuel Neves | CC0 1.0 **or** Apache 2.0 (at your option) | [CC0-1.0.txt](licenses/CC0-1.0.txt), [Apache-2.0.txt](licenses/Apache-2.0.txt) |
| Argon2 `encoding.c` | `argon2/src/encoding.c` | (c) 2015 Thomas Pornin | CC0 1.0 | [CC0-1.0.txt](licenses/CC0-1.0.txt) |
| BearSSL (constant-time AES) | `bearssl/` | (c) 2016 Thomas Pornin | MIT | [MIT-bearssl.txt](licenses/MIT-bearssl.txt) |
| Botan (vpaes AES, C port) | `aes_vpaes.c` | (c) 2010, 2016, 2019 Jack Lloyd; (c) 1999-2026 The Botan Authors | BSD-2-Clause | [BSD-2-Clause-botan.txt](licenses/BSD-2-Clause-botan.txt) |
| miniz (zlib replacement) | `miniz.c`, `miniz.h` | (c) 2013-2014 RAD Game Tools and Valve Software; (c) 2010-2014 Rich Geldreich and Tenacious Software LLC | MIT | [MIT-miniz.txt](licenses/MIT-miniz.txt) |
| SHA-2 | `sha2.c`, `sha2.h` | (c) 2005, 2007 Olivier Gay | BSD-3-Clause | [BSD-3-Clause-sha2.txt](licenses/BSD-3-Clause-sha2.txt) |
| fast-pbkdf2 | `fastpbkdf2.c`, `fastpbkdf2.h` | Joseph Birr-Pixton (2015) | CC0 1.0 | [CC0-1.0.txt](licenses/CC0-1.0.txt) |
| MD5 | `md5.c` | Alexander Peslyak ("Solar Designer", 2001) | public domain, fallback: permissive terms | [PD-md5-solar-designer.txt](licenses/PD-md5-solar-designer.txt) |
| SHA-1 | `sha1.c`, `sha1.h` | Steve Reid, James H. Brown and others | public domain | - |
| Rijndael | `rijndael.c`, `rijndael.h` | Szymon Stefanek; original code by Antoon Bosselaers, Vincent Rijmen, Paulo Barreto | public domain | - |
| ChaCha20/Poly1305 (sqleet variant) | `chacha20poly1305.c` | taken from the sqleet project (resilar) | public domain | - |
| ChaCha20 reference code | `chacha20/src/ref/` | D. J. Bernstein | public domain | - |
| SQLite and SQLite extensions | `sqlite3.c`, `sqlite3.h`, `sqlite3ext.h`, `shell.c`, `tclsqlite.c`, `carray.c`, `compress.c`, `csv.c`, `fileio.c`, `regexp.c`, `series.c`, `shathree.c`, `sqlar.c`, `uuid.c`, `zipfile.c`, `windirent.h` | The SQLite authors | public domain | - |
| Functions of SQLite, adapted | `btreecopyfile.c`, `rekeyvacuum.c` | The SQLite authors; adjustments for **SQLite3 Multiple Ciphers** | public domain | - |
| VSV virtual table | `vsv.c` | Keith Medcalf (modifications), based on SQLite's `csv.c` | public domain | - |
| extensionfunctions | `extensionfunctions.c` | Liam Healy | no license information in the file; posted to the SQLite mailing list, assumed to be public domain | - |

All other files of this package are Copyright (c) Ulrich Telle (and, where named in the
file header, further contributors, for example Markus Trossbach) and licensed under the [MIT License](LICENSE).

## Notes

- **libaegis** and **libsodium**: The files were adapted for use in **SQLite3 Multiple Ciphers**
  (amalgamation, renamed symbols, removed unneeded parts). The copyright of the original files remains
  with Frank Denis. The libsodium sources also contain implementation variants (directories `donna`,
  `dolbeau`, `sse2`, `ref` below `chacha20/src`); they are covered by the license of libsodium
  as distributed upstream.
- **ascon-c**: The upstream project (https://github.com/ascon/ascon-c) is published under the
  CC0 1.0 Universal license. The adapted files carry the notice "Modified by: Ulrich Telle" and are
  licensed under the MIT License, as far as they contain original contributions.
- **Argon2**: The license can be chosen: CC0 1.0 Universal or Apache License 2.0.
  The reference implementation includes BLAKE2 code under the same terms.
- **BearSSL**: Only the files `aes_ct*.c` and `inner.h` are used (backend of the AES implementation `aes_core.c`).
- **btreecopyfile.c** and **rekeyvacuum.c** are copies of the SQLite functions `sqlite3BtreeCopyFile` and `sqlite3RunVacuum`
  with small patches that are needed for rekeying a database.
- **Botan**: `aes_vpaes.c` is a C port of Botan's `src/lib/block/aes/aes_vperm/aes_vperm.cpp`. The ported code remains
  under the Simplified BSD License (BSD-2-Clause). Botan's code is based on public domain x86-64 assembly written by
  Mike Hamburg. The parts added for **SQLite3 Multiple Ciphers** are licensed under the MIT License.

## Build system files

The following files are used to configure and build the package. They are not compiled into the library.

| Files | Copyright | License |
| :--- | :--- | :--- |
| `autoconf/autosetup/` | (c) WorkWare Systems and others | BSD-2-Clause, see [autoconf/autosetup/LICENSE](autoconf/autosetup/LICENSE); individual files may state their own terms |
| `admin/build-aux/`, `admin/m4/` (GNU Autotools helper files) | Free Software Foundation, X Consortium and others | as stated in the individual files |

## Logo

The file `signpath-logo.svg` is the logo of SignPath (source: https://signpath.org/assets/logo.svg), slightly modified
to be displayed properly. It is used in the readme file to refer to SignPath, which provides free code signing for the
Windows binaries. The logo is not covered by the MIT License of this package; the rights remain with its owner.

## License texts

The license texts are provided in the directory [licenses](licenses):

| File | Content |
| :--- | :--- |
| [MIT-libaegis.txt](licenses/MIT-libaegis.txt) | MIT License, libaegis |
| [ISC-libsodium.txt](licenses/ISC-libsodium.txt) | ISC License, libsodium |
| [MIT-bearssl.txt](licenses/MIT-bearssl.txt) | MIT License, BearSSL |
| [MIT-miniz.txt](licenses/MIT-miniz.txt) | MIT License, miniz |
| [BSD-2-Clause-botan.txt](licenses/BSD-2-Clause-botan.txt) | BSD 2-Clause License, Botan |
| [BSD-3-Clause-sha2.txt](licenses/BSD-3-Clause-sha2.txt) | BSD 3-Clause License, SHA-2 |
| [PD-md5-solar-designer.txt](licenses/PD-md5-solar-designer.txt) | Public domain dedication of the MD5 implementation including fallback terms |
| [CC0-1.0.txt](licenses/CC0-1.0.txt) | Creative Commons CC0 1.0 Universal (text as distributed with ascon-c) |
| [Apache-2.0.txt](licenses/Apache-2.0.txt) | Apache License 2.0 |
